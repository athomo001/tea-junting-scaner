package scanner

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// puertosTLS son los puertos que se prueban por HTTPS en vez de HTTP —
// heredado del diseño original (investigacion/02-arquitectura-tecnica.md:
// "https:// si el puerto está en una lista de puertos típicamente TLS").
var puertosTLS = map[int]bool{443: true, 8443: true, 9443: true, 8843: true}

// EsPuertoTLS reporta si puerto se prueba por HTTPS en vez de HTTP — función
// pura separada de Probe (que recibe el protocolo ya decidido) para poder
// testear cada una por separado: esta con una tabla simple, Probe con un
// httptest.Server/NewTLSServer real sin depender de qué puerto le tocó al
// sistema operativo.
func EsPuertoTLS(puerto int) bool {
	return puertosTLS[puerto]
}

// HTTPProbeConfig agrupa los timeouts configurables del fingerprint HTTP —
// spec/05-reglas-de-negocio.md, "Timeouts y concurrencia": 3s conexión, 5s
// lectura (mapeado a ResponseHeaderTimeout: Go no separa "esperar headers"
// de "leer el body" con un timeout propio, esperar los headers es la
// aproximación más cercana), 8s total (http.Client.Timeout, cubre conexión +
// headers + body).
type HTTPProbeConfig struct {
	ConnTimeout   time.Duration
	HeaderTimeout time.Duration
	TotalTimeout  time.Duration
}

// DefaultHTTPProbeConfig son los valores por defecto de spec/05.
func DefaultHTTPProbeConfig() HTTPProbeConfig {
	return HTTPProbeConfig{ConnTimeout: 3 * time.Second, HeaderTimeout: 5 * time.Second, TotalTimeout: 8 * time.Second}
}

// maxBodyBytes acota cuánto body se lee para extraer el <title> — evita que
// una respuesta gigante (o maliciosa) agote memoria por una sola conexión.
const maxBodyBytes = 64 * 1024

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

// ProbeResult es lo que devuelve Probe cuando el host responde — el
// llamador (internal/runner) arma el domain.Finding completo (RunID/
// AssetID) con el subconjunto que sí se persiste, igual que ya hace con
// recon.WhoisResult/providers.Result. Headers/Body/TLS son efímeros (nunca
// se persisten tal cual, domain.Finding no tiene esos campos desde la Fase
// 0) — existen para que los checks activos de la Fase 5
// (webheaders/sri/techfingerprint/tlsinspect) puedan analizarlos "sin
// requests adicionales" (spec/07-superficie-de-amenaza.md, secciones B/C/H)
// reusando esta misma respuesta en vez de volver a pedirla.
type ProbeResult struct {
	Puerto         int
	Protocolo      string
	URL            string
	StatusHTTP     int
	Titulo         *string
	ServerHeader   *string
	ContentType    *string
	ResponseTimeMs int
	Headers        http.Header
	Body           []byte
	TLS            *tls.ConnectionState // nil si protocolo="http"
}

// ClientePinned arma un *http.Client dial-pinned a ip:puerto — la conexión
// TCP va siempre a ip (nunca vuelve a resolver hostname —
// SSRF/DNS-rebinding, spec/05-reglas-de-negocio.md), con el SNI del TLS
// seteado a hostname (o ip si está vacío) para que el fingerprint HTTP siga
// siendo correcto. No sigue redirects: un 3xx se reporta tal cual, seguir la
// Location saltaría fuera del dial pinned hacia un host no validado — el
// mismo tipo de riesgo que justifica el pinning en primer lugar.
// Verificación TLS deshabilitada (InsecureSkipVerify), documentado como
// advertencia visible en CLI/web (spec/05, "TLS"). Exportada (no solo usada
// por Probe) para que internal/checks (rutas comunes de exposure.go,
// spec/07-superficie-de-amenaza.md sección E) pueda pegarle al mismo target
// ya validado sin duplicar la lógica de pinning. Devuelve también la
// autoridad (host:puerto, con corchetes si host es IPv6 literal — ver
// net.JoinHostPort) para el header Host, y la URL base (con "/" al final).
func ClientePinned(ip string, puerto int, hostname, protocolo string, cfg HTTPProbeConfig) (client *http.Client, autoridad, baseURL string) {
	host := hostname
	if host == "" {
		host = ip
	}
	autoridad = net.JoinHostPort(host, strconv.Itoa(puerto))
	baseURL = fmt.Sprintf("%s://%s/", protocolo, autoridad)

	dialAddr := net.JoinHostPort(ip, strconv.Itoa(puerto))
	dialer := &net.Dialer{Timeout: cfg.ConnTimeout}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, dialAddr)
		},
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true, ServerName: host}, //nolint:gosec // deliberado, ver spec/05
		ResponseHeaderTimeout: cfg.HeaderTimeout,
	}
	client = &http.Client{
		Transport: transport,
		Timeout:   cfg.TotalTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return client, autoridad, baseURL
}

// Probe hace un único GET dial-pinned contra ip:puerto con el protocolo ya
// decidido por el llamador (ver EsPuertoTLS) — ver ClientePinned para el
// detalle del pinning.
func Probe(ctx context.Context, ip string, puerto int, hostname, protocolo string, cfg HTTPProbeConfig) (ProbeResult, error) {
	client, autoridad, url := ClientePinned(ip, puerto, hostname, protocolo, cfg)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("armando request a %s: %w", url, err)
	}
	req.Host = autoridad

	inicio := time.Now()
	resp, err := client.Do(req)
	transcurrido := time.Since(inicio)
	if err != nil {
		return ProbeResult{}, fmt.Errorf("consultando %s: %w", url, err)
	}
	defer resp.Body.Close()

	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))

	result := ProbeResult{
		Puerto:         puerto,
		Protocolo:      protocolo,
		URL:            url,
		StatusHTTP:     resp.StatusCode,
		ResponseTimeMs: int(transcurrido.Milliseconds()),
		Headers:        resp.Header,
		Body:           body,
		TLS:            resp.TLS,
	}
	if titulo := extraerTitulo(body); titulo != "" {
		result.Titulo = &titulo
	}
	if server := resp.Header.Get("Server"); server != "" {
		result.ServerHeader = &server
	}
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		result.ContentType = &ct
	}
	return result, nil
}

func extraerTitulo(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(string(m[1]))
}
