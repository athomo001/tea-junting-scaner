package checks

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	"tjscan/internal/domain"
)

// CheckCertificado analiza el certificado que httpprobe ya negoció
// (tlsState, de resp.TLS) — sin I/O propio, "sobre hosts que ya
// respondieron HTTPS" (spec/07-superficie-de-amenaza.md sección G).
// Devuelve las Signal de vigencia/autofirmado + la lista cruda de SANs del
// certificado — internal/runner decide cuáles ya son Asset conocidos del
// Target y cuáles agregar como Asset nuevo con source=tls-san (necesita el
// resto de los Asset del Target, que este paquete no conoce).
func CheckCertificado(tlsState *tls.ConnectionState, ahora time.Time) (signals []domain.Signal, sans []string) {
	if tlsState == nil || len(tlsState.PeerCertificates) == 0 {
		return nil, nil
	}
	cert := tlsState.PeerCertificates[0]
	sans = append(sans, cert.DNSNames...)

	// math.Floor (no una conversión directa a int, que trunca hacia cero):
	// un certificado vencido hace menos de 24h da una diferencia negativa
	// entre -1 y 0, y int() la trunca a 0 en vez de -1, degradando por error
	// la severidad de "vencido" (alta) a "vence en 0 días" (media).
	diasParaExpirar := int(math.Floor(cert.NotAfter.Sub(ahora).Hours() / 24))
	// CheckSignature (no CheckSignatureFrom) verifica la firma contra la
	// propia clave pública del certificado sin aplicar las validaciones de
	// CA/BasicConstraints que CheckSignatureFrom sí exige — un certificado
	// autofirmado de hoja (el caso típico, sin KeyUsageCertSign ni IsCA)
	// fallaría esas validaciones aunque su firma sea perfectamente
	// autoconsistente, dando un falso negativo.
	autofirmado := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
	// diasVigencia/sinRevocacion: dos chequeos estándar de higiene de
	// certificados que faltaban acá — verificados contra un informe real de
	// SecurityScorecard (ambos aparecen en su catálogo "Seguridad de red")
	// como hallazgos de severidad baja/media independientes de si el
	// certificado está vencido o es autofirmado.
	diasVigencia := int(cert.NotAfter.Sub(cert.NotBefore).Hours() / 24)
	sinRevocacion := len(cert.OCSPServer) == 0 && len(cert.CRLDistributionPoints) == 0

	detail, _ := json.Marshal(map[string]any{
		"emisor": cert.Issuer.CommonName, "vence": cert.NotAfter.Format(time.RFC3339),
		"dias_para_expirar": diasParaExpirar, "autofirmado": autofirmado,
		"dias_vigencia": diasVigencia, "sin_revocacion": sinRevocacion,
	})

	switch {
	case diasParaExpirar < 0:
		signals = append(signals, signalTLS(domain.SeverityHigh, "Certificado TLS vencido", detail))
	case diasParaExpirar <= 30:
		signals = append(signals, signalTLS(domain.SeverityMedium, fmt.Sprintf("Certificado TLS vence en %d días", diasParaExpirar), detail))
	}
	if autofirmado {
		signals = append(signals, signalTLS(domain.SeverityMedium, "Certificado TLS autofirmado", detail))
	}
	// limiteVigenciaCABForumDias: 398 días es el máximo de vigencia que el
	// foro CA/Browser permite para certificados públicos emitidos desde el
	// 1/9/2020 — un certificado más longevo que eso normalmente indica una
	// CA privada/legacy o una emisión mal configurada, no necesariamente
	// vencido ni autofirmado (por eso es una Signal aparte).
	const limiteVigenciaCABForumDias = 398
	if diasVigencia > limiteVigenciaCABForumDias {
		signals = append(signals, signalTLS(domain.SeverityLow,
			fmt.Sprintf("Vigencia del certificado excede el límite del CA/Browser Forum (%d días > %d días)", diasVigencia, limiteVigenciaCABForumDias), detail))
	}
	if sinRevocacion {
		signals = append(signals, signalTLS(domain.SeverityLow, "Certificado sin mecanismo de revocación (sin URL de CRL ni OCSP)", detail))
	}
	return signals, sans
}

// TLSDialFunc es el seam de conexión dial-pinned para los chequeos TLS que
// sí hacen su propio I/O (protocolos débiles + fingerprint) — mismo criterio
// que el resto de checks/ con I/O propio (ver nota de checks/ en
// spec/02-arquitectura.md). En producción dialea directo a IP:puerto (nunca
// resuelve hostname); en tests apunta a un listener de loopback.
type TLSDialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// TLSActivoDeps agrupa lo necesario para un handshake TLS adicional contra
// el mismo host:puerto que httpprobe ya confirmó HTTPS.
type TLSActivoDeps struct {
	Dial   TLSDialFunc // nil usa (&net.Dialer{}).DialContext
	IP     string
	Puerto int
	SNI    string // hostname para el ServerName del handshake ("" usa IP)
}

func (d TLSActivoDeps) dial() TLSDialFunc {
	if d.Dial != nil {
		return d.Dial
	}
	return (&net.Dialer{}).DialContext
}

func (d TLSActivoDeps) direccion() string {
	return net.JoinHostPort(d.IP, strconv.Itoa(d.Puerto))
}

func (d TLSActivoDeps) sni() string {
	if d.SNI != "" {
		return d.SNI
	}
	return d.IP
}

// versionesTLSProbe son las 4 versiones que expone crypto/tls — probarlas
// una por una (Min=Max=esa versión, un handshake por versión) en vez de un
// único handshake ofreciendo el rango 1.0-1.1 combinado (como hacía el
// chequeo anterior) da el inventario completo y preciso de qué acepta el
// servidor: un handshake por rango solo dice "el servidor negoció *alguna*
// versión de las ofrecidas", nunca cuál exactamente si soportaba más de una
// — precisamente la ambigüedad reportada en producción ("¿cuál TLS, 1.0,
// 1.1, 1.2?") que este rediseño elimina.
var versionesTLSProbe = []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}

// CheckVersionesTLS intenta un handshake pinneado a cada versión de TLS por
// separado y devuelve un único Signal con el inventario completo de las que
// el servidor aceptó — reemplaza al chequeo liviano anterior de "protocolos
// débiles" (spec/07-superficie-de-amenaza.md sección G; sigue sin ser un
// análisis completo de cifras al estilo testssl.sh/SSL Labs, ver "Fuera de
// alcance explícito" del mismo documento). Severidad alta si acepta TLS 1.0,
// media si acepta 1.1 pero no 1.0, informativa si solo acepta 1.2/1.3— para
// que el inventario ("Versiones TLS soportadas: ...") se siga mostrando
// siempre, incluso cuando no hay nada débil que reportar.
func CheckVersionesTLS(ctx context.Context, deps TLSActivoDeps) []domain.Signal {
	var aceptadas []string
	debil10, debil11 := false, false
	for _, v := range versionesTLSProbe {
		cfg := &tls.Config{
			ServerName: deps.sni(), InsecureSkipVerify: true, //nolint:gosec // mismo criterio que httpprobe.go, ver spec/05
			MinVersion: v, MaxVersion: v,
		}
		conn, err := handshakeTLS(ctx, deps, cfg)
		if err != nil {
			continue
		}
		conn.Close()
		aceptadas = append(aceptadas, nombreVersionTLS(v))
		debil10 = debil10 || v == tls.VersionTLS10
		debil11 = debil11 || v == tls.VersionTLS11
	}
	if len(aceptadas) == 0 {
		return nil
	}

	severidad := domain.SeverityInfo
	switch {
	case debil10:
		severidad = domain.SeverityHigh
	case debil11:
		severidad = domain.SeverityMedium
	}

	detail, _ := json.Marshal(map[string]any{"versiones_aceptadas": aceptadas})
	titulo := fmt.Sprintf("Versiones TLS soportadas: %s", strings.Join(aceptadas, ", "))
	return []domain.Signal{signalTLS(severidad, titulo, detail)}
}

// cifradosSinPFS son los cipher suites TLS 1.2 de crypto/tls con intercambio
// de clave RSA estático (sin ECDHE/DHE) — el servidor y el cliente reusan la
// misma clave privada para cifrar la sesión en vez de negociar una efímera,
// así que si esa clave privada se compromete alguna vez, TODO el tráfico
// pasado capturado (no solo el futuro) queda descifrable — exactamente lo
// que Perfect Forward Secrecy existe para evitar. TLS 1.3 no tiene ningún
// cipher suite sin PFS (el intercambio de clave siempre es efímero), así que
// este check no tiene nada que probar ahí — spec/07-superficie-de-amenaza.md
// sección G.
var cifradosSinPFS = []uint16{
	tls.TLS_RSA_WITH_RC4_128_SHA,
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
}

// CheckPFS intenta un único handshake ofreciendo *solo* cifrados de
// cifradosSinPFS — mismo patrón que CheckProtocolosDebiles (forzar una
// configuración débil y ver si el servidor la acepta, en vez de solo mirar
// qué negoció un cliente con preferencias por defecto, que podría evitar
// ofrecer estos cifrados igual y ocultar que el servidor los soporta si se
// los piden).
func CheckPFS(ctx context.Context, deps TLSActivoDeps) []domain.Signal {
	cfg := &tls.Config{
		ServerName: deps.sni(), InsecureSkipVerify: true, //nolint:gosec // mismo criterio que httpprobe.go, ver spec/05
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: cifradosSinPFS,
	}
	conn, err := handshakeTLS(ctx, deps, cfg)
	if err != nil {
		return nil
	}
	suite := tls.CipherSuiteName(conn.ConnectionState().CipherSuite)
	conn.Close()

	detail, _ := json.Marshal(map[string]string{"cipher_suite": suite, "version": nombreVersionTLS(tls.VersionTLS12)})
	return []domain.Signal{signalTLS(domain.SeverityMedium, "Servidor acepta cifrado TLS sin Perfect Forward Secrecy", detail)}
}

func handshakeTLS(ctx context.Context, deps TLSActivoDeps, cfg *tls.Config) (*tls.Conn, error) {
	rawConn, err := deps.dial()(ctx, "tcp", deps.direccion())
	if err != nil {
		return nil, err
	}
	conn := tls.Client(rawConn, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		rawConn.Close()
		return nil, err
	}
	return conn, nil
}

func nombreVersionTLS(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// probesFingerprintTLS son las combinaciones de handshake usadas para
// CalcularFingerprintTLS — inspirado en JARM (mismo objetivo: mismo
// servidor TLS ⇒ mismo fingerprint, sirve para correlacionar
// infraestructura entre hosts) pero **no es una implementación de JARM
// real**: el algoritmo original de Salesforce arma el ClientHello a mano
// byte a byte (orden exacto de cifras, orden de extensiones, valores
// GREASE) que la librería estándar crypto/tls no expone vía su API pública
// — reimplementar esa parte a mano es escribir un cliente TLS de bajo nivel
// desde cero. El fingerprint resultante NO es comparable contra JARM real
// ni contra el campo ssl.jarm de Shodan (a diferencia de lo que sugiere
// spec/07-superficie-de-amenaza.md sección G) — desvío documentado ahí.
var probesFingerprintTLS = []struct {
	Nombre       string
	MinVersion   uint16
	MaxVersion   uint16
	CipherSuites []uint16
	ALPN         []string
}{
	{Nombre: "tls12_default", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12},
	{Nombre: "tls12_alpn_h2", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, ALPN: []string{"h2", "http/1.1"}},
	{Nombre: "tls13_only", MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13},
	{Nombre: "tls12_cifras_reducidas", MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_AES_256_CBC_SHA}},
	{Nombre: "tls_rango_completo", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS13},
}

// CalcularFingerprintTLS abre una conexión por cada probe de
// probesFingerprintTLS (todas dial-pinned al mismo IP:puerto) y hashea las
// respuestas — spec/07-superficie-de-amenaza.md sección G ("JARM"), ver la
// nota de desvío en probesFingerprintTLS. Guarda un Signal categoría tls,
// severidad info (dato de correlación, no una falla en sí).
func CalcularFingerprintTLS(ctx context.Context, deps TLSActivoDeps) domain.Signal {
	partes := make([]string, 0, len(probesFingerprintTLS))
	for _, p := range probesFingerprintTLS {
		cfg := &tls.Config{
			ServerName: deps.sni(), InsecureSkipVerify: true, //nolint:gosec // mismo criterio que httpprobe.go
			MinVersion: p.MinVersion, MaxVersion: p.MaxVersion, NextProtos: p.ALPN,
		}
		if p.CipherSuites != nil {
			cfg.CipherSuites = p.CipherSuites
		}
		conn, err := handshakeTLS(ctx, deps, cfg)
		if err != nil {
			partes = append(partes, "00|00|")
			continue
		}
		st := conn.ConnectionState()
		conn.Close()
		partes = append(partes, fmt.Sprintf("%04x|%04x|%s", st.Version, st.CipherSuite, st.NegotiatedProtocol))
	}

	suma := sha256.Sum256([]byte(strings.Join(partes, "_")))
	fingerprint := hex.EncodeToString(suma[:])[:32]

	detail, _ := json.Marshal(map[string]string{
		"fingerprint": fingerprint,
		"algoritmo":   "tjscan-tls-fingerprint-v1 (inspirado en JARM, no compatible con JARM real ni con ssl.jarm de Shodan)",
	})
	return domain.Signal{Category: domain.SignalCategoryTLS, Severity: domain.SeverityInfo, Title: "Fingerprint TLS calculado", Detail: detail, Passive: false}
}

func signalTLS(severidad domain.SignalSeverity, titulo string, detail []byte) domain.Signal {
	return domain.Signal{Category: domain.SignalCategoryTLS, Severity: severidad, Title: titulo, Detail: detail, Passive: false}
}
