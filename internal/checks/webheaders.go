package checks

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"tjscan/internal/domain"
)

// cabecerasDeSeguridad son las cabeceras cuya ausencia genera una Signal —
// spec/07-superficie-de-amenaza.md sección B. httpsOnly marca las que solo
// tienen sentido sobre una respuesta HTTPS (HSTS no aplica a HTTP).
var cabecerasDeSeguridad = []struct {
	Nombre    string
	Severidad domain.SignalSeverity
	HTTPSOnly bool
}{
	{"Strict-Transport-Security", domain.SeverityMedium, true},
	{"Content-Security-Policy", domain.SeverityMedium, false},
	{"X-Content-Type-Options", domain.SeverityLow, false},
	{"X-Frame-Options", domain.SeverityMedium, false},
	{"Referrer-Policy", domain.SeverityLow, false},
	{"Permissions-Policy", domain.SeverityLow, false},
}

// CheckWebHeaders es una función pura sobre los headers ya obtenidos por
// httpprobe (Probe) — sin I/O propio, "activo pero sin requests
// adicionales" (spec/07-superficie-de-amenaza.md sección B). esHTTPS
// determina si corresponde chequear Strict-Transport-Security.
func CheckWebHeaders(headers http.Header, esHTTPS bool) []domain.Signal {
	var signals []domain.Signal

	for _, c := range cabecerasDeSeguridad {
		if c.HTTPSOnly && !esHTTPS {
			continue
		}
		if headers.Get(c.Nombre) == "" {
			signals = append(signals, signalHeaders(c.Severidad, fmt.Sprintf("%s ausente", c.Nombre), nil))
		}
	}

	signals = append(signals, checkCORSPeligroso(headers)...)
	signals = append(signals, checkCookiesInseguras(headers)...)
	signals = append(signals, checkCSPPeligrosa(headers)...)
	if esHTTPS {
		signals = append(signals, checkHSTSInsuficiente(headers)...)
	}

	return signals
}

// hstsMaxAgeMinimoSegundos: 6 meses — mismo mínimo que recomienda OWASP
// para HSTS (un año, 31536000s, es lo "ideal" que usan como ejemplo tanto
// hstspreload.org como el informe de referencia que motivó este chequeo,
// pero 6 meses ya evita la ventana de downgrade que un max-age corto deja
// abierta cada vez que expira).
const hstsMaxAgeMinimoSegundos = 15768000

// checkHSTSInsuficiente analiza el *valor* de Strict-Transport-Security
// cuando está presente (la ausencia ya la cubre el loop de
// cabecerasDeSeguridad) — un header presente pero con max-age insuficiente o
// sin includeSubDomains da una protección real mucho menor de lo que
// aparenta: un atacante que logre una única conexión HTTP tras el
// vencimiento del max-age (o contra un subdominio no cubierto) puede volver
// a intentar un downgrade "man in the middle".
func checkHSTSInsuficiente(headers http.Header) []domain.Signal {
	valor := headers.Get("Strict-Transport-Security")
	if valor == "" {
		return nil
	}

	maxAge, tieneMaxAge := -1, false
	incluyeSubdominios := false
	for _, directiva := range strings.Split(valor, ";") {
		directiva = strings.TrimSpace(directiva)
		if nombre, resto, ok := strings.Cut(directiva, "="); ok && strings.EqualFold(strings.TrimSpace(nombre), "max-age") {
			if n, err := strconv.Atoi(strings.TrimSpace(resto)); err == nil {
				maxAge, tieneMaxAge = n, true
			}
		}
		if strings.EqualFold(directiva, "includeSubDomains") {
			incluyeSubdominios = true
		}
	}

	var signals []domain.Signal
	detail, _ := json.Marshal(map[string]any{"valor": valor, "max_age": maxAge, "include_subdomains": incluyeSubdominios})
	switch {
	case !tieneMaxAge:
		signals = append(signals, signalHeaders(domain.SeverityMedium, "HSTS sin max-age válido", detail))
	case maxAge < hstsMaxAgeMinimoSegundos:
		signals = append(signals, signalHeaders(domain.SeverityLow, fmt.Sprintf("HSTS con max-age insuficiente (%ds, recomendado ≥ %ds)", maxAge, hstsMaxAgeMinimoSegundos), detail))
	}
	if !incluyeSubdominios {
		signals = append(signals, signalHeaders(domain.SeverityLow, "HSTS sin includeSubDomains", detail))
	}
	return signals
}

// checkCSPPeligrosa analiza el *contenido* de Content-Security-Policy cuando
// está presente (la ausencia ya la cubre el loop de cabecerasDeSeguridad) —
// 'unsafe-inline'/'unsafe-eval' en script-src (o en default-src, que aplica
// como fallback si no hay script-src explícito) anulan buena parte de la
// protección contra XSS que la cabecera dice ofrecer (spec/07-B).
func checkCSPPeligrosa(headers http.Header) []domain.Signal {
	csp := headers.Get("Content-Security-Policy")
	if csp == "" {
		return nil
	}
	directiva := directivaCSP(csp, "script-src")
	if directiva == "" {
		directiva = directivaCSP(csp, "default-src")
	}
	if directiva == "" {
		return nil
	}

	var problemas []string
	if strings.Contains(directiva, "'unsafe-inline'") {
		problemas = append(problemas, "'unsafe-inline'")
	}
	if strings.Contains(directiva, "'unsafe-eval'") {
		problemas = append(problemas, "'unsafe-eval'")
	}

	var signals []domain.Signal
	if len(problemas) > 0 {
		detail, _ := json.Marshal(map[string]string{"directiva": directiva})
		signals = append(signals, signalHeaders(domain.SeverityMedium,
			fmt.Sprintf("CSP permite %s en script-src/default-src", strings.Join(problemas, " y ")), detail))
	}
	if origenDemasiadoAmplio(directiva) {
		detail, _ := json.Marshal(map[string]string{"directiva": directiva})
		signals = append(signals, signalHeaders(domain.SeverityLow, "CSP permite orígenes demasiado amplios en script-src/default-src", detail))
	}
	return signals
}

// origenDemasiadoAmplio detecta una directiva que en la práctica no
// restringe nada — `*`, un esquema pelado (`http:`/`https:`, sin dominio) o
// una comilla vacía (`''`, a veces dejada por error en vez de `'self'`).
// Es un problema distinto de 'unsafe-inline'/'unsafe-eval' (ese es sobre
// *qué tipo* de script se permite ejecutar, este es sobre *de dónde* puede
// venir) — severidad más baja porque igual exige que el recurso declare un
// content-type de script válido, a diferencia de 'unsafe-inline'.
func origenDemasiadoAmplio(directiva string) bool {
	for _, fuente := range strings.Fields(directiva) {
		switch fuente {
		case "*", "http:", "https:", "''", "data:":
			return true
		}
	}
	return false
}

// directivaCSP busca "nombre valor1 valor2 ..." dentro del header CSP
// (directivas separadas por ";") y devuelve el valor crudo, "" si no está
// presente — no valida sintaxis CSP completa, solo lo que necesitan las
// verificaciones de arriba (best-effort, mismo criterio que el resto de
// checks/ sobre contenido de terceros no controlado, ej. las rutas de
// exposure.go).
func directivaCSP(csp, nombre string) string {
	for _, parte := range strings.Split(csp, ";") {
		parte = strings.TrimSpace(parte)
		if rest, ok := strings.CutPrefix(parte, nombre); ok && (rest == "" || rest[0] == ' ') {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

// checkCORSPeligroso detecta Access-Control-Allow-Origin: * combinado con
// Access-Control-Allow-Credentials: true — cualquier origen puede leer
// respuestas con credenciales (spec/07-B).
func checkCORSPeligroso(headers http.Header) []domain.Signal {
	origen := headers.Get("Access-Control-Allow-Origin")
	credenciales := strings.EqualFold(strings.TrimSpace(headers.Get("Access-Control-Allow-Credentials")), "true")
	if origen == "*" && credenciales {
		return []domain.Signal{signalHeaders(domain.SeverityHigh,
			"CORS peligroso: Access-Control-Allow-Origin=* con Access-Control-Allow-Credentials=true", nil)}
	}
	return nil
}

// checkCookiesInseguras revisa cada Set-Cookie por separado — una Signal por
// cookie a la que le falte Secure, HttpOnly o SameSite (spec/07-B).
func checkCookiesInseguras(headers http.Header) []domain.Signal {
	var signals []domain.Signal
	for _, linea := range headers.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(linea)
		if err != nil || cookie.Name == "" {
			continue
		}
		var faltantes []string
		if !cookie.Secure {
			faltantes = append(faltantes, "Secure")
		}
		if !cookie.HttpOnly {
			faltantes = append(faltantes, "HttpOnly")
		}
		// http.SameSiteDefaultMode (=1, no es el zero value) solo se setea
		// cuando el atributo SameSite está presente pero con un valor
		// inválido — cuando el atributo directamente no está, cookie.SameSite
		// queda en 0 (SameSite sin nombre). Ninguno de los dos es una
		// protección real, así que se exige explícitamente Lax/Strict/None.
		if cookie.SameSite != http.SameSiteLaxMode && cookie.SameSite != http.SameSiteStrictMode && cookie.SameSite != http.SameSiteNoneMode {
			faltantes = append(faltantes, "SameSite")
		}
		if len(faltantes) == 0 {
			continue
		}
		detail, _ := json.Marshal(map[string]any{"cookie": cookie.Name, "faltantes": faltantes})
		signals = append(signals, signalHeaders(domain.SeverityMedium,
			fmt.Sprintf("Cookie %q sin %s", cookie.Name, strings.Join(faltantes, "/")), detail))
	}
	return signals
}

func signalHeaders(severidad domain.SignalSeverity, titulo string, detail []byte) domain.Signal {
	if detail == nil {
		detail = []byte(`{}`)
	}
	return domain.Signal{Category: domain.SignalCategoryHeaders, Severity: severidad, Title: titulo, Detail: detail, Passive: false}
}
