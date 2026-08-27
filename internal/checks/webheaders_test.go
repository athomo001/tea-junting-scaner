package checks_test

import (
	"net/http"
	"strings"
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

func tieneTitulo(signals []domain.Signal, titulo string) bool {
	for _, s := range signals {
		if s.Title == titulo {
			return true
		}
	}
	return false
}

func TestCheckWebHeaders_SinNingunaCabecera_GeneraTodasLasAusencias(t *testing.T) {
	signals := checks.CheckWebHeaders(http.Header{}, true)

	for _, esperado := range []string{
		"Strict-Transport-Security ausente", "Content-Security-Policy ausente",
		"X-Content-Type-Options ausente", "X-Frame-Options ausente",
		"Referrer-Policy ausente", "Permissions-Policy ausente",
	} {
		if !tieneTitulo(signals, esperado) {
			t.Errorf("esperaba señal %q, no está en %+v", esperado, signals)
		}
	}
	for _, s := range signals {
		if s.Category != domain.SignalCategoryHeaders || s.Passive {
			t.Errorf("signal mal formada: %+v", s)
		}
	}
}

func TestCheckWebHeaders_HTTPNoExigeHSTS(t *testing.T) {
	signals := checks.CheckWebHeaders(http.Header{}, false)

	if tieneTitulo(signals, "Strict-Transport-Security ausente") {
		t.Errorf("HTTP (no HTTPS) no debería exigir HSTS, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_ConTodasLasCabecerasPresentes_NoGeneraAusencias(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("Content-Security-Policy", "default-src 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Permissions-Policy", "geolocation=()")

	signals := checks.CheckWebHeaders(h, true)

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckWebHeaders_CORSComodinConCredenciales_GeneraSenalAlta(t *testing.T) {
	h := http.Header{}
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Credentials", "true")

	signals := checks.CheckWebHeaders(h, false)

	encontrada := false
	for _, s := range signals {
		if s.Title == "CORS peligroso: Access-Control-Allow-Origin=* con Access-Control-Allow-Credentials=true" {
			encontrada = true
			if s.Severity != domain.SeverityHigh {
				t.Errorf("severity = %s, esperaba high", s.Severity)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de CORS peligroso, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_CORSComodinSinCredenciales_NoGeneraSenal(t *testing.T) {
	h := http.Header{}
	h.Set("Access-Control-Allow-Origin", "*")

	signals := checks.CheckWebHeaders(h, false)

	for _, s := range signals {
		if s.Title == "CORS peligroso: Access-Control-Allow-Origin=* con Access-Control-Allow-Credentials=true" {
			t.Errorf("sin Allow-Credentials no debería generar la señal de CORS peligroso")
		}
	}
}

func TestCheckWebHeaders_CookieSinProtecciones_GeneraSenalConFaltantes(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "sessionid=abc123; Path=/")

	signals := checks.CheckWebHeaders(h, false)

	encontrada := false
	for _, s := range signals {
		if s.Title == `Cookie "sessionid" sin Secure/HttpOnly/SameSite` {
			encontrada = true
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de cookie insegura, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_CookieConSameSiteInvalido_SigueSinProteccion(t *testing.T) {
	// "SameSite=Weird" no es un valor reconocido — http.ParseSetCookie lo
	// mapea a SameSiteDefaultMode, que NO es el zero value de http.SameSite
	// (=1, no 0) pero tampoco es una protección real.
	h := http.Header{}
	h.Add("Set-Cookie", "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Weird")

	signals := checks.CheckWebHeaders(h, false)

	encontrada := false
	for _, s := range signals {
		if s.Title == `Cookie "sessionid" sin SameSite` {
			encontrada = true
		}
	}
	if !encontrada {
		t.Errorf("un SameSite inválido debería seguir contando como sin protección, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_CSPConUnsafeInlineEnScriptSrc_GeneraSenal(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'")

	signals := checks.CheckWebHeaders(h, false)

	encontrada := false
	for _, s := range signals {
		if strings.Contains(s.Title, "unsafe-inline") {
			encontrada = true
			if s.Severity != domain.SeverityMedium {
				t.Errorf("severity = %s, esperaba medium", s.Severity)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de CSP con unsafe-inline, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_CSPConUnsafeEvalEnDefaultSrc_GeneraSenal(t *testing.T) {
	// Sin script-src explícito, default-src aplica como fallback — mismo
	// criterio que usa el propio navegador para resolver la CSP.
	h := http.Header{}
	h.Set("Content-Security-Policy", "default-src 'self' 'unsafe-eval'")

	signals := checks.CheckWebHeaders(h, false)

	if !tieneTitulo(signals, "CSP permite 'unsafe-eval' en script-src/default-src") {
		t.Errorf("esperaba señal de CSP con unsafe-eval, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_CSPConScriptSrcRestrictivo_NoGeneraSenalDeContenido(t *testing.T) {
	// script-src explícito y estricto: default-src 'unsafe-inline' no debería
	// aplicar (script-src, cuando está presente, gana sobre default-src).
	h := http.Header{}
	h.Set("Content-Security-Policy", "default-src 'unsafe-inline'; script-src 'self'")

	signals := checks.CheckWebHeaders(h, false)

	for _, s := range signals {
		if strings.Contains(s.Title, "CSP permite") {
			t.Errorf("script-src 'self' explícito no debería disparar la señal de contenido peligroso, signals=%+v", signals)
		}
	}
}

func TestCheckWebHeaders_HSTSSinMaxAge_GeneraSenal(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "includeSubDomains")

	signals := checks.CheckWebHeaders(h, true)

	if !tieneTitulo(signals, "HSTS sin max-age válido") {
		t.Errorf("esperaba señal de HSTS sin max-age, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_HSTSMaxAgeCorto_GeneraSenalDeInsuficiente(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=3600; includeSubDomains")

	signals := checks.CheckWebHeaders(h, true)

	encontrada := false
	for _, s := range signals {
		if strings.Contains(s.Title, "max-age insuficiente") {
			encontrada = true
			if s.Severity != domain.SeverityLow {
				t.Errorf("severity = %s, esperaba low", s.Severity)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de max-age insuficiente, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_HSTSSinIncludeSubDomains_GeneraSenal(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=31536000")

	signals := checks.CheckWebHeaders(h, true)

	if !tieneTitulo(signals, "HSTS sin includeSubDomains") {
		t.Errorf("esperaba señal de HSTS sin includeSubDomains, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_HSTSSobreHTTP_NoSeAnaliza(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=1")

	signals := checks.CheckWebHeaders(h, false)

	for _, s := range signals {
		if strings.HasPrefix(s.Title, "HSTS") {
			t.Errorf("no debería analizar el valor de HSTS sobre HTTP (esHTTPS=false), signals=%+v", signals)
		}
	}
}

func TestCheckWebHeaders_CSPConOrigenComodin_GeneraSenalBaja(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy", "default-src 'self'; script-src *")

	signals := checks.CheckWebHeaders(h, false)

	encontrada := false
	for _, s := range signals {
		if s.Title == "CSP permite orígenes demasiado amplios en script-src/default-src" {
			encontrada = true
			if s.Severity != domain.SeverityLow {
				t.Errorf("severity = %s, esperaba low", s.Severity)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal de origen CSP demasiado amplio, signals=%+v", signals)
	}
}

func TestCheckWebHeaders_CSPConOrigenRestrictivo_NoGeneraSenalDeOrigenAmplio(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self' https://cdn.ejemplo.com")

	signals := checks.CheckWebHeaders(h, false)

	for _, s := range signals {
		if strings.Contains(s.Title, "orígenes demasiado amplios") {
			t.Errorf("script-src restrictivo no debería disparar la señal de origen amplio, signals=%+v", signals)
		}
	}
}

func TestCheckWebHeaders_CookieConTodasLasProtecciones_NoGeneraSenal(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Strict")

	signals := checks.CheckWebHeaders(h, false)

	for _, s := range signals {
		if s.Category == domain.SignalCategoryHeaders && strings.HasPrefix(s.Title, "Cookie") {
			t.Errorf("no debería reportar la cookie protegida, signals=%+v", signals)
		}
	}
}
