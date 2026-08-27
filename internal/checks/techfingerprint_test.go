package checks_test

import (
	"net/http"
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

func datasetDePrueba(t *testing.T) ([]checks.TechnologyRule, []checks.TechnologyRule) {
	t.Helper()
	tecnologias, waf, err := checks.CargarDatasetTecnologias()
	if err != nil {
		t.Fatalf("CargarDatasetTecnologias: %v", err)
	}
	return tecnologias, waf
}

func TestCheckProxyExpuesto_ServerHAProxy_GeneraSenalMedia(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "HAProxy")

	sig, ok := checks.CheckProxyExpuesto(h)

	if !ok {
		t.Fatal("esperaba detectar el proxy")
	}
	if sig.Category != domain.SignalCategoryTech || sig.Severity != domain.SeverityMedium || sig.Passive {
		t.Errorf("signal mal formada: %+v", sig)
	}
}

func TestCheckProxyExpuesto_ServerDesconocido_NoDetecta(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx")

	_, ok := checks.CheckProxyExpuesto(h)

	if ok {
		t.Error("nginx no es una firma de proxy conocida, no debería detectarse")
	}
}

func TestCheckProxyExpuesto_SinServerHeader_NoDetecta(t *testing.T) {
	_, ok := checks.CheckProxyExpuesto(http.Header{})
	if ok {
		t.Error("sin header Server no debería detectar nada")
	}
}

func TestCargarDatasetTecnologias_ArchivoRealParseaSinError(t *testing.T) {
	tecnologias, waf := datasetDePrueba(t)
	if len(tecnologias) == 0 {
		t.Error("esperaba al menos una tecnología en el dataset")
	}
	if len(waf) == 0 {
		t.Error("esperaba al menos una firma de WAF/challenge en el dataset")
	}
}

func TestCheckTechFingerprint_DetectaWordPressPorHTML(t *testing.T) {
	tecnologias, waf := datasetDePrueba(t)
	body := []byte(`<html><head></head><body><link href="/wp-content/themes/x/style.css"></body></html>`)

	signals := checks.CheckTechFingerprint(http.Header{}, body, "", tecnologias, waf)

	if !tieneTitulo(signals, "Tecnología detectada: WordPress") {
		t.Errorf("esperaba detectar WordPress, signals=%+v", signals)
	}
	for _, s := range signals {
		if s.Title == "Tecnología detectada: WordPress" {
			if s.Category != domain.SignalCategoryTech || s.Severity != domain.SeverityInfo || s.Passive {
				t.Errorf("signal mal formada: %+v", s)
			}
		}
	}
}

func TestCheckTechFingerprint_DetectaPorMetaGenerator(t *testing.T) {
	tecnologias, waf := datasetDePrueba(t)
	body := []byte(`<html><head><meta name="generator" content="Joomla! - Open Source Content Management"></head></html>`)

	signals := checks.CheckTechFingerprint(http.Header{}, body, "", tecnologias, waf)

	if !tieneTitulo(signals, "Tecnología detectada: Joomla") {
		t.Errorf("esperaba detectar Joomla por meta generator, signals=%+v", signals)
	}
}

func TestCheckTechFingerprint_DetectaPorHeaderServer(t *testing.T) {
	tecnologias, waf := datasetDePrueba(t)
	h := http.Header{}
	h.Set("Server", "nginx/1.24.0")

	signals := checks.CheckTechFingerprint(h, nil, "", tecnologias, waf)

	if !tieneTitulo(signals, "Tecnología detectada: nginx") {
		t.Errorf("esperaba detectar nginx por header Server, signals=%+v", signals)
	}
}

func TestCheckTechFingerprint_HeaderSoloDePresencia(t *testing.T) {
	tecnologias, waf := datasetDePrueba(t)
	h := http.Header{}
	h.Set("CF-RAY", "8a1b2c3d4e5f6789-EWR")

	signals := checks.CheckTechFingerprint(h, nil, "", tecnologias, waf)

	if !tieneTitulo(signals, "Tecnología detectada: Cloudflare") {
		t.Errorf("esperaba detectar Cloudflare por la sola presencia de CF-RAY, signals=%+v", signals)
	}
}

func TestCheckTechFingerprint_SinNadaConocido_NoGeneraSenales(t *testing.T) {
	tecnologias, waf := datasetDePrueba(t)

	signals := checks.CheckTechFingerprint(http.Header{}, []byte(`<html><body>hola</body></html>`), "Página vacía", tecnologias, waf)

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckTechFingerprint_DetectaChallengeDeCloudflarePorTitulo(t *testing.T) {
	tecnologias, waf := datasetDePrueba(t)

	signals := checks.CheckTechFingerprint(http.Header{}, nil, "Just a moment...", tecnologias, waf)

	if !tieneTitulo(signals, "Respuesta parece ser challenge/bloqueo de Cloudflare, no el origen") {
		t.Errorf("esperaba detectar el challenge de Cloudflare por título, signals=%+v", signals)
	}
}

func TestCheckTechFingerprint_DetectaChallengeDeCloudflarePorCookie(t *testing.T) {
	tecnologias, waf := datasetDePrueba(t)
	h := http.Header{}
	h.Add("Set-Cookie", "__cf_chl_2=abc123; Path=/")

	signals := checks.CheckTechFingerprint(h, nil, "", tecnologias, waf)

	if !tieneTitulo(signals, "Respuesta parece ser challenge/bloqueo de Cloudflare, no el origen") {
		t.Errorf("esperaba detectar el challenge de Cloudflare por cookie, signals=%+v", signals)
	}
}

func TestCheckTechFingerprint_ChallengeNoSuprimeOtrasDetecciones(t *testing.T) {
	tecnologias, waf := datasetDePrueba(t)
	h := http.Header{}
	h.Set("Server", "nginx")
	h.Set("cf-mitigated", "challenge")

	signals := checks.CheckTechFingerprint(h, []byte("Just a moment..."), "Just a moment...", tecnologias, waf)

	if !tieneTitulo(signals, "Tecnología detectada: nginx") {
		t.Errorf("el challenge no debería suprimir la detección de nginx, signals=%+v", signals)
	}
	if !tieneTitulo(signals, "Respuesta parece ser challenge/bloqueo de Cloudflare, no el origen") {
		t.Errorf("esperaba también la señal de challenge, signals=%+v", signals)
	}
}
