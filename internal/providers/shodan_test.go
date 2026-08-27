package providers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/providers"
	"tjscan/internal/ratelimit"
)

// limiterDePrueba no espera nada entre llamadas — evita que la suite de
// tests pierda tiempo real por el backoff.
func limiterDePrueba() *ratelimit.Limiter {
	return ratelimit.New(0, 0)
}

func depsDePrueba(apiKey string) providers.QueryDeps {
	return providers.QueryDeps{
		HTTPClient: http.DefaultClient,
		Limiter:    limiterDePrueba(),
		Config:     providers.Config{ShodanAPIKey: apiKey, VirusTotalAPIKey: apiKey, AbuseIPDBAPIKey: apiKey, HunterAPIKey: apiKey, HIBPAPIKey: apiKey, DehashedEmail: "op@ejemplo.com", DehashedAPIKey: apiKey},
	}
}

const shodanRespuestaEjemplo = `{
  "org": "Ejemplo ISP",
  "isp": "Ejemplo ISP",
  "os": "Linux",
  "tags": ["cloud"],
  "ports": [22, 80, 443],
  "vulns": ["CVE-2021-12345"]
}`

func TestFetchShodan_ConsultaConLaKeyCorrecta(t *testing.T) {
	var keyVista string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/shodan/host/1.2.3.4" {
			t.Errorf("path = %q, se esperaba /shodan/host/1.2.3.4", r.URL.Path)
		}
		keyVista = r.URL.Query().Get("key")
		w.Write([]byte(shodanRespuestaEjemplo))
	}))
	defer srv.Close()

	_, err := providers.FetchShodan(t.Context(), depsDePrueba("miclave"), srv.URL, "1.2.3.4")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if keyVista != "miclave" {
		t.Errorf("key = %q, se esperaba %q", keyVista, "miclave")
	}
}

func TestFetchShodan_404DevuelveErrShodanNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, err := providers.FetchShodan(t.Context(), depsDePrueba("k"), srv.URL, "1.2.3.4")
	if err != providers.ErrShodanNotFound {
		t.Fatalf("err = %v, se esperaba %v", err, providers.ErrShodanNotFound)
	}
}

func TestParseShodan_ExtraeCamposConVulnsComoLista(t *testing.T) {
	s, err := providers.ParseShodan([]byte(shodanRespuestaEjemplo))
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if s.Org != "Ejemplo ISP" {
		t.Errorf("Org = %q, se esperaba %q", s.Org, "Ejemplo ISP")
	}
	if len(s.Ports) != 3 || s.Ports[0] != 22 {
		t.Errorf("Ports = %v, se esperaba [22 80 443]", s.Ports)
	}
	if len(s.Vulns) != 1 || s.Vulns[0] != "CVE-2021-12345" {
		t.Errorf("Vulns = %v, se esperaba [CVE-2021-12345]", s.Vulns)
	}
}

func TestParseShodan_ToleraVulnsComoObjeto(t *testing.T) {
	raw := `{"org": "X", "vulns": {"CVE-2021-99999": {"cvss": 9.8}}}`
	s, err := providers.ParseShodan([]byte(raw))
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(s.Vulns) != 1 || s.Vulns[0] != "CVE-2021-99999" {
		t.Errorf("Vulns = %v, se esperaba [CVE-2021-99999]", s.Vulns)
	}
}

func TestShodanProvider_EnabledSoloConKeyConfigurada(t *testing.T) {
	p := providers.ShodanProvider{}
	if p.Enabled(providers.Config{}) {
		t.Error("no debería estar habilitado sin key")
	}
	if !p.Enabled(providers.Config{ShodanAPIKey: "x"}) {
		t.Error("debería estar habilitado con key")
	}
}

func TestShodanProvider_QuerySobreAssetSinIPDevuelveError(t *testing.T) {
	p := providers.ShodanProvider{}
	_, err := p.Query(context.Background(), depsDePrueba("k"), domain.Asset{})
	if err == nil {
		t.Fatal("se esperaba error para un asset sin IP")
	}
}

func TestShodanProvider_Query404_DevuelveResultadoVacioSinError(t *testing.T) {
	// Antes esto se propagaba como error y consultarProviderPorAsset
	// (runner/providers.go) nunca llegaba a guardar el IntelRecord — el
	// reporte no mostraba nada de Shodan para ese asset. La IP no indexada
	// es el caso más común (no todo lo que existe en internet fue
	// escaneado por Shodan alguna vez), así que debe tratarse como un
	// resultado válido, no una falla.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	ip := "1.2.3.4"
	p := providers.ShodanProvider{BaseURL: srv.URL}
	res, err := p.Query(context.Background(), depsDePrueba("k"), domain.Asset{IP: &ip})

	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(res.Summary) == 0 || len(res.Raw) == 0 {
		t.Error("se esperaba Summary y Raw no vacíos (informando la ausencia de datos)")
	}
}

func TestShodanProvider_QueryCombinaFetchYParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(shodanRespuestaEjemplo))
	}))
	defer srv.Close()

	ip := "1.2.3.4"
	p := providers.ShodanProvider{BaseURL: srv.URL}
	res, err := p.Query(context.Background(), depsDePrueba("k"), domain.Asset{IP: &ip})
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(res.Summary) == 0 || len(res.Raw) == 0 {
		t.Error("se esperaba Summary y Raw no vacíos")
	}
}
