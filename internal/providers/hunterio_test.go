package providers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/providers"
)

const hunterIORespuestaEjemplo = `{
  "data": {
    "pattern": "{first}.{last}",
    "emails": [
      {"value": "juan.perez@ejemplo.com", "type": "personal"},
      {"value": "info@ejemplo.com", "type": "generic"}
    ]
  }
}`

func TestFetchHunterIO_ConsultaConElDominioYLaKey(t *testing.T) {
	var dominioVisto, keyVista string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dominioVisto = r.URL.Query().Get("domain")
		keyVista = r.URL.Query().Get("api_key")
		w.Write([]byte(hunterIORespuestaEjemplo))
	}))
	defer srv.Close()

	_, err := providers.FetchHunterIO(t.Context(), depsDePrueba("miclave"), srv.URL, "ejemplo.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if dominioVisto != "ejemplo.com" || keyVista != "miclave" {
		t.Errorf("domain=%q api_key=%q, no coincide con lo esperado", dominioVisto, keyVista)
	}
}

func TestParseHunterIO_ArmaPatternConDominioYListaEmails(t *testing.T) {
	s, err := providers.ParseHunterIO([]byte(hunterIORespuestaEjemplo), "ejemplo.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if s.Pattern != "{first}.{last}@ejemplo.com" {
		t.Errorf("Pattern = %q, se esperaba %q", s.Pattern, "{first}.{last}@ejemplo.com")
	}
	if s.EmailsFound != 2 {
		t.Errorf("EmailsFound = %d, se esperaba 2", s.EmailsFound)
	}
	if len(s.Emails) != 2 || s.Emails[0] != "juan.perez@ejemplo.com" {
		t.Errorf("Emails = %v, no coincide con lo esperado", s.Emails)
	}
}

func TestHunterIOProvider_EnabledSoloConKeyConfigurada(t *testing.T) {
	p := providers.HunterIOProvider{}
	if p.Enabled(providers.Config{}) {
		t.Error("no debería estar habilitado sin key")
	}
	if !p.Enabled(providers.Config{HunterAPIKey: "x"}) {
		t.Error("debería estar habilitado con key")
	}
}

func TestHunterIOProvider_QuerySobreAssetSinHostnameDevuelveError(t *testing.T) {
	p := providers.HunterIOProvider{}
	_, err := p.Query(context.Background(), depsDePrueba("k"), domain.Asset{})
	if err == nil {
		t.Fatal("se esperaba error para un asset sin hostname")
	}
}

func TestHunterIOProvider_QueryCombinaFetchYParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(hunterIORespuestaEjemplo))
	}))
	defer srv.Close()

	hostname := "ejemplo.com"
	p := providers.HunterIOProvider{BaseURL: srv.URL}
	res, err := p.Query(context.Background(), depsDePrueba("k"), domain.Asset{Hostname: &hostname})
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(res.Summary) == 0 || len(res.Raw) == 0 {
		t.Error("se esperaba Summary y Raw no vacíos")
	}
}
