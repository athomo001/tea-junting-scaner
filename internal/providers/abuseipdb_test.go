package providers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/providers"
)

const abuseIPDBRespuestaEjemplo = `{
  "data": {
    "abuseConfidenceScore": 0,
    "totalReports": 0,
    "isWhitelisted": true
  }
}`

func TestFetchAbuseIPDB_ConsultaConElHeaderKey(t *testing.T) {
	var keyVista string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("ipAddress") != "1.2.3.4" {
			t.Errorf("ipAddress = %q, se esperaba 1.2.3.4", r.URL.Query().Get("ipAddress"))
		}
		keyVista = r.Header.Get("Key")
		w.Write([]byte(abuseIPDBRespuestaEjemplo))
	}))
	defer srv.Close()

	_, err := providers.FetchAbuseIPDB(t.Context(), depsDePrueba("miclave"), srv.URL, "1.2.3.4")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if keyVista != "miclave" {
		t.Errorf("Key = %q, se esperaba %q", keyVista, "miclave")
	}
}

func TestFetchAbuseIPDB_500DevuelveError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := providers.FetchAbuseIPDB(t.Context(), depsDePrueba("k"), srv.URL, "1.2.3.4")
	if err == nil {
		t.Fatal("se esperaba error ante un 500")
	}
}

func TestParseAbuseIPDB_ExtraeCampos(t *testing.T) {
	s, err := providers.ParseAbuseIPDB([]byte(abuseIPDBRespuestaEjemplo))
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if s.AbuseConfidenceScore != 0 || s.TotalReports != 0 || !s.IsWhitelisted {
		t.Errorf("summary = %+v, no coincide con lo esperado", s)
	}
}

func TestAbuseIPDBProvider_EnabledSoloConKeyConfigurada(t *testing.T) {
	p := providers.AbuseIPDBProvider{}
	if p.Enabled(providers.Config{}) {
		t.Error("no debería estar habilitado sin key")
	}
	if !p.Enabled(providers.Config{AbuseIPDBAPIKey: "x"}) {
		t.Error("debería estar habilitado con key")
	}
}

func TestAbuseIPDBProvider_QueryCombinaFetchYParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(abuseIPDBRespuestaEjemplo))
	}))
	defer srv.Close()

	ip := "1.2.3.4"
	p := providers.AbuseIPDBProvider{BaseURL: srv.URL}
	res, err := p.Query(context.Background(), depsDePrueba("k"), domain.Asset{IP: &ip})
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(res.Summary) == 0 || len(res.Raw) == 0 {
		t.Error("se esperaba Summary y Raw no vacíos")
	}
}
