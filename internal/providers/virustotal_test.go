package providers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/providers"
)

const virusTotalRespuestaEjemplo = `{
  "data": {
    "attributes": {
      "last_analysis_stats": {"malicious": 2, "harmless": 78, "suspicious": 0, "undetected": 10},
      "categories": {"vendorA": "business", "vendorB": "hosting"}
    }
  }
}`

func TestFetchVirusTotal_ConsultaConElHeaderXApikey(t *testing.T) {
	var keyVista string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ip_addresses/1.2.3.4" {
			t.Errorf("path = %q, se esperaba /ip_addresses/1.2.3.4", r.URL.Path)
		}
		keyVista = r.Header.Get("x-apikey")
		w.Write([]byte(virusTotalRespuestaEjemplo))
	}))
	defer srv.Close()

	_, err := providers.FetchVirusTotal(t.Context(), depsDePrueba("miclave"), srv.URL, "1.2.3.4")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if keyVista != "miclave" {
		t.Errorf("x-apikey = %q, se esperaba %q", keyVista, "miclave")
	}
}

func TestFetchVirusTotal_500DevuelveError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := providers.FetchVirusTotal(t.Context(), depsDePrueba("k"), srv.URL, "1.2.3.4")
	if err == nil {
		t.Fatal("se esperaba error ante un 500")
	}
}

func TestParseVirusTotal_ExtraeVotosYCategorias(t *testing.T) {
	s, err := providers.ParseVirusTotal([]byte(virusTotalRespuestaEjemplo))
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if s.MaliciousVotes != 2 {
		t.Errorf("MaliciousVotes = %d, se esperaba 2", s.MaliciousVotes)
	}
	if s.HarmlessVotes != 78 {
		t.Errorf("HarmlessVotes = %d, se esperaba 78", s.HarmlessVotes)
	}
	if len(s.Categories) != 2 {
		t.Errorf("Categories = %v, se esperaban 2", s.Categories)
	}
}

func TestVirusTotalProvider_EnabledSoloConKeyConfigurada(t *testing.T) {
	p := providers.VirusTotalProvider{}
	if p.Enabled(providers.Config{}) {
		t.Error("no debería estar habilitado sin key")
	}
	if !p.Enabled(providers.Config{VirusTotalAPIKey: "x"}) {
		t.Error("debería estar habilitado con key")
	}
}

func TestVirusTotalProvider_QueryCombinaFetchYParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(virusTotalRespuestaEjemplo))
	}))
	defer srv.Close()

	ip := "1.2.3.4"
	p := providers.VirusTotalProvider{BaseURL: srv.URL}
	res, err := p.Query(context.Background(), depsDePrueba("k"), domain.Asset{IP: &ip})
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(res.Summary) == 0 || len(res.Raw) == 0 {
		t.Error("se esperaba Summary y Raw no vacíos")
	}
}
