package providers_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/providers"
)

func TestFetchHIBPAccount_ConsultaConHeadersCorrectos(t *testing.T) {
	var keyVista, uaVisto, pathVisto string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyVista = r.Header.Get("hibp-api-key")
		uaVisto = r.Header.Get("User-Agent")
		pathVisto = r.URL.Path
		w.Write([]byte(`[{"Name": "Collection1"}]`))
	}))
	defer srv.Close()

	_, err := providers.FetchHIBPAccount(t.Context(), depsDePrueba("miclave"), srv.URL, "juan@ejemplo.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if keyVista != "miclave" {
		t.Errorf("hibp-api-key = %q, se esperaba %q", keyVista, "miclave")
	}
	if uaVisto == "" {
		t.Error("se esperaba un User-Agent no vacío (HIBP lo exige)")
	}
	if pathVisto != "/breachedaccount/juan@ejemplo.com" {
		t.Errorf("path = %q, se esperaba /breachedaccount/juan@ejemplo.com", pathVisto)
	}
}

func TestFetchHIBPAccount_404SeNormalizaAArrayVacio(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	raw, err := providers.FetchHIBPAccount(t.Context(), depsDePrueba("k"), srv.URL, "limpio@ejemplo.com")
	if err != nil {
		t.Fatalf("un 404 de hibp no es error, significa 'sin brechas': %v", err)
	}
	nombres, err := providers.ParseHIBPAccount(raw)
	if err != nil {
		t.Fatalf("ParseHIBPAccount: %v", err)
	}
	if len(nombres) != 0 {
		t.Errorf("nombres = %v, se esperaba vacío", nombres)
	}
}

func TestQueryHIBPBatch_SinEmailsDevuelveErrHIBPSinEmails(t *testing.T) {
	_, err := providers.QueryHIBPBatch(t.Context(), depsDePrueba("k"), "http://ignorado", nil)
	if err != providers.ErrHIBPSinEmails {
		t.Fatalf("err = %v, se esperaba %v", err, providers.ErrHIBPSinEmails)
	}
}

func TestQueryHIBPBatch_AgregaBrechasDeVariosEmails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/breachedaccount/juan@ejemplo.com":
			w.Write([]byte(`[{"Name": "Collection1"}, {"Name": "LinkedIn2012"}]`))
		case "/breachedaccount/ana@ejemplo.com":
			w.WriteHeader(http.StatusNotFound)
		default:
			t.Errorf("path inesperado: %s", r.URL.Path)
		}
	}))
	defer srv.Close()

	res, err := providers.QueryHIBPBatch(t.Context(), depsDePrueba("k"), srv.URL, []string{"juan@ejemplo.com", "ana@ejemplo.com"})
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}

	var summary providers.HIBPSummary
	if err := json.Unmarshal(res.Summary, &summary); err != nil {
		t.Fatalf("deserializando summary: %v", err)
	}
	if summary.EmailsChecked != 2 {
		t.Errorf("EmailsChecked = %d, se esperaba 2", summary.EmailsChecked)
	}
	if summary.EmailsBreached != 1 {
		t.Errorf("EmailsBreached = %d, se esperaba 1", summary.EmailsBreached)
	}
	if len(summary.Breaches) != 1 || summary.Breaches[0].Email != "juan@ejemplo.com" || summary.Breaches[0].BreachCount != 2 {
		t.Errorf("Breaches = %+v, no coincide con lo esperado", summary.Breaches)
	}
}

func TestQueryHIBPBatch_SiNingunEmailSePudoConsultarDevuelveError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := providers.QueryHIBPBatch(t.Context(), depsDePrueba("k"), srv.URL, []string{"juan@ejemplo.com"})
	if err == nil {
		t.Fatal("se esperaba error cuando ningún email se pudo consultar")
	}
}

func TestHIBPProvider_EnabledSoloConKeyConfigurada(t *testing.T) {
	p := providers.HIBPProvider{}
	if p.Enabled(providers.Config{}) {
		t.Error("no debería estar habilitado sin key")
	}
	if !p.Enabled(providers.Config{HIBPAPIKey: "x"}) {
		t.Error("debería estar habilitado con key")
	}
}
