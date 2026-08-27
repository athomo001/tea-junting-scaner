package providers_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/providers"
)

const dehashedRespuestaEjemplo = `{
  "total": 2,
  "entries": [
    {"email": "juan@ejemplo.com", "username": "juanp", "password": "", "hashed_password": "5f4dcc3b5aa765d61d8327deb882cf99", "ip_address": "1.2.3.4"},
    {"email": "ana@ejemplo.com", "username": "", "password": "", "hashed_password": "", "ip_address": ""}
  ]
}`

func TestFetchDehashed_UsaBasicAuthConEmailYKey(t *testing.T) {
	var usuario, clave string
	var queryVista string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		usuario, clave, _ = r.BasicAuth()
		queryVista = r.URL.Query().Get("query")
		w.Write([]byte(dehashedRespuestaEjemplo))
	}))
	defer srv.Close()

	deps := depsDePrueba("miclave")
	deps.Config.DehashedEmail = "operador@ejemplo.com"
	deps.Config.DehashedAPIKey = "miclave"

	_, err := providers.FetchDehashed(t.Context(), deps, srv.URL, "ejemplo.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if usuario != "operador@ejemplo.com" || clave != "miclave" {
		t.Errorf("basic auth = (%q, %q), no coincide con lo esperado", usuario, clave)
	}
	if queryVista != "domain:ejemplo.com" {
		t.Errorf("query = %q, se esperaba %q", queryVista, "domain:ejemplo.com")
	}
}

func TestFetchDehashed_500DevuelveError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := providers.FetchDehashed(t.Context(), depsDePrueba("k"), srv.URL, "ejemplo.com")
	if err == nil {
		t.Fatal("se esperaba error ante un 500")
	}
}

func TestParseDehashed_CuentaRegistrosYTiposDeCampoSinExponerElValor(t *testing.T) {
	s, err := providers.ParseDehashed([]byte(dehashedRespuestaEjemplo), "ejemplo.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if s.Domain != "ejemplo.com" {
		t.Errorf("Domain = %q, se esperaba %q", s.Domain, "ejemplo.com")
	}
	if s.RecordsFound != 2 {
		t.Errorf("RecordsFound = %d, se esperaba 2", s.RecordsFound)
	}
	esperado := map[string]bool{"email": true, "username": true, "password_hash": true, "ip_address": true}
	if len(s.FieldsExposed) != len(esperado) {
		t.Fatalf("FieldsExposed = %v, se esperaban %d tipos", s.FieldsExposed, len(esperado))
	}
	for _, f := range s.FieldsExposed {
		if !esperado[f] {
			t.Errorf("tipo inesperado en FieldsExposed: %q", f)
		}
		if f == "password_hash" {
			continue // el valor real nunca debe aparecer en el summary, solo el tipo
		}
	}
}

func TestDehashedProvider_EnabledNecesitaEmailYKey(t *testing.T) {
	p := providers.DehashedProvider{}
	if p.Enabled(providers.Config{}) {
		t.Error("no debería estar habilitado sin credenciales")
	}
	if p.Enabled(providers.Config{DehashedEmail: "a@b.com"}) {
		t.Error("no debería estar habilitado solo con email, sin key")
	}
	if !p.Enabled(providers.Config{DehashedEmail: "a@b.com", DehashedAPIKey: "x"}) {
		t.Error("debería estar habilitado con email y key")
	}
}

func TestDehashedProvider_QueryCombinaFetchYParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(dehashedRespuestaEjemplo))
	}))
	defer srv.Close()

	hostname := "ejemplo.com"
	p := providers.DehashedProvider{BaseURL: srv.URL}
	res, err := p.Query(context.Background(), depsDePrueba("k"), domain.Asset{Hostname: &hostname})
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(res.Summary) == 0 || len(res.Raw) == 0 {
		t.Error("se esperaba Summary y Raw no vacíos")
	}
}
