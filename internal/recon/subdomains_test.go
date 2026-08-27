package recon_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/recon"
)

const crtShRespuestaEjemplo = `[
  {"name_value": "app.example.com"},
  {"name_value": "*.staging.example.com\nstaging.example.com"},
  {"name_value": "APP.example.com"}
]`

func TestFetchCrtSH_ConsultaConElParametroQCorrecto(t *testing.T) {
	var queryVista string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queryVista = r.URL.Query().Get("q")
		w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	_, err := recon.FetchCrtSH(t.Context(), srv.Client(), limiterDePrueba(), srv.URL, "example.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if queryVista != "%.example.com" {
		t.Errorf("q = %q, se esperaba %q", queryVista, "%.example.com")
	}
}

func TestFetchCrtSH_500DevuelveError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := recon.FetchCrtSH(t.Context(), srv.Client(), limiterDePrueba(), srv.URL, "example.com")
	if err == nil {
		t.Fatal("se esperaba error ante un 500")
	}
}

func TestParseCrtSH_DedupeYNormalizaAMinusculaSinWildcard(t *testing.T) {
	hosts, err := recon.ParseCrtSH([]byte(crtShRespuestaEjemplo))
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	esperado := []string{"app.example.com", "staging.example.com"}
	if len(hosts) != len(esperado) {
		t.Fatalf("hosts = %v, se esperaba %v", hosts, esperado)
	}
	for i, h := range esperado {
		if hosts[i] != h {
			t.Errorf("hosts[%d] = %q, se esperaba %q", i, hosts[i], h)
		}
	}
}

func TestParseCrtSH_CuerpoVacioNoEsError(t *testing.T) {
	hosts, err := recon.ParseCrtSH([]byte(""))
	if err != nil {
		t.Fatalf("un cuerpo vacío es 'sin resultados', no un error: %v", err)
	}
	if hosts != nil {
		t.Errorf("hosts = %v, se esperaba nil", hosts)
	}
}

func TestParseCrtSH_JSONInvalidoDevuelveError(t *testing.T) {
	_, err := recon.ParseCrtSH([]byte("<html>no soy json</html>"))
	if err == nil {
		t.Fatal("se esperaba error ante JSON inválido")
	}
}

func TestEnumerateSubdomains_CombinaFetchYParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(crtShRespuestaEjemplo))
	}))
	defer srv.Close()

	hosts, err := recon.EnumerateSubdomains(t.Context(), srv.Client(), limiterDePrueba(), srv.URL, "example.com")
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(hosts) != 2 {
		t.Fatalf("hosts = %v, se esperaban 2", hosts)
	}
}
