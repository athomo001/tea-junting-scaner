package recon_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
	"tjscan/internal/recon"
)

// limiterDePrueba no espera nada entre llamadas — evita que la suite de
// tests pierda tiempo real por el backoff.
func limiterDePrueba() *ratelimit.Limiter {
	return ratelimit.New(0, 0)
}

const rdapDominioEjemplo = `{
  "events": [
    {"eventAction": "registration", "eventDate": "2015-03-12T00:00:00Z"},
    {"eventAction": "expiration", "eventDate": "2026-03-12T00:00:00Z"}
  ],
  "entities": [
    {"roles": ["registrar"], "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "GoDaddy.com, LLC"]]]},
    {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Ejemplo Corp"]]]}
  ]
}`

func TestFetchWhoisRDAP_DominioDevuelveElCuerpoCrudo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/domain/example.com" {
			t.Errorf("path = %q, se esperaba /domain/example.com", r.URL.Path)
		}
		w.Write([]byte(rdapDominioEjemplo))
	}))
	defer srv.Close()

	raw, err := recon.FetchWhoisRDAP(t.Context(), srv.Client(), limiterDePrueba(), srv.URL, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(raw) == 0 {
		t.Fatal("se esperaba un cuerpo no vacío")
	}
}

func TestFetchWhoisRDAP_IPConsultaElPathIp(t *testing.T) {
	var pathVisto string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pathVisto = r.URL.Path
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	_, err := recon.FetchWhoisRDAP(t.Context(), srv.Client(), limiterDePrueba(), srv.URL, "8.8.8.8", domain.TargetTypeIP)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if pathVisto != "/ip/8.8.8.8" {
		t.Errorf("path = %q, se esperaba /ip/8.8.8.8", pathVisto)
	}
}

func TestFetchWhoisRDAP_404DevuelveErrWhoisNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	_, err := recon.FetchWhoisRDAP(t.Context(), srv.Client(), limiterDePrueba(), srv.URL, "libre.com", domain.TargetTypeDomain)
	if err != recon.ErrWhoisNotFound {
		t.Fatalf("err = %v, se esperaba %v", err, recon.ErrWhoisNotFound)
	}
}

func TestFetchWhoisRDAP_500DevuelveError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	_, err := recon.FetchWhoisRDAP(t.Context(), srv.Client(), limiterDePrueba(), srv.URL, "example.com", domain.TargetTypeDomain)
	if err == nil {
		t.Fatal("se esperaba error ante un 500")
	}
}

func TestParseWhoisRDAP_DominioExtraeRegistrarOrgYFechas(t *testing.T) {
	s, err := recon.ParseWhoisRDAP([]byte(rdapDominioEjemplo), domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if s.Registrar != "GoDaddy.com, LLC" {
		t.Errorf("Registrar = %q, se esperaba %q", s.Registrar, "GoDaddy.com, LLC")
	}
	if s.Org != "Ejemplo Corp" {
		t.Errorf("Org = %q, se esperaba %q", s.Org, "Ejemplo Corp")
	}
	if s.CreatedAt != "2015-03-12T00:00:00Z" {
		t.Errorf("CreatedAt = %q, se esperaba %q", s.CreatedAt, "2015-03-12T00:00:00Z")
	}
	if s.ExpiresAt != "2026-03-12T00:00:00Z" {
		t.Errorf("ExpiresAt = %q, se esperaba %q", s.ExpiresAt, "2026-03-12T00:00:00Z")
	}
}

func TestParseWhoisRDAP_IPExtraeNetblockDeCidr0(t *testing.T) {
	raw := `{"cidr0_cidrs": [{"v4prefix": "8.8.8.0", "length": 24}]}`
	s, err := recon.ParseWhoisRDAP([]byte(raw), domain.TargetTypeIP)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if s.Netblock != "8.8.8.0/24" {
		t.Errorf("Netblock = %q, se esperaba %q", s.Netblock, "8.8.8.0/24")
	}
}

func TestWhoisLookup_CombinaFetchYParse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(rdapDominioEjemplo))
	}))
	defer srv.Close()

	res, err := recon.WhoisLookup(t.Context(), srv.Client(), limiterDePrueba(), srv.URL, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if res.Summary.Registrar != "GoDaddy.com, LLC" {
		t.Errorf("Registrar = %q, se esperaba %q", res.Summary.Registrar, "GoDaddy.com, LLC")
	}
	if len(res.Raw) == 0 {
		t.Error("se esperaba Raw no vacío")
	}
}

func TestFetchWhoisRDAP_UnErrorDeRedRegistraFalloEnElLimiter(t *testing.T) {
	// srv.Close() antes de la request garantiza que la conexión falle.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL
	srv.Close()

	// min/max distinto de cero para poder observar que RecordFailure lo mueve
	// — limiterDePrueba() usa (0, 0), donde cualquier delay se cae a 0 igual.
	l := ratelimit.New(1*time.Millisecond, 100*time.Millisecond)
	antes := l.Delay("whois")
	_, err := recon.FetchWhoisRDAP(t.Context(), http.DefaultClient, l, url, "example.com", domain.TargetTypeDomain)
	if err == nil {
		t.Fatal("se esperaba error de red")
	}
	if l.Delay("whois") <= antes {
		t.Errorf("se esperaba que el delay del limiter creciera tras un fallo de red")
	}
}
