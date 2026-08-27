package cli

import (
	"testing"

	"tjscan/internal/recon"
	"tjscan/internal/store"
)

// TestNewServeDeps_CableaRDAPYCrtShBaseURL cubre un bug real que llegó a
// producción (reportado por el usuario contra el contenedor real, ver
// newServeDeps): sin estos dos campos, WHOIS y crt.sh fallan en cada
// corrida vía `tjscan serve` con "unsupported protocol scheme", en
// silencio (best-effort). Ningún test de api/cli lo hubiera agarrado —
// todos overridean estos campos a mano con un httptest.Server propio — así
// que este test existe específicamente para ejercitar el default real que
// usa producción.
func TestNewServeDeps_CableaRDAPYCrtShBaseURL(t *testing.T) {
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer s.Close()

	deps := newServeDeps(s)

	if deps.RDAPBaseURL != recon.RDAPBaseURL {
		t.Errorf("RDAPBaseURL = %q, se esperaba %q (recon.RDAPBaseURL) — con \"\" whois.go arma una URL sin esquema/host", deps.RDAPBaseURL, recon.RDAPBaseURL)
	}
	if deps.CrtShBaseURL != recon.CrtShBaseURL {
		t.Errorf("CrtShBaseURL = %q, se esperaba %q (recon.CrtShBaseURL) — con \"\" subdomains.go arma una URL sin esquema/host", deps.CrtShBaseURL, recon.CrtShBaseURL)
	}
	if deps.Store != s {
		t.Error("Store no es el mismo que se pasó")
	}
	if deps.Resolver == nil {
		t.Error("Resolver es nil")
	}
	if deps.HTTPClient == nil {
		t.Error("HTTPClient es nil")
	}
	if deps.Limiter == nil {
		t.Error("Limiter es nil")
	}
}
