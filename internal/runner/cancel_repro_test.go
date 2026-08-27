package runner_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
	"tjscan/internal/runner"
)

// TestRunPassive_CancelacionCortaAunqueUnEndpointExternoCuelgue reproduce el
// bug reportado por el usuario: un run lanzado desde la web queda en
// status=running mucho más de lo esperado, y POST .../cancel no lo corta —
// sigue "running" varios segundos después de cancelado. Hipótesis a
// confirmar: algún paso pasivo bloquea en una llamada HTTP a un endpoint
// externo que no respeta ctx cancelado. Este test simula ESO exactamente:
// un servidor que nunca responde hasta que el cliente corta la conexión —
// si RunPassive respeta ctx, debería volver poco después de cancelar (acá,
// 100ms + margen); si no, tarda muchísimo más (el test lo detecta con un
// timeout generoso en vez de colgarse él mismo indefinidamente).
func TestRunPassive_CancelacionCortaAunqueUnEndpointExternoCuelgue(t *testing.T) {
	cuelga := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // nunca responde por su cuenta — solo cuando el cliente corta
	}))
	defer cuelga.Close()

	s := storeDePrueba(t)
	// Varias variantes typosquat "resuelven" a propósito (misma IP fake) —
	// internal/checks/typosquat.go hace el WHOIS de las que resuelven en un
	// loop SECUENCIAL (no goroutines), una por una; sin esto, resueltas
	// queda vacía y ese loop nunca se ejercita en el test.
	ipsFake := map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}
	for _, variante := range []string{
		"exampl.com", "examples.com", "exampel.com", "wxample.com", "exemple.com",
		"eexample.com", "xample.com", "exanple.com", "examole.com", "wxample.net",
	} {
		ipsFake[variante] = []net.IP{net.ParseIP("203.0.113.1")}
	}
	resolver := resolverFake{ips: ipsFake}

	deps := runner.Deps{
		Store:         s,
		Resolver:      resolver,
		HTTPClient:    http.DefaultClient,
		Limiter:       ratelimit.New(0, 0),
		RDAPBaseURL:   cuelga.URL,
		CrtShBaseURL:  cuelga.URL,
		MTASTSBaseURL: cuelga.URL,
		FeodoBaseURL:  cuelga.URL,
		KEVBaseURL:    cuelga.URL,
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	done := make(chan struct{})
	var runErr error
	start := time.Now()
	go func() {
		defer close(done)
		_, runErr = runner.RunPassive(ctx, deps, runner.RunParams{Target: "example.com", CacheMode: domain.CacheModeEnabled})
	}()

	select {
	case <-done:
		elapsed := time.Since(start)
		t.Logf("RunPassive volvió %v después de arrancar (cancelado a los 100ms), err=%v", elapsed, runErr)
		if elapsed > 3*time.Second {
			t.Errorf("RunPassive tardó %v en volver tras cancelar el ctx a los 100ms — no está respetando la cancelación mientras algo cuelga en I/O", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RunPassive no volvió dentro de 10s tras cancelar el ctx a los 100ms — colgado de verdad")
	}
}
