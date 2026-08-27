package api_test

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tjscan/internal/api"
	"tjscan/internal/ratelimit"
	"tjscan/internal/runner"
	"tjscan/internal/store"
)

// TestCancelViaHTTP_CortaUnRunBloqueadoEnUnEndpointQueCuelga reproduce el
// bug reportado por el usuario a través de la MISMA vía que la web
// (POST /api/v1/runs -> POST /api/v1/runs/{id}/cancel), a diferencia de
// TestRunPassive_CancelacionCortaAunqueUnEndpointExternoCuelgue
// (internal/runner) que llama a runner.RunPassive directo con un ctx propio
// y dio verde — este test en cambio ejercita internal/api/registry.go
// (handleCreateRun registra el CancelFunc, handleCancelRun lo busca e
// invoca) para ver si el problema está ahí en vez de en RunPassive.
func TestCancelViaHTTP_CortaUnRunBloqueadoEnUnEndpointQueCuelga(t *testing.T) {
	cuelga := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done()
	}))
	defer cuelga.Close()

	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer s.Close()

	deps := runner.Deps{
		Store:         s,
		Resolver:      resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}},
		HTTPClient:    http.DefaultClient,
		Limiter:       ratelimit.New(0, 0),
		RDAPBaseURL:   cuelga.URL,
		CrtShBaseURL:  cuelga.URL,
		MTASTSBaseURL: cuelga.URL,
		FeodoBaseURL:  cuelga.URL,
		KEVBaseURL:    cuelga.URL,
	}
	srv := httptest.NewServer(api.NewRouter(deps))
	defer srv.Close()

	postResp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	json.NewDecoder(postResp.Body).Decode(&created)
	postResp.Body.Close()
	if created.RunID == 0 {
		t.Fatal("no se creó ningún run")
	}

	// Cancelar casi de inmediato — mismo timing que un usuario apretando
	// "Cancelar" apenas ve la pantalla de progreso.
	time.Sleep(50 * time.Millisecond)
	cancelResp, err := http.Post(srv.URL+"/api/v1/runs/"+itoa64(created.RunID)+"/cancel", "application/json", nil)
	if err != nil {
		t.Fatalf("POST cancel: %v", err)
	}
	var cancelBody struct {
		Status string `json:"status"`
	}
	json.NewDecoder(cancelResp.Body).Decode(&cancelBody)
	cancelResp.Body.Close()
	t.Logf("respuesta de cancel: %+v", cancelBody)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		getResp, err := http.Get(srv.URL + "/api/v1/runs/" + itoa64(created.RunID))
		if err != nil {
			t.Fatalf("GET run: %v", err)
		}
		var runBody struct {
			Run struct {
				Status string `json:"status"`
			} `json:"run"`
		}
		json.NewDecoder(getResp.Body).Decode(&runBody)
		getResp.Body.Close()
		if runBody.Run.Status != "running" {
			t.Logf("status final: %s (dentro de %v desde el cancel)", runBody.Run.Status, time.Since(deadline.Add(-5*time.Second)))
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("el run sigue en status=running 5s después de cancelarlo — reproduce el bug reportado")
}
