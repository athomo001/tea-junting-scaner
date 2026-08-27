package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tjscan/internal/api"
	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
	"tjscan/internal/runner"
	"tjscan/internal/store"
)

type resolverFake struct {
	ips map[string][]net.IP
}

func (r resolverFake) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if ips, ok := r.ips[host]; ok {
		return ips, nil
	}
	return nil, fmt.Errorf("resolverFake: %q no configurado", host)
}

func (r resolverFake) LookupMX(ctx context.Context, name string) ([]*net.MX, error) { return nil, nil }
func (r resolverFake) LookupTXT(ctx context.Context, name string) ([]string, error) { return nil, nil }
func (r resolverFake) LookupNS(ctx context.Context, name string) ([]*net.NS, error) { return nil, nil }
func (r resolverFake) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return nil, nil
}

func servidorDePrueba(t *testing.T) (*httptest.Server, runner.Deps) {
	t.Helper()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"events": [{"eventAction": "registration", "eventDate": "2015-03-12T00:00:00Z"}]}`))
	}))
	t.Cleanup(rdapSrv.Close)
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	t.Cleanup(crtShSrv.Close)

	deps := runner.Deps{
		Store:        s,
		Resolver:     resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}},
		HTTPClient:   http.DefaultClient,
		Limiter:      ratelimit.New(0, 0),
		RDAPBaseURL:  rdapSrv.URL,
		CrtShBaseURL: crtShSrv.URL,
		// Igual criterio que internal/runner/run_test.go: sin esto, los
		// checks pasivos de la Fase 3 golpearían red real (nunca red real
		// en un test, spec/02-arquitectura.md).
		MTASTSBaseURL: crtShSrv.URL,
		FeodoBaseURL:  crtShSrv.URL,
		KEVBaseURL:    crtShSrv.URL,
	}

	srv := httptest.NewServer(api.NewRouter(deps))
	t.Cleanup(srv.Close)
	return srv, deps
}

// runDetailBody es la forma de GET /api/v1/runs/{id} (spec/03-modelo-de-datos.md,
// "Formato de exportación JSON") — usada por varios tests de esta fase.
type runDetailBody struct {
	Run struct {
		ID     int64  `json:"id"`
		Status string `json:"status"`
	} `json:"run"`
	Assets []struct {
		Hostname *string `json:"hostname"`
		Source   string  `json:"source"`
	} `json:"assets"`
	IntelDelTarget []struct {
		Provider string `json:"provider"`
	} `json:"intel_del_target"`
}

// esperarRunTerminado sondea GET /api/v1/runs/{id} hasta que el status deje
// de ser "running" (o falle el test por timeout) — necesario porque, desde
// esta fase, POST /api/v1/runs corre en background y devuelve run_id de
// inmediato (spec/04-api-y-cli.md).
func esperarRunTerminado(t *testing.T, srv *httptest.Server, runID int64) runDetailBody {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(fmt.Sprintf("%s/api/v1/runs/%d", srv.URL, runID))
		if err != nil {
			t.Fatalf("GET /api/v1/runs/%d: %v", runID, err)
		}
		var body runDetailBody
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			resp.Body.Close()
			t.Fatalf("decodificando body: %v", err)
		}
		resp.Body.Close()
		if body.Run.Status != string(domain.RunStatusRunning) {
			return body
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("run %d no terminó dentro del timeout", runID)
	return runDetailBody{}
}

func TestPOSTRuns_TargetValido_Devuelve202ConRunIDYCorreEnBackground(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/runs", "application/json",
		strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, se esperaba 202", resp.StatusCode)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if created.RunID == 0 {
		t.Fatal("se esperaba run_id asignado")
	}

	body := esperarRunTerminado(t, srv, created.RunID)
	if body.Run.Status != string(domain.RunStatusCompleted) {
		t.Errorf("status = %q, se esperaba %q", body.Run.Status, domain.RunStatusCompleted)
	}
	if len(body.Assets) != 1 || body.Assets[0].Source != "dns" {
		t.Errorf("assets = %+v, se esperaba 1 con source=dns", body.Assets)
	}
	if len(body.IntelDelTarget) != 1 || body.IntelDelTarget[0].Provider != "whois" {
		t.Errorf("intel_del_target = %+v, se esperaba 1 con provider=whois", body.IntelDelTarget)
	}
}

func TestGETRun_Inexistente_Devuelve404ConCodigoRunNotFound(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Get(srv.URL + "/api/v1/runs/9999")
	if err != nil {
		t.Fatalf("GET /api/v1/runs/9999: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, se esperaba 404", resp.StatusCode)
	}
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if body.Error.Code != "run_not_found" {
		t.Errorf("code = %q, se esperaba run_not_found", body.Error.Code)
	}
}

func TestGETRunExport_FormatoTxtDevuelveLaTranscripcionDeConsola(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	esperarRunTerminado(t, srv, created.RunID)

	exportResp, err := http.Get(fmt.Sprintf("%s/api/v1/runs/%d/export?format=txt", srv.URL, created.RunID))
	if err != nil {
		t.Fatalf("GET export: %v", err)
	}
	defer exportResp.Body.Close()
	if exportResp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", exportResp.StatusCode)
	}
	texto, _ := io.ReadAll(exportResp.Body)
	if !strings.Contains(string(texto), "example.com") {
		t.Errorf("export txt no menciona el target: %q", texto)
	}
}

func TestGETRunExport_FormatoDesconocidoDevuelve400(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	esperarRunTerminado(t, srv, created.RunID)

	exportResp, err := http.Get(fmt.Sprintf("%s/api/v1/runs/%d/export?format=xml", srv.URL, created.RunID))
	if err != nil {
		t.Fatalf("GET export: %v", err)
	}
	defer exportResp.Body.Close()
	if exportResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", exportResp.StatusCode)
	}
}

func TestPOSTRunsCancel_RunInexistente_Devuelve404(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/runs/9999/cancel", "application/json", nil)
	if err != nil {
		t.Fatalf("POST cancel: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, se esperaba 404", resp.StatusCode)
	}
}

func TestPOSTRunsCancel_RunYaTerminado_DevuelveSuStatusActual(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()
	esperarRunTerminado(t, srv, created.RunID)

	cancelResp, err := http.Post(fmt.Sprintf("%s/api/v1/runs/%d/cancel", srv.URL, created.RunID), "application/json", nil)
	if err != nil {
		t.Fatalf("POST cancel: %v", err)
	}
	defer cancelResp.Body.Close()
	if cancelResp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", cancelResp.StatusCode)
	}
	var body struct {
		Status string `json:"status"`
	}
	json.NewDecoder(cancelResp.Body).Decode(&body)
	if body.Status != string(domain.RunStatusCompleted) {
		t.Errorf("status = %q, se esperaba %q (ya no está corriendo, nada que cancelar)", body.Status, domain.RunStatusCompleted)
	}
}

func TestPOSTRuns_TargetPrivadoDevuelve400ConCodigoTargetResolvesPrivate(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/runs", "application/json",
		strings.NewReader(`{"target": "127.0.0.1"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", resp.StatusCode)
	}

	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if body.Error.Code != "target_resolves_private" {
		t.Errorf("code = %q, se esperaba %q", body.Error.Code, "target_resolves_private")
	}
}

func TestPOSTRuns_ActiveScanSinAutorizacion_Devuelve400ConCodigoActiveScanNotAuthorized(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/runs", "application/json",
		strings.NewReader(`{"target": "example.com", "active_scan_enabled": true}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", resp.StatusCode)
	}

	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if body.Error.Code != "active_scan_not_authorized" {
		t.Errorf("code = %q, se esperaba %q", body.Error.Code, "active_scan_not_authorized")
	}
}

func TestPOSTRuns_SinTargetDevuelve400(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", resp.StatusCode)
	}
}
