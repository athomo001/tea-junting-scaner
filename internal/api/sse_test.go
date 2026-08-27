package api_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"tjscan/internal/domain"
)

// sseEvent es un evento `event: <kind>\ndata: <fragmento html>\n\n` ya
// parseado — usado solo por los tests de esta fase. HTML, no JSON (Fase 8:
// el payload es directamente lo que la extensión SSE de htmx inserta con
// hx-swap="beforeend" en el panel de consola, spec/06-ui-ux.md).
type sseEvent struct {
	Kind string
	HTML string
}

// leerEventosSSE lee del stream hasta el evento "done" (o hasta timeout) y
// devuelve todos los eventos recibidos en orden.
func leerEventosSSE(t *testing.T, resp *http.Response, timeout time.Duration) []sseEvent {
	t.Helper()
	tipo := ""
	var eventos []sseEvent
	done := make(chan struct{})

	go func() {
		defer close(done)
		scanner := bufio.NewScanner(resp.Body)
		for scanner.Scan() {
			linea := scanner.Text()
			switch {
			case strings.HasPrefix(linea, "event: "):
				tipo = strings.TrimPrefix(linea, "event: ")
			case strings.HasPrefix(linea, "data: "):
				eventos = append(eventos, sseEvent{Kind: tipo, HTML: strings.TrimPrefix(linea, "data: ")})
				if tipo == "done" {
					return
				}
			}
		}
	}()

	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatal("timeout esperando el evento done por SSE")
	}
	return eventos
}

func TestGETRunEvents_RunInexistente_Devuelve404(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Get(srv.URL + "/api/v1/runs/9999/events")
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, se esperaba 404", resp.StatusCode)
	}
}

func TestGETRunEvents_IDInvalido_Devuelve400(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Get(srv.URL + "/api/v1/runs/no-es-un-id/events")
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", resp.StatusCode)
	}
}

func TestGETRunEvents_StreameaAssetsIntelYTerminaConDone(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	postResp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	if err := json.NewDecoder(postResp.Body).Decode(&created); err != nil {
		t.Fatalf("decodificando POST: %v", err)
	}
	postResp.Body.Close()

	resp, err := http.Get(fmt.Sprintf("%s/api/v1/runs/%d/events", srv.URL, created.RunID))
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Errorf("Content-Type = %q, se esperaba text/event-stream", ct)
	}

	eventos := leerEventosSSE(t, resp, 5*time.Second)
	if len(eventos) == 0 {
		t.Fatal("no se recibió ningún evento")
	}

	var nAsset, nIntel, nDone int
	for _, ev := range eventos {
		switch ev.Kind {
		case "asset":
			nAsset++
			if !strings.Contains(ev.HTML, "dns") {
				t.Errorf("evento asset = %q, se esperaba que mencionara source=dns", ev.HTML)
			}
			if !strings.HasPrefix(ev.HTML, `<div class="line">`) {
				t.Errorf("evento asset = %q, se esperaba un fragmento <div class=\"line\">...", ev.HTML)
			}
		case "intel":
			nIntel++
			if !strings.Contains(ev.HTML, "whois") {
				t.Errorf("evento intel = %q, se esperaba que mencionara whois", ev.HTML)
			}
		case "done":
			nDone++
		}
	}
	// Exactamente uno de cada uno: si el watermark de sseWatermarks no
	// evitara re-emitir filas ya vistas en sondeos sucesivos, un run que
	// tarda más de un poll aparecería duplicado acá.
	if nAsset != 1 {
		t.Errorf("eventos asset = %d, se esperaba exactamente 1 (sin duplicados entre sondeos)", nAsset)
	}
	if nIntel != 1 {
		t.Errorf("eventos intel = %d, se esperaba exactamente 1", nIntel)
	}
	if nDone != 1 {
		t.Errorf("eventos done = %d, se esperaba exactamente 1, al final", nDone)
	}
	if eventos[len(eventos)-1].Kind != "done" {
		t.Errorf("el último evento fue %q, se esperaba done", eventos[len(eventos)-1].Kind)
	}
	if !strings.Contains(eventos[len(eventos)-1].HTML, string(domain.RunStatusCompleted)) {
		t.Errorf("evento done = %q, se esperaba que mencionara status completed", eventos[len(eventos)-1].HTML)
	}
}
