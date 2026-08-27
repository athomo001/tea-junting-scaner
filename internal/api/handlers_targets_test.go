package api_test

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

func TestGETTargets_Vacio_DevuelveListaVacia(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Get(srv.URL + "/api/v1/targets")
	if err != nil {
		t.Fatalf("GET /api/v1/targets: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", resp.StatusCode)
	}
	var body []struct{}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if len(body) != 0 {
		t.Errorf("body = %+v, se esperaba vacío", body)
	}
}

func TestGETTargets_DespuesDeUnRun_ListaElTargetConSuUltimoRun(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	postResp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	json.NewDecoder(postResp.Body).Decode(&created)
	postResp.Body.Close()
	esperarRunTerminado(t, srv, created.RunID)

	resp, err := http.Get(srv.URL + "/api/v1/targets")
	if err != nil {
		t.Fatalf("GET /api/v1/targets: %v", err)
	}
	defer resp.Body.Close()
	var body []struct {
		Value      string `json:"value"`
		AssetCount int    `json:"asset_count"`
		LastRunID  *int64 `json:"last_run_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if len(body) != 1 {
		t.Fatalf("len(body) = %d, se esperaba 1", len(body))
	}
	if body[0].Value != "example.com" {
		t.Errorf("Value = %q", body[0].Value)
	}
	if body[0].AssetCount != 1 {
		t.Errorf("AssetCount = %d, se esperaba 1", body[0].AssetCount)
	}
	if body[0].LastRunID == nil || *body[0].LastRunID != created.RunID {
		t.Errorf("LastRunID = %v, se esperaba %d", body[0].LastRunID, created.RunID)
	}
}

func TestGETRuns_SinTargetID_Devuelve400(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Get(srv.URL + "/api/v1/runs")
	if err != nil {
		t.Fatalf("GET /api/v1/runs: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", resp.StatusCode)
	}
}

func TestGETRuns_ConTargetID_ListaSusRuns(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	postResp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	json.NewDecoder(postResp.Body).Decode(&created)
	postResp.Body.Close()
	body := esperarRunTerminado(t, srv, created.RunID)
	_ = body

	runResp, err := http.Get(srv.URL + "/api/v1/runs/" + itoa64(created.RunID))
	if err != nil {
		t.Fatalf("GET /api/v1/runs/%d: %v", created.RunID, err)
	}
	var detail struct {
		Target struct {
			ID int64 `json:"id"`
		} `json:"target"`
	}
	json.NewDecoder(runResp.Body).Decode(&detail)
	runResp.Body.Close()

	listResp, err := http.Get(srv.URL + "/api/v1/runs?target_id=" + itoa64(detail.Target.ID))
	if err != nil {
		t.Fatalf("GET /api/v1/runs?target_id=: %v", err)
	}
	defer listResp.Body.Close()
	var runs []struct {
		ID     int64  `json:"id"`
		Status string `json:"status"`
	}
	if err := json.NewDecoder(listResp.Body).Decode(&runs); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if len(runs) != 1 || runs[0].ID != created.RunID {
		t.Errorf("runs = %+v, se esperaba 1 con id=%d", runs, created.RunID)
	}
}

func TestDELETERun_CaminoFeliz_LoQuitaDelHistorico(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	postResp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	json.NewDecoder(postResp.Body).Decode(&created)
	postResp.Body.Close()
	esperarRunTerminado(t, srv, created.RunID)

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/runs/"+itoa64(created.RunID), nil)
	delResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	defer delResp.Body.Close()
	// 200, no 204: htmx nunca hace swap sobre una respuesta 204 sin importar
	// hx-swap (ver internal/api/handlers_runs.go, handleDeleteRun).
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", delResp.StatusCode)
	}

	getResp, err := http.Get(srv.URL + "/api/v1/runs/" + itoa64(created.RunID))
	if err != nil {
		t.Fatalf("GET tras borrar: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusNotFound {
		t.Errorf("status tras borrar = %d, se esperaba 404", getResp.StatusCode)
	}
}

func TestDELETERun_Inexistente_Devuelve404(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/runs/9999", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, se esperaba 404", resp.StatusCode)
	}
}

func TestGETPortProfiles_ListaLosCuatroPerfilesConSusTamanos(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Get(srv.URL + "/api/v1/port-profiles")
	if err != nil {
		t.Fatalf("GET /api/v1/port-profiles: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", resp.StatusCode)
	}
	var perfiles []struct {
		Name      string `json:"name"`
		PortCount int    `json:"port_count"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&perfiles); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if len(perfiles) != 4 {
		t.Fatalf("len(perfiles) = %d, se esperaba 4", len(perfiles))
	}
	for _, p := range perfiles {
		if p.PortCount == 0 {
			t.Errorf("perfil %q con 0 puertos", p.Name)
		}
	}
}

func TestDELETETarget_CaminoFeliz_LoQuitaDeLaLista(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	postResp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	var created struct {
		RunID int64 `json:"run_id"`
	}
	json.NewDecoder(postResp.Body).Decode(&created)
	postResp.Body.Close()
	esperarRunTerminado(t, srv, created.RunID)

	runResp, err := http.Get(srv.URL + "/api/v1/runs/" + itoa64(created.RunID))
	if err != nil {
		t.Fatalf("GET /api/v1/runs/%d: %v", created.RunID, err)
	}
	var detail struct {
		Target struct {
			ID int64 `json:"id"`
		} `json:"target"`
	}
	json.NewDecoder(runResp.Body).Decode(&detail)
	runResp.Body.Close()

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/targets/"+itoa64(detail.Target.ID), nil)
	delResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	defer delResp.Body.Close()
	// 200, no 204: mismo motivo que handleDeleteRun (htmx no hace swap sobre 204).
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", delResp.StatusCode)
	}

	getResp, err := http.Get(srv.URL + "/api/v1/targets/" + itoa64(detail.Target.ID))
	if err != nil {
		t.Fatalf("GET tras borrar: %v", err)
	}
	defer getResp.Body.Close()
	if getResp.StatusCode != http.StatusNotFound {
		t.Errorf("status tras borrar = %d, se esperaba 404", getResp.StatusCode)
	}

	listResp, err := http.Get(srv.URL + "/api/v1/targets")
	if err != nil {
		t.Fatalf("GET /api/v1/targets: %v", err)
	}
	defer listResp.Body.Close()
	var targets []struct{}
	json.NewDecoder(listResp.Body).Decode(&targets)
	if len(targets) != 0 {
		t.Errorf("targets = %+v, se esperaba vacío tras borrar el único target", targets)
	}
}

func TestDELETETarget_Inexistente_Devuelve404(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/targets/9999", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, se esperaba 404", resp.StatusCode)
	}
}

func itoa64(id int64) string {
	return strconv.FormatInt(id, 10)
}
