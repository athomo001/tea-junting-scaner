package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/runner"
)

// prepararDosRuns crea, directamente contra deps.Store (sin correr
// runner.RunPassive), un Target con dos Run y un Asset+Finding nuevo en la
// segunda — mismo criterio de fixtures que internal/store/diff_test.go y
// internal/cli/diff_test.go: el endpoint de diff no necesita que ninguna
// fase anterior haya corrido de verdad.
func prepararDosRuns(t *testing.T, deps runner.Deps) (fromID, toID int64) {
	t.Helper()
	ctx := context.Background()

	target, err := deps.Store.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("CreateOrGetTarget: %v", err)
	}
	run1, err := deps.Store.CreateRun(ctx, domain.Run{TargetID: target.ID, StartedAt: time.Now().UTC(), Status: domain.RunStatusCompleted, CacheMode: domain.CacheModeEnabled, ChecksSelected: []string{"all"}})
	if err != nil {
		t.Fatalf("CreateRun (from): %v", err)
	}
	run2, err := deps.Store.CreateRun(ctx, domain.Run{TargetID: target.ID, StartedAt: time.Now().UTC(), Status: domain.RunStatusCompleted, CacheMode: domain.CacheModeEnabled, ChecksSelected: []string{"all"}})
	if err != nil {
		t.Fatalf("CreateRun (to): %v", err)
	}

	hostname := "new.example.com"
	asset, err := deps.Store.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Hostname: &hostname, Source: domain.AssetSourceCrtSH, FirstSeenRunID: run2.ID})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}
	if _, err := deps.Store.CreateFinding(ctx, domain.Finding{RunID: run2.ID, AssetID: asset.ID, Port: 443, Protocolo: "https", URL: "https://new.example.com/", StatusHTTP: 200}); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	return run1.ID, run2.ID
}

func TestGETDiff_CaminoFeliz_Devuelve200ConAssetYPuertoNuevos(t *testing.T) {
	srv, deps := servidorDePrueba(t)
	fromID, toID := prepararDosRuns(t, deps)

	resp, err := http.Get(fmt.Sprintf("%s/api/v1/diff?from=%d&to=%d", srv.URL, fromID, toID))
	if err != nil {
		t.Fatalf("GET /api/v1/diff: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", resp.StatusCode)
	}

	var body struct {
		FromRunID    int64 `json:"from_run_id"`
		ToRunID      int64 `json:"to_run_id"`
		AssetsNuevos []struct {
			Hostname *string `json:"hostname"`
		} `json:"assets_nuevos"`
		PuertosNuevos []struct {
			Port     int     `json:"port"`
			Hostname *string `json:"hostname"`
		} `json:"puertos_nuevos"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if body.FromRunID != fromID || body.ToRunID != toID {
		t.Errorf("from/to = %d/%d, se esperaba %d/%d", body.FromRunID, body.ToRunID, fromID, toID)
	}
	if len(body.AssetsNuevos) != 1 || body.AssetsNuevos[0].Hostname == nil || *body.AssetsNuevos[0].Hostname != "new.example.com" {
		t.Errorf("AssetsNuevos = %+v, no coincide", body.AssetsNuevos)
	}
	if len(body.PuertosNuevos) != 1 || body.PuertosNuevos[0].Port != 443 {
		t.Errorf("PuertosNuevos = %+v, no coincide", body.PuertosNuevos)
	}
	if body.PuertosNuevos[0].Hostname == nil || *body.PuertosNuevos[0].Hostname != "new.example.com" {
		t.Errorf("PuertosNuevos[0].Hostname = %v, se esperaba resuelto a new.example.com (no solo el asset_id crudo)", body.PuertosNuevos[0].Hostname)
	}
}

func TestGETDiff_RunInexistente_Devuelve404ConCodigoRunNotFound(t *testing.T) {
	srv, deps := servidorDePrueba(t)
	fromID, _ := prepararDosRuns(t, deps)

	resp, err := http.Get(fmt.Sprintf("%s/api/v1/diff?from=%d&to=99999", srv.URL, fromID))
	if err != nil {
		t.Fatalf("GET /api/v1/diff: %v", err)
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

func TestGETDiff_QueryInvalida_Devuelve400(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Get(srv.URL + "/api/v1/diff?from=abc&to=2")
	if err != nil {
		t.Fatalf("GET /api/v1/diff: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", resp.StatusCode)
	}
}
