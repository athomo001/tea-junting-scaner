package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

// prepararDBConDosRuns crea (en un archivo real, no :memory:, para que
// ExecuteDiff pueda reabrirlo en su propia llamada a store.Open) un Target
// con dos Run, uno de ellos con un Asset+Finding nuevo — suficiente para
// ejercitar el camino feliz de `tjscan diff` sin volver a correr ninguna
// fase anterior (spec/08-plan-de-implementacion.md: "se puede testear contra
// fixtures").
func prepararDBConDosRuns(t *testing.T) (dbPath string, fromID, toID int64) {
	t.Helper()
	dbPath = filepath.Join(t.TempDir(), "tjscan.db")
	s, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer s.Close()
	ctx := context.Background()

	target, err := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("CreateOrGetTarget: %v", err)
	}
	run1, err := s.CreateRun(ctx, domain.Run{TargetID: target.ID, StartedAt: time.Now().UTC(), Status: domain.RunStatusCompleted, CacheMode: domain.CacheModeEnabled, ChecksSelected: []string{"all"}})
	if err != nil {
		t.Fatalf("CreateRun (from): %v", err)
	}
	run2, err := s.CreateRun(ctx, domain.Run{TargetID: target.ID, StartedAt: time.Now().UTC(), Status: domain.RunStatusCompleted, CacheMode: domain.CacheModeEnabled, ChecksSelected: []string{"all"}})
	if err != nil {
		t.Fatalf("CreateRun (to): %v", err)
	}

	hostname := "new.example.com"
	asset, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Hostname: &hostname, Source: domain.AssetSourceCrtSH, FirstSeenRunID: run2.ID})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}
	if _, err := s.CreateFinding(ctx, domain.Finding{RunID: run2.ID, AssetID: asset.ID, Port: 443, Protocolo: "https", URL: "https://new.example.com/", StatusHTTP: 200}); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}

	return dbPath, run1.ID, run2.ID
}

func TestExecuteDiff_SinDosArgumentosPosicionalesDevuelveError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := ExecuteDiff([]string{"--db", filepath.Join(t.TempDir(), "tjscan.db"), "1"}, &stdout, &stderr)
	if err == nil {
		t.Fatal("se esperaba error con un solo argumento posicional")
	}
}

func TestExecuteDiff_ArgumentosNoNumericosDevuelveError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := ExecuteDiff([]string{"--db", filepath.Join(t.TempDir(), "tjscan.db"), "abc", "2"}, &stdout, &stderr)
	if err == nil {
		t.Fatal("se esperaba error con run_id_from no numérico")
	}
}

func TestExecuteDiff_CaminoFeliz_ImprimeAssetYPuertoNuevos(t *testing.T) {
	dbPath, fromID, toID := prepararDBConDosRuns(t)

	var stdout, stderr bytes.Buffer
	err := ExecuteDiff([]string{"--db", dbPath, itoa(fromID), itoa(toID)}, &stdout, &stderr)
	if err != nil {
		t.Fatalf("ExecuteDiff: %v (stderr=%s)", err, stderr.String())
	}

	salida := stdout.String()
	if !strings.Contains(salida, "Assets nuevos: 1") {
		t.Errorf("salida no menciona 1 asset nuevo:\n%s", salida)
	}
	if !strings.Contains(salida, "new.example.com") {
		t.Errorf("salida no menciona el hostname nuevo:\n%s", salida)
	}
	if !strings.Contains(salida, "Puertos nuevos: 1") {
		t.Errorf("salida no menciona 1 puerto nuevo:\n%s", salida)
	}
}

func TestExecuteDiff_RunInexistente_DevuelveError(t *testing.T) {
	dbPath, fromID, _ := prepararDBConDosRuns(t)

	var stdout, stderr bytes.Buffer
	err := ExecuteDiff([]string{"--db", dbPath, itoa(fromID), "99999"}, &stdout, &stderr)
	if err == nil {
		t.Fatal("se esperaba error con un run_id_to inexistente")
	}
}

func itoa(id int64) string {
	return strconv.FormatInt(id, 10)
}
