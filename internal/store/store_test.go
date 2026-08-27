package store_test

import (
	"context"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

func abrirStoreDePrueba(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestCreateOrGetTarget_UnTargetNuevoQuedaRecuperablePorValue(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()

	creado, err := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("CreateOrGetTarget: %v", err)
	}
	if creado.ID == 0 {
		t.Fatal("se esperaba un ID asignado")
	}

	recuperado, err := s.GetTargetByValue(ctx, "example.com")
	if err != nil {
		t.Fatalf("GetTargetByValue: %v", err)
	}
	if recuperado.ID != creado.ID || recuperado.Value != "example.com" || recuperado.Type != domain.TargetTypeDomain {
		t.Errorf("recuperado = %+v, no coincide con lo creado = %+v", recuperado, creado)
	}
}

func TestCreateOrGetTarget_LlamarloDosVecesConElMismoValueNoDuplica(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()

	primero, err := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("primera llamada: %v", err)
	}
	segundo, err := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("segunda llamada: %v", err)
	}
	if primero.ID != segundo.ID {
		t.Errorf("se esperaba el mismo ID (%d), se obtuvo %d — se duplicó el target", primero.ID, segundo.ID)
	}
}

func TestCreateRun_UnRunNuevoQuedaRecuperableConSusCampos(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()

	target, err := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("CreateOrGetTarget: %v", err)
	}

	nuevo := domain.Run{
		TargetID:         target.ID,
		StartedAt:        time.Date(2026, 8, 25, 12, 0, 0, 0, time.UTC),
		Status:           domain.RunStatusRunning,
		ProvidersQueried: []string{"shodan", "virustotal"},
		ChecksSelected:   []string{"all"},
		CacheMode:        domain.CacheModeEnabled,
	}
	creado, err := s.CreateRun(ctx, nuevo)
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	if creado.ID == 0 {
		t.Fatal("se esperaba un ID asignado")
	}

	recuperado, err := s.GetRun(ctx, creado.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if recuperado.TargetID != target.ID {
		t.Errorf("TargetID = %d, se esperaba %d", recuperado.TargetID, target.ID)
	}
	if recuperado.Status != domain.RunStatusRunning {
		t.Errorf("Status = %q, se esperaba %q", recuperado.Status, domain.RunStatusRunning)
	}
	if len(recuperado.ProvidersQueried) != 2 || recuperado.ProvidersQueried[0] != "shodan" {
		t.Errorf("ProvidersQueried = %v, no coincide con lo creado", recuperado.ProvidersQueried)
	}
	if recuperado.CacheMode != domain.CacheModeEnabled {
		t.Errorf("CacheMode = %q, se esperaba %q", recuperado.CacheMode, domain.CacheModeEnabled)
	}
}

func crearTargetYRunDePrueba(t *testing.T, s *store.Store) domain.Run {
	t.Helper()
	ctx := context.Background()
	target, err := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("CreateOrGetTarget: %v", err)
	}
	run, err := s.CreateRun(ctx, domain.Run{
		TargetID:  target.ID,
		StartedAt: time.Now().UTC(),
		Status:    domain.RunStatusRunning,
		CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("CreateRun: %v", err)
	}
	return run
}

func TestUpdateRunStatus_CierraElRunConEstadoFinalYFinishedAt(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	run := crearTargetYRunDePrueba(t, s)

	fin := time.Date(2026, 8, 25, 12, 30, 0, 0, time.UTC)
	if err := s.UpdateRunStatus(ctx, run.ID, domain.RunStatusCompleted, fin, nil); err != nil {
		t.Fatalf("UpdateRunStatus: %v", err)
	}

	recuperado, err := s.GetRun(ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if recuperado.Status != domain.RunStatusCompleted {
		t.Errorf("Status = %q, se esperaba %q", recuperado.Status, domain.RunStatusCompleted)
	}
	if recuperado.FinishedAt == nil || !recuperado.FinishedAt.Equal(fin) {
		t.Errorf("FinishedAt = %v, se esperaba %v", recuperado.FinishedAt, fin)
	}
	if recuperado.Error != nil {
		t.Errorf("Error = %v, se esperaba nil", recuperado.Error)
	}
}

func TestUpdateRunStatus_GuardaUnMensajeDeErrorNoFatalSiSePasa(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	run := crearTargetYRunDePrueba(t, s)

	msg := "whois: timeout consultando RDAP"
	if err := s.UpdateRunStatus(ctx, run.ID, domain.RunStatusCompleted, time.Now().UTC(), &msg); err != nil {
		t.Fatalf("UpdateRunStatus: %v", err)
	}

	recuperado, err := s.GetRun(ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRun: %v", err)
	}
	if recuperado.Error == nil || *recuperado.Error != msg {
		t.Errorf("Error = %v, se esperaba %q", recuperado.Error, msg)
	}
}

func TestCreateAsset_UnAssetNuevoApareceEnListAssetsByTarget(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	run := crearTargetYRunDePrueba(t, s)

	hostname := "app.example.com"
	nuevo := domain.Asset{
		TargetID:       run.TargetID,
		Hostname:       &hostname,
		Source:         domain.AssetSourceCrtSH,
		FirstSeenRunID: run.ID,
	}
	creado, err := s.CreateAsset(ctx, nuevo)
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}
	if creado.ID == 0 {
		t.Fatal("se esperaba un ID asignado")
	}

	assets, err := s.ListAssetsByTarget(ctx, run.TargetID)
	if err != nil {
		t.Fatalf("ListAssetsByTarget: %v", err)
	}
	if len(assets) != 1 {
		t.Fatalf("se esperaba 1 asset, se obtuvieron %d", len(assets))
	}
	if assets[0].Hostname == nil || *assets[0].Hostname != hostname {
		t.Errorf("Hostname = %v, se esperaba %q", assets[0].Hostname, hostname)
	}
	if assets[0].Source != domain.AssetSourceCrtSH {
		t.Errorf("Source = %q, se esperaba %q", assets[0].Source, domain.AssetSourceCrtSH)
	}
}

func TestCreateFinding_UnFindingNuevoApareceEnListFindingsByRun(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	run := crearTargetYRunDePrueba(t, s)
	asset, err := s.CreateAsset(ctx, domain.Asset{
		TargetID:       run.TargetID,
		Source:         domain.AssetSourceDNS,
		FirstSeenRunID: run.ID,
	})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}

	nuevo := domain.Finding{
		RunID:          run.ID,
		AssetID:        asset.ID,
		Port:           443,
		Protocolo:      "https",
		URL:            "https://app.example.com",
		StatusHTTP:     200,
		ResponseTimeMs: 120,
	}
	creado, err := s.CreateFinding(ctx, nuevo)
	if err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	if creado.ID == 0 {
		t.Fatal("se esperaba un ID asignado")
	}

	findings, err := s.ListFindingsByRun(ctx, run.ID)
	if err != nil {
		t.Fatalf("ListFindingsByRun: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("se esperaba 1 finding, se obtuvieron %d", len(findings))
	}
	if findings[0].Port != 443 || findings[0].StatusHTTP != 200 {
		t.Errorf("finding = %+v, no coincide con lo creado", findings[0])
	}
}

func TestCreateSignal_UnoAnivelTargetApareceEnListSignalsByRunConAssetIDNil(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	run := crearTargetYRunDePrueba(t, s)

	nuevo := domain.Signal{
		RunID:    run.ID,
		AssetID:  nil, // señal a nivel Target, ej. DMARC ausente
		Category: domain.SignalCategoryEmail,
		Severity: domain.SeverityHigh,
		Title:    "DMARC ausente",
		Detail:   []byte(`{}`),
		Passive:  true,
	}
	creado, err := s.CreateSignal(ctx, nuevo)
	if err != nil {
		t.Fatalf("CreateSignal: %v", err)
	}
	if creado.ID == 0 {
		t.Fatal("se esperaba un ID asignado")
	}

	signalsDelTarget, err := s.ListSignalsByRun(ctx, run.ID, nil)
	if err != nil {
		t.Fatalf("ListSignalsByRun: %v", err)
	}
	if len(signalsDelTarget) != 1 {
		t.Fatalf("se esperaba 1 signal a nivel Target, se obtuvieron %d", len(signalsDelTarget))
	}
	if signalsDelTarget[0].Title != "DMARC ausente" || signalsDelTarget[0].AssetID != nil {
		t.Errorf("signal = %+v, no coincide con lo creado", signalsDelTarget[0])
	}
}

func TestSaveIntelRecord_UnoDeWhoisQuedaEnIntelDelTarget(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	run := crearTargetYRunDePrueba(t, s)

	nuevo := domain.IntelRecord{
		RunID:     run.ID,
		AssetID:   nil, // whois es intel del Target completo, no de un asset puntual
		Provider:  domain.IntelProviderWhois,
		Summary:   []byte(`{"registrar":"GoDaddy.com, LLC"}`),
		Raw:       []byte(`{"registrar":"GoDaddy.com, LLC"}`),
		FromCache: false,
		QueriedAt: time.Now().UTC(),
	}
	creado, err := s.SaveIntelRecord(ctx, nuevo)
	if err != nil {
		t.Fatalf("SaveIntelRecord: %v", err)
	}
	if creado.ID == 0 {
		t.Fatal("se esperaba un ID asignado")
	}

	intelDelTarget, err := s.ListIntelByRun(ctx, run.ID, nil)
	if err != nil {
		t.Fatalf("ListIntelByRun: %v", err)
	}
	if len(intelDelTarget) != 1 {
		t.Fatalf("se esperaba 1 IntelRecord a nivel Target, se obtuvieron %d", len(intelDelTarget))
	}
	if intelDelTarget[0].Provider != domain.IntelProviderWhois {
		t.Errorf("Provider = %q, se esperaba %q", intelDelTarget[0].Provider, domain.IntelProviderWhois)
	}
	if intelDelTarget[0].AssetID != nil {
		t.Errorf("AssetID = %v, se esperaba nil", intelDelTarget[0].AssetID)
	}
}
