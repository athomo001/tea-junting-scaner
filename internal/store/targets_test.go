package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

func TestListTargets_ListaVaciaSinTargets(t *testing.T) {
	s := abrirStoreDePrueba(t)
	out, err := s.ListTargets(context.Background())
	if err != nil {
		t.Fatalf("ListTargets: %v", err)
	}
	if len(out) != 0 {
		t.Errorf("out = %+v, se esperaba vacío", out)
	}
}

func TestListTargets_IncluyeConteoDeAssetsYUltimoRun(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	hostname := "app.example.com"
	if _, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Hostname: &hostname, Source: domain.AssetSourceDNS, FirstSeenRunID: run2.ID}); err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}

	out, err := s.ListTargets(ctx)
	if err != nil {
		t.Fatalf("ListTargets: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("len(out) = %d, se esperaba 1", len(out))
	}
	ts := out[0]
	if ts.Target.Value != "example.com" {
		t.Errorf("Target.Value = %q", ts.Target.Value)
	}
	if ts.AssetCount != 1 {
		t.Errorf("AssetCount = %d, se esperaba 1", ts.AssetCount)
	}
	if ts.LastRunID == nil || *ts.LastRunID != run2.ID {
		t.Errorf("LastRunID = %v, se esperaba %d (el más reciente)", ts.LastRunID, run2.ID)
	}
	if ts.LastRunStatus == nil || *ts.LastRunStatus != domain.RunStatusCompleted {
		t.Errorf("LastRunStatus = %v", ts.LastRunStatus)
	}
}

func TestListTargets_TargetSinRunsAparececonMetadataNula(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	if _, err := s.CreateOrGetTarget(ctx, "sin-runs.example.com", domain.TargetTypeDomain); err != nil {
		t.Fatalf("CreateOrGetTarget: %v", err)
	}

	out, err := s.ListTargets(ctx)
	if err != nil {
		t.Fatalf("ListTargets: %v", err)
	}
	if len(out) != 1 {
		t.Fatalf("len(out) = %d, se esperaba 1", len(out))
	}
	if out[0].LastRunID != nil {
		t.Errorf("LastRunID = %v, se esperaba nil", out[0].LastRunID)
	}
	if out[0].AssetCount != 0 {
		t.Errorf("AssetCount = %d, se esperaba 0", out[0].AssetCount)
	}
}

func TestListRunsByTarget_MasRecientePrimero(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	runs, err := s.ListRunsByTarget(ctx, target.ID)
	if err != nil {
		t.Fatalf("ListRunsByTarget: %v", err)
	}
	if len(runs) != 2 {
		t.Fatalf("len(runs) = %d, se esperaba 2", len(runs))
	}
	if runs[0].ID != run2.ID || runs[1].ID != run1.ID {
		t.Errorf("orden = [%d, %d], se esperaba [%d, %d]", runs[0].ID, runs[1].ID, run2.ID, run1.ID)
	}
}

func TestListRunsByTarget_OtroTargetNoAparece(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	targetA, _ := s.CreateOrGetTarget(ctx, "a.example.com", domain.TargetTypeDomain)
	targetB, _ := s.CreateOrGetTarget(ctx, "b.example.com", domain.TargetTypeDomain)
	crearRunDePrueba(t, s, targetA.ID, []string{"all"})
	crearRunDePrueba(t, s, targetB.ID, []string{"all"})

	runs, err := s.ListRunsByTarget(ctx, targetA.ID)
	if err != nil {
		t.Fatalf("ListRunsByTarget: %v", err)
	}
	if len(runs) != 1 {
		t.Errorf("len(runs) = %d, se esperaba 1 (solo los de targetA)", len(runs))
	}
}

func TestDeleteRun_BorraElRunYSusFindingsIntelSignals(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run := crearRunDePrueba(t, s, target.ID, []string{"all"})

	hostname := "app.example.com"
	asset, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Hostname: &hostname, Source: domain.AssetSourceDNS, FirstSeenRunID: run.ID})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}
	if _, err := s.CreateFinding(ctx, domain.Finding{RunID: run.ID, AssetID: asset.ID, Port: 443, Protocolo: "https", URL: "https://app.example.com/", StatusHTTP: 200}); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	if _, err := s.SaveIntelRecord(ctx, domain.IntelRecord{RunID: run.ID, Provider: domain.IntelProviderWhois, Summary: []byte(`{}`), Raw: []byte(`{}`), QueriedAt: time.Now().UTC()}); err != nil {
		t.Fatalf("SaveIntelRecord: %v", err)
	}
	if _, err := s.CreateSignal(ctx, domain.Signal{RunID: run.ID, Category: domain.SignalCategoryEmail, Severity: domain.SeverityHigh, Title: "DMARC ausente", Detail: []byte(`{}`), Passive: true}); err != nil {
		t.Fatalf("CreateSignal: %v", err)
	}

	if err := s.DeleteRun(ctx, run.ID); err != nil {
		t.Fatalf("DeleteRun: %v", err)
	}

	if _, err := s.GetRun(ctx, run.ID); err == nil {
		t.Error("se esperaba que el run ya no exista")
	}
	findings, err := s.ListFindingsByRun(ctx, run.ID)
	if err != nil {
		t.Fatalf("ListFindingsByRun: %v", err)
	}
	if len(findings) != 0 {
		t.Errorf("findings = %+v, se esperaba vacío tras borrar el run", findings)
	}
	intel, err := s.ListIntelRecordsByRun(ctx, run.ID)
	if err != nil {
		t.Fatalf("ListIntelRecordsByRun: %v", err)
	}
	if len(intel) != 0 {
		t.Errorf("intel = %+v, se esperaba vacío tras borrar el run", intel)
	}
	signals, err := s.ListSignalsByRunAll(ctx, run.ID)
	if err != nil {
		t.Fatalf("ListSignalsByRunAll: %v", err)
	}
	if len(signals) != 0 {
		t.Errorf("signals = %+v, se esperaba vacío tras borrar el run", signals)
	}

	// El asset sigue existiendo aunque se haya borrado el run que lo
	// descubrió primero (decisión documentada en store.DeleteRun).
	assets, err := s.ListAssetsByTarget(ctx, target.ID)
	if err != nil {
		t.Fatalf("ListAssetsByTarget: %v", err)
	}
	if len(assets) != 1 {
		t.Errorf("assets = %+v, se esperaba que el asset sobreviva al borrado del run", assets)
	}
}

func TestDeleteRun_RunInexistenteDevuelveErrRunNotFound(t *testing.T) {
	s := abrirStoreDePrueba(t)
	if err := s.DeleteRun(context.Background(), 9999); !errors.Is(err, store.ErrRunNotFound) {
		t.Errorf("err = %v, se esperaba ErrRunNotFound", err)
	}
}

func TestDeleteTarget_BorraElTargetConTodosSusRunsYAssets(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run := crearRunDePrueba(t, s, target.ID, []string{"all"})

	hostname := "app.example.com"
	asset, err := s.CreateAsset(ctx, domain.Asset{TargetID: target.ID, Hostname: &hostname, Source: domain.AssetSourceDNS, FirstSeenRunID: run.ID})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}
	if _, err := s.CreateFinding(ctx, domain.Finding{RunID: run.ID, AssetID: asset.ID, Port: 443, Protocolo: "https", URL: "https://app.example.com/", StatusHTTP: 200}); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	if _, err := s.CreateSignal(ctx, domain.Signal{RunID: run.ID, AssetID: &asset.ID, Category: domain.SignalCategoryTLS, Severity: domain.SeverityHigh, Title: "Certificado TLS vencido", Detail: []byte(`{}`), Passive: false}); err != nil {
		t.Fatalf("CreateSignal: %v", err)
	}

	if err := s.DeleteTarget(ctx, target.ID); err != nil {
		t.Fatalf("DeleteTarget: %v", err)
	}

	if _, err := s.GetTargetByID(ctx, target.ID); err == nil {
		t.Error("se esperaba que el target ya no exista")
	}
	if _, err := s.GetRun(ctx, run.ID); err == nil {
		t.Error("se esperaba que el run del target borrado ya no exista")
	}
	assets, err := s.ListAssetsByTarget(ctx, target.ID)
	if err != nil {
		t.Fatalf("ListAssetsByTarget: %v", err)
	}
	if len(assets) != 0 {
		t.Errorf("assets = %+v, se esperaba vacío tras borrar el target", assets)
	}
}

func TestDeleteTarget_TargetInexistenteDevuelveErrTargetNotFound(t *testing.T) {
	s := abrirStoreDePrueba(t)
	if err := s.DeleteTarget(context.Background(), 9999); !errors.Is(err, store.ErrTargetNotFound) {
		t.Errorf("err = %v, se esperaba ErrTargetNotFound", err)
	}
}
