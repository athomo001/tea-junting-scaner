package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

func TestGetRunDetail_RunInexistenteDevuelveErrRunNotFound(t *testing.T) {
	s := abrirStoreDePrueba(t)
	if _, err := s.GetRunDetail(context.Background(), 9999); !errors.Is(err, store.ErrRunNotFound) {
		t.Errorf("err = %v, se esperaba ErrRunNotFound", err)
	}
}

func TestGetRunDetail_IncluyeTargetYRun(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run := crearRunDePrueba(t, s, target.ID, []string{"all"})

	detail, err := s.GetRunDetail(ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRunDetail: %v", err)
	}
	if detail.Target.ID != target.ID || detail.Target.Value != "example.com" {
		t.Errorf("Target = %+v, se esperaba id=%d value=example.com", detail.Target, target.ID)
	}
	if detail.Run.ID != run.ID {
		t.Errorf("Run.ID = %d, se esperaba %d", detail.Run.ID, run.ID)
	}
}

func TestGetRunDetail_AssetConFindingIntelYSignalQuedaAnidado(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run := crearRunDePrueba(t, s, target.ID, []string{"all"})

	hostname := "app.example.com"
	ip := "203.0.113.10"
	asset, err := s.CreateAsset(ctx, domain.Asset{
		TargetID: target.ID, Hostname: &hostname, IP: &ip,
		Source: domain.AssetSourceDNS, FirstSeenRunID: run.ID,
	})
	if err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}

	titulo := "Ejemplo"
	if _, err := s.CreateFinding(ctx, domain.Finding{
		RunID: run.ID, AssetID: asset.ID, Port: 443, Protocolo: "https",
		URL: "https://app.example.com:443/", StatusHTTP: 200, Titulo: &titulo,
	}); err != nil {
		t.Fatalf("CreateFinding: %v", err)
	}
	if _, err := s.SaveIntelRecord(ctx, domain.IntelRecord{
		RunID: run.ID, AssetID: &asset.ID, Provider: domain.IntelProviderShodan,
		Summary: []byte(`{"org":"Ejemplo"}`), Raw: []byte(`{}`), QueriedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveIntelRecord: %v", err)
	}
	if _, err := s.CreateSignal(ctx, domain.Signal{
		RunID: run.ID, AssetID: &asset.ID, Category: domain.SignalCategoryHeaders,
		Severity: domain.SeverityMedium, Title: "CSP ausente", Detail: []byte(`{}`), Passive: false,
	}); err != nil {
		t.Fatalf("CreateSignal: %v", err)
	}

	detail, err := s.GetRunDetail(ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRunDetail: %v", err)
	}
	if len(detail.Assets) != 1 {
		t.Fatalf("len(Assets) = %d, se esperaba 1: %+v", len(detail.Assets), detail.Assets)
	}
	ad := detail.Assets[0]
	if ad.Asset.ID != asset.ID {
		t.Errorf("Asset.ID = %d, se esperaba %d", ad.Asset.ID, asset.ID)
	}
	if len(ad.Findings) != 1 || ad.Findings[0].Port != 443 {
		t.Errorf("Findings = %+v, se esperaba un finding en el puerto 443", ad.Findings)
	}
	if len(ad.Intel) != 1 || ad.Intel[0].Provider != domain.IntelProviderShodan {
		t.Errorf("Intel = %+v, se esperaba un registro de shodan", ad.Intel)
	}
	if len(ad.Signals) != 1 || ad.Signals[0].Title != "CSP ausente" {
		t.Errorf("Signals = %+v, se esperaba la señal de CSP ausente", ad.Signals)
	}
}

func TestGetRunDetail_AssetDeCorridaAnteriorSinNovedadesNoAparece(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run1 := crearRunDePrueba(t, s, target.ID, []string{"all"})
	run2 := crearRunDePrueba(t, s, target.ID, []string{"all"})

	hostname := "viejo.example.com"
	if _, err := s.CreateAsset(ctx, domain.Asset{
		TargetID: target.ID, Hostname: &hostname, Source: domain.AssetSourceDNS, FirstSeenRunID: run1.ID,
	}); err != nil {
		t.Fatalf("CreateAsset: %v", err)
	}

	detail, err := s.GetRunDetail(ctx, run2.ID)
	if err != nil {
		t.Fatalf("GetRunDetail: %v", err)
	}
	if len(detail.Assets) != 0 {
		t.Errorf("Assets = %+v, se esperaba vacío (el asset es de run1, sin novedades en run2)", detail.Assets)
	}
}

func TestGetRunDetail_IntelYSignalDeNivelTargetQuedanSeparados(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	target, _ := s.CreateOrGetTarget(ctx, "example.com", domain.TargetTypeDomain)
	run := crearRunDePrueba(t, s, target.ID, []string{"all"})

	if _, err := s.SaveIntelRecord(ctx, domain.IntelRecord{
		RunID: run.ID, AssetID: nil, Provider: domain.IntelProviderWhois,
		Summary: []byte(`{"registrar":"Ejemplo"}`), Raw: []byte(`{}`), QueriedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("SaveIntelRecord: %v", err)
	}
	if _, err := s.CreateSignal(ctx, domain.Signal{
		RunID: run.ID, AssetID: nil, Category: domain.SignalCategoryEmail,
		Severity: domain.SeverityHigh, Title: "DMARC ausente", Detail: []byte(`{}`), Passive: true,
	}); err != nil {
		t.Fatalf("CreateSignal: %v", err)
	}

	detail, err := s.GetRunDetail(ctx, run.ID)
	if err != nil {
		t.Fatalf("GetRunDetail: %v", err)
	}
	if len(detail.IntelDelTarget) != 1 || detail.IntelDelTarget[0].Provider != domain.IntelProviderWhois {
		t.Errorf("IntelDelTarget = %+v, se esperaba un registro whois", detail.IntelDelTarget)
	}
	if len(detail.SignalsDelTarget) != 1 || detail.SignalsDelTarget[0].Title != "DMARC ausente" {
		t.Errorf("SignalsDelTarget = %+v, se esperaba DMARC ausente", detail.SignalsDelTarget)
	}
	if len(detail.Assets) != 0 {
		t.Errorf("Assets = %+v, se esperaba vacío (nada a nivel asset)", detail.Assets)
	}
}
