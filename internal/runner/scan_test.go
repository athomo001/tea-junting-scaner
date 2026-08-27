package runner_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/runner"
	"tjscan/internal/scanner"
)

func strPtr(s string) *string { return &s }

func TestRunPassive_ActiveScanSinAutorizacion_DevuelveErrActiveScanNotAuthorized(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(context.Context, []scanner.ScanTarget, scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		t.Fatal("no debería haber llamado a Escanear sin autorización")
		return nil, nil
	}

	_, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: false,
	})
	if !errors.Is(err, runner.ErrActiveScanNotAuthorized) {
		t.Fatalf("err = %v, se esperaba ErrActiveScanNotAuthorized", err)
	}

	if _, err := s.GetTargetByValue(context.Background(), "example.com"); err == nil {
		t.Errorf("no debería haberse creado el target sin autorización")
	}
}

func TestRunPassive_ActiveScanAutorizado_PersisteFindingYMarcaElRun(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	var targetsRecibidos []scanner.ScanTarget
	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(ctx context.Context, targets []scanner.ScanTarget, cfg scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		targetsRecibidos = targets
		if len(targets) == 0 {
			return nil, nil
		}
		return []scanner.FindingResult{{
			AssetID: targets[0].AssetID,
			ProbeResult: scanner.ProbeResult{
				Puerto: 8080, Protocolo: "http", URL: "http://93.184.216.34:8080/",
				StatusHTTP: 200, Titulo: strPtr("Panel"), ServerHeader: strPtr("nginx"), ResponseTimeMs: 12,
			},
		}}, nil
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}
	if !run.ActiveScanEnabled {
		t.Errorf("ActiveScanEnabled = false, se esperaba true")
	}
	if run.ActiveScanAuthorizedAt == nil {
		t.Errorf("ActiveScanAuthorizedAt = nil, se esperaba un timestamp")
	}
	if run.PortProfile == nil || *run.PortProfile != "normal" {
		t.Errorf("PortProfile = %v, se esperaba \"normal\" (default)", run.PortProfile)
	}
	if len(targetsRecibidos) != 1 || targetsRecibidos[0].IP != "93.184.216.34" {
		t.Fatalf("targetsRecibidos = %+v, se esperaba 1 con IP 93.184.216.34", targetsRecibidos)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.Findings) != 1 {
		t.Fatalf("Findings = %+v, se esperaba 1", summary.Findings)
	}
	f := summary.Findings[0]
	if f.Port != 8080 || f.Protocolo != "http" || f.StatusHTTP != 200 {
		t.Errorf("finding = %+v, no coincide con lo devuelto por Escanear", f)
	}
	if f.Titulo == nil || *f.Titulo != "Panel" {
		t.Errorf("Titulo = %v, se esperaba Panel", f.Titulo)
	}
}

func TestRunPassive_ActiveScanDeshabilitado_NuncaLlamaAEscanear(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(context.Context, []scanner.ScanTarget, scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		t.Fatal("no debería llamarse a Escanear cuando ActiveScanEnabled=false (default)")
		return nil, nil
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}
	if run.ActiveScanEnabled {
		t.Errorf("ActiveScanEnabled = true, se esperaba false (default)")
	}
	if run.ActiveScanAuthorizedAt != nil {
		t.Errorf("ActiveScanAuthorizedAt = %v, se esperaba nil", run.ActiveScanAuthorizedAt)
	}
	if run.PortProfile != nil {
		t.Errorf("PortProfile = %v, se esperaba nil", run.PortProfile)
	}
}

func TestRunPassive_PortProfileDesconocido_DevuelveError(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)

	_, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
		ActiveScanEnabled: true, Authorized: true, PortProfile: "no-existe",
	})
	if !errors.Is(err, runner.ErrPortProfileDesconocido) {
		t.Fatalf("err = %v, se esperaba ErrPortProfileDesconocido", err)
	}
}

func TestRunPassive_ActiveScan_AssetIPNoRuteable_GeneraSignalYLoExcluyeDelEscaneo(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{
		"example.com":         {net.ParseIP("93.184.216.34")},
		"interno.example.com": {net.ParseIP("127.0.0.1")}, // asset descubierto, IP no ruteable
	}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"name_value": "interno.example.com"}]`))
	}))
	defer crtShSrv.Close()

	var targetsRecibidos []scanner.ScanTarget
	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(ctx context.Context, targets []scanner.ScanTarget, cfg scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		targetsRecibidos = targets
		return nil, nil
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	for _, tgt := range targetsRecibidos {
		if tgt.IP == "127.0.0.1" {
			t.Errorf("el asset con IP no ruteable (127.0.0.1) no debería haber llegado a Escanear: %+v", targetsRecibidos)
		}
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	var assetInterno *domain.Asset
	for i := range summary.Assets {
		if summary.Assets[i].Hostname != nil && *summary.Assets[i].Hostname == "interno.example.com" {
			assetInterno = &summary.Assets[i]
		}
	}
	if assetInterno == nil {
		t.Fatalf("esperaba que el asset interno.example.com se hubiera guardado igual (source=crtsh)")
	}
	signals, err := s.ListSignalsByRun(context.Background(), run.ID, &assetInterno.ID)
	if err != nil {
		t.Fatalf("ListSignalsByRun: %v", err)
	}
	encontrada := false
	for _, sig := range signals {
		if sig.Title == "Asset resuelve a IP no ruteable — excluido del escaneo activo" {
			encontrada = true
			if !sig.Passive {
				t.Errorf("Passive = false, se esperaba true (esta señal evita tocar el objetivo, no lo toca)")
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba la señal de asset no ruteable, signals=%+v", signals)
	}
}
