package runner_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/providers"
	"tjscan/internal/runner"
)

func TestRunPassive_EmailSecGeneraSignalsDelTargetParaDominioSinNadaConfigurado(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}

	var vistoSPF, vistoDMARC bool
	for _, sig := range summary.SignalsDelTarget {
		if sig.Category != domain.SignalCategoryEmail {
			continue
		}
		switch sig.Title {
		case "SPF ausente":
			vistoSPF = true
		case "DMARC ausente":
			vistoDMARC = true
		}
	}
	if !vistoSPF || !vistoDMARC {
		t.Errorf("esperaba señales SPF/DMARC ausente, signals=%+v", summary.SignalsDelTarget)
	}
}

func TestRunPassive_SubtakeoverPasivoGeneraSignalPorAssetConCNAMEConocido(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{
		ips:    map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}},
		cnames: map[string]string{"example.com": "viejo.herokuapp.com."},
	}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.Assets) != 1 {
		t.Fatalf("assets = %+v, se esperaba 1", summary.Assets)
	}

	signals, err := s.ListSignalsByRun(context.Background(), run.ID, &summary.Assets[0].ID)
	if err != nil {
		t.Fatalf("ListSignalsByRun: %v", err)
	}
	encontrada := false
	for _, sig := range signals {
		if sig.Category == domain.SignalCategorySubtakeover {
			encontrada = true
		}
	}
	if !encontrada {
		t.Errorf("esperaba una signal subtakeover para el asset, signals=%+v", signals)
	}
}

func TestRunPassive_TyposquatGeneraSignalDelTargetParaVarianteQueResuelve(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{
		"example.com": {net.ParseIP("93.184.216.34")},
		"xample.com":  {net.ParseIP("203.0.113.9")}, // variante por omisión
	}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}

	encontrada := false
	for _, sig := range summary.SignalsDelTarget {
		if sig.Category == domain.SignalCategoryTyposquat && sig.Title == "Dominio similar registrado: xample.com" {
			encontrada = true
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal typosquat para xample.com, signals=%+v", summary.SignalsDelTarget)
	}
}

func TestRunPassive_ThreatIntelFeodoMatchGeneraSignalPorAsset(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("203.0.113.9")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()
	feodoSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]string{{"ip_address": "203.0.113.9", "malware": "TrickBot"}})
	}))
	defer feodoSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.FeodoBaseURL = feodoSrv.URL

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.Assets) != 1 {
		t.Fatalf("assets = %+v, se esperaba 1", summary.Assets)
	}

	signals, err := s.ListSignalsByRun(context.Background(), run.ID, &summary.Assets[0].ID)
	if err != nil {
		t.Fatalf("ListSignalsByRun: %v", err)
	}
	encontrada := false
	for _, sig := range signals {
		if sig.Category == domain.SignalCategoryThreatIntel {
			encontrada = true
			if sig.Severity != domain.SeverityHigh {
				t.Errorf("severity = %s, esperaba high", sig.Severity)
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal threat_intel para la IP con match en Feodo, signals=%+v", signals)
	}
}

func TestRunPassive_ThreatIntelCruzaKEVConVulnsDeShodanDelMismoRun(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()
	shodanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"org": "Ejemplo ISP", "vulns": ["CVE-2021-44228"]}`))
	}))
	defer shodanSrv.Close()
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}},
		})
	}))
	defer kevSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.KEVBaseURL = kevSrv.URL
	deps.ProvidersConfig = providers.Config{ShodanAPIKey: "k"}
	deps.ProvidersRegistry = func() []providers.Registration {
		return []providers.Registration{{Provider: providers.ShodanProvider{BaseURL: shodanSrv.URL}, Kind: providers.KindPerAsset}}
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.Assets) != 1 {
		t.Fatalf("assets = %+v, se esperaba 1", summary.Assets)
	}

	signals, err := s.ListSignalsByRun(context.Background(), run.ID, &summary.Assets[0].ID)
	if err != nil {
		t.Fatalf("ListSignalsByRun: %v", err)
	}
	encontrada := false
	for _, sig := range signals {
		if sig.Category == domain.SignalCategoryThreatIntel {
			var detail map[string]string
			json.Unmarshal(sig.Detail, &detail)
			if detail["feed"] == "cisa_kev" && detail["cve"] == "CVE-2021-44228" {
				encontrada = true
			}
		}
	}
	if !encontrada {
		t.Errorf("esperaba señal threat_intel de KEV para CVE-2021-44228, signals=%+v", signals)
	}
}

func TestRunPassive_TyposquatReusaWhoisDeLaVarianteEnUnaSegundaCorrida(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{
		"example.com": {net.ParseIP("93.184.216.34")},
		"xample.com":  {net.ParseIP("203.0.113.9")},
	}}
	var llamadasRDAP int
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llamadasRDAP++
		w.Write([]byte(`{"events":[{"eventAction":"registration","eventDate":"2015-03-12T00:00:00Z"}]}`))
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	params := runner.RunParams{Target: "example.com", CacheMode: domain.CacheModeEnabled}

	if _, err := runner.RunPassive(context.Background(), deps, params); err != nil {
		t.Fatalf("primera corrida: %v", err)
	}
	// 2 llamadas reales esperadas: whois del Target (example.com) + whois de
	// la variante que resuelve (xample.com).
	if llamadasRDAP != 2 {
		t.Fatalf("llamadas RDAP tras la 1ra corrida = %d, se esperaban 2 (target + variante)", llamadasRDAP)
	}

	if _, err := runner.RunPassive(context.Background(), deps, params); err != nil {
		t.Fatalf("segunda corrida: %v", err)
	}
	if llamadasRDAP != 2 {
		t.Errorf("llamadas RDAP tras la 2da corrida = %d, se esperaba que siguieran en 2 (ambas servidas desde cache)", llamadasRDAP)
	}
}

func TestRunPassive_ChecksFiltradosPorParamsSoloCorreLosPedidos(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{
		"example.com": {net.ParseIP("93.184.216.34")},
		"xample.com":  {net.ParseIP("203.0.113.9")},
	}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, Checks: []string{"email"},
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}
	if len(run.ChecksSelected) != 1 || run.ChecksSelected[0] != "email" {
		t.Errorf("ChecksSelected = %v, se esperaba [email]", run.ChecksSelected)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	for _, sig := range summary.SignalsDelTarget {
		if sig.Category != domain.SignalCategoryEmail {
			t.Errorf("con --checks=email no debería haber señales de otra categoría, encontrada: %s", sig.Category)
		}
	}
}

func TestRunPassive_ChecksSinRestriccionGuardaAllEnChecksSelected(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}
	if len(run.ChecksSelected) != 1 || run.ChecksSelected[0] != "all" {
		t.Errorf("ChecksSelected = %v, se esperaba [all]", run.ChecksSelected)
	}
}

func TestRunPassive_CheckDesconocidoDevuelveErrCheckDesconocidoSinPersistirNada(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)

	_, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, Checks: []string{"no-existe"},
	})
	if !errors.Is(err, runner.ErrCheckDesconocido) {
		t.Fatalf("err = %v, se esperaba ErrCheckDesconocido", err)
	}

	targets, err := s.GetTargetByValue(context.Background(), "example.com")
	if err == nil {
		t.Errorf("no debería haberse creado el target, pero existe: %+v", targets)
	}
}

func TestRunPassive_TargetIP_NoCorreEmailTyposquatNiDorking(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ptr: map[string][]string{"8.8.8.8": {"dns.google."}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "8.8.8.8", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	for _, sig := range summary.SignalsDelTarget {
		if sig.Category == domain.SignalCategoryEmail || sig.Category == domain.SignalCategoryTyposquat || sig.Category == domain.SignalCategoryDorking {
			t.Errorf("no debería haber señales de %s para un target IP, signal=%+v", sig.Category, sig)
		}
	}
}
