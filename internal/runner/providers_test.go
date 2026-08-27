package runner_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/providers"
	"tjscan/internal/runner"
)

func TestRunPassive_ShodanConsultaElAssetConIPYPersisteIntelRecord(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()
	shodanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"org": "Ejemplo ISP", "ports": [443]}`))
	}))
	defer shodanSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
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
	if run.Error != nil {
		t.Errorf("Error = %v, se esperaba nil", run.Error)
	}
	if len(run.ProvidersQueried) != 1 || run.ProvidersQueried[0] != "shodan" {
		t.Errorf("ProvidersQueried = %v, se esperaba [shodan]", run.ProvidersQueried)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.Assets) != 1 {
		t.Fatalf("assets = %+v, se esperaba 1", summary.Assets)
	}

	intel, err := s.ListIntelByRun(context.Background(), run.ID, &summary.Assets[0].ID)
	if err != nil {
		t.Fatalf("ListIntelByRun: %v", err)
	}
	if len(intel) != 1 || intel[0].Provider != domain.IntelProviderShodan {
		t.Fatalf("intel = %+v, se esperaba 1 registro de shodan", intel)
	}
	var shodanSummary providers.ShodanSummary
	if err := json.Unmarshal(intel[0].Summary, &shodanSummary); err != nil {
		t.Fatalf("deserializando summary: %v", err)
	}
	if shodanSummary.Org != "Ejemplo ISP" {
		t.Errorf("Org = %q, se esperaba %q", shodanSummary.Org, "Ejemplo ISP")
	}
}

func TestRunPassive_HunterIOEncadenaConHIBPYGeneraSignalsEmailYBreach(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()
	hunterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"data": {"pattern": "{first}", "emails": [{"value": "juan@example.com"}]}}`))
	}))
	defer hunterSrv.Close()
	hibpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/breachedaccount/juan@example.com" {
			w.Write([]byte(`[{"Name": "Collection1"}]`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer hibpSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.ProvidersConfig = providers.Config{HunterAPIKey: "k", HIBPAPIKey: "k"}
	deps.HIBPBaseURL = hibpSrv.URL
	deps.ProvidersRegistry = func() []providers.Registration {
		return []providers.Registration{{Provider: providers.HunterIOProvider{BaseURL: hunterSrv.URL}, Kind: providers.KindPerTarget}}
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

	var vistoHunter, vistoHIBP bool
	for _, i := range summary.IntelDelTarget {
		switch i.Provider {
		case domain.IntelProviderHunterIO:
			vistoHunter = true
		case domain.IntelProviderHIBP:
			vistoHIBP = true
		}
	}
	if !vistoHunter {
		t.Error("se esperaba un IntelRecord de hunterio")
	}
	if !vistoHIBP {
		t.Error("se esperaba un IntelRecord de hibp encadenado desde los emails de hunterio")
	}

	var vistoSignalEmail, vistoSignalBreach bool
	for _, sig := range summary.SignalsDelTarget {
		switch sig.Category {
		case domain.SignalCategoryEmail:
			vistoSignalEmail = true
		case domain.SignalCategoryBreach:
			vistoSignalBreach = true
		}
	}
	if !vistoSignalEmail {
		t.Error("se esperaba una Signal de categoría email (hunterio encontró emails)")
	}
	if !vistoSignalBreach {
		t.Error("se esperaba una Signal de categoría breach (hibp encontró una brecha)")
	}
}

func TestRunPassive_ProvidersFiltradosPorParamsSoloConsultaLosPedidos(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()
	shodanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"org": "X"}`))
	}))
	defer shodanSrv.Close()
	vtSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("virustotal no debería consultarse: se pidió --providers shodan")
	}))
	defer vtSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.ProvidersConfig = providers.Config{ShodanAPIKey: "k", VirusTotalAPIKey: "k"}
	deps.ProvidersRegistry = func() []providers.Registration {
		return []providers.Registration{
			{Provider: providers.ShodanProvider{BaseURL: shodanSrv.URL}, Kind: providers.KindPerAsset},
			{Provider: providers.VirusTotalProvider{BaseURL: vtSrv.URL}, Kind: providers.KindPerAsset},
		}
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, Providers: []string{"shodan"},
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}
	if len(run.ProvidersQueried) != 1 || run.ProvidersQueried[0] != "shodan" {
		t.Errorf("ProvidersQueried = %v, se esperaba [shodan]", run.ProvidersQueried)
	}
}

func TestRunPassive_ProviderSolicitadoSinKeyDevuelveErrProviderNotConfigured(t *testing.T) {
	s := storeDePrueba(t)
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no debería llamarse a nada si la validación de --providers falla antes de arrancar")
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no debería llamarse a nada si la validación de --providers falla antes de arrancar")
	}))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("1.2.3.4")}}}, rdapSrv, crtShSrv)
	// deps.ProvidersConfig queda vacío: shodan no tiene key configurada.

	_, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, Providers: []string{"shodan"},
	})
	if !errors.Is(err, runner.ErrProviderNotConfigured) {
		t.Fatalf("err = %v, se esperaba %v", err, runner.ErrProviderNotConfigured)
	}

	if _, err := s.GetTargetByValue(context.Background(), "example.com"); err == nil {
		t.Error("no debería haberse creado ningún Target: la validación falla antes de persistir nada")
	}
}

func TestRunPassive_HunterIONoSeConsultaParaTargetTipoIP(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ptr: map[string][]string{"8.8.8.8": {"dns.google."}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()
	hunterSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("hunter.io no debería consultarse para un target de tipo IP: no tiene dominio")
	}))
	defer hunterSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.ProvidersConfig = providers.Config{HunterAPIKey: "k"}
	deps.ProvidersRegistry = func() []providers.Registration {
		return []providers.Registration{{Provider: providers.HunterIOProvider{BaseURL: hunterSrv.URL}, Kind: providers.KindPerTarget}}
	}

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
	for _, i := range summary.IntelDelTarget {
		if i.Provider == domain.IntelProviderHunterIO {
			t.Errorf("no se esperaba IntelRecord de hunterio para un target IP: %+v", i)
		}
	}
}

func TestRunPassive_ProvidersPorAssetCorrenEnParaleloNoSecuencial(t *testing.T) {
	s := storeDePrueba(t)

	const nSubdominios = 5
	ips := map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}
	var crtShEntradas []string
	for i := 0; i < nSubdominios; i++ {
		host := fmt.Sprintf("sub%d.example.com", i)
		ips[host] = []net.IP{net.ParseIP(fmt.Sprintf("10.%d.0.1", i))}
		// IPs privadas son igual de válidas para este test: solo importa
		// que cada asset tenga una IP distinta para disparar su propia
		// consulta a shodan.
		crtShEntradas = append(crtShEntradas, fmt.Sprintf(`{"name_value": %q}`, host))
	}
	resolver := resolverFake{ips: ips}

	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShBody := "[" + strings.Join(crtShEntradas, ",") + "]"
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(crtShBody)) }))
	defer crtShSrv.Close()

	const retrasoPorLlamada = 150 * time.Millisecond
	var llamadasConcurrentes int32
	var maxConcurrentesVistas int32
	shodanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actual := atomic.AddInt32(&llamadasConcurrentes, 1)
		for {
			max := atomic.LoadInt32(&maxConcurrentesVistas)
			if actual <= max || atomic.CompareAndSwapInt32(&maxConcurrentesVistas, max, actual) {
				break
			}
		}
		time.Sleep(retrasoPorLlamada)
		atomic.AddInt32(&llamadasConcurrentes, -1)
		w.Write([]byte(`{"org": "X"}`))
	}))
	defer shodanSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.ProvidersConfig = providers.Config{ShodanAPIKey: "k"}
	deps.ProvidersRegistry = func() []providers.Registration {
		return []providers.Registration{{Provider: providers.ShodanProvider{BaseURL: shodanSrv.URL}, Kind: providers.KindPerAsset}}
	}

	inicio := time.Now()
	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	transcurrido := time.Since(inicio)
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	if atomic.LoadInt32(&maxConcurrentesVistas) < 2 {
		t.Errorf("máxima concurrencia observada = %d, se esperaba más de 1 (las consultas a shodan deberían solaparse)", maxConcurrentesVistas)
	}
	// Secuencial tomaría ~nSubdominios*retrasoPorLlamada (750ms); con
	// paralelismo debería quedar bastante por debajo de eso.
	limite := 3 * retrasoPorLlamada
	if transcurrido >= limite {
		t.Errorf("RunPassive tardó %v, se esperaba menos de %v si las consultas a shodan corren en paralelo", transcurrido, limite)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	// Shodan es "por asset": sus IntelRecord llevan asset_id != nil, así que
	// no aparecen en IntelDelTarget (que solo trae asset_id=nil) — hay que
	// consultarlos asset por asset.
	var conShodan int
	for _, a := range summary.Assets {
		intel, err := s.ListIntelByRun(context.Background(), run.ID, &a.ID)
		if err != nil {
			t.Fatalf("ListIntelByRun: %v", err)
		}
		for _, i := range intel {
			if i.Provider == domain.IntelProviderShodan {
				conShodan++
			}
		}
	}
	if conShodan != nSubdominios+1 { // +1 por el propio asset raíz (fuente=dns)
		t.Errorf("IntelRecord de shodan = %d, se esperaban %d", conShodan, nSubdominios+1)
	}
}

func TestRunPassive_CacheModeEnabledReusaShodanEnUnaSegundaCorrida(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()
	var llamadasShodan int
	shodanSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llamadasShodan++
		w.Write([]byte(`{"org": "X"}`))
	}))
	defer shodanSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.ProvidersConfig = providers.Config{ShodanAPIKey: "k"}
	deps.ProvidersRegistry = func() []providers.Registration {
		return []providers.Registration{{Provider: providers.ShodanProvider{BaseURL: shodanSrv.URL}, Kind: providers.KindPerAsset}}
	}
	params := runner.RunParams{Target: "example.com", CacheMode: domain.CacheModeEnabled}

	if _, err := runner.RunPassive(context.Background(), deps, params); err != nil {
		t.Fatalf("primera corrida: %v", err)
	}
	segunda, err := runner.RunPassive(context.Background(), deps, params)
	if err != nil {
		t.Fatalf("segunda corrida: %v", err)
	}

	if llamadasShodan != 1 {
		t.Errorf("llamadas reales a shodan = %d, se esperaba 1 (la segunda debía venir de cache)", llamadasShodan)
	}

	summary, err := runner.Summarize(context.Background(), s, segunda)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	intel, err := s.ListIntelByRun(context.Background(), segunda.ID, &summary.Assets[0].ID)
	if err != nil {
		t.Fatalf("ListIntelByRun: %v", err)
	}
	if len(intel) != 1 || !intel[0].FromCache {
		t.Errorf("intel = %+v, se esperaba 1 registro con FromCache=true", intel)
	}
}
