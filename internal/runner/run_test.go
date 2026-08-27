package runner_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
	"tjscan/internal/recon"
	"tjscan/internal/runner"
	"tjscan/internal/scanner"
	"tjscan/internal/store"
)

// resolverFake resuelve solo lo configurado explícitamente — nunca habla
// con servidores DNS reales en un test (ver spec/02-arquitectura.md).
type resolverFake struct {
	ips    map[string][]net.IP
	ptr    map[string][]string
	txt    map[string][]string
	cnames map[string]string
}

func (r resolverFake) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if ips, ok := r.ips[host]; ok {
		return ips, nil
	}
	return nil, fmt.Errorf("resolverFake: %q no configurado", host)
}

func (r resolverFake) LookupMX(ctx context.Context, name string) ([]*net.MX, error) { return nil, nil }
func (r resolverFake) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return r.txt[name], nil
}
func (r resolverFake) LookupNS(ctx context.Context, name string) ([]*net.NS, error) { return nil, nil }
func (r resolverFake) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return r.ptr[addr], nil
}

// LookupCNAME satisface checks.CNAMEResolver — sin CNAME configurado
// devuelve el propio host (mismo comportamiento que net.Resolver real
// cuando no hay un registro CNAME real, ver checks.CheckSubtakeoverPasivo).
func (r resolverFake) LookupCNAME(ctx context.Context, host string) (string, error) {
	if c, ok := r.cnames[host]; ok {
		return c, nil
	}
	return host, nil
}

func storeDePrueba(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

const rdapEjemploCorp = `{
  "events": [{"eventAction": "registration", "eventDate": "2015-03-12T00:00:00Z"}],
  "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "GoDaddy.com, LLC"]]]}]
}`

const rdapEjemploCorpActualizado = `{
  "events": [{"eventAction": "registration", "eventDate": "2015-03-12T00:00:00Z"}],
  "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Nuevo Registrar LLC"]]]}]
}`

const crtShConApp = `[{"name_value": "app.example.com"}]`

// servidorVacioDePrueba responde "[]" (JSON vacío) a cualquier request —
// usado como destino inerte para los endpoints de internal/checks que no
// son el foco del test (MTA-STS/Feodo/KEV): "[]" es una respuesta válida
// para Feodo/KEV (sin matches) y un 200 cualquiera alcanza para el
// well-known de MTA-STS. Servidor propio (no reusa rdapSrv/crtShSrv) para no
// interferir con asserts que cuentan llamadas a esos otros servers.
func servidorVacioDePrueba(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func depsDePrueba(t *testing.T, s *store.Store, resolver recon.DNSResolver, rdapSrv, crtShSrv *httptest.Server) runner.Deps {
	t.Helper()
	// Los checks pasivos de la Fase 3 (emailsec/threatintel) golpean
	// endpoints reales sin key cuando su BaseURL queda vacío (mismo
	// criterio que RDAPBaseURL/CrtShBaseURL) — nunca red real en un test
	// (spec/02-arquitectura.md).
	vacio := servidorVacioDePrueba(t)
	return runner.Deps{
		Store:         s,
		Resolver:      resolver,
		HTTPClient:    http.DefaultClient,
		Limiter:       ratelimit.New(0, 0),
		RDAPBaseURL:   rdapSrv.URL,
		CrtShBaseURL:  crtShSrv.URL,
		MTASTSBaseURL: vacio.URL,
		FeodoBaseURL:  vacio.URL,
		KEVBaseURL:    vacio.URL,
		NVDBaseURL:    vacio.URL,
		// Fase 5: checks/exposure.go (buckets) — mismo criterio, vacio.URL
		// responde "[]" a cualquier request (nunca contiene
		// ListBucketResult/EnumerationResults, así que nunca genera un falso
		// positivo de bucket público).
		S3BaseURLFmt:    vacio.URL + "?b=%s",
		AzureBaseURLFmt: vacio.URL + "?b=%s",
		GCSBaseURLFmt:   vacio.URL + "?b=%s",
		// consultarRutasComunes/consultarSubtakeoverActivo dialean directo
		// al Asset.IP ya validado (no hay ningún BaseURL de por medio que
		// pueda apuntarse a un servidor de prueba) — a diferencia de
		// Escanear (nil=real, cada test decide si lo fakea), acá el default
		// del helper compartido es un no-op seguro: los tests que sí
		// quieren ejercitar el comportamiento real de estas dos funciones
		// pisan el campo explícitamente (a nil, para usar la función real
		// de internal/checks, con un Asset apuntando a un listener de
		// loopback propio).
		CheckRutasComunes: func(context.Context, checks.ExposureDeps, string, int, string, string, scanner.HTTPProbeConfig) []domain.Signal {
			return nil
		},
		CheckSubtakeoverActivo: func(context.Context, domain.Asset, string, int, scanner.HTTPProbeConfig) []domain.Signal {
			return nil
		},
		CheckVersionesTLS:      func(context.Context, checks.TLSActivoDeps) []domain.Signal { return nil },
		CheckPFS:               func(context.Context, checks.TLSActivoDeps) []domain.Signal { return nil },
		CalcularFingerprintTLS: func(context.Context, checks.TLSActivoDeps) domain.Signal { return domain.Signal{} },
	}
}

func TestRunPassive_DominioPersisteAssetsYIntelWhois(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{
		"example.com":     {net.ParseIP("93.184.216.34")},
		"app.example.com": {net.ParseIP("93.184.216.35")},
	}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(rdapEjemploCorp))
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(crtShConApp))
	}))
	defer crtShSrv.Close()

	run, err := runner.RunPassive(context.Background(), depsDePrueba(t, s, resolver, rdapSrv, crtShSrv), runner.RunParams{
		Target:    "example.com",
		CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}
	if run.Status != domain.RunStatusCompleted {
		t.Errorf("Status = %q, se esperaba %q", run.Status, domain.RunStatusCompleted)
	}
	if run.FinishedAt == nil {
		t.Error("se esperaba FinishedAt asignado")
	}
	if run.Error != nil {
		t.Errorf("Error = %v, se esperaba nil (nada falló en esta corrida)", run.Error)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.Assets) != 2 {
		t.Fatalf("assets = %+v, se esperaban 2 (root por DNS + app.example.com por crt.sh)", summary.Assets)
	}
	var vistoRoot, vistoApp bool
	for _, a := range summary.Assets {
		if a.Hostname == nil {
			continue
		}
		switch *a.Hostname {
		case "example.com":
			vistoRoot = a.Source == domain.AssetSourceDNS && a.IP != nil && *a.IP == "93.184.216.34"
		case "app.example.com":
			vistoApp = a.Source == domain.AssetSourceCrtSH && a.IP != nil && *a.IP == "93.184.216.35"
		}
	}
	if !vistoRoot {
		t.Errorf("no se encontró el asset raíz esperado (source=dns) en %+v", summary.Assets)
	}
	if !vistoApp {
		t.Errorf("no se encontró el asset de crt.sh esperado (source=crtsh) en %+v", summary.Assets)
	}

	if len(summary.IntelDelTarget) != 1 {
		t.Fatalf("intel = %+v, se esperaba 1 IntelRecord de whois", summary.IntelDelTarget)
	}
	if summary.IntelDelTarget[0].Provider != domain.IntelProviderWhois {
		t.Errorf("Provider = %q, se esperaba %q", summary.IntelDelTarget[0].Provider, domain.IntelProviderWhois)
	}
	var whoisSummary recon.WhoisSummary
	if err := json.Unmarshal(summary.IntelDelTarget[0].Summary, &whoisSummary); err != nil {
		t.Fatalf("deserializando summary: %v", err)
	}
	if whoisSummary.Registrar != "GoDaddy.com, LLC" {
		t.Errorf("Registrar = %q, se esperaba %q", whoisSummary.Registrar, "GoDaddy.com, LLC")
	}
	if summary.IntelDelTarget[0].FromCache {
		t.Error("la primera corrida no debería venir de cache")
	}
}

func TestRunPassive_TargetIPNoConsultaCrtShYPersisteUnSoloAsset(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ptr: map[string][]string{"8.8.8.8": {"dns.google."}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/ip/8.8.8.8" {
			t.Errorf("path RDAP = %q, se esperaba /ip/8.8.8.8", r.URL.Path)
		}
		w.Write([]byte(`{}`))
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("crt.sh no debería consultarse para un target de tipo IP")
	}))
	defer crtShSrv.Close()

	run, err := runner.RunPassive(context.Background(), depsDePrueba(t, s, resolver, rdapSrv, crtShSrv), runner.RunParams{
		Target:    "8.8.8.8",
		CacheMode: domain.CacheModeEnabled,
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
	if summary.Assets[0].IP == nil || *summary.Assets[0].IP != "8.8.8.8" {
		t.Errorf("IP = %v, se esperaba 8.8.8.8", summary.Assets[0].IP)
	}
	if summary.Assets[0].Hostname == nil || *summary.Assets[0].Hostname != "dns.google" {
		t.Errorf("Hostname = %v, se esperaba dns.google (reverse DNS)", summary.Assets[0].Hostname)
	}
}

func TestRunPassive_TargetPrivadoEsRechazadoAntesDePersistirNada(t *testing.T) {
	s := storeDePrueba(t)
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no debería llamarse RDAP para un target rechazado")
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("no debería llamarse crt.sh para un target rechazado")
	}))
	defer crtShSrv.Close()

	_, err := runner.RunPassive(context.Background(), depsDePrueba(t, s, resolverFake{}, rdapSrv, crtShSrv), runner.RunParams{
		Target: "127.0.0.1", CacheMode: domain.CacheModeEnabled,
	})
	if err != recon.ErrTargetResolvesPrivate {
		t.Fatalf("err = %v, se esperaba %v", err, recon.ErrTargetResolvesPrivate)
	}
}

func TestRunPassive_WhoisFallandoNoTumbaElRunYQuedaRegistradoEnError(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer crtShSrv.Close()

	run, err := runner.RunPassive(context.Background(), depsDePrueba(t, s, resolver, rdapSrv, crtShSrv), runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("un whois caído no debería tumbar el run: %v", err)
	}
	if run.Status != domain.RunStatusCompleted {
		t.Errorf("Status = %q, se esperaba %q a pesar del fallo de whois", run.Status, domain.RunStatusCompleted)
	}
	if run.Error == nil {
		t.Error("se esperaba que el fallo de whois quedara registrado en run.Error")
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.IntelDelTarget) != 0 {
		t.Errorf("intel = %+v, se esperaba ninguno (whois falló)", summary.IntelDelTarget)
	}
}

func TestRunPassive_WhoisQueExcedeElTimeoutNoTumbaElRunYQuedaRegistrado(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.Write([]byte(rdapEjemploCorp))
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.WhoisTimeout = 5 * time.Millisecond

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	})
	if err != nil {
		t.Fatalf("un whois que excede su timeout no debería tumbar el run: %v", err)
	}
	if run.Status != domain.RunStatusCompleted {
		t.Errorf("Status = %q, se esperaba %q", run.Status, domain.RunStatusCompleted)
	}
	if run.Error == nil {
		t.Error("se esperaba que el timeout de whois quedara registrado en run.Error")
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.IntelDelTarget) != 0 {
		t.Errorf("intel = %+v, se esperaba ninguno (whois excedió su timeout)", summary.IntelDelTarget)
	}
}

func TestRunPassive_CacheModeEnabledReusaWhoisEnUnaSegundaCorrida(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	var llamadasRDAP int
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llamadasRDAP++
		w.Write([]byte(rdapEjemploCorp))
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	params := runner.RunParams{Target: "example.com", CacheMode: domain.CacheModeEnabled}

	if _, err := runner.RunPassive(context.Background(), deps, params); err != nil {
		t.Fatalf("primera corrida: %v", err)
	}
	segunda, err := runner.RunPassive(context.Background(), deps, params)
	if err != nil {
		t.Fatalf("segunda corrida: %v", err)
	}

	if llamadasRDAP != 1 {
		t.Errorf("llamadas reales a RDAP = %d, se esperaba 1 (la segunda debía venir de cache)", llamadasRDAP)
	}

	summary, err := runner.Summarize(context.Background(), s, segunda)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.IntelDelTarget) != 1 || !summary.IntelDelTarget[0].FromCache {
		t.Errorf("intel = %+v, se esperaba 1 registro con FromCache=true", summary.IntelDelTarget)
	}
}

func TestRunPassive_CacheModeBypassIgnoraLaLecturaPeroActualizaLaCache(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	respuestas := []string{rdapEjemploCorp, rdapEjemploCorpActualizado}
	var llamadasRDAP int
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		idx := llamadasRDAP
		if idx >= len(respuestas) {
			idx = len(respuestas) - 1
		}
		w.Write([]byte(respuestas[idx]))
		llamadasRDAP++
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)

	// Primera corrida (enabled) deja "GoDaddy.com, LLC" en cache.
	if _, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled,
	}); err != nil {
		t.Fatalf("primera corrida: %v", err)
	}

	// bypass debe ignorar esa cache, pedir de nuevo (2da respuesta del
	// servidor: "Nuevo Registrar LLC"), y dejar la cache actualizada.
	segunda, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeBypass,
	})
	if err != nil {
		t.Fatalf("segunda corrida (bypass): %v", err)
	}

	if llamadasRDAP != 2 {
		t.Errorf("llamadas reales a RDAP = %d, se esperaban 2 (bypass no debe leer de cache)", llamadasRDAP)
	}

	summary, err := runner.Summarize(context.Background(), s, segunda)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.IntelDelTarget) != 1 {
		t.Fatalf("intel = %+v, se esperaba 1", summary.IntelDelTarget)
	}
	if summary.IntelDelTarget[0].FromCache {
		t.Error("bypass no debería reportar FromCache=true")
	}
	var whoisSummary recon.WhoisSummary
	if err := json.Unmarshal(summary.IntelDelTarget[0].Summary, &whoisSummary); err != nil {
		t.Fatalf("deserializando summary: %v", err)
	}
	if whoisSummary.Registrar != "Nuevo Registrar LLC" {
		t.Errorf("Registrar = %q, se esperaba %q (el dato nuevo de la 2da llamada real)", whoisSummary.Registrar, "Nuevo Registrar LLC")
	}

	// bypass igual debe haber actualizado la cache con el resultado nuevo.
	entry, hit, err := s.CacheGet(context.Background(), "whois", "example.com")
	if err != nil {
		t.Fatalf("CacheGet: %v", err)
	}
	if !hit {
		t.Fatal("bypass debería haber actualizado cache_entries con el resultado nuevo")
	}
	var cacheado recon.WhoisSummary
	parsed, err := recon.ParseWhoisRDAP(entry.Value, domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("ParseWhoisRDAP sobre lo cacheado: %v", err)
	}
	cacheado = parsed
	if cacheado.Registrar != "Nuevo Registrar LLC" {
		t.Errorf("cache actualizada con Registrar = %q, se esperaba %q", cacheado.Registrar, "Nuevo Registrar LLC")
	}
}

func TestRunPassive_CacheModeDisabledNuncaLeeNiEscribeCache(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	var llamadasRDAP int
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llamadasRDAP++
		w.Write([]byte(rdapEjemploCorp))
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	params := runner.RunParams{Target: "example.com", CacheMode: domain.CacheModeDisabled}

	if _, err := runner.RunPassive(context.Background(), deps, params); err != nil {
		t.Fatalf("primera corrida: %v", err)
	}
	if _, err := runner.RunPassive(context.Background(), deps, params); err != nil {
		t.Fatalf("segunda corrida: %v", err)
	}

	if llamadasRDAP != 2 {
		t.Errorf("llamadas reales a RDAP = %d, se esperaban 2 (cache-mode disabled nunca cachea)", llamadasRDAP)
	}
	if _, hit, _ := s.CacheGet(context.Background(), "whois", "example.com"); hit {
		t.Error("cache-mode disabled no debería haber escrito nada en cache_entries")
	}
}
