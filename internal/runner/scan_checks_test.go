package runner_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
	"tjscan/internal/runner"
	"tjscan/internal/scanner"
)

func certDePruebaRunner(t *testing.T, dnsNames []string) *x509.Certificate {
	t.Helper()
	clave, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	plantilla := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "prueba.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(300 * 24 * time.Hour),
		DNSNames:     dnsNames,
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	raw, err := x509.CreateCertificate(rand.Reader, &plantilla, &plantilla, &clave.PublicKey, clave)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

func TestRunPassive_ActiveScanFase5_HeadersSRITech_GeneranSignalsPorAsset(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(ctx context.Context, targets []scanner.ScanTarget, cfg scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		if len(targets) == 0 {
			return nil, nil
		}
		headers := http.Header{"Server": []string{"nginx"}}
		body := []byte(`<html><script src="https://cdn.externo.net/lib.js"></script></html>`)
		return []scanner.FindingResult{{
			AssetID: targets[0].AssetID,
			ProbeResult: scanner.ProbeResult{
				Puerto: 80, Protocolo: "http", URL: "http://93.184.216.34:80/",
				StatusHTTP: 200, Headers: headers, Body: body,
			},
		}}, nil
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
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

	var vistoHeaders, vistoSRI, vistoTech bool
	for _, sig := range signals {
		switch {
		case sig.Category == domain.SignalCategoryHeaders && sig.Title == "X-Frame-Options ausente":
			vistoHeaders = true
		case sig.Category == domain.SignalCategorySRI:
			vistoSRI = true
		case sig.Category == domain.SignalCategoryTech && sig.Title == "Tecnología detectada: nginx":
			vistoTech = true
		}
		if sig.AssetID == nil || *sig.AssetID != summary.Assets[0].ID {
			t.Errorf("signal %+v no tiene el AssetID esperado", sig)
		}
	}
	if !vistoHeaders {
		t.Errorf("esperaba señal de header ausente, signals=%+v", signals)
	}
	if !vistoSRI {
		t.Errorf("esperaba señal de SRI, signals=%+v", signals)
	}
	if !vistoTech {
		t.Errorf("esperaba señal de tech fingerprint (nginx), signals=%+v", signals)
	}
}

// TestRunPassive_ActiveScanFase5_PuertoSensibleSinHTTP_GeneraSignal cubre el
// bug real encontrado al comparar tjscan contra un checklist manual de
// pentesting: un puerto que pasa el pre-filtro TCP pero no habla HTTP (ej.
// SSH/RDP/una base de datos) se descartaba en silencio junto con los puertos
// realmente cerrados — spec/07-superficie-de-amenaza.md sección C.
func TestRunPassive_ActiveScanFase5_PuertoSensibleSinHTTP_GeneraSignal(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(ctx context.Context, targets []scanner.ScanTarget, cfg scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		if len(targets) == 0 {
			return nil, nil
		}
		return nil, []scanner.PuertoAbiertoSinHTTP{{AssetID: targets[0].AssetID, Puerto: 22}}
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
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

	var vista bool
	for _, sig := range signals {
		if sig.Category == domain.SignalCategoryExposedPorts && sig.Severity == domain.SeverityHigh {
			vista = true
			if sig.AssetID == nil || *sig.AssetID != summary.Assets[0].ID {
				t.Errorf("signal %+v no tiene el AssetID esperado", sig)
			}
		}
	}
	if !vista {
		t.Errorf("esperaba una señal exposed_ports de severidad alta para el puerto 22 (SSH), signals=%+v", signals)
	}
}

// TestRunPassive_ActiveScanFase5_CMSConVersionDetectada_ConsultaNVD cubre el
// último gap encontrado al comparar tjscan contra un checklist manual de
// pentesting: detectar la versión de un CMS y cruzarla contra CVEs conocidos
// (spec/07-superficie-de-amenaza.md sección H/L).
func TestRunPassive_ActiveScanFase5_CMSConVersionDetectada_ConsultaNVD(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()
	nvdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("keywordSearch"); q != "WordPress 6.4.2" {
			t.Errorf("keywordSearch = %q, esperaba %q", q, "WordPress 6.4.2")
		}
		w.Write([]byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2024-9999","metrics":{"cvssMetricV31":[{"cvssData":{"baseSeverity":"HIGH"}}]}}}]}`))
	}))
	defer nvdSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.NVDBaseURL = nvdSrv.URL
	deps.Escanear = func(ctx context.Context, targets []scanner.ScanTarget, cfg scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		if len(targets) == 0 {
			return nil, nil
		}
		body := []byte(`<html><head><meta name="generator" content="WordPress 6.4.2" /></head></html>`)
		return []scanner.FindingResult{{
			AssetID:     targets[0].AssetID,
			ProbeResult: scanner.ProbeResult{Puerto: 80, Protocolo: "http", URL: "http://93.184.216.34:80/", StatusHTTP: 200, Headers: http.Header{}, Body: body},
		}}, nil
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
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
		if sig.Category == domain.SignalCategoryTech && sig.Severity == domain.SeverityHigh {
			encontrada = true
		}
	}
	if !encontrada {
		t.Errorf("esperaba una señal tech de severidad alta con el CVE detectado, signals=%+v", signals)
	}
}

func TestRunPassive_ActiveScanFase5_TLS_CertificadoYSANNuevo(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	cert := certDePruebaRunner(t, []string{"example.com", "nuevo-san.example.com"})

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(ctx context.Context, targets []scanner.ScanTarget, cfg scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		if len(targets) == 0 {
			return nil, nil
		}
		return []scanner.FindingResult{{
			AssetID: targets[0].AssetID,
			ProbeResult: scanner.ProbeResult{
				Puerto: 443, Protocolo: "https", URL: "https://93.184.216.34:443/",
				StatusHTTP: 200, Headers: http.Header{},
				TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}},
			},
		}}, nil
	}
	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}

	var sanNuevo *domain.Asset
	for i := range summary.Assets {
		if summary.Assets[i].Hostname != nil && *summary.Assets[i].Hostname == "nuevo-san.example.com" {
			sanNuevo = &summary.Assets[i]
		}
	}
	if sanNuevo == nil {
		t.Fatalf("esperaba un Asset nuevo para el SAN nuevo-san.example.com, assets=%+v", summary.Assets)
	}
	if sanNuevo.Source != domain.AssetSourceTLSSAN {
		t.Errorf("Source = %q, esperaba %q", sanNuevo.Source, domain.AssetSourceTLSSAN)
	}
}

func TestRunPassive_ActiveScanFase5_Buckets_UsaOrgDeWhois(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Ejemplo Corp"]]]}]}`))
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()
	s3Srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`<ListBucketResult></ListBucketResult>`))
	}))
	defer s3Srv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.S3BaseURLFmt = s3Srv.URL + "?b=%s"
	deps.AzureBaseURLFmt = s3Srv.URL + "/privado?b=%s" // mismo server, cuenta como "no público" salvo que también devuelva el mismo body — igual criterio simple para el test
	deps.GCSBaseURLFmt = s3Srv.URL + "?b=%s"
	deps.Escanear = func(context.Context, []scanner.ScanTarget, scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		return nil, nil
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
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
		if sig.Category == domain.SignalCategoryStorage {
			encontrada = true
		}
	}
	if !encontrada {
		t.Errorf("esperaba una señal storage de bucket público, signals=%+v", summary.SignalsDelTarget)
	}
}

func TestRunPassive_ActiveScanFase5_RutasComunesYSubtakeoverActivo_UsanLosOverrides(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{
		ips:    map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}},
		cnames: map[string]string{"example.com": "viejo.herokuapp.com."},
	}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	var rutasLlamado, subtakeoverLlamado bool
	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(ctx context.Context, targets []scanner.ScanTarget, cfg scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		if len(targets) == 0 {
			return nil, nil
		}
		return []scanner.FindingResult{{
			AssetID:     targets[0].AssetID,
			ProbeResult: scanner.ProbeResult{Puerto: 80, Protocolo: "http", URL: "http://93.184.216.34:80/", StatusHTTP: 200, Headers: http.Header{}},
		}}, nil
	}
	deps.CheckRutasComunes = func(ctx context.Context, ed checks.ExposureDeps, ip string, puerto int, hostname, protocolo string, cfg scanner.HTTPProbeConfig) []domain.Signal {
		rutasLlamado = true
		if ip != "93.184.216.34" || puerto != 80 {
			t.Errorf("CheckRutasComunes recibió ip=%q puerto=%d inesperados", ip, puerto)
		}
		return []domain.Signal{{Category: domain.SignalCategoryExposedPaths, Severity: domain.SeverityHigh, Title: "Ruta expuesta: /.env", Detail: []byte(`{}`), Passive: false}}
	}
	deps.CheckSubtakeoverActivo = func(ctx context.Context, asset domain.Asset, cname string, puerto int, cfg scanner.HTTPProbeConfig) []domain.Signal {
		subtakeoverLlamado = true
		if cname != "viejo.herokuapp.com" {
			t.Errorf("CheckSubtakeoverActivo recibió cname=%q inesperado", cname)
		}
		assetID := asset.ID
		return []domain.Signal{{AssetID: &assetID, Category: domain.SignalCategorySubtakeover, Severity: domain.SeverityHigh, Title: "confirmado", Detail: []byte(`{}`), Passive: false}}
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}

	if !rutasLlamado {
		t.Errorf("esperaba que CheckRutasComunes fuera llamado")
	}
	if !subtakeoverLlamado {
		t.Errorf("esperaba que CheckSubtakeoverActivo fuera llamado")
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
	var vistoRuta, vistoSubtakeover bool
	for _, sig := range signals {
		if sig.Title == "Ruta expuesta: /.env" {
			vistoRuta = true
		}
		if sig.Title == "confirmado" {
			vistoSubtakeover = true
		}
	}
	if !vistoRuta || !vistoSubtakeover {
		t.Errorf("esperaba ambas señales persistidas, signals=%+v", signals)
	}
}

func TestRunPassive_ActiveScanFase5_SubtakeoverActivo_ExcluyeAssetConIPNoRuteable(t *testing.T) {
	// Bug de seguridad real encontrado en revisión: consultarSubtakeoverActivo
	// recibía la lista de assets sin filtrar (a diferencia del escaneo de
	// puertos, que sí valida con recon.EsIPNoRuteable antes de dialear) — un
	// Asset con IP privada/interna igual recibía una request HTTPS real.
	s := storeDePrueba(t)
	resolver := resolverFake{
		ips: map[string][]net.IP{
			"example.com":         {net.ParseIP("93.184.216.34")},
			"interno.example.com": {net.ParseIP("127.0.0.1")}, // asset con IP no ruteable
		},
		cnames: map[string]string{"interno.example.com": "viejo.herokuapp.com."},
	}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[{"name_value": "interno.example.com"}]`))
	}))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(context.Context, []scanner.ScanTarget, scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		return nil, nil
	}
	deps.CheckSubtakeoverActivo = func(ctx context.Context, asset domain.Asset, cname string, puerto int, cfg scanner.HTTPProbeConfig) []domain.Signal {
		if asset.Hostname != nil && *asset.Hostname == "interno.example.com" {
			t.Fatal("CheckSubtakeoverActivo no debería llamarse para un asset con IP no ruteable")
		}
		return nil
	}

	_, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}
}

func TestRunPassive_ActiveScanFase5_HeadersSinPorts_SeOmiteConAdvertencia(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(context.Context, []scanner.ScanTarget, scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		t.Fatal("no debería llamarse a Escanear: \"ports\" no está en --checks")
		return nil, nil
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
		Checks: []string{"headers"},
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}
	if run.Error == nil {
		t.Fatal("esperaba una advertencia registrada en run.Error, no un run limpio")
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.Findings) != 0 {
		t.Errorf("esperaba 0 Finding sin \"ports\" seleccionado, obtuve %+v", summary.Findings)
	}
}

func TestRunPassive_ActiveScanFase5_RutasComunesSinPorts_SeOmiteConAdvertencia(t *testing.T) {
	// Bug encontrado en revisión: consultarRutasComunes depende de
	// `resultados` (la respuesta HTTP que descarga "ports") exactamente
	// igual que headers/sri/tech/tls, pero "exposed_paths" no estaba en la
	// lista de checks que generan la advertencia cuando "ports" no fue
	// seleccionado — producía 0 señales en silencio en vez de avisar.
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(context.Context, []scanner.ScanTarget, scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		t.Fatal("no debería llamarse a Escanear: \"ports\" no está en --checks")
		return nil, nil
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
		Checks: []string{"exposed_paths"},
	})
	if err != nil {
		t.Fatalf("RunPassive: %v", err)
	}
	if run.Error == nil {
		t.Fatal("esperaba una advertencia registrada en run.Error, no un run limpio")
	}

	summary, err := runner.Summarize(context.Background(), s, run)
	if err != nil {
		t.Fatalf("Summarize: %v", err)
	}
	if len(summary.Findings) != 0 {
		t.Errorf("esperaba 0 Finding sin \"ports\" seleccionado, obtuve %+v", summary.Findings)
	}
}

func TestRunPassive_ActiveScanFase5_ChecksFiltrados_SoloCorreHeaders(t *testing.T) {
	s := storeDePrueba(t)
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{}`)) }))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`[]`)) }))
	defer crtShSrv.Close()

	deps := depsDePrueba(t, s, resolver, rdapSrv, crtShSrv)
	deps.Escanear = func(ctx context.Context, targets []scanner.ScanTarget, cfg scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP) {
		if len(targets) == 0 {
			return nil, nil
		}
		body := []byte(`<html><script src="https://cdn.externo.net/lib.js"></script></html>`)
		return []scanner.FindingResult{{
			AssetID:     targets[0].AssetID,
			ProbeResult: scanner.ProbeResult{Puerto: 80, Protocolo: "http", URL: "http://93.184.216.34:80/", StatusHTTP: 200, Headers: http.Header{}, Body: body},
		}}, nil
	}

	run, err := runner.RunPassive(context.Background(), deps, runner.RunParams{
		Target: "example.com", CacheMode: domain.CacheModeEnabled, ActiveScanEnabled: true, Authorized: true,
		Checks: []string{"headers"},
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
	for _, sig := range signals {
		if sig.Category == domain.SignalCategorySRI {
			t.Errorf("con --checks=headers no debería correr sri, signals=%+v", signals)
		}
	}
}
