package checks_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

type resolverCNAMEFake struct {
	cnames map[string]string
	errs   map[string]error
}

func (r resolverCNAMEFake) LookupCNAME(_ context.Context, host string) (string, error) {
	if err, ok := r.errs[host]; ok {
		return "", err
	}
	return r.cnames[host], nil
}

func hostname(v string) *string { return &v }

func TestCheckSubtakeoverPasivo_CNAMEAServicioConocidoGeneraCandidato(t *testing.T) {
	resolver := resolverCNAMEFake{cnames: map[string]string{
		"blog.ejemplo.com": "algo-viejo.github.io.",
	}}
	asset := domain.Asset{ID: 7, Hostname: hostname("blog.ejemplo.com")}

	signals := checks.CheckSubtakeoverPasivo(context.Background(), resolver, asset)

	if len(signals) != 1 {
		t.Fatalf("len(signals) = %d, esperaba 1: %+v", len(signals), signals)
	}
	s := signals[0]
	if s.Category != domain.SignalCategorySubtakeover {
		t.Errorf("category = %s, esperaba subtakeover", s.Category)
	}
	if s.AssetID == nil || *s.AssetID != 7 {
		t.Errorf("AssetID = %v, esperaba puntero a 7", s.AssetID)
	}
	if !s.Passive {
		t.Errorf("debería ser pasivo")
	}
	if s.Severity != domain.SeverityInfo {
		t.Errorf("severity = %s, esperaba info (la más baja del catálogo — candidato sin confirmar)", s.Severity)
	}
}

func TestCheckSubtakeoverPasivo_CNAMEAServicioDesconocido_NoGeneraSenal(t *testing.T) {
	resolver := resolverCNAMEFake{cnames: map[string]string{
		"www.ejemplo.com": "cdn.otroservicio.net.",
	}}
	asset := domain.Asset{ID: 1, Hostname: hostname("www.ejemplo.com")}

	signals := checks.CheckSubtakeoverPasivo(context.Background(), resolver, asset)

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckSubtakeoverPasivo_SinCNAME_NoGeneraSenal(t *testing.T) {
	resolver := resolverCNAMEFake{cnames: map[string]string{
		"www.ejemplo.com": "www.ejemplo.com.", // sin CNAME real: LookupCNAME devuelve el propio host
	}}
	asset := domain.Asset{ID: 1, Hostname: hostname("www.ejemplo.com")}

	signals := checks.CheckSubtakeoverPasivo(context.Background(), resolver, asset)

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckSubtakeoverPasivo_ErrorDeResolucion_NoGeneraSenalNiPanic(t *testing.T) {
	resolver := resolverCNAMEFake{errs: map[string]error{"www.ejemplo.com": errors.New("nxdomain")}}
	asset := domain.Asset{ID: 1, Hostname: hostname("www.ejemplo.com")}

	signals := checks.CheckSubtakeoverPasivo(context.Background(), resolver, asset)

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckSubtakeoverPasivo_AssetSinHostname_NoGeneraSenal(t *testing.T) {
	asset := domain.Asset{ID: 1, IP: strPtrTest("203.0.113.5")}

	signals := checks.CheckSubtakeoverPasivo(context.Background(), resolverCNAMEFake{}, asset)

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales para asset sin hostname, obtuve %+v", signals)
	}
}

func strPtrTest(s string) *string { return &s }

func TestCheckSubtakeoverActivo_FingerprintPresente_ConfirmaConSenalAlta(t *testing.T) {
	certTLS, _ := certDePrueba(t, time.Now().Add(300*24*time.Hour), nil)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("404: There isn't a GitHub Pages site here."))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{certTLS}}
	srv.StartTLS()
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	asset := domain.Asset{ID: 5, IP: strPtrTest(ip), Hostname: strPtrTest("blog.ejemplo.com")}
	signals := checks.CheckSubtakeoverActivo(context.Background(), asset, "viejo.github.io", puerto, cfgDePrueba())

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
	s := signals[0]
	if s.Severity != domain.SeverityHigh || s.Passive || s.Category != domain.SignalCategorySubtakeover {
		t.Errorf("signal mal formada: %+v", s)
	}
	if s.AssetID == nil || *s.AssetID != 5 {
		t.Errorf("AssetID = %v, esperaba puntero a 5", s.AssetID)
	}
}

func TestCheckSubtakeoverActivo_FingerprintAusente_NoConfirma(t *testing.T) {
	certTLS, _ := certDePrueba(t, time.Now().Add(300*24*time.Hour), nil)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html>Bienvenido a mi blog</html>"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{certTLS}}
	srv.StartTLS()
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	asset := domain.Asset{ID: 5, IP: strPtrTest(ip), Hostname: strPtrTest("blog.ejemplo.com")}
	signals := checks.CheckSubtakeoverActivo(context.Background(), asset, "viejo.github.io", puerto, cfgDePrueba())

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales cuando el fingerprint no aparece, obtuve %+v", signals)
	}
}

func TestCheckSubtakeoverActivo_ServicioSinFingerprintConocido_NoHaceRequest(t *testing.T) {
	llamado := false
	certTLS, _ := certDePrueba(t, time.Now().Add(300*24*time.Hour), nil)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llamado = true
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{certTLS}}
	srv.StartTLS()
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	asset := domain.Asset{ID: 5, IP: strPtrTest(ip), Hostname: strPtrTest("app.ejemplo.com")}
	signals := checks.CheckSubtakeoverActivo(context.Background(), asset, "algo.azurewebsites.net", puerto, cfgDePrueba())

	if llamado {
		t.Errorf("no debería haber hecho ningún request: Azure Web Apps no tiene fingerprint conocido")
	}
	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckSubtakeoverActivo_AssetSinIP_NoGeneraSenal(t *testing.T) {
	asset := domain.Asset{ID: 5, Hostname: strPtrTest("blog.ejemplo.com")}
	signals := checks.CheckSubtakeoverActivo(context.Background(), asset, "viejo.github.io", 443, cfgDePrueba())

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales sin IP, obtuve %+v", signals)
	}
}
