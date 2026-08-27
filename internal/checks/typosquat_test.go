package checks_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

func TestGenerarVariantesTyposquat_IncluyeLasTecnicasEsperadas(t *testing.T) {
	variantes := checks.GenerarVariantesTyposquat("example.com")

	if len(variantes) == 0 {
		t.Fatal("esperaba al menos una variante")
	}

	porDominio := make(map[string]string, len(variantes))
	for _, v := range variantes {
		if v.Dominio == "example.com" {
			t.Errorf("no debería incluir el dominio original entre las variantes")
		}
		porDominio[v.Dominio] = v.Tecnica
	}

	if tecnica, ok := porDominio["xample.com"]; !ok || tecnica != "omision" {
		t.Errorf("esperaba xample.com generado por omision, tecnica=%q ok=%v", tecnica, ok)
	}
	if tecnica, ok := porDominio["example.net"]; !ok || tecnica != "swap_tld" {
		t.Errorf("esperaba example.net generado por swap_tld, tecnica=%q ok=%v", tecnica, ok)
	}
	if _, ok := porDominio["exarnple.com"]; !ok {
		t.Errorf("esperaba exarnple.com (homóglifo m->rn), no está entre las variantes generadas")
	}
}

func TestGenerarVariantesTyposquat_SinPuntoDevuelveVacio(t *testing.T) {
	if v := checks.GenerarVariantesTyposquat("noesundominio"); v != nil {
		t.Errorf("esperaba nil para un valor sin TLD, obtuve %+v", v)
	}
}

// dnsResolverIPFake resuelve solo los hosts listados en ips; el resto
// devuelve error (NXDOMAIN simulado) — nunca habla con DNS real.
type dnsResolverIPFake struct {
	ips map[string][]net.IP
}

func (r dnsResolverIPFake) LookupIP(_ context.Context, host string) ([]net.IP, error) {
	if v, ok := r.ips[host]; ok {
		return v, nil
	}
	return nil, errors.New("nxdomain")
}
func (r dnsResolverIPFake) LookupMX(context.Context, string) ([]*net.MX, error)  { return nil, nil }
func (r dnsResolverIPFake) LookupTXT(context.Context, string) ([]string, error)  { return nil, nil }
func (r dnsResolverIPFake) LookupNS(context.Context, string) ([]*net.NS, error)  { return nil, nil }
func (r dnsResolverIPFake) LookupAddr(context.Context, string) ([]string, error) { return nil, nil }

func rdapServerConFecha(t *testing.T, fechaCreacion string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rdap+json")
		fmt.Fprintf(w, `{"events":[{"eventAction":"registration","eventDate":%q}]}`, fechaCreacion)
	}))
}

func TestCheckTyposquat_VarianteResueltaYRecienRegistrada_SeveridadAlta(t *testing.T) {
	ahora := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	haceUnaSemana := ahora.Add(-7 * 24 * time.Hour).Format(time.RFC3339)

	rdap := rdapServerConFecha(t, haceUnaSemana)
	defer rdap.Close()

	resolver := dnsResolverIPFake{ips: map[string][]net.IP{
		"xample.com": {net.ParseIP("203.0.113.9")},
	}}

	deps := checks.TyposquatDeps{
		Resolver: resolver, HTTPClient: rdap.Client(), Limiter: limiterDePruebaChecks(),
		RDAPBaseURL: rdap.URL, DNSTimeout: time.Second, WhoisTimeout: time.Second,
		Now: func() time.Time { return ahora },
	}

	signals := checks.CheckTyposquat(context.Background(), deps, "example.com")

	var encontrada *domain.Signal
	for i := range signals {
		if signals[i].Title == "Dominio similar registrado: xample.com" {
			encontrada = &signals[i]
		}
	}
	if encontrada == nil {
		t.Fatalf("esperaba una señal para xample.com, señales: %+v", signals)
	}
	if encontrada.Severity != domain.SeverityHigh {
		t.Errorf("severity = %s, esperaba high (registro de hace 7 días)", encontrada.Severity)
	}
	if encontrada.Category != domain.SignalCategoryTyposquat || !encontrada.Passive {
		t.Errorf("signal mal formada: %+v", encontrada)
	}
	var detail map[string]string
	if err := json.Unmarshal(encontrada.Detail, &detail); err != nil {
		t.Fatalf("detail no es JSON válido: %v", err)
	}
	if detail["ip"] != "203.0.113.9" || detail["tecnica"] != "omision" {
		t.Errorf("detail = %+v, esperaba ip/tecnica de xample.com", detail)
	}
}

func TestCheckTyposquat_VarianteRegistradaHaceAnios_SeveridadMedia(t *testing.T) {
	ahora := time.Date(2026, 1, 15, 0, 0, 0, 0, time.UTC)
	haceAnios := ahora.Add(-5 * 365 * 24 * time.Hour).Format(time.RFC3339)

	rdap := rdapServerConFecha(t, haceAnios)
	defer rdap.Close()

	resolver := dnsResolverIPFake{ips: map[string][]net.IP{
		"xample.com": {net.ParseIP("203.0.113.9")},
	}}

	deps := checks.TyposquatDeps{
		Resolver: resolver, HTTPClient: rdap.Client(), Limiter: limiterDePruebaChecks(),
		RDAPBaseURL: rdap.URL, DNSTimeout: time.Second, WhoisTimeout: time.Second,
		Now: func() time.Time { return ahora },
	}

	signals := checks.CheckTyposquat(context.Background(), deps, "example.com")

	for _, s := range signals {
		if s.Title == "Dominio similar registrado: xample.com" {
			if s.Severity != domain.SeverityMedium {
				t.Errorf("severity = %s, esperaba medium (registro antiguo)", s.Severity)
			}
			return
		}
	}
	t.Fatalf("esperaba una señal para xample.com, señales: %+v", signals)
}

func TestCheckTyposquat_NingunaVarianteResuelve_NoGeneraSenales(t *testing.T) {
	deps := checks.TyposquatDeps{
		Resolver: dnsResolverIPFake{}, HTTPClient: http.DefaultClient, Limiter: limiterDePruebaChecks(),
		RDAPBaseURL: "http://127.0.0.1:0", DNSTimeout: time.Second, WhoisTimeout: time.Second,
	}

	signals := checks.CheckTyposquat(context.Background(), deps, "example.com")

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales cuando ninguna variante resuelve, obtuve %d", len(signals))
	}
}
