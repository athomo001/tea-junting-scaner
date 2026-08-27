package recon_test

import (
	"context"
	"net"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/recon"
)

// resolverFake devuelve las IPs configuradas para cada host, sin hablar con
// ningún servidor DNS real.
type resolverFake struct {
	ips map[string][]net.IP
}

func (r resolverFake) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	return r.ips[host], nil
}

func TestValidateTarget_PublicIPv4EsAceptadaComoTipoIP(t *testing.T) {
	valor, tipo, err := recon.ValidateTarget(context.Background(), "8.8.8.8", nil)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if valor != "8.8.8.8" {
		t.Errorf("valor = %q, se esperaba %q", valor, "8.8.8.8")
	}
	if tipo != domain.TargetTypeIP {
		t.Errorf("tipo = %q, se esperaba %q", tipo, domain.TargetTypeIP)
	}
}

func TestValidateTarget_IPPrivadaEsRechazada(t *testing.T) {
	_, _, err := recon.ValidateTarget(context.Background(), "127.0.0.1", nil)
	if err != recon.ErrTargetResolvesPrivate {
		t.Fatalf("err = %v, se esperaba %v", err, recon.ErrTargetResolvesPrivate)
	}
}

func TestValidateTarget_DominioQueResuelveAIPPublicaEsAceptadoComoTipoDomain(t *testing.T) {
	resolver := resolverFake{ips: map[string][]net.IP{
		"example.com": {net.ParseIP("93.184.216.34")},
	}}

	valor, tipo, err := recon.ValidateTarget(context.Background(), "example.com", resolver)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if valor != "example.com" {
		t.Errorf("valor = %q, se esperaba %q", valor, "example.com")
	}
	if tipo != domain.TargetTypeDomain {
		t.Errorf("tipo = %q, se esperaba %q", tipo, domain.TargetTypeDomain)
	}
}

func TestValidateTarget_DominioQueResuelveAIPPrivadaEsRechazado(t *testing.T) {
	resolver := resolverFake{ips: map[string][]net.IP{
		"interno.example.com": {net.ParseIP("10.0.0.5")},
	}}

	_, _, err := recon.ValidateTarget(context.Background(), "interno.example.com", resolver)
	if err != recon.ErrTargetResolvesPrivate {
		t.Fatalf("err = %v, se esperaba %v", err, recon.ErrTargetResolvesPrivate)
	}
}
