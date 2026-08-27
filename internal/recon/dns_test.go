package recon_test

import (
	"context"
	"errors"
	"net"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/recon"
)

// dnsResolverFake devuelve las respuestas configuradas para cada tipo de
// registro, sin hablar con ningún servidor DNS real.
type dnsResolverFake struct {
	ips  map[string][]net.IP
	mx   map[string][]*net.MX
	txt  map[string][]string
	ns   map[string][]*net.NS
	addr map[string][]string
	errs map[string]error // fuerza un error para la key dada (ej. "ip", "addr")
}

func (r dnsResolverFake) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if err := r.errs["ip"]; err != nil {
		return nil, err
	}
	return r.ips[host], nil
}

func (r dnsResolverFake) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	if err := r.errs["mx"]; err != nil {
		return nil, err
	}
	return r.mx[name], nil
}

func (r dnsResolverFake) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if err := r.errs["txt"]; err != nil {
		return nil, err
	}
	return r.txt[name], nil
}

func (r dnsResolverFake) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	if err := r.errs["ns"]; err != nil {
		return nil, err
	}
	return r.ns[name], nil
}

func (r dnsResolverFake) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	if err := r.errs["addr"]; err != nil {
		return nil, err
	}
	return r.addr[addr], nil
}

func TestResolveDNS_DominioTraeIPsMXTXTYNS(t *testing.T) {
	resolver := dnsResolverFake{
		ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}},
		mx:  map[string][]*net.MX{"example.com": {{Host: "mail.example.com.", Pref: 10}}},
		txt: map[string][]string{"example.com": {"v=spf1 -all"}},
		ns:  map[string][]*net.NS{"example.com": {{Host: "ns1.example.com."}, {Host: "ns2.example.com."}}},
	}

	rec, err := recon.ResolveDNS(context.Background(), resolver, "example.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(rec.IPs) != 1 || rec.IPs[0] != "93.184.216.34" {
		t.Errorf("IPs = %v, se esperaba [93.184.216.34]", rec.IPs)
	}
	if len(rec.MX) != 1 || rec.MX[0] != "mail.example.com" {
		t.Errorf("MX = %v, se esperaba [mail.example.com] (sin punto final)", rec.MX)
	}
	if len(rec.TXT) != 1 || rec.TXT[0] != "v=spf1 -all" {
		t.Errorf("TXT = %v, se esperaba [v=spf1 -all]", rec.TXT)
	}
	if len(rec.NS) != 2 || rec.NS[0] != "ns1.example.com" {
		t.Errorf("NS = %v, se esperaba [ns1.example.com ns2.example.com]", rec.NS)
	}
}

func TestResolveDNS_DominioSinMXNoFallaYQuedaVacio(t *testing.T) {
	resolver := dnsResolverFake{
		ips:  map[string][]net.IP{"sinmail.com": {net.ParseIP("1.2.3.4")}},
		errs: map[string]error{"mx": errors.New("no such host")},
	}

	rec, err := recon.ResolveDNS(context.Background(), resolver, "sinmail.com", domain.TargetTypeDomain)
	if err != nil {
		t.Fatalf("un dominio sin MX no debería fallar la resolución completa: %v", err)
	}
	if rec.MX != nil {
		t.Errorf("MX = %v, se esperaba nil", rec.MX)
	}
	if len(rec.IPs) != 1 {
		t.Errorf("IPs = %v, se esperaba 1 IP a pesar del error de MX", rec.IPs)
	}
}

func TestResolveDNS_FallaSiNoSePuedeResolverLaIPDelDominio(t *testing.T) {
	resolver := dnsResolverFake{errs: map[string]error{"ip": errors.New("timeout")}}

	_, err := recon.ResolveDNS(context.Background(), resolver, "caido.com", domain.TargetTypeDomain)
	if err == nil {
		t.Fatal("se esperaba error cuando falla la resolución de IP, que sí es indispensable")
	}
}

func TestResolveDNS_TargetIPHaceReverseDNSEnVezDeABCDMXTXTNS(t *testing.T) {
	resolver := dnsResolverFake{
		addr: map[string][]string{"8.8.8.8": {"dns.google."}},
	}

	rec, err := recon.ResolveDNS(context.Background(), resolver, "8.8.8.8", domain.TargetTypeIP)
	if err != nil {
		t.Fatalf("error inesperado: %v", err)
	}
	if len(rec.PTR) != 1 || rec.PTR[0] != "dns.google" {
		t.Errorf("PTR = %v, se esperaba [dns.google] (sin punto final)", rec.PTR)
	}
	if rec.IPs != nil || rec.MX != nil || rec.TXT != nil || rec.NS != nil {
		t.Errorf("un target IP no debería traer IPs/MX/TXT/NS, se obtuvo %+v", rec)
	}
}
