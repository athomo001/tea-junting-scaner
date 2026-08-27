package recon

import (
	"context"
	"net"
	"strings"

	"tjscan/internal/domain"
)

// DNSResolver es el seam de resolución DNS para dns.go — más amplio que
// Resolver (target.go), que solo necesita LookupIP para validar el target.
// En producción lo implementa SystemResolver; en tests, un fake — nunca se
// habla con servidores DNS reales en un test (ver spec/02-arquitectura.md).
type DNSResolver interface {
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// DNSRecords agrupa lo resuelto para un host: IPs (A/AAAA), MX, TXT, NS, y
// PTR (reverse DNS, solo se completa cuando el target es una IP).
type DNSRecords struct {
	IPs []string
	MX  []string
	TXT []string
	NS  []string
	PTR []string
}

// ResolveDNS resuelve los registros DNS de host. Si targetType es
// domain.TargetTypeIP, en cambio hace reverse DNS (PTR) — no tiene sentido
// pedir MX/TXT/NS de una IP. Los lookups secundarios (MX/TXT/NS) que no
// encuentran registro son normales (ej. un dominio sin MX) y no se tratan
// como error: solo la resolución de IP de un dominio es indispensable.
func ResolveDNS(ctx context.Context, resolver DNSResolver, host string, targetType domain.TargetType) (DNSRecords, error) {
	if targetType == domain.TargetTypeIP {
		ptr, _ := resolver.LookupAddr(ctx, host)
		return DNSRecords{PTR: limpiarNombres(ptr)}, nil
	}

	ips, err := resolver.LookupIP(ctx, host)
	if err != nil {
		return DNSRecords{}, err
	}
	rec := DNSRecords{}
	for _, ip := range ips {
		rec.IPs = append(rec.IPs, ip.String())
	}

	if mx, err := resolver.LookupMX(ctx, host); err == nil {
		for _, m := range mx {
			rec.MX = append(rec.MX, strings.TrimSuffix(m.Host, "."))
		}
	}
	if txt, err := resolver.LookupTXT(ctx, host); err == nil {
		rec.TXT = txt
	}
	if ns, err := resolver.LookupNS(ctx, host); err == nil {
		for _, n := range ns {
			rec.NS = append(rec.NS, strings.TrimSuffix(n.Host, "."))
		}
	}

	return rec, nil
}

// limpiarNombres saca el punto final de los hostnames que devuelve
// LookupAddr (formato FQDN de la librería estándar).
func limpiarNombres(nombres []string) []string {
	limpios := make([]string, len(nombres))
	for i, n := range nombres {
		limpios[i] = strings.TrimSuffix(n, ".")
	}
	return limpios
}
