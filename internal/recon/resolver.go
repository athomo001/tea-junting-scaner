package recon

import (
	"context"
	"net"
)

// SystemResolver adapta *net.Resolver a las interfaces Resolver (target.go)
// y DNSResolver (dns.go) de este paquete — es la única implementación real
// (no-fake) usada por cli/api en producción; en tests ambas interfaces se
// ejercitan contra fakes propios, nunca contra esta.
type SystemResolver struct {
	resolver *net.Resolver
}

// NewSystemResolver crea un SystemResolver sobre net.DefaultResolver.
func NewSystemResolver() *SystemResolver {
	return &SystemResolver{resolver: net.DefaultResolver}
}

func (r *SystemResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	return r.resolver.LookupIP(ctx, "ip", host)
}

func (r *SystemResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return r.resolver.LookupMX(ctx, name)
}

func (r *SystemResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return r.resolver.LookupTXT(ctx, name)
}

func (r *SystemResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	return r.resolver.LookupNS(ctx, name)
}

func (r *SystemResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return r.resolver.LookupAddr(ctx, addr)
}

// LookupCNAME satisface checks.CNAMEResolver (internal/checks/subtakeover.go)
// — no forma parte de DNSResolver porque ningún chequeo de recon/ lo
// necesita, solo el CNAME-lookup pasivo de toma de subdominios.
func (r *SystemResolver) LookupCNAME(ctx context.Context, host string) (string, error) {
	return r.resolver.LookupCNAME(ctx, host)
}
