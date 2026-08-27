// Package recon implementa el recon PASIVO de tjscan: nunca toca el objetivo
// directamente (ver spec/02-arquitectura.md).
package recon

import (
	"context"
	"errors"
	"net"

	"tjscan/internal/domain"
)

// ErrTargetResolvesPrivate se devuelve cuando el Target (o alguna IP a la que
// resuelve, si es un dominio) es privada/reservada — protección SSRF/DNS-rebinding,
// ver spec/05-reglas-de-negocio.md. La capa de api/cli lo mapea al código de
// error `target_resolves_private` (spec/04-api-y-cli.md).
var ErrTargetResolvesPrivate = errors.New("el target resuelve a una IP privada/no ruteable")

// EsIPNoRuteable reporta si ip no debería ser alcanzada por tjscan: privada,
// loopback, link-local (incluye el rango de metadata de cloud
// 169.254.0.0/16), multicast o no especificada. Exportada (no solo usada por
// ValidateTarget) para que internal/runner aplique la misma protección
// SSRF/DNS-rebinding a cada Asset descubierto antes del escaneo activo — un
// Asset puede resolver a una IP no ruteable (ej. un SAN de TLS que filtró un
// hostname interno) sin que eso invalide al Target en sí (spec/05-reglas-de-negocio.md).
func EsIPNoRuteable(ip net.IP) bool {
	return ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified()
}

// Resolver es el seam de resolución DNS — en producción lo implementa
// net.Resolver; en tests se reemplaza por un fake, nunca se habla con
// servidores DNS reales en un test (ver "Estrategia de tests (TDD)" de
// spec/02-arquitectura.md).
type Resolver interface {
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
}

// ValidateTarget valida y clasifica el objetivo ingresado (dominio o IP).
// Es lo único de recon que no depende de nada más (ver spec/08-plan-de-implementacion.md,
// Fase 0).
func ValidateTarget(ctx context.Context, raw string, resolver Resolver) (string, domain.TargetType, error) {
	if ip := net.ParseIP(raw); ip != nil {
		if EsIPNoRuteable(ip) {
			return "", "", ErrTargetResolvesPrivate
		}
		return raw, domain.TargetTypeIP, nil
	}

	ips, err := resolver.LookupIP(ctx, raw)
	if err != nil {
		return "", "", err
	}
	for _, ip := range ips {
		if EsIPNoRuteable(ip) {
			return "", "", ErrTargetResolvesPrivate
		}
	}
	return raw, domain.TargetTypeDomain, nil
}
