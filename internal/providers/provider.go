package providers

import (
	"context"
	"net/http"

	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
)

// QueryDeps son las dependencias compartidas que necesita cualquier
// Provider para su llamada real — cliente HTTP y rate limiter, mismo patrón
// que ya usa recon/ (ver whois.go/subdomains.go). BaseURL permite apuntar a
// un httptest.Server en tests; en producción cada provider trae su propio
// default.
type QueryDeps struct {
	HTTPClient *http.Client
	Limiter    *ratelimit.Limiter
	Config     Config
}

// Named es el mínimo común de cualquier provider: nombre + si está
// habilitado según cfg (hay API key configurada) — nunca corre "por
// defecto" sin key, se omite en silencio (spec/05-reglas-de-negocio.md).
type Named interface {
	Name() string
	Enabled(cfg Config) bool
}

// Result es el resumen normalizado + la respuesta cruda que devuelve un
// Provider — el llamador (internal/runner) arma el IntelRecord completo
// (RunID/AssetID/QueriedAt/FromCache), igual que ya hace con
// recon.WhoisResult.
type Result struct {
	Summary []byte
	Raw     []byte
}

// Provider es la interfaz común de una fuente consultada por Asset puntual
// (Shodan/VirusTotal/AbuseIPDB, y también Hunter.io/Dehashed — que se
// consultan una única vez por Target en vez de por Asset, ver
// spec/02-arquitectura.md: "un flag simple, no una segunda interfaz" en
// registry.go). Agregar una fuente nueva (Censys, GreyNoise, ...) es
// implementar esta interfaz + registrarla, sin tocar el resto del sistema.
//
// HIBP es la única excepción: no implementa Provider (su Query real depende
// de los emails que ya encontró Hunter.io en el mismo run, no de un Asset
// puntual) — ver hibp.go.
type Provider interface {
	Named
	Query(ctx context.Context, deps QueryDeps, asset domain.Asset) (Result, error)
}
