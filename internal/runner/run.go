// Package runner concentra la orquestación de "investigar un target" (Fase
// 1: solo recon pasivo) — es la única implementación de esta lógica;
// internal/cli y internal/api la reusan en vez de duplicarla
// (spec/04-api-y-cli.md: "la lógica vive una sola vez"). Vive separado de
// ambos para que ninguno de los dos importe al otro y para que su propio
// seam de test (función pública, ejercitada con dependencias fake — mismo
// criterio que recon/store) no choque con el seam de cli (caja negra de
// proceso, ver spec/02-arquitectura.md).
package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
	"tjscan/internal/providers"
	"tjscan/internal/ratelimit"
	"tjscan/internal/recon"
	"tjscan/internal/scanner"
	"tjscan/internal/store"
)

// TTL por fuente cacheada (spec/05-reglas-de-negocio.md). DNS puro no se
// cachea, no tiene entrada acá.
const (
	whoisCacheTTL = 24 * time.Hour
	crtShCacheTTL = 60 * time.Minute
)

// Timeouts por defecto (spec/05-reglas-de-negocio.md, "Timeouts y
// concurrencia"): DNS/crt.sh 5s, WHOIS (agrupado con providers) 10s. Deps
// permite overridearlos — los tests usan valores chicos para poder forzar
// un timeout sin que la suite tarde segundos reales.
const (
	defaultDNSTimeout      = 5 * time.Second
	defaultCrtShTimeout    = 5 * time.Second
	defaultWhoisTimeout    = 10 * time.Second
	defaultProviderTimeout = 10 * time.Second // agrupado con whois, ver spec/05
)

// Timeouts/concurrencia del escaneo activo (Fase 4) — spec/05-reglas-de-negocio.md,
// "Timeouts y concurrencia" y "Pre-filtro obligatorio antes de HTTP".
const (
	defaultActiveScanConcurrency = scanner.DefaultConcurrency
	defaultPrefilterTimeout      = scanner.DefaultPrefilterTimeout
)

// Deps agrupa las dependencias inyectables de RunPassive — separadas de
// RunParams porque dependen del entorno (store real vs. de test, resolver
// real vs. fake, cliente HTTP real vs. httptest), no de la investigación
// puntual que se está corriendo.
type Deps struct {
	Store        *store.Store
	Resolver     recon.DNSResolver
	HTTPClient   *http.Client
	Limiter      *ratelimit.Limiter
	RDAPBaseURL  string
	CrtShBaseURL string
	Now          func() time.Time // nil en producción: usa time.Now().UTC()

	DNSTimeout      time.Duration // 0 usa defaultDNSTimeout
	CrtShTimeout    time.Duration // 0 usa defaultCrtShTimeout
	WhoisTimeout    time.Duration // 0 usa defaultWhoisTimeout
	ProviderTimeout time.Duration // 0 usa defaultProviderTimeout

	ProvidersConfig   providers.Config
	ProvidersRegistry func() []providers.Registration // nil usa providers.Registry()
	HIBPBaseURL       string                          // vacío usa providers.HIBPBaseURL

	// ChecksConfig + *BaseURL: dependencias de internal/checks (Fase 3).
	// Cada BaseURL vacío usa el endpoint real de producción definido en el
	// paquete checks; los tests los fijan a un httptest.Server.
	ChecksConfig            checks.Config
	MTASTSBaseURL           string
	GoogleCSEBaseURL        string
	BraveSearchBaseURL      string
	GitHubCodeSearchBaseURL string
	FeodoBaseURL            string
	ThreatFoxBaseURL        string
	URLhausBaseURL          string
	KEVBaseURL              string

	// Fase 4 (escaneo activo): concurrencia + timeouts del pre-filtro TCP y
	// del fingerprint HTTP. Cero usa los defaults de spec/05.
	ActiveScanConcurrency int
	PrefilterTimeout      time.Duration
	HTTPConnTimeout       time.Duration
	HTTPHeaderTimeout     time.Duration
	HTTPTotalTimeout      time.Duration
	// PortProfiles nil usa scanner.CargarPerfilesPuertos() (el archivo real
	// embebido) — los tests lo reemplazan por perfiles con los puertos
	// efímeros que les tocaron a sus httptest.Server/listeners de loopback,
	// ya que ports.default.yaml lista puertos reales fijos que no coinciden
	// con ningún puerto que un test pueda controlar.
	PortProfiles func() (map[scanner.PortProfile][]int, error)
	// Escanear nil usa scanner.Escanear real. A diferencia de whois/crt.sh/
	// providers (que se testean con un BaseURL apuntando a un
	// httptest.Server), el escaneo activo no tiene ningún nivel de
	// indirección URL: el Asset.IP mismo es el destino, y esa misma IP tiene
	// que pasar la validación SSRF (recon.EsIPNoRuteable) para llegar acá —
	// una IP de loopback como 127.0.0.1 (la única que un test puede
	// controlar de verdad) queda excluida por esa misma validación. Este
	// override permite testear la orquestación de consultarEscaneoActivo
	// (filtro SSRF, persistencia de Finding, manejo de errores) con un
	// Escanear fake que no toca la red, mientras que el comportamiento real
	// de escaneo (prefiltro + httpprobe contra listeners de loopback) ya
	// está cubierto por los tests propios de internal/scanner.
	Escanear func(ctx context.Context, targets []scanner.ScanTarget, cfg scanner.EngineConfig) ([]scanner.FindingResult, []scanner.PuertoAbiertoSinHTTP)

	// Fase 5 (checks activos): overrides de checks/exposure.go — cada uno
	// vacío usa el endpoint real de producción (S3/Azure/GCS); los tests los
	// fijan a un httptest.Server, igual criterio que el resto del proyecto.
	S3BaseURLFmt    string
	AzureBaseURLFmt string
	GCSBaseURLFmt   string

	// CheckRutasComunes/CheckSubtakeoverActivo: mismo motivo que Escanear
	// (ver más arriba) — CheckRutasComunes/checks.CheckSubtakeoverActivo
	// dialean directo al Asset.IP ya validado, fuera del paso de
	// scanner.Escanear (que si pasa por el override de Escanear), así que
	// necesitan su propio punto de inyección para no tocar red real en
	// tests que reusan un Asset con una IP "real" (pensada para pasar la
	// validación SSRF de ValidateTarget, no para ser controlable en un
	// test). nil usa las funciones reales de internal/checks.
	CheckRutasComunes      func(ctx context.Context, deps checks.ExposureDeps, ip string, puerto int, hostname, protocolo string, cfg scanner.HTTPProbeConfig) []domain.Signal
	CheckSubtakeoverActivo func(ctx context.Context, asset domain.Asset, cname string, puerto int, cfg scanner.HTTPProbeConfig) []domain.Signal
	// CheckVersionesTLS/CalcularFingerprintTLS: mismo motivo — dialean
	// directo al Asset.IP con un handshake TLS adicional (inventario de
	// versiones + fingerprint tipo JARM, spec/07-superficie-de-amenaza.md
	// sección G), fuera del paso de scanner.Escanear.
	CheckVersionesTLS      func(ctx context.Context, deps checks.TLSActivoDeps) []domain.Signal
	CalcularFingerprintTLS func(ctx context.Context, deps checks.TLSActivoDeps) domain.Signal
	CheckPFS               func(ctx context.Context, deps checks.TLSActivoDeps) []domain.Signal

	// NVDBaseURL: "" usa checks.NVDBaseURL real (API pública de NVD, sin
	// key). Mismo criterio que MTASTSBaseURL/FeodoBaseURL/KEVBaseURL — los
	// tests lo fijan a un httptest.Server para nunca golpear NVD real.
	NVDBaseURL string

	// OnRunCreated (Fase 7), si no es nil, se invoca justo después de
	// persistir el Run (antes de correr recon/providers/checks/scanner) —
	// permite a un caller asíncrono (api.handleCreateRun) conocer el run_id
	// sin esperar a que termine toda la investigación
	// (spec/04-api-y-cli.md: "Devuelve { run_id } de inmediato, corre en
	// background"). nil (el caso de cli, que ya es síncrona de por sí) no
	// cambia nada del comportamiento existente.
	OnRunCreated func(domain.Run)
}

func (d Deps) ahora() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now().UTC()
}

func (d Deps) dnsTimeout() time.Duration {
	return conTimeoutPorDefecto(d.DNSTimeout, defaultDNSTimeout)
}
func (d Deps) crtShTimeout() time.Duration {
	return conTimeoutPorDefecto(d.CrtShTimeout, defaultCrtShTimeout)
}
func (d Deps) whoisTimeout() time.Duration {
	return conTimeoutPorDefecto(d.WhoisTimeout, defaultWhoisTimeout)
}
func (d Deps) providerTimeout() time.Duration {
	return conTimeoutPorDefecto(d.ProviderTimeout, defaultProviderTimeout)
}
func (d Deps) activeScanConcurrency() int {
	if d.ActiveScanConcurrency > 0 {
		return d.ActiveScanConcurrency
	}
	return defaultActiveScanConcurrency
}
func (d Deps) prefilterTimeout() time.Duration {
	return conTimeoutPorDefecto(d.PrefilterTimeout, defaultPrefilterTimeout)
}
func (d Deps) httpProbeConfig() scanner.HTTPProbeConfig {
	def := scanner.DefaultHTTPProbeConfig()
	return scanner.HTTPProbeConfig{
		ConnTimeout:   conTimeoutPorDefecto(d.HTTPConnTimeout, def.ConnTimeout),
		HeaderTimeout: conTimeoutPorDefecto(d.HTTPHeaderTimeout, def.HeaderTimeout),
		TotalTimeout:  conTimeoutPorDefecto(d.HTTPTotalTimeout, def.TotalTimeout),
	}
}

func conTimeoutPorDefecto(configurado, porDefecto time.Duration) time.Duration {
	if configurado > 0 {
		return configurado
	}
	return porDefecto
}

// RunParams son los parámetros de una investigación pasiva — mismo shape que
// consume tanto `tjscan run` como POST /api/v1/runs (spec/04-api-y-cli.md).
type RunParams struct {
	Target    string
	CacheMode domain.CacheMode
	// Providers, si no está vacío, restringe qué providers se consultan a
	// esta lista (por nombre) — pedir uno sin API key configurada es un
	// error (ErrProviderNotConfigured), no una omisión silenciosa. Vacío
	// (default) consulta todos los que tengan key configurada
	// (spec/04-api-y-cli.md).
	Providers []string
	// Checks, si no está vacío, restringe qué categorías de
	// spec/07-superficie-de-amenaza.md corren a esta lista (por nombre) —
	// pedir una categoría desconocida es un error (ErrCheckDesconocido).
	// Vacío (default) corre todas las categorías pasivas implementadas
	// (spec/05-reglas-de-negocio.md, "Selección de chequeos").
	Checks []string

	// ActiveScanEnabled + Authorized: gate de autorización de la fase activa
	// (Fase 4) — ambos deben ser true, si no ErrActiveScanNotAuthorized
	// (spec/05-reglas-de-negocio.md, "Regla central"). PortProfile vacío usa
	// "normal" (default, spec/04-api-y-cli.md); un nombre fuera del
	// catálogo es ErrPortProfileDesconocido.
	ActiveScanEnabled bool
	Authorized        bool
	PortProfile       string
}

// Summary es lo que se muestra de un Run ya completo — assets descubiertos +
// intel a nivel Target (whois por ahora). Un solo lugar para armar esto
// evita que cli y api mantengan cada uno su propia lectura de resultados
// con forma ligeramente distinta.
type Summary struct {
	Assets           []domain.Asset
	IntelDelTarget   []domain.IntelRecord
	SignalsDelTarget []domain.Signal
	// Findings: puertos/servicios encontrados por el escaneo activo (Fase
	// 4) — vacío si esta corrida no lo incluyó. A diferencia de
	// IntelDelTarget/SignalsDelTarget (a nivel Target), Finding siempre
	// pertenece a un Asset puntual, así que acá van todos los de la corrida
	// sin filtrar por asset_id (spec/03-modelo-de-datos.md).
	Findings []domain.Finding
}

// Summarize lee de vuelta lo que un Run ya persistió — lo usan tanto
// cli.ExecuteRun (para imprimir a stdout) como api.handleCreateRun (para la
// respuesta JSON).
func Summarize(ctx context.Context, s *store.Store, run domain.Run) (Summary, error) {
	assets, err := s.ListAssetsByTarget(ctx, run.TargetID)
	if err != nil {
		return Summary{}, fmt.Errorf("listando assets: %w", err)
	}
	intel, err := s.ListIntelByRun(ctx, run.ID, nil)
	if err != nil {
		return Summary{}, fmt.Errorf("listando intel del target: %w", err)
	}
	signals, err := s.ListSignalsByRun(ctx, run.ID, nil)
	if err != nil {
		return Summary{}, fmt.Errorf("listando signals del target: %w", err)
	}
	findings, err := s.ListFindingsByRun(ctx, run.ID)
	if err != nil {
		return Summary{}, fmt.Errorf("listando findings: %w", err)
	}
	return Summary{Assets: assets, IntelDelTarget: intel, SignalsDelTarget: signals, Findings: findings}, nil
}

// RunPassive ejecuta la fase pasiva de una investigación sobre
// params.Target: valida el objetivo, resuelve DNS, consulta WHOIS/RDAP y
// enumera subdominios vía crt.sh (whois y crt.sh pasan por cache), y
// persiste todo (Target, Run, Asset[], IntelRecord de whois) en deps.Store.
// Cada paso de recon es best-effort: si uno falla (o excede su timeout), el
// run sigue con el resto en vez de abortar completo, y el motivo queda
// registrado en runs.error (mismo criterio de resiliencia que
// spec/05-reglas-de-negocio.md aplica a los providers: "se registra el
// error... y el run continúa").
func RunPassive(ctx context.Context, deps Deps, params RunParams) (domain.Run, error) {
	inicio := deps.ahora()

	valor, tipo, err := recon.ValidateTarget(ctx, params.Target, deps.Resolver)
	if err != nil {
		return domain.Run{}, err
	}
	if err := validarProvidersSolicitados(deps.ProvidersConfig, params.Providers); err != nil {
		return domain.Run{}, err
	}
	if err := validarChecksSolicitados(params.Checks); err != nil {
		return domain.Run{}, err
	}
	perfil, err := validarEscaneoActivo(params)
	if err != nil {
		return domain.Run{}, err
	}

	target, err := deps.Store.CreateOrGetTarget(ctx, valor, tipo)
	if err != nil {
		return domain.Run{}, fmt.Errorf("creando target: %w", err)
	}

	var activeScanAuthorizedAt *time.Time
	var portProfile *string
	if params.ActiveScanEnabled {
		t := inicio
		activeScanAuthorizedAt = &t
		pp := string(perfil)
		portProfile = &pp
	}

	run, err := deps.Store.CreateRun(ctx, domain.Run{
		TargetID:               target.ID,
		StartedAt:              inicio,
		Status:                 domain.RunStatusRunning,
		ChecksSelected:         checksEfectivos(params.Checks),
		CacheMode:              params.CacheMode,
		ProvidersQueried:       providersAConsultar(deps.ProvidersConfig, params.Providers),
		ActiveScanEnabled:      params.ActiveScanEnabled,
		ActiveScanAuthorizedAt: activeScanAuthorizedAt,
		PortProfile:            portProfile,
	})
	if err != nil {
		return domain.Run{}, fmt.Errorf("creando run: %w", err)
	}
	if deps.OnRunCreated != nil {
		deps.OnRunCreated(run)
	}

	var advertencias []string
	registrar := func(err error) {
		if err != nil {
			advertencias = append(advertencias, err.Error())
		}
	}

	registrar(resolverDNSDelTarget(ctx, deps, target, run))
	registrar(consultarWhois(ctx, deps, target, run, params.CacheMode))
	if target.Type == domain.TargetTypeDomain {
		registrar(enumerarSubdominios(ctx, deps, target, run, params.CacheMode))
	}
	registrar(consultarProviders(ctx, deps, target, run, params.CacheMode, params.Providers))
	registrar(consultarChecks(ctx, deps, target, run, params.Checks, params.CacheMode))

	if params.ActiveScanEnabled {
		assets, err := deps.Store.ListAssetsByTarget(ctx, target.ID)
		if err != nil {
			registrar(fmt.Errorf("escaneo activo: listando assets: %w", err))
		} else {
			registrar(consultarEscaneoActivo(ctx, deps, target, run, assets, perfil, params.Checks))
		}
	}

	var errMsg *string
	if len(advertencias) > 0 {
		msg := strings.Join(advertencias, "; ")
		errMsg = &msg
	}

	// Cancelación (Ctrl+C / contexto cancelado): conserva todo lo ya
	// recolectado hasta ese punto, pero el status final refleja que no
	// terminó por su cuenta (spec/05-reglas-de-negocio.md, "Cancelación").
	// UpdateRunStatus usa un contexto sin cancelar (context.WithoutCancel):
	// si se llamara con ctx tal cual, un ctx ya cancelado haría fallar este
	// último UPDATE (database/sql respeta la cancelación) justo cuando más
	// importa poder cerrar el run — el mismo motivo por el que
	// consultarEscaneoActivo hace lo mismo para persistir los Finding ya
	// encontrados antes de la cancelación.
	estadoFinal := domain.RunStatusCompleted
	if ctx.Err() != nil {
		estadoFinal = domain.RunStatusCancelled
	}

	persistCtx := context.WithoutCancel(ctx)
	fin := deps.ahora()
	if err := deps.Store.UpdateRunStatus(persistCtx, run.ID, estadoFinal, fin, errMsg); err != nil {
		return domain.Run{}, fmt.Errorf("cerrando run: %w", err)
	}
	run.Status = estadoFinal
	run.FinishedAt = &fin
	run.Error = errMsg
	return run, nil
}

// resolverDNSDelTarget resuelve los registros DNS del propio target (con
// timeout, spec/05) y persiste el/los Asset que representan al target mismo
// (source=dns) — ver domain.AssetSourceDNS. Un dominio puede resolver a
// varias IPs; una IP target genera un único Asset, con hostname si hay
// reverse DNS.
func resolverDNSDelTarget(ctx context.Context, deps Deps, target domain.Target, run domain.Run) error {
	dnsCtx, cancel := context.WithTimeout(ctx, deps.dnsTimeout())
	defer cancel()
	rec, err := recon.ResolveDNS(dnsCtx, deps.Resolver, target.Value, target.Type)
	if err != nil {
		return fmt.Errorf("dns: %w", err)
	}

	if target.Type == domain.TargetTypeIP {
		asset := domain.Asset{TargetID: target.ID, IP: strPtr(target.Value), Source: domain.AssetSourceDNS, FirstSeenRunID: run.ID}
		if len(rec.PTR) > 0 {
			asset.Hostname = strPtr(rec.PTR[0])
		}
		if _, err := deps.Store.CreateAsset(ctx, asset); err != nil {
			return fmt.Errorf("dns: guardando asset del target: %w", err)
		}
		return nil
	}

	var errs []error
	for _, ip := range rec.IPs {
		if _, err := deps.Store.CreateAsset(ctx, domain.Asset{
			TargetID:       target.ID,
			Hostname:       strPtr(target.Value),
			IP:             strPtr(ip),
			Source:         domain.AssetSourceDNS,
			FirstSeenRunID: run.ID,
		}); err != nil {
			errs = append(errs, fmt.Errorf("dns: guardando asset %s: %w", ip, err))
		}
	}
	return errors.Join(errs...)
}

// consultarWhois resuelve WHOIS/RDAP del target (con cache según cacheMode,
// TTL whoisCacheTTL, timeout deps.whoisTimeout()) y persiste el resultado
// como IntelRecord (provider=whois, asset_id=nil) — spec/03-modelo-de-datos.md.
func consultarWhois(ctx context.Context, deps Deps, target domain.Target, run domain.Run, cacheMode domain.CacheMode) error {
	const fuente = "whois"

	var raw []byte
	fromCache := false
	if cacheMode == domain.CacheModeEnabled {
		if entry, hit, err := deps.Store.CacheGet(ctx, fuente, target.Value); err == nil && hit {
			raw, fromCache = entry.Value, true
		}
	}

	if !fromCache {
		whoisCtx, cancel := context.WithTimeout(ctx, deps.whoisTimeout())
		fetched, err := recon.FetchWhoisRDAP(whoisCtx, deps.HTTPClient, deps.Limiter, deps.RDAPBaseURL, target.Value, target.Type)
		cancel()
		if err != nil {
			return fmt.Errorf("whois: %w", err)
		}
		raw = fetched
		if cacheMode != domain.CacheModeDisabled {
			deps.Store.CacheSet(ctx, domain.CacheEntry{
				Source: fuente, CacheKey: target.Value, Value: raw,
				FetchedAt: deps.ahora(), ExpiresAt: deps.ahora().Add(whoisCacheTTL),
			})
		}
	}

	summary, err := recon.ParseWhoisRDAP(raw, target.Type)
	if err != nil {
		return fmt.Errorf("whois: %w", err)
	}
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return fmt.Errorf("whois: serializando summary: %w", err)
	}

	if _, err := deps.Store.SaveIntelRecord(ctx, domain.IntelRecord{
		RunID: run.ID, AssetID: nil, Provider: domain.IntelProviderWhois,
		Summary: summaryJSON, Raw: raw, FromCache: fromCache, QueriedAt: deps.ahora(),
	}); err != nil {
		return fmt.Errorf("whois: guardando intel_record: %w", err)
	}
	return nil
}

// enumerarSubdominios enumera hostnames vía crt.sh (con cache según
// cacheMode, TTL crtShCacheTTL, timeout deps.crtShTimeout()) y persiste cada
// uno como Asset (source=crtsh), intentando resolver su IP (timeout
// deps.dnsTimeout() por hostname) — best effort, un subdominio puede no
// resolver (spec/03-modelo-de-datos.md). Omite el propio valor del target:
// ya quedó persistido como Asset fuente=dns en el paso anterior.
func enumerarSubdominios(ctx context.Context, deps Deps, target domain.Target, run domain.Run, cacheMode domain.CacheMode) error {
	const fuente = "crtsh"

	var raw []byte
	hit := false
	if cacheMode == domain.CacheModeEnabled {
		if entry, ok, err := deps.Store.CacheGet(ctx, fuente, target.Value); err == nil && ok {
			raw, hit = entry.Value, true
		}
	}

	if !hit {
		crtShCtx, cancel := context.WithTimeout(ctx, deps.crtShTimeout())
		fetched, err := recon.FetchCrtSH(crtShCtx, deps.HTTPClient, deps.Limiter, deps.CrtShBaseURL, target.Value)
		cancel()
		if err != nil {
			return fmt.Errorf("crtsh: %w", err)
		}
		raw = fetched
		if cacheMode != domain.CacheModeDisabled {
			deps.Store.CacheSet(ctx, domain.CacheEntry{
				Source: fuente, CacheKey: target.Value, Value: raw,
				FetchedAt: deps.ahora(), ExpiresAt: deps.ahora().Add(crtShCacheTTL),
			})
		}
	}

	hosts, err := recon.ParseCrtSH(raw)
	if err != nil {
		return fmt.Errorf("crtsh: %w", err)
	}

	var errs []error
	for _, h := range hosts {
		if h == target.Value {
			continue
		}
		asset := domain.Asset{TargetID: target.ID, Hostname: strPtr(h), Source: domain.AssetSourceCrtSH, FirstSeenRunID: run.ID}

		lookupCtx, cancel := context.WithTimeout(ctx, deps.dnsTimeout())
		ips, err := deps.Resolver.LookupIP(lookupCtx, h)
		cancel()
		if err == nil && len(ips) > 0 {
			asset.IP = strPtr(ips[0].String())
		}

		if _, err := deps.Store.CreateAsset(ctx, asset); err != nil {
			errs = append(errs, fmt.Errorf("crtsh: guardando asset %s: %w", h, err))
		}
	}
	return errors.Join(errs...)
}

func strPtr(s string) *string { return &s }
