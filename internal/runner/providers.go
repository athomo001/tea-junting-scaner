package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/providers"
)

// providerCacheTTL es el TTL de cache para los 6 providers —
// spec/05-reglas-de-negocio.md.
const providerCacheTTL = 6 * time.Hour

// maxProviderConcurrency acota cuántas consultas a providers corren al
// mismo tiempo — spec/02-arquitectura.md pide "en paralelo", pero sin cota
// un Target con muchos Asset dispararía una ráfaga de requests simultáneos
// contra cada provider, violando de entrada el rate limit real de esa
// fuente (ej. Shodan free tier: 1 req/s) antes de que internal/ratelimit
// tenga chance de reaccionar con backoff. No configurable por ahora (no lo
// pidió ninguna fase); si hace falta ajustarlo se agrega a Deps.
const maxProviderConcurrency = 10

// ErrProviderNotConfigured se devuelve cuando --providers pide
// explícitamente un provider sin API key disponible — a diferencia del
// comportamiento por defecto ("todos los que tengan key"), pedirlo a mano
// sin key es un error claro, no una omisión silenciosa
// (spec/04-api-y-cli.md, código `provider_not_configured`).
var ErrProviderNotConfigured = errors.New("provider solicitado sin API key configurada")

// validarProvidersSolicitados valida --providers antes de arrancar
// cualquier fase: nombres desconocidos o sin key configurada son un error
// inmediato, no una omisión silenciosa.
func validarProvidersSolicitados(cfg providers.Config, solicitados []string) error {
	if len(solicitados) == 0 {
		return nil
	}
	conocidos := make(map[string]providers.Named, len(providers.AllNamed()))
	for _, n := range providers.AllNamed() {
		conocidos[n.Name()] = n
	}
	for _, nombre := range solicitados {
		p, ok := conocidos[nombre]
		if !ok {
			return fmt.Errorf("provider desconocido: %q", nombre)
		}
		if !p.Enabled(cfg) {
			return fmt.Errorf("%w: %s", ErrProviderNotConfigured, nombre)
		}
	}
	return nil
}

// providersAConsultar devuelve los nombres de los providers que efectivamente
// se van a consultar esta corrida: habilitados (con key) y, si solicitados
// no está vacío, restringidos a esa lista — se guarda en
// runs.providers_queried para trazabilidad (spec/03-modelo-de-datos.md).
func providersAConsultar(cfg providers.Config, solicitados []string) []string {
	filtro := aSet(solicitados)
	var nombres []string
	for _, n := range providers.AllNamed() {
		if len(filtro) > 0 && !filtro[n.Name()] {
			continue
		}
		if n.Enabled(cfg) {
			nombres = append(nombres, n.Name())
		}
	}
	return nombres
}

func aSet(valores []string) map[string]bool {
	if len(valores) == 0 {
		return nil
	}
	s := make(map[string]bool, len(valores))
	for _, v := range valores {
		s[v] = true
	}
	return s
}

// consultarProviders consulta, en paralelo (acotado por
// maxProviderConcurrency), cada provider habilitado contra los assets
// conocidos del Target: por Asset (Shodan/VirusTotal/AbuseIPDB) o una vez
// por Target, contra el asset "raíz" (Hunter.io/Dehashed, solo si el Target
// es un dominio — no tiene sentido buscar "por dominio" sobre un Target
// IP) — con cache (TTL providerCacheTTL, según cacheMode) y el mismo
// timeout de providers (deps.providerTimeout()). Todo ese trabajo termina
// antes de intentar HIBP, que se maneja aparte porque depende de los
// emails que encontró Hunter.io en el mismo run
// (spec/02-arquitectura.md). Cada llamada es best-effort: un provider caído
// (para un asset puntual o entero) no tumba el run — su error se agrega al
// resultado, no aborta al resto (spec/05-reglas-de-negocio.md).
func consultarProviders(ctx context.Context, deps Deps, target domain.Target, run domain.Run, cacheMode domain.CacheMode, solicitados []string) error {
	registryFn := deps.ProvidersRegistry
	if registryFn == nil {
		registryFn = providers.Registry
	}
	filtro := aSet(solicitados)
	qd := providers.QueryDeps{HTTPClient: deps.HTTPClient, Limiter: deps.Limiter, Config: deps.ProvidersConfig}

	assets, err := deps.Store.ListAssetsByTarget(ctx, target.ID)
	if err != nil {
		return fmt.Errorf("providers: listando assets: %w", err)
	}
	rootAsset := assetRaizDelTarget(assets, target)

	var mu sync.Mutex
	var errs []error
	registrarError := func(err error) {
		if err == nil {
			return
		}
		mu.Lock()
		errs = append(errs, err)
		mu.Unlock()
	}

	var hunterioEmails []string
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxProviderConcurrency)

	for _, reg := range registryFn() {
		nombre := reg.Provider.Name()
		if len(filtro) > 0 && !filtro[nombre] {
			continue
		}
		if !reg.Provider.Enabled(deps.ProvidersConfig) {
			continue
		}

		switch reg.Kind {
		case providers.KindPerAsset:
			for _, asset := range assets {
				if asset.IP == nil {
					continue
				}
				wg.Add(1)
				sem <- struct{}{}
				go func(p providers.Provider, asset domain.Asset) {
					defer wg.Done()
					defer func() { <-sem }()
					registrarError(consultarProviderPorAsset(ctx, deps, qd, p, run, asset, cacheMode))
				}(reg.Provider, asset)
			}
		case providers.KindPerTarget:
			if rootAsset == nil || target.Type != domain.TargetTypeDomain {
				continue
			}
			wg.Add(1)
			sem <- struct{}{}
			go func(p providers.Provider, nombre string, rootAsset domain.Asset) {
				defer wg.Done()
				defer func() { <-sem }()
				emails, err := consultarProviderPorTarget(ctx, deps, qd, p, target, run, cacheMode, rootAsset)
				registrarError(err)
				// Se capturan los emails aunque haya habido un error
				// secundario (ej. falló guardar la Signal derivada): el
				// IntelRecord ya se persistió antes de ese punto, y HIBP no
				// debería perder su insumo por un problema no relacionado.
				if nombre == string(domain.IntelProviderHunterIO) && len(emails) > 0 {
					mu.Lock()
					hunterioEmails = emails
					mu.Unlock()
				}
			}(reg.Provider, nombre, *rootAsset)
		}
	}
	wg.Wait()

	hibp := providers.HIBPProvider{}
	if (len(filtro) == 0 || filtro[hibp.Name()]) && hibp.Enabled(deps.ProvidersConfig) && len(hunterioEmails) > 0 {
		registrarError(consultarHIBP(ctx, deps, qd, target, run, cacheMode, hunterioEmails))
	}

	return errors.Join(errs...)
}

// assetRaizDelTarget encuentra, entre los assets ya conocidos, el que
// representa al Target mismo (mismo hostname o mismo IP que target.Value) —
// es el que se le pasa a los providers "por Target" (Hunter.io/Dehashed).
func assetRaizDelTarget(assets []domain.Asset, target domain.Target) *domain.Asset {
	for i := range assets {
		if assets[i].Hostname != nil && *assets[i].Hostname == target.Value {
			return &assets[i]
		}
		if assets[i].IP != nil && *assets[i].IP == target.Value {
			return &assets[i]
		}
	}
	return nil
}

// consultarProviderPorAsset resuelve el Result de un provider "por asset"
// (con cache, cache_key=IP del asset) y lo persiste como IntelRecord con
// asset_id=asset.ID.
func consultarProviderPorAsset(ctx context.Context, deps Deps, qd providers.QueryDeps, p providers.Provider, run domain.Run, asset domain.Asset, cacheMode domain.CacheMode) error {
	fuente := p.Name()
	res, fromCache, err := resolverConCache(ctx, deps, fuente, *asset.IP, cacheMode, func(ctx context.Context) (providers.Result, error) {
		return p.Query(ctx, qd, asset)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", fuente, err)
	}

	assetID := asset.ID
	if _, err := deps.Store.SaveIntelRecord(ctx, domain.IntelRecord{
		RunID: run.ID, AssetID: &assetID, Provider: domain.IntelProvider(fuente),
		Summary: res.Summary, Raw: res.Raw, FromCache: fromCache, QueriedAt: deps.ahora(),
	}); err != nil {
		return fmt.Errorf("%s: guardando intel_record: %w", fuente, err)
	}
	return nil
}

// consultarProviderPorTarget resuelve el Result de un provider "por Target"
// (con cache, cache_key=target.Value) y lo persiste con asset_id=nil, contra
// rootAsset (el Asset real que representa al Target — nunca uno sintético,
// para que Hunter.io/Dehashed reciban el hostname correcto). Si es
// Hunter.io, además genera la Signal de "emails públicos encontrados" y
// devuelve la lista de emails para que HIBP la consuma; si es Dehashed,
// genera la Signal de "credenciales filtradas" — spec/03-modelo-de-datos.md.
func consultarProviderPorTarget(ctx context.Context, deps Deps, qd providers.QueryDeps, p providers.Provider, target domain.Target, run domain.Run, cacheMode domain.CacheMode, rootAsset domain.Asset) ([]string, error) {
	fuente := p.Name()

	res, fromCache, err := resolverConCache(ctx, deps, fuente, target.Value, cacheMode, func(ctx context.Context) (providers.Result, error) {
		return p.Query(ctx, qd, rootAsset)
	})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", fuente, err)
	}

	if _, err := deps.Store.SaveIntelRecord(ctx, domain.IntelRecord{
		RunID: run.ID, AssetID: nil, Provider: domain.IntelProvider(fuente),
		Summary: res.Summary, Raw: res.Raw, FromCache: fromCache, QueriedAt: deps.ahora(),
	}); err != nil {
		return nil, fmt.Errorf("%s: guardando intel_record: %w", fuente, err)
	}

	var emails []string
	var errSignal error
	switch fuente {
	case string(domain.IntelProviderHunterIO):
		var s providers.HunterIOSummary
		if err := json.Unmarshal(res.Summary, &s); err == nil {
			emails = s.Emails
			if s.EmailsFound > 0 {
				errSignal = crearSignalEmail(ctx, deps, run, s.EmailsFound)
			}
		}
	case string(domain.IntelProviderDehashed):
		var s providers.DehashedSummary
		if err := json.Unmarshal(res.Summary, &s); err == nil && s.RecordsFound > 0 {
			errSignal = crearSignalBreach(ctx, deps, run, fmt.Sprintf("%d credenciales filtradas encontradas (Dehashed)", s.RecordsFound))
		}
	}
	if errSignal != nil {
		return emails, fmt.Errorf("%s: %w", fuente, errSignal)
	}
	return emails, nil
}

// consultarHIBP corre el lote de HIBP sobre emails (los que ya encontró
// Hunter.io en el mismo run), con cache a nivel Target, y genera la Signal
// de "brechas conocidas" si corresponde.
func consultarHIBP(ctx context.Context, deps Deps, qd providers.QueryDeps, target domain.Target, run domain.Run, cacheMode domain.CacheMode, emails []string) error {
	fuente := providers.HIBPProvider{}.Name()
	baseURL := deps.HIBPBaseURL
	if baseURL == "" {
		baseURL = providers.HIBPBaseURL
	}

	res, fromCache, err := resolverConCache(ctx, deps, fuente, target.Value, cacheMode, func(ctx context.Context) (providers.Result, error) {
		return providers.QueryHIBPBatch(ctx, qd, baseURL, emails)
	})
	if err != nil {
		return fmt.Errorf("%s: %w", fuente, err)
	}

	if _, err := deps.Store.SaveIntelRecord(ctx, domain.IntelRecord{
		RunID: run.ID, AssetID: nil, Provider: domain.IntelProvider(fuente),
		Summary: res.Summary, Raw: res.Raw, FromCache: fromCache, QueriedAt: deps.ahora(),
	}); err != nil {
		return fmt.Errorf("%s: guardando intel_record: %w", fuente, err)
	}

	var s providers.HIBPSummary
	if err := json.Unmarshal(res.Summary, &s); err == nil && s.EmailsBreached > 0 {
		if errSignal := crearSignalBreach(ctx, deps, run, fmt.Sprintf("%d de %d emails con brechas conocidas (HIBP)", s.EmailsBreached, s.EmailsChecked)); errSignal != nil {
			return fmt.Errorf("%s: %w", fuente, errSignal)
		}
	}
	return nil
}

func crearSignalEmail(ctx context.Context, deps Deps, run domain.Run, emailsFound int) error {
	if _, err := deps.Store.CreateSignal(ctx, domain.Signal{
		RunID: run.ID, AssetID: nil, Category: domain.SignalCategoryEmail, Severity: domain.SeverityInfo,
		Title:  fmt.Sprintf("%d direcciones de email públicas encontradas — superficie de phishing potencial", emailsFound),
		Detail: []byte(`{}`), Passive: true,
	}); err != nil {
		return fmt.Errorf("guardando signal de email: %w", err)
	}
	return nil
}

func crearSignalBreach(ctx context.Context, deps Deps, run domain.Run, titulo string) error {
	if _, err := deps.Store.CreateSignal(ctx, domain.Signal{
		RunID: run.ID, AssetID: nil, Category: domain.SignalCategoryBreach, Severity: domain.SeverityHigh,
		Title: titulo, Detail: []byte(`{}`), Passive: true,
	}); err != nil {
		return fmt.Errorf("guardando signal de breach: %w", err)
	}
	return nil
}

// cachedProviderResult es el sobre que se guarda en cache_entries.value para
// un provider — a diferencia de whois/crt.sh (que cachean solo el crudo y
// re-derivan el summary con su propio Parse), acá se cachean *ambos* campos
// de Result: Provider no expone un Parse genérico fuera de Query, así que
// reconstruir el summary desde el crudo en un hit de cache no es posible sin
// ensanchar la interfaz — cachear el sobre completo evita esa dependencia
// sin perder fidelidad (Raw sigue siendo el crudo real, no una copia del
// summary).
type cachedProviderResult struct {
	Raw     json.RawMessage `json:"raw"`
	Summary json.RawMessage `json:"summary"`
}

// resolverConCache es el patrón de cache compartido por todos los
// providers: enabled lee si hay una entrada fresca (si no, llama a fetch()
// y guarda); bypass ignora la lectura pero igual guarda; disabled no lee ni
// escribe — mismo criterio de tres modos que ya usan consultarWhois/
// enumerarSubdominios (spec/05-reglas-de-negocio.md). Se llama desde
// goroutines concurrentes (una por provider/asset); Store serializa el
// acceso real a SQLite (ver store.Open, SetMaxOpenConns(1)), así que no
// hace falta ningún lock acá.
func resolverConCache(ctx context.Context, deps Deps, fuente, cacheKey string, cacheMode domain.CacheMode, fetch func(ctx context.Context) (providers.Result, error)) (providers.Result, bool, error) {
	if cacheMode == domain.CacheModeEnabled {
		if entry, hit, err := deps.Store.CacheGet(ctx, fuente, cacheKey); err == nil && hit {
			var cached cachedProviderResult
			if err := json.Unmarshal(entry.Value, &cached); err == nil {
				return providers.Result{Summary: cached.Summary, Raw: cached.Raw}, true, nil
			}
		}
	}

	fetchCtx, cancel := context.WithTimeout(ctx, deps.providerTimeout())
	defer cancel()
	res, err := fetch(fetchCtx)
	if err != nil {
		return providers.Result{}, false, err
	}

	if cacheMode != domain.CacheModeDisabled {
		if valorCache, err := json.Marshal(cachedProviderResult{Raw: res.Raw, Summary: res.Summary}); err == nil {
			deps.Store.CacheSet(ctx, domain.CacheEntry{
				Source: fuente, CacheKey: cacheKey, Value: valorCache,
				FetchedAt: deps.ahora(), ExpiresAt: deps.ahora().Add(providerCacheTTL),
			})
		}
	}
	return res, false, nil
}
