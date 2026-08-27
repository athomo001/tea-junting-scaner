package runner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
	"tjscan/internal/providers"
	"tjscan/internal/recon"
)

// ErrCheckDesconocido se devuelve cuando --checks pide una categoría que no
// existe en el catálogo de spec/05-reglas-de-negocio.md — mismo criterio que
// ErrProviderNotConfigured para --providers: un nombre mal escrito es un
// error claro, no una omisión silenciosa (spec/04-api-y-cli.md).
var ErrCheckDesconocido = errors.New("categoría de check desconocida")

func validarChecksSolicitados(seleccion []string) error {
	for _, nombre := range seleccion {
		if nombre == "all" {
			continue
		}
		if !checks.CategoriasSeleccionables[nombre] {
			return fmt.Errorf("%w: %s", ErrCheckDesconocido, nombre)
		}
	}
	return nil
}

// checksEfectivos es lo que se guarda en runs.checks_selected: ["all"] si no
// se restringió nada, o la lista explícita pedida — mismo criterio que
// providersAConsultar para runs.providers_queried.
func checksEfectivos(seleccion []string) []string {
	if len(seleccion) == 0 {
		return []string{"all"}
	}
	return seleccion
}

// checkHabilitado indica si categoria debe correr esta corrida — sin
// --checks (o con "all" explícito) corren todas (spec/05, default "all").
func checkHabilitado(seleccion []string, categoria string) bool {
	if len(seleccion) == 0 {
		return true
	}
	for _, s := range seleccion {
		if s == "all" || s == categoria {
			return true
		}
	}
	return false
}

// consultarChecks corre los checks pasivos de
// spec/07-superficie-de-amenaza.md habilitados en seleccion (default: todos
// los implementados) sobre target/run — cada uno es best-effort, mismo
// criterio que consultarProviders: un check que falla no tumba el run
// (spec/05-reglas-de-negocio.md). El orden sigue el flujo de
// spec/02-arquitectura.md ("El flujo de un run"): checks pasivo corre
// después de recon y providers, porque threat_intel (KEV) necesita los
// IntelRecord que Shodan ya persistió en el paso anterior.
func consultarChecks(ctx context.Context, deps Deps, target domain.Target, run domain.Run, seleccion []string, cacheMode domain.CacheMode) error {
	var errs []error
	registrar := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}

	esDominio := target.Type == domain.TargetTypeDomain

	if esDominio && checkHabilitado(seleccion, "email") {
		registrar(consultarEmailSec(ctx, deps, target, run))
	}

	assets, err := deps.Store.ListAssetsByTarget(ctx, target.ID)
	if err != nil {
		return fmt.Errorf("checks: listando assets: %w", err)
	}

	if checkHabilitado(seleccion, "subtakeover") {
		registrar(consultarSubtakeoverPasivo(ctx, deps, run, assets))
	}
	if esDominio && checkHabilitado(seleccion, "typosquat") {
		registrar(consultarTyposquat(ctx, deps, target, run, cacheMode))
	}
	if esDominio && checkHabilitado(seleccion, "dorking") {
		registrar(consultarDorking(ctx, deps, target, run))
	}
	if checkHabilitado(seleccion, "threat_intel") {
		registrar(consultarThreatIntel(ctx, deps, run, assets))
	}

	return errors.Join(errs...)
}

// persistirSignals graba cada Signal (asignándole el RunID, que las
// funciones puras de checks/ no conocen) y agrega los errores de escritura
// individuales sin abortar el resto — mismo criterio que el resto del
// pipeline.
func persistirSignals(ctx context.Context, deps Deps, run domain.Run, signals []domain.Signal) error {
	var errs []error
	for _, sig := range signals {
		sig.RunID = run.ID
		if _, err := deps.Store.CreateSignal(ctx, sig); err != nil {
			errs = append(errs, fmt.Errorf("guardando signal %q: %w", sig.Title, err))
		}
	}
	return errors.Join(errs...)
}

func consultarEmailSec(ctx context.Context, deps Deps, target domain.Target, run domain.Run) error {
	checkCtx, cancel := context.WithTimeout(ctx, deps.providerTimeout())
	defer cancel()
	signals := checks.CheckEmailSec(checkCtx, deps.Resolver, deps.HTTPClient, deps.MTASTSBaseURL, target.Value)
	if err := persistirSignals(ctx, deps, run, signals); err != nil {
		return fmt.Errorf("emailsec: %w", err)
	}
	return nil
}

// consultarSubtakeoverPasivo requiere que deps.Resolver también implemente
// checks.CNAMEResolver — en producción siempre es así (recon.SystemResolver
// implementa LookupCNAME), la aserción solo puede fallar contra un fake de
// test que no lo necesite, en cuyo caso el check simplemente no corre
// (best-effort, no es un error del run).
func consultarSubtakeoverPasivo(ctx context.Context, deps Deps, run domain.Run, assets []domain.Asset) error {
	cnameResolver, ok := deps.Resolver.(checks.CNAMEResolver)
	if !ok {
		return nil
	}

	var todas []domain.Signal
	for _, a := range assets {
		if a.Hostname == nil {
			continue
		}
		lookupCtx, cancel := context.WithTimeout(ctx, deps.dnsTimeout())
		todas = append(todas, checks.CheckSubtakeoverPasivo(lookupCtx, cnameResolver, a)...)
		cancel()
	}
	if err := persistirSignals(ctx, deps, run, todas); err != nil {
		return fmt.Errorf("subtakeover: %w", err)
	}
	return nil
}

// consultarTyposquat corre CheckTyposquat con WhoisLookup envuelto en la
// misma cache (fuente "whois", TTL whoisCacheTTL) que ya usa consultarWhois
// para el WHOIS del propio Target — spec/05-reglas-de-negocio.md agrupa
// "WHOIS/RDAP" en general entre las fuentes cacheadas, no solo la consulta
// del Target: sin esto, cada corrida repetida sobre el mismo Target volvería
// a golpear RDAP para las mismas variantes que ya resolvieron antes.
func consultarTyposquat(ctx context.Context, deps Deps, target domain.Target, run domain.Run, cacheMode domain.CacheMode) error {
	tdeps := checks.TyposquatDeps{
		Resolver: deps.Resolver, HTTPClient: deps.HTTPClient, Limiter: deps.Limiter,
		RDAPBaseURL: deps.RDAPBaseURL, DNSTimeout: deps.dnsTimeout(), WhoisTimeout: deps.whoisTimeout(),
		Now: deps.Now,
		WhoisLookup: func(ctx context.Context, dominio string) (recon.WhoisSummary, bool) {
			return whoisConCache(ctx, deps, dominio, cacheMode)
		},
	}
	signals := checks.CheckTyposquat(ctx, tdeps, target.Value)
	if err := persistirSignals(ctx, deps, run, signals); err != nil {
		return fmt.Errorf("typosquat: %w", err)
	}
	return nil
}

// whoisConCache resuelve WHOIS/RDAP de dominio con el mismo criterio de
// cache de tres modos que consultarWhois (run.go) usa para el Target — TTL
// whoisCacheTTL, misma fuente "whois" en cache_entries (comparte cache_key
// espacio de nombres con el Target: si una variante de typosquat coincide
// con un Target investigado por separado, correctamente reusan la misma
// entrada). ok=false si la consulta falla o no hay datos.
func whoisConCache(ctx context.Context, deps Deps, dominio string, cacheMode domain.CacheMode) (recon.WhoisSummary, bool) {
	const fuente = "whois"

	var raw []byte
	if cacheMode == domain.CacheModeEnabled {
		if entry, hit, err := deps.Store.CacheGet(ctx, fuente, dominio); err == nil && hit {
			raw = entry.Value
		}
	}

	if raw == nil {
		whoisCtx, cancel := context.WithTimeout(ctx, deps.whoisTimeout())
		fetched, err := recon.FetchWhoisRDAP(whoisCtx, deps.HTTPClient, deps.Limiter, deps.RDAPBaseURL, dominio, domain.TargetTypeDomain)
		cancel()
		if err != nil {
			return recon.WhoisSummary{}, false
		}
		raw = fetched
		if cacheMode != domain.CacheModeDisabled {
			deps.Store.CacheSet(ctx, domain.CacheEntry{
				Source: fuente, CacheKey: dominio, Value: raw,
				FetchedAt: deps.ahora(), ExpiresAt: deps.ahora().Add(whoisCacheTTL),
			})
		}
	}

	summary, err := recon.ParseWhoisRDAP(raw, domain.TargetTypeDomain)
	if err != nil {
		return recon.WhoisSummary{}, false
	}
	return summary, true
}

func consultarDorking(ctx context.Context, deps Deps, target domain.Target, run domain.Run) error {
	ddeps := checks.DorkingDeps{
		HTTPClient: deps.HTTPClient, Limiter: deps.Limiter, Config: deps.ChecksConfig,
		GoogleCSEBaseURL: deps.GoogleCSEBaseURL, BraveSearchBaseURL: deps.BraveSearchBaseURL,
		GitHubCodeSearchBaseURL: deps.GitHubCodeSearchBaseURL,
	}
	signals := checks.CheckDorking(ctx, ddeps, target.Value)
	if err := persistirSignals(ctx, deps, run, signals); err != nil {
		return fmt.Errorf("dorking: %w", err)
	}
	return nil
}

// consultarThreatIntel arma vulnsPorAsset a partir de los IntelRecord de
// Shodan que consultarProviders ya persistió en este mismo run (spec/07
// sección K: KEV cruza contra "los CVEs que ya trajo cualquier provider en
// IntelRecord.summary, hoy vulns de Shodan").
func consultarThreatIntel(ctx context.Context, deps Deps, run domain.Run, assets []domain.Asset) error {
	var errs []error
	vulnsPorAsset := make(map[int64][]string)
	for _, a := range assets {
		intel, err := deps.Store.ListIntelByRun(ctx, run.ID, &a.ID)
		if err != nil {
			errs = append(errs, fmt.Errorf("threatintel: listando intel del asset %d: %w", a.ID, err))
			continue
		}
		for _, rec := range intel {
			if rec.Provider != domain.IntelProviderShodan {
				continue
			}
			var s providers.ShodanSummary
			if err := json.Unmarshal(rec.Summary, &s); err == nil && len(s.Vulns) > 0 {
				vulnsPorAsset[a.ID] = append(vulnsPorAsset[a.ID], s.Vulns...)
			}
		}
	}

	tideps := checks.ThreatIntelDeps{
		HTTPClient: deps.HTTPClient, Limiter: deps.Limiter, Config: deps.ChecksConfig,
		FeodoBaseURL: deps.FeodoBaseURL, ThreatFoxBaseURL: deps.ThreatFoxBaseURL,
		URLhausBaseURL: deps.URLhausBaseURL, KEVBaseURL: deps.KEVBaseURL,
	}
	checkCtx, cancel := context.WithTimeout(ctx, deps.providerTimeout())
	defer cancel()
	signals := checks.CheckThreatIntel(checkCtx, tideps, assets, vulnsPorAsset)
	if err := persistirSignals(ctx, deps, run, signals); err != nil {
		errs = append(errs, fmt.Errorf("threatintel: %w", err))
	}
	return errors.Join(errs...)
}
