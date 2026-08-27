// Package settings resuelve overrides de API keys guardados desde la
// interfaz web — funcionalidad nueva de la Fase 9, pedida explícitamente
// fuera del spec original: spec/02-arquitectura.md ("Manejo de
// credenciales") dice que las API keys "no se guardan en SQLite", por
// evitar secretos en reposo en el volumen Docker; se decidió relajar ese
// punto puntual para poder probarlas desde la pantalla de Configuración sin
// reiniciar el contenedor (ver la nota de desvío en ese mismo documento y
// en mapa-mental.md, Fase 9) — el resto del principio se mantiene intacto:
// un valor nunca se devuelve en ninguna respuesta, solo "configurada: sí/no
// (env|ui)".
//
// Paquete nuevo, no anticipado en la lista de carpetas de
// spec/02-arquitectura.md, que importa internal/store directamente —mismo
// criterio ya aceptado para internal/runner en la Fase 1: una pieza de
// lógica que usan tanto cli/ como api/ y que ninguna de las dos debería
// duplicar.
package settings

import (
	"context"

	"tjscan/internal/checks"
	"tjscan/internal/providers"
	"tjscan/internal/store"
)

// ProviderKeys son los nombres persistibles de las credenciales de
// internal/providers — mismos nombres que sus variables de entorno
// equivalentes (providers.ConfigFromEnv), usados tal cual como `key` en la
// tabla `settings`.
var ProviderKeys = []string{
	"TJSCAN_SHODAN_API_KEY",
	"TJSCAN_VIRUSTOTAL_API_KEY",
	"TJSCAN_ABUSEIPDB_API_KEY",
	"TJSCAN_HUNTER_API_KEY",
	"TJSCAN_HIBP_API_KEY",
	"TJSCAN_DEHASHED_EMAIL",
	"TJSCAN_DEHASHED_API_KEY",
}

// ChecksKeys: mismo criterio que ProviderKeys, para internal/checks.Config
// (dorking + threat_intel).
var ChecksKeys = []string{
	"TJSCAN_GOOGLE_CSE_API_KEY",
	"TJSCAN_GOOGLE_CSE_CX",
	"TJSCAN_BRAVE_SEARCH_API_KEY",
	"TJSCAN_GITHUB_TOKEN",
	"TJSCAN_THREATFOX_AUTH_KEY",
	"TJSCAN_URLHAUS_AUTH_KEY",
}

// AllKeys devuelve el catálogo completo de las 13 keys, en orden estable
// (providers primero, luego checks) — el mismo orden que ve la pantalla de
// Configuración.
func AllKeys() []string {
	all := make([]string, 0, len(ProviderKeys)+len(ChecksKeys))
	all = append(all, ProviderKeys...)
	all = append(all, ChecksKeys...)
	return all
}

func overlay(base string, overrides map[string]string, key string) string {
	if v, ok := overrides[key]; ok && v != "" {
		return v
	}
	return base
}

// ResolveProviders arma un providers.Config partiendo de base (típicamente
// providers.ConfigFromEnv()) y pisando cada campo con el override guardado
// en `settings`, si hay alguno — la UI es la fuente más reciente. Un fallo
// de lectura de `settings` es best-effort: se sigue con lo que ya traía
// base en vez de tumbar la corrida por esto.
func ResolveProviders(ctx context.Context, s *store.Store, base providers.Config) providers.Config {
	overrides, err := s.ListSettings(ctx)
	if err != nil {
		return base
	}
	return providers.Config{
		ShodanAPIKey:     overlay(base.ShodanAPIKey, overrides, "TJSCAN_SHODAN_API_KEY"),
		VirusTotalAPIKey: overlay(base.VirusTotalAPIKey, overrides, "TJSCAN_VIRUSTOTAL_API_KEY"),
		AbuseIPDBAPIKey:  overlay(base.AbuseIPDBAPIKey, overrides, "TJSCAN_ABUSEIPDB_API_KEY"),
		HunterAPIKey:     overlay(base.HunterAPIKey, overrides, "TJSCAN_HUNTER_API_KEY"),
		HIBPAPIKey:       overlay(base.HIBPAPIKey, overrides, "TJSCAN_HIBP_API_KEY"),
		DehashedEmail:    overlay(base.DehashedEmail, overrides, "TJSCAN_DEHASHED_EMAIL"),
		DehashedAPIKey:   overlay(base.DehashedAPIKey, overrides, "TJSCAN_DEHASHED_API_KEY"),
	}
}

// ResolveChecks: mismo criterio que ResolveProviders, para checks.Config.
func ResolveChecks(ctx context.Context, s *store.Store, base checks.Config) checks.Config {
	overrides, err := s.ListSettings(ctx)
	if err != nil {
		return base
	}
	return checks.Config{
		GoogleCSEAPIKey:   overlay(base.GoogleCSEAPIKey, overrides, "TJSCAN_GOOGLE_CSE_API_KEY"),
		GoogleCSECX:       overlay(base.GoogleCSECX, overrides, "TJSCAN_GOOGLE_CSE_CX"),
		BraveSearchAPIKey: overlay(base.BraveSearchAPIKey, overrides, "TJSCAN_BRAVE_SEARCH_API_KEY"),
		GitHubToken:       overlay(base.GitHubToken, overrides, "TJSCAN_GITHUB_TOKEN"),
		ThreatFoxAuthKey:  overlay(base.ThreatFoxAuthKey, overrides, "TJSCAN_THREATFOX_AUTH_KEY"),
		URLhausAuthKey:    overlay(base.URLhausAuthKey, overrides, "TJSCAN_URLHAUS_AUTH_KEY"),
	}
}

// Status resuelve, para cada key de AllKeys(), si está configurada y desde
// dónde ("ui" si hay un override guardado, "env" si viene de la variable de
// entorno, "" si no está configurada por ningún lado) — nunca el valor en
// sí (spec/02-arquitectura.md: "no se devuelven en ninguna respuesta... ni
// siquiera enmascaradas más allá de 'configurada: sí/no'", el único punto
// de ese párrafo que se relaja en esta fase es "no se guardan en SQLite").
func Status(ctx context.Context, s *store.Store, envBaseline map[string]string) (map[string]string, error) {
	overrides, err := s.ListSettings(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(AllKeys()))
	for _, k := range AllKeys() {
		switch {
		case overrides[k] != "":
			out[k] = "ui"
		case envBaseline[k] != "":
			out[k] = "env"
		default:
			out[k] = ""
		}
	}
	return out, nil
}
