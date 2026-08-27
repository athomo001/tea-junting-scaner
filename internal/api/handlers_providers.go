package api

import (
	"encoding/json"
	"net/http"

	"tjscan/internal/providers"
	"tjscan/internal/runner"
	"tjscan/internal/settings"
)

type providerStatus struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

// handleListProviders es el equivalente HTTP de `tjscan providers`
// (spec/04-api-y-cli.md) — nunca muestra el valor de ninguna key. Resuelve
// la config en cada request (`settings.ResolveProviders`, Fase 9) en vez de
// usar el `providers.Config` fijo que se leyó al arrancar el proceso — una
// key guardada desde la pantalla de Configuración tiene que reflejarse acá
// sin reiniciar el contenedor.
func handleListProviders(deps runner.Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := settings.ResolveProviders(r.Context(), deps.Store, deps.ProvidersConfig)
		lista := make([]providerStatus, 0, len(providers.AllNamed()))
		for _, p := range providers.AllNamed() {
			lista = append(lista, providerStatus{Name: p.Name(), Enabled: p.Enabled(cfg)})
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(lista)
	}
}

// handleChecksAvailability es GET /api/v1/checks-availability — no está en
// la tabla original de spec/04-api-y-cli.md, se agrega en la Fase 8: la
// pantalla "Nueva investigación" (spec/06-ui-ux.md) necesita saber si
// dorking tiene al menos un backend (Google CSE/Brave/GitHub) configurado
// para mostrar ese checkbox deshabilitado con tooltip en vez de ofrecer una
// categoría que igual se va a omitir sin resultados. Mismo criterio que
// GET /api/v1/providers: nunca expone el valor de ninguna key, solo si está
// presente — y, desde la Fase 9, resuelve settings guardados además del
// entorno (mismo motivo que handleListProviders). El resto de las
// categorías de checks_selected no dependen de ninguna key (corren
// siempre), así que no hace falta un catálogo más grande acá.
func handleChecksAvailability(deps runner.Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cfg := settings.ResolveChecks(r.Context(), deps.Store, deps.ChecksConfig)
		dorkingDisponible := cfg.GoogleCSEAPIKey != "" || cfg.BraveSearchAPIKey != "" || cfg.GitHubToken != ""
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(struct {
			Dorking bool `json:"dorking"`
		}{dorkingDisponible})
	}
}
