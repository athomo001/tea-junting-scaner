// Package api expone tjscan por HTTP bajo /api/v1 — mismos endpoints que la
// CLI invoca en proceso (spec/04-api-y-cli.md). Reusa runner.RunPassive en
// vez de duplicar la orquestación: "la lógica vive una sola vez", esta capa
// solo traduce HTTP <-> el núcleo (ver internal/runner/run.go).
package api

import (
	"net/http"

	"tjscan/internal/runner"
)

// NewRouter arma el router de la API con las dependencias ya resueltas
// (store abierto, resolver, cliente HTTP, límites) — las mismas que usa
// cli.ExecuteRun, pero compartidas entre requests en vez de abrirse una vez
// por invocación de CLI.
func NewRouter(deps runner.Deps) *http.ServeMux {
	reg := newRunRegistry()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/runs", handleCreateRun(deps, reg))
	mux.HandleFunc("GET /api/v1/runs", handleListRuns(deps.Store))
	mux.HandleFunc("GET /api/v1/runs/{id}", handleGetRun(deps.Store))
	mux.HandleFunc("GET /api/v1/runs/{id}/events", handleRunEvents(deps.Store))
	mux.HandleFunc("GET /api/v1/runs/{id}/export", handleExportRun(deps.Store))
	mux.HandleFunc("POST /api/v1/runs/{id}/cancel", handleCancelRun(deps.Store, reg))
	mux.HandleFunc("DELETE /api/v1/runs/{id}", handleDeleteRun(deps.Store, reg))
	mux.HandleFunc("GET /api/v1/targets", handleListTargets(deps.Store))
	mux.HandleFunc("GET /api/v1/targets/{id}", handleGetTarget(deps.Store))
	mux.HandleFunc("DELETE /api/v1/targets/{id}", handleDeleteTarget(deps.Store))
	mux.HandleFunc("GET /api/v1/providers", handleListProviders(deps))
	mux.HandleFunc("GET /api/v1/checks-availability", handleChecksAvailability(deps))
	mux.HandleFunc("GET /api/v1/port-profiles", handlePortProfiles(deps))
	mux.HandleFunc("GET /api/v1/diff", handleDiff(deps.Store))
	mux.HandleFunc("GET /api/v1/settings", handleGetSettings(deps.Store))
	mux.HandleFunc("POST /api/v1/settings", handlePostSettings(deps.Store))
	mux.HandleFunc("DELETE /api/v1/settings/{key}", handleDeleteSetting(deps.Store))
	return mux
}
