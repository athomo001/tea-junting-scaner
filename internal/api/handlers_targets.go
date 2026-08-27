package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"tjscan/internal/store"
)

// targetSummaryView es la fila de la pantalla Home (spec/06-ui-ux.md:
// "dominio/IP, fecha del último run, cantidad de assets conocidos").
type targetSummaryView struct {
	ID            int64      `json:"id"`
	Value         string     `json:"value"`
	Type          string     `json:"type"`
	AssetCount    int        `json:"asset_count"`
	LastRunID     *int64     `json:"last_run_id"`
	LastRunAt     *time.Time `json:"last_run_at"`
	LastRunStatus *string    `json:"last_run_status"`
}

// handleListTargets es GET /api/v1/targets (spec/04-api-y-cli.md: "Lista de
// objetivos ya investigados alguna vez, para la pantalla Home").
func handleListTargets(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targets, err := s.ListTargets(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		views := make([]targetSummaryView, 0, len(targets))
		for _, ts := range targets {
			v := targetSummaryView{
				ID: ts.Target.ID, Value: ts.Target.Value, Type: string(ts.Target.Type),
				AssetCount: ts.AssetCount, LastRunID: ts.LastRunID, LastRunAt: ts.LastRunAt,
			}
			if ts.LastRunStatus != nil {
				status := string(*ts.LastRunStatus)
				v.LastRunStatus = &status
			}
			views = append(views, v)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(views)
	}
}

// handleGetTarget es GET /api/v1/targets/{id} — no está en la lista de
// endpoints de spec/04-api-y-cli.md (se agrega en la Fase 8: la pantalla de
// historial de un Target puntual, spec/06-ui-ux.md, necesita resolver su
// nombre/tipo sin traer la lista completa de targets para filtrarla del
// lado del cliente).
func handleGetTarget(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_target_id", fmt.Sprintf("id de target inválido: %q", r.PathValue("id")))
			return
		}
		target, err := s.GetTargetByID(r.Context(), id)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				writeError(w, http.StatusNotFound, "target_not_found", err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			ID    int64  `json:"id"`
			Value string `json:"value"`
			Type  string `json:"type"`
		}{target.ID, target.Value, string(target.Type)})
	}
}

// handleDeleteTarget es DELETE /api/v1/targets/{id} — borra el Target
// completo (todas sus corridas y assets, store.DeleteTarget), no solo una
// corrida puntual (eso es DELETE /api/v1/runs/{id}, handlers_runs.go). Es la
// acción de "eliminar" de la fila de un objetivo en la pantalla Home
// (templates/home.html): a diferencia de un Run individual, un Target no
// puede estar corriendo en este proceso, así que no hay nada que cancelar
// antes de borrar. Responde 200 (no 204) por el mismo motivo que
// handleDeleteRun: htmx no dispara el swap del DOM (hx-swap="delete") sobre
// una respuesta 204.
func handleDeleteTarget(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_target_id", fmt.Sprintf("id de target inválido: %q", r.PathValue("id")))
			return
		}
		if err := s.DeleteTarget(r.Context(), id); err != nil {
			if errors.Is(err, store.ErrTargetNotFound) {
				writeError(w, http.StatusNotFound, "target_not_found", err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}
