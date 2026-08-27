package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/recon"
	"tjscan/internal/report"
	"tjscan/internal/runner"
	"tjscan/internal/settings"
	"tjscan/internal/store"
)

// createRunRequest es el body de POST /api/v1/runs (spec/04-api-y-cli.md).
type createRunRequest struct {
	Target            string   `json:"target"`
	CacheMode         string   `json:"cache_mode"`
	Providers         []string `json:"providers"`
	Checks            []string `json:"checks"`
	ActiveScanEnabled bool     `json:"active_scan_enabled"`
	Authorized        bool     `json:"authorized"`
	PortProfile       string   `json:"port_profile"`
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(struct {
		Error apiError `json:"error"`
	}{apiError{Code: code, Message: message}})
}

// writeRunCreationError traduce los errores de validación que
// runner.RunPassive puede devolver *antes* de crear el Run (por eso siempre
// son 400: ninguno depende de haber tocado la base) al código de la tabla
// de errores de spec/04-api-y-cli.md.
func writeRunCreationError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, recon.ErrTargetResolvesPrivate):
		writeError(w, http.StatusBadRequest, "target_resolves_private", err.Error())
	case errors.Is(err, runner.ErrProviderNotConfigured):
		writeError(w, http.StatusBadRequest, "provider_not_configured", err.Error())
	case errors.Is(err, runner.ErrCheckDesconocido):
		writeError(w, http.StatusBadRequest, "unknown_check", err.Error())
	case errors.Is(err, runner.ErrActiveScanNotAuthorized):
		writeError(w, http.StatusBadRequest, "active_scan_not_authorized", err.Error())
	case errors.Is(err, runner.ErrPortProfileDesconocido):
		writeError(w, http.StatusBadRequest, "unknown_port_profile", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}

// parseRunID extrae y valida el {id} de la ruta — compartido por todos los
// handlers de /api/v1/runs/{id}/...
func parseRunID(r *http.Request) (int64, error) {
	raw := r.PathValue("id")
	id, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("id de run inválido: %q", raw)
	}
	return id, nil
}

// handleCreateRun es el equivalente HTTP de `tjscan run --target ...`
// (spec/04-api-y-cli.md) — corre runner.RunPassive en background (Fase 7:
// "Devuelve { run_id } de inmediato, corre en background") y devuelve
// run_id apenas el Run queda persistido, sin esperar a que termine el resto
// de las fases. reg registra el CancelFunc de esta corrida puntual para que
// POST /api/v1/runs/{id}/cancel pueda cortarla más tarde.
func handleCreateRun(deps runner.Deps, reg *runRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req createRunRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		if req.Target == "" {
			writeError(w, http.StatusBadRequest, "invalid_body", "target es obligatorio")
			return
		}
		cacheMode := domain.CacheMode(req.CacheMode)
		if cacheMode == "" {
			cacheMode = domain.CacheModeEnabled
		}

		runCtx, cancel := context.WithCancel(context.Background())

		type resultado struct {
			runID int64
			err   error
		}
		creado := make(chan resultado, 1)

		runDeps := deps
		// Resuelto acá (síncrono, con r.Context() todavía vivo) en vez de
		// dejar que RunPassive use deps.ProvidersConfig/ChecksConfig tal
		// cual: esos dos campos son el snapshot que se leyó una sola vez al
		// arrancar el proceso (cli/serve.go), así que una key guardada
		// después desde la pantalla de Configuración (Fase 9,
		// internal/settings) nunca llegaría a esta corrida si no se
		// resuelve de nuevo acá.
		runDeps.ProvidersConfig = settings.ResolveProviders(r.Context(), deps.Store, deps.ProvidersConfig)
		runDeps.ChecksConfig = settings.ResolveChecks(r.Context(), deps.Store, deps.ChecksConfig)
		var createdID int64
		runDeps.OnRunCreated = func(run domain.Run) {
			createdID = run.ID
			reg.register(run.ID, cancel)
			creado <- resultado{runID: run.ID}
		}

		go func() {
			defer cancel()
			_, err := runner.RunPassive(runCtx, runDeps, runner.RunParams{
				Target: req.Target, CacheMode: cacheMode, Providers: req.Providers, Checks: req.Checks,
				ActiveScanEnabled: req.ActiveScanEnabled, Authorized: req.Authorized, PortProfile: req.PortProfile,
			})
			if createdID != 0 {
				// El Run ya se persistió y ya se le devolvió run_id al
				// cliente (ver select más abajo) — cualquier error a partir
				// de acá quedó registrado en runs.error por RunPassive
				// mismo (best-effort), no hay nada más que reportar acá.
				reg.unregister(createdID)
				return
			}
			// Nunca llegó a crear el Run: falló una validación previa
			// (target inválido, provider/check desconocido, escaneo activo
			// sin autorizar) — el select de abajo sigue esperando en
			// `creado`, se lo desbloquea con el error real.
			if err != nil {
				select {
				case creado <- resultado{err: err}:
				default:
				}
			}
		}()

		res := <-creado
		if res.err != nil {
			writeRunCreationError(w, res.err)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		json.NewEncoder(w).Encode(struct {
			RunID int64 `json:"run_id"`
		}{res.runID})
	}
}

// handleGetRun es el equivalente HTTP de `tjscan show <run_id>`
// (spec/04-api-y-cli.md): el Run completo, con assets/findings/intel/
// signals correlacionados — mismo formato que el export JSON (Fase 7,
// spec/03-modelo-de-datos.md).
func handleGetRun(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := parseRunID(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_run_id", err.Error())
			return
		}
		detail, err := s.GetRunDetail(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrRunNotFound) {
				writeError(w, http.StatusNotFound, "run_not_found", err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(report.ToRunDetailJSON(detail))
	}
}

// handleExportRun es GET /api/v1/runs/{id}/export?format=json|csv|txt|pdf
// (spec/04-api-y-cli.md) — las 4 proyecciones son del mismo store.RunDetail,
// nunca una segunda fuente (spec/03-modelo-de-datos.md).
func handleExportRun(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := parseRunID(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_run_id", err.Error())
			return
		}
		detail, err := s.GetRunDetail(r.Context(), id)
		if err != nil {
			if errors.Is(err, store.ErrRunNotFound) {
				writeError(w, http.StatusNotFound, "run_not_found", err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}

		format := r.URL.Query().Get("format")
		if format == "" {
			format = "json"
		}

		nombreArchivo := fmt.Sprintf("tjscan-run-%d.%s", id, format)
		switch format {
		case "json":
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(report.ToRunDetailJSON(detail))
		case "csv":
			data, err := report.RenderCSV(detail)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
				return
			}
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", "attachment; filename=\""+nombreArchivo+"\"")
			w.Write(data)
		case "txt":
			texto := report.RenderText(report.BuildLines(detail))
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", "attachment; filename=\""+nombreArchivo+"\"")
			w.Write([]byte(texto))
		case "pdf":
			data, err := report.RenderPDF(detail)
			if err != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
				return
			}
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("Content-Disposition", "attachment; filename=\""+nombreArchivo+"\"")
			w.Write(data)
		default:
			writeError(w, http.StatusBadRequest, "unknown_export_format", fmt.Sprintf("formato %q desconocido (json|csv|txt|pdf)", format))
		}
	}
}

// handleCancelRun es POST /api/v1/runs/{id}/cancel (spec/04-api-y-cli.md) —
// equivalente HTTP de Ctrl+C en la CLI: lo ya recolectado hasta el momento
// de la cancelación se conserva (runner.RunPassive, spec/05-reglas-de-negocio.md,
// "Cancelación"). Si el Run no está corriendo en este proceso (ya terminó, o
// el proceso se reinició desde que arrancó), no hay nada que cancelar —
// responde con el status actual en vez de fallar, salvo que el run
// directamente no exista.
func handleCancelRun(s *store.Store, reg *runRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := parseRunID(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_run_id", err.Error())
			return
		}
		if reg.cancel(id) {
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(struct {
				Status string `json:"status"`
			}{"cancelling"})
			return
		}
		run, err := s.GetRun(r.Context(), id)
		if err != nil {
			writeError(w, http.StatusNotFound, "run_not_found", fmt.Sprintf("run %d no encontrado", id))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(struct {
			Status string `json:"status"`
		}{string(run.Status)})
	}
}

// runSummaryView es la fila de un Run dentro del historial de un Target
// (pantalla Home) y de los selectores from/to de la pantalla de diff —
// spec/06-ui-ux.md, Fase 8. A diferencia de runDetailJSON (export completo)
// no trae assets/findings/intel/signals: es solo metadata de lista.
type runSummaryView struct {
	ID                int64      `json:"id"`
	Status            string     `json:"status"`
	StartedAt         time.Time  `json:"started_at"`
	FinishedAt        *time.Time `json:"finished_at"`
	ActiveScanEnabled bool       `json:"active_scan_enabled"`
}

// handleListRuns es GET /api/v1/runs?target_id= (spec/04-api-y-cli.md,
// equivalente de `tjscan list`) — target_id es obligatorio: no existe un
// caso de uso real para listar *todos* los runs de *todos* los targets a
// la vez en la v1 (la pantalla Home ya lista Target con su último run;
// esto alimenta el historial de un Target puntual).
func handleListRuns(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetIDRaw := r.URL.Query().Get("target_id")
		if targetIDRaw == "" {
			writeError(w, http.StatusBadRequest, "invalid_query", "target_id es obligatorio")
			return
		}
		targetID, err := strconv.ParseInt(targetIDRaw, 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_query", fmt.Sprintf("target_id inválido: %q", targetIDRaw))
			return
		}
		runs, err := s.ListRunsByTarget(r.Context(), targetID)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		views := make([]runSummaryView, 0, len(runs))
		for _, run := range runs {
			views = append(views, runSummaryView{
				ID: run.ID, Status: string(run.Status), StartedAt: run.StartedAt,
				FinishedAt: run.FinishedAt, ActiveScanEnabled: run.ActiveScanEnabled,
			})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(views)
	}
}

// handleDeleteRun es DELETE /api/v1/runs/{id} (spec/04-api-y-cli.md) — si el
// run está corriendo en este proceso, se cancela primero (mismo criterio
// que "no dejar una goroutine huérfana escribiendo sobre un run que ya no
// existe en la base"), después se borra. Responde 200 (no 204): htmx nunca
// intenta un swap sobre una respuesta 204 sin importar qué diga hx-swap
// (`f.status!==204` está hardcodeado en su gate de shouldSwap) — el botón
// "eliminar" de templates/history.html usa hx-swap="delete" justamente para
// sacar la fila del DOM al confirmarse el borrado, así que esta ruta
// necesita un status que sí dispare el swap.
func handleDeleteRun(s *store.Store, reg *runRegistry) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := parseRunID(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_run_id", err.Error())
			return
		}
		reg.cancel(id)
		if err := s.DeleteRun(r.Context(), id); err != nil {
			if errors.Is(err, store.ErrRunNotFound) {
				writeError(w, http.StatusNotFound, "run_not_found", err.Error())
				return
			}
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}
