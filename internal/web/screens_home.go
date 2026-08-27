package web

import "net/http"

// homeData alimenta templates/home.html — spec/06-ui-ux.md, pantalla 1:
// "Lista de Target ya investigados (dominio/IP, fecha del último run,
// cantidad de assets conocidos). Cada fila lleva al historial de runs de
// ese objetivo."
type homeData struct {
	Base
	Targets []apiTarget
}

func (h *Handlers) home(w http.ResponseWriter, r *http.Request) {
	var targets []apiTarget
	if _, err := h.api.get(r.Context(), "/api/v1/targets", &targets); err != nil {
		writeErrorPage(w, r, err)
		return
	}
	renderPage(w, tmplHome, homeData{Base: newBase(r, "home"), Targets: targets})
}

// historyData alimenta templates/history.html — el historial de runs de un
// Target puntual (a donde lleva cada fila de la pantalla Home) más la
// acción de eliminar una corrida puntual (spec: "acción específica de un
// ítem dentro de una lista... eso es contexto, no dispersión").
type historyData struct {
	Base
	Target apiTarget
	Runs   []apiRunSummary
}

func (h *Handlers) targetHistory(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")

	var target apiTarget
	if status, err := h.api.get(ctx, "/api/v1/targets/"+id, &target); err != nil {
		if status == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		writeErrorPage(w, r, err)
		return
	}

	var runs []apiRunSummary
	if _, err := h.api.get(ctx, "/api/v1/runs?target_id="+id, &runs); err != nil {
		writeErrorPage(w, r, err)
		return
	}

	renderPage(w, tmplHistory, historyData{Base: newBase(r, "home"), Target: target, Runs: runs})
}
