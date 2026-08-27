package web

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// newRunData alimenta templates/new_run.html — spec/06-ui-ux.md, pantalla 2.
type newRunData struct {
	Base
	Providers        []apiProvider
	PortProfiles     []apiPortProfile
	DorkingAvailable bool
	Error            string
	Target           string // repuebla el campo si el submit anterior falló
}

func (h *Handlers) newRunForm(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var providers []apiProvider
	if _, err := h.api.get(ctx, "/api/v1/providers", &providers); err != nil {
		writeErrorPage(w, r, err)
		return
	}
	var profiles []apiPortProfile
	if _, err := h.api.get(ctx, "/api/v1/port-profiles", &profiles); err != nil {
		writeErrorPage(w, r, err)
		return
	}
	var availability struct {
		Dorking bool `json:"dorking"`
	}
	if _, err := h.api.get(ctx, "/api/v1/checks-availability", &availability); err != nil {
		writeErrorPage(w, r, err)
		return
	}
	renderPage(w, tmplNewRun, newRunData{
		Base: newBase(r, "new"), Providers: providers, PortProfiles: profiles,
		DorkingAvailable: availability.Dorking,
		Error:            r.URL.Query().Get("error"), Target: r.URL.Query().Get("target"),
	})
}

// createRun es el proxy server-side de POST /runs (formulario HTML) hacia
// POST /api/v1/runs (JSON) — traduce el form (incluyendo los checkboxes
// repetidos providers[]/checks[]) al body documentado en
// spec/04-api-y-cli.md y sigue el mismo contrato/validación de
// api.handleCreateRun sin duplicarla. Decisión tomada al implementar: el
// formulario no postea directo a /api/v1/runs desde el navegador (lo que
// exigiría la extensión json-enc de htmx solo para este único formulario,
// el más complejo de las 6 pantallas) — se proxea acá, server-side, en vez
// de vendorizar una dependencia más para un solo caso de uso. El resto de
// las acciones de la web (cancelar, borrar, exportar, SSE) sí llaman a
// /api/v1 directo desde el navegador, ver templates/progress.html y
// templates/history.html.
func (h *Handlers) createRun(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	target := strings.TrimSpace(r.FormValue("target"))
	body, err := json.Marshal(map[string]any{
		"target":              target,
		"active_scan_enabled": r.FormValue("active") == "on",
		"authorized":          r.FormValue("authorized") == "on",
		"providers":           r.Form["providers"],
		"checks":              r.Form["checks"],
		"port_profile":        r.FormValue("port_profile"),
		"cache_mode":          r.FormValue("cache_mode"),
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	var created struct {
		RunID int64 `json:"run_id"`
	}
	if _, err := h.api.post(r.Context(), "/api/v1/runs", body, &created); err != nil {
		redirectWithError(w, r, target, err)
		return
	}
	http.Redirect(w, r, "/runs/"+itoa(created.RunID), http.StatusSeeOther)
}

func redirectWithError(w http.ResponseWriter, r *http.Request, target string, err error) {
	q := url.Values{}
	q.Set("error", errorMessage(err))
	q.Set("target", target)
	http.Redirect(w, r, "/runs/new?"+q.Encode(), http.StatusSeeOther)
}

func errorMessage(err error) string {
	var apiErr *apiError
	if errors.As(err, &apiErr) && apiErr.Message != "" {
		return apiErr.Message
	}
	return err.Error()
}
