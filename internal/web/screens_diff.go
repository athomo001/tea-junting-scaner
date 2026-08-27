package web

import (
	"net/http"
	"strconv"
)

// diffData alimenta templates/diff.html — spec/06-ui-ux.md, pantalla 5
// (GET /diff?from=&to=). target_id es cómo se llega acá desde el historial
// de un Target (screens_home.go/history.html: "Comparar con otra
// investigación") — se usa para poblar los selectores from/to con los Run
// de ese Target, no para filtrar el resultado del diff en sí (eso lo hace
// from/to directamente contra GET /api/v1/diff).
type diffData struct {
	Base
	Target   *apiTarget
	Runs     []apiRunSummary
	From, To int64
	Result   *apiDiffResult
	Error    string
}

func (h *Handlers) diff(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	targetID := q.Get("target_id")

	data := diffData{Base: newBase(r, "")}

	if targetID != "" {
		var target apiTarget
		if status, err := h.api.get(ctx, "/api/v1/targets/"+targetID, &target); err != nil {
			if status == http.StatusNotFound {
				http.NotFound(w, r)
				return
			}
			writeErrorPage(w, r, err)
			return
		}
		data.Target = &target

		var runs []apiRunSummary
		if _, err := h.api.get(ctx, "/api/v1/runs?target_id="+targetID, &runs); err != nil {
			writeErrorPage(w, r, err)
			return
		}
		data.Runs = runs
	}

	fromStr, toStr := q.Get("from"), q.Get("to")
	if fromStr != "" && toStr != "" {
		data.From, _ = strconv.ParseInt(fromStr, 10, 64)
		data.To, _ = strconv.ParseInt(toStr, 10, 64)

		var result apiDiffResult
		if _, err := h.api.get(ctx, "/api/v1/diff?from="+fromStr+"&to="+toStr, &result); err != nil {
			data.Error = errorMessage(err)
		} else {
			data.Result = &result
		}
	}

	renderPage(w, tmplDiff, data)
}
