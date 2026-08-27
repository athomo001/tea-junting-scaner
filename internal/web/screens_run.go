package web

import "net/http"

// progressData alimenta templates/progress.html — spec/06-ui-ux.md,
// pantalla 3 (GET /runs/{id} mientras status=running).
type progressData struct {
	Base
	RunID  int64
	Target string
}

// detailData alimenta templates/detail.html — spec/06-ui-ux.md, pantalla 4
// (GET /runs/{id}, completado/cancelado/fallido).
type detailData struct {
	Base
	Detail   apiRunDetail
	Counts   severityCounts
	Duration string
}

type severityCounts struct {
	High, Medium, Low, Info int
}

func (c severityCounts) Total() int { return c.High + c.Medium + c.Low + c.Info }

func countSeverities(detail apiRunDetail) severityCounts {
	var c severityCounts
	add := func(sg apiSignal) {
		switch sg.Severity {
		case "high":
			c.High++
		case "medium":
			c.Medium++
		case "low":
			c.Low++
		case "info":
			c.Info++
		}
	}
	for _, sg := range detail.SignalsDelTarget {
		add(sg)
	}
	for _, a := range detail.Assets {
		for _, sg := range a.Signals {
			add(sg)
		}
	}
	return c
}

// runDetail sirve GET /runs/{id} — misma URL para las pantallas 3 y 4
// (spec/06-ui-ux.md: la pantalla 3 es literalmente "GET /runs/{id} mientras
// status=running", la 4 el mismo run ya cerrado). El branching es por
// status, no por dos rutas distintas.
func (h *Handlers) runDetail(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var detail apiRunDetail
	status, err := h.api.get(r.Context(), "/api/v1/runs/"+id, &detail)
	if err != nil {
		if status == http.StatusNotFound {
			http.NotFound(w, r)
			return
		}
		writeErrorPage(w, r, err)
		return
	}

	if detail.Run.Status == "running" {
		renderPage(w, tmplProgress, progressData{Base: newBase(r, ""), RunID: detail.Run.ID, Target: detail.Target.Value})
		return
	}

	duration := "-"
	if detail.Run.FinishedAt != nil {
		duration = detail.Run.FinishedAt.Sub(detail.Run.StartedAt).Round(1e9).String()
	}
	renderPage(w, tmplDetail, detailData{
		Base: newBase(r, ""), Detail: detail, Counts: countSeverities(detail), Duration: duration,
	})
}
