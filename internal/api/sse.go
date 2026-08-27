package api

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/report"
	"tjscan/internal/store"
)

// defaultSSEPollInterval es cada cuánto GET /api/v1/runs/{id}/events sondea
// el store por filas nuevas — Fase 7, "vista en vivo". No hay un bus de
// eventos en memoria conectado a runner.RunPassive (que corre en su propia
// goroutine, ver handleCreateRun en handlers_runs.go): en vez de
// instrumentar cada paso interno de RunPassive con un canal de eventos
// (cambio invasivo a una función ya extensamente testeada en fases
// anteriores), este endpoint sondea lo que runner ya persiste normalmente —
// un Asset/Finding/IntelRecord/Signal nuevo aparece acá con, como máximo,
// un intervalo de sondeo de demora respecto de cuándo runner lo escribió,
// sin tener que tocar run.go/providers.go/checks.go/scan.go. Decisión de
// diseño documentada acá (no un desvío descubierto a mitad de
// implementación, spec/08-plan-de-implementacion.md) — ver mapa-mental.md
// para el resto de las notas de esta fase.
const defaultSSEPollInterval = 500 * time.Millisecond

// sseWatermarks lleva el último ID visto de cada tabla para una conexión SSE
// puntual — determina qué filas son nuevas en cada sondeo sin reprocesar lo
// ya emitido. Los IDs son autoincrementales, así que "mayor que el último
// visto" alcanza sin guardar el resto de la fila.
type sseWatermarks struct {
	asset, finding, intel, signal int64
}

func handleRunEvents(s *store.Store) http.HandlerFunc {
	return handleRunEventsInterval(s, defaultSSEPollInterval)
}

// handleRunEventsInterval permite un intervalo de sondeo inyectable — los
// tests usan uno chico para no depender de esperar defaultSSEPollInterval
// real (mismo criterio de testabilidad que el resto del proyecto:
// nunca-tiempo-real-en-tests).
func handleRunEventsInterval(s *store.Store, pollInterval time.Duration) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := parseRunID(r)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_run_id", err.Error())
			return
		}
		if _, err := s.GetRun(r.Context(), id); err != nil {
			writeError(w, http.StatusNotFound, "run_not_found", fmt.Sprintf("run %d no encontrado", id))
			return
		}
		flusher, ok := w.(http.Flusher)
		if !ok {
			writeError(w, http.StatusInternalServerError, "internal_error", "streaming no soportado")
			return
		}

		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("Connection", "keep-alive")
		w.WriteHeader(http.StatusOK)
		flusher.Flush()

		ctx := r.Context()
		ticker := time.NewTicker(pollInterval)
		defer ticker.Stop()

		var wm sseWatermarks
		for {
			run, err := s.GetRun(ctx, id)
			if err != nil {
				return
			}
			if err := emitirNovedades(ctx, s, w, flusher, run, &wm); err != nil {
				return // el cliente cortó la conexión — nada más para hacer
			}

			if run.Status != domain.RunStatusRunning {
				emitirDone(w, flusher, run)
				return
			}

			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}
}

// emitirNovedades sondea assets/findings/intel/signals de este Run y emite
// un evento SSE por cada fila con ID mayor al último visto en wm. Los
// assets se filtran a los descubiertos por *este* run (first_seen_run_id) —
// ListAssetsByTarget trae todo el historial del Target, no solo el de esta
// corrida. Un error de lectura de alguna de las cuatro tablas no aborta el
// sondeo entero (best-effort, mismo criterio que runner: un fallo puntual no
// debería cortar la vista en vivo del resto) — solo un error de escritura al
// cliente (conexión cortada) hace que la función devuelva error.
func emitirNovedades(ctx context.Context, s *store.Store, w http.ResponseWriter, flusher http.Flusher, run domain.Run, wm *sseWatermarks) error {
	hubo := false

	if assets, err := s.ListAssetsByTarget(ctx, run.TargetID); err == nil {
		for _, a := range assets {
			if a.FirstSeenRunID != run.ID || a.ID <= wm.asset {
				continue
			}
			if err := escribirEvento(w, "asset", lineDeAssetSSE(a)); err != nil {
				return err
			}
			hubo = true
			wm.asset = a.ID
		}
	}

	if findings, err := s.ListFindingsByRun(ctx, run.ID); err == nil {
		for _, f := range findings {
			if f.ID <= wm.finding {
				continue
			}
			if err := escribirEvento(w, "finding", lineDeFindingSSE(f)); err != nil {
				return err
			}
			hubo = true
			wm.finding = f.ID
		}
	}

	if intel, err := s.ListIntelRecordsByRun(ctx, run.ID); err == nil {
		for _, rec := range intel {
			if rec.ID <= wm.intel {
				continue
			}
			if err := escribirEvento(w, "intel", lineDeIntelSSE(rec)); err != nil {
				return err
			}
			hubo = true
			wm.intel = rec.ID
		}
	}

	if signals, err := s.ListSignalsByRunAll(ctx, run.ID); err == nil {
		for _, sg := range signals {
			if sg.ID <= wm.signal {
				continue
			}
			if err := escribirEvento(w, "signal", lineDeSignalSSE(sg)); err != nil {
				return err
			}
			hubo = true
			wm.signal = sg.ID
		}
	}

	if hubo {
		flusher.Flush()
	}
	return nil
}

func emitirDone(w http.ResponseWriter, flusher http.Flusher, run domain.Run) {
	line := report.Line{
		Kind:  report.LineKindDone,
		Icon:  report.IconForRunStatus(run.Status, run.Error != nil),
		Label: fmt.Sprintf("Run #%d finalizado — status: %s", run.ID, run.Status),
	}
	escribirEvento(w, "done", line)
	flusher.Flush()
}

// escribirEvento serializa una report.Line como evento SSE
// (`event: <kind>\ndata: <fragmento html>\n\n`) — el payload es HTML, no
// JSON: spec/06-ui-ux.md pide explícitamente que el panel de consola use
// `hx-swap="beforeend"` de htmx para ir agregando líneas al final sin
// re-renderizar lo ya escrito, y la extensión SSE de htmx inserta el body
// del evento tal cual como HTML — el "dato" de este endpoint es
// conceptualmente una línea de consola ya redactada, no un recurso de API
// para que un cliente programático la reinterprete (a diferencia del resto
// de /api/v1, que sí es JSON puro). l.Text() ya combina ícono+label
// (report.Line, Fase 7); se escapa por si un título/summary scrapeado de un
// sitio de terceros trae HTML. Devuelve error solo si la escritura al
// cliente falla (conexión cortada).
func escribirEvento(w http.ResponseWriter, event string, l report.Line) error {
	class := "line"
	if l.Severity != "" {
		class += " sev-" + string(l.Severity)
	}
	_, err := fmt.Fprintf(w, "event: %s\ndata: <div class=\"%s\">%s</div>\n\n", event, class, html.EscapeString(l.Text()))
	return err
}

// Las siguientes lineDe*SSE construyen un report.Line para una sola fila
// recién aparecida — a diferencia de report.BuildLines (que arma el
// transcript agrupado por asset de un Run ya cerrado, spec/03-modelo-de-datos.md),
// acá no se resuelve el hostname/IP del Asset dueño de cada Finding/Intel/
// Signal: haría falta una consulta extra por fila en cada sondeo, y esta
// vista es deliberadamente el feed rápido de "algo nuevo apareció", no el
// reporte final prolijo (eso lo cubre el export TXT/PDF una vez que el Run
// cierra). Comparten el mismo mapa de íconos que el resto del reporte
// (report.IconForSeverity) — spec: "ningún renderer elige su propio ícono".
func lineDeAssetSSE(a domain.Asset) report.Line {
	host, ip := "-", "-"
	if a.Hostname != nil {
		host = *a.Hostname
	}
	if a.IP != nil {
		ip = *a.IP
	}
	return report.Line{Kind: report.LineKindAsset, Label: fmt.Sprintf("Asset descubierto [%s]: %s (%s)", a.Source, host, ip)}
}

func lineDeFindingSSE(f domain.Finding) report.Line {
	titulo := ""
	if f.Titulo != nil && *f.Titulo != "" {
		titulo = " — " + *f.Titulo
	}
	return report.Line{Kind: report.LineKindFinding, Label: fmt.Sprintf("Puerto abierto: [%s] %s (%d)%s", f.Protocolo, f.URL, f.StatusHTTP, titulo)}
}

func lineDeIntelSSE(rec domain.IntelRecord) report.Line {
	return report.Line{Kind: report.LineKindIntel, Label: fmt.Sprintf("Intel [%s]: %s", rec.Provider, string(rec.Summary))}
}

func lineDeSignalSSE(sg domain.Signal) report.Line {
	return report.Line{
		Kind: report.LineKindSignal, Icon: report.IconForSeverity(sg.Severity), Severity: sg.Severity,
		Label: fmt.Sprintf("[%s/%s] %s", sg.Category, sg.Severity, sg.Title),
	}
}
