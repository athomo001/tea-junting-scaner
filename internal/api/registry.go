package api

import (
	"context"
	"sync"
)

// runRegistry lleva, por run_id, el CancelFunc del contexto en el que corre
// esa investigación en background (handleCreateRun, Fase 7) — permite a
// POST /api/v1/runs/{id}/cancel (spec/04-api-y-cli.md) cortar una corrida en
// curso. Vive en memoria del proceso, no en la base: si el proceso se
// reinicia, un Run que haya quedado "running" pierde su entrada acá (sigue
// consultable/exportable vía store, solo deja de poder cancelarse desde
// este proceso puntual) — aceptable para una herramienta ad-hoc de un solo
// proceso (spec/02-arquitectura.md, "Nota técnica: red del contenedor").
type runRegistry struct {
	mu      sync.Mutex
	cancels map[int64]context.CancelFunc
}

func newRunRegistry() *runRegistry {
	return &runRegistry{cancels: make(map[int64]context.CancelFunc)}
}

func (r *runRegistry) register(runID int64, cancel context.CancelFunc) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.cancels[runID] = cancel
}

func (r *runRegistry) unregister(runID int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.cancels, runID)
}

// cancel invoca el CancelFunc de runID si esta corrida sigue en curso en
// este proceso, y lo desregistra. Devuelve false si no hay ninguna entrada
// (ya terminó, o nunca corrió acá).
func (r *runRegistry) cancel(runID int64) bool {
	r.mu.Lock()
	cancelFunc, ok := r.cancels[runID]
	if ok {
		delete(r.cancels, runID)
	}
	r.mu.Unlock()
	if !ok {
		return false
	}
	cancelFunc()
	return true
}
