// Package ratelimit implementa el backoff exponencial con jitter compartido
// por providers/ y scanner/ — ver spec/05-reglas-de-negocio.md.
package ratelimit

import (
	"context"
	"math/rand"
	"sync"
	"time"
)

// Limiter guarda el delay actual por key (provider u host), sin bloquear
// nada por sí mismo — solo lleva la cuenta; quien lo usa decide cuándo
// esperar ese delay.
type Limiter struct {
	min time.Duration
	max time.Duration

	mu     sync.Mutex
	delays map[string]time.Duration
}

// New crea un Limiter con el delay mínimo y máximo permitidos.
func New(min, max time.Duration) *Limiter {
	return &Limiter{min: min, max: max, delays: make(map[string]time.Duration)}
}

// Delay devuelve el delay actual para key, sin esperar. Una key nueva
// arranca en el mínimo.
func (l *Limiter) Delay(key string) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if d, ok := l.delays[key]; ok {
		return d
	}
	return l.min
}

// Wait espera Delay(key), pero a diferencia de un `time.Sleep(Delay(key))`
// a mano (el patrón que tenían todos los llamadores hasta encontrarse este
// bug, ver nota de desvío abajo) SÍ corta apenas ctx se cancela, devolviendo
// ctx.Err() en vez de esperar el delay completo.
//
// **Bug real encontrado en producción** (un run desde la web quedaba en
// status=running sin responder a "Cancelar" durante varios minutos, sin
// límite superior claro): esta era la interfaz que spec/02-arquitectura.md
// ya preveía desde el principio ("el seam es la interfaz pública del
// Limiter (algo como Wait(ctx, key)/RecordSuccess(key)/RecordFailure(key))")
// pero la implementación real terminó exponiendo solo `Delay(key)
// time.Duration` — cada uno de los ~10 call sites (recon/whois.go,
// recon/subdomains.go, providers/*.go, checks/dorking.go, checks/exposure.go,
// checks/threatintel.go) hacía `time.Sleep(limiter.Delay(key))` a mano, un
// `time.Sleep` común y silvestre que no mira ningún contexto. Con
// `min=1s/max=32s` (cli/serve.go) y una key compartida entre muchas
// llamadas de la misma corrida (ej. "whois", que usa tanto el WHOIS del
// propio Target como el de *cada* variante de checks/typosquat.go, en un
// loop secuencial), varios fallos reales seguidos empujan el delay hasta el
// tope de 32s y se queda ahí — cada `time.Sleep` subsiguiente bloqueaba
// hasta 32s totalmente ajeno a que el run ya hubiera sido cancelado, y con
// docenas de llamadas pendientes en el loop secuencial de typosquat, la
// demora total podía llegar a varios minutos sin que "Cancelar" tuviera
// ningún efecto visible hasta que esos Sleeps fueran terminando uno por
// uno. Confirmado con un repro mínimo antes de este fix (ver
// mapa-mental.md) — no se asumió, se midió.
func (l *Limiter) Wait(ctx context.Context, key string) error {
	d := l.Delay(key)
	if d <= 0 {
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// RecordFailure duplica el delay de key (backoff exponencial) con jitter
// aleatorio de ±25%, para no sincronizar reintentos entre workers
// concurrentes, capado a max — spec/05-reglas-de-negocio.md.
func (l *Limiter) RecordFailure(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	actual, ok := l.delays[key]
	if !ok {
		actual = l.min
	}
	duplicado := actual * 2
	jitter := 0.75 + rand.Float64()*0.5 // rango [0.75, 1.25]
	nuevo := time.Duration(float64(duplicado) * jitter)
	if nuevo > l.max {
		nuevo = l.max
	}
	l.delays[key] = nuevo
}

// RecordSuccess decae el delay de key gradualmente hacia el mínimo (×0.75)
// en vez de resetearlo de golpe a la velocidad máxima — para que un
// provider recién recuperado no reciba otra ráfaga inmediata que lo vuelva
// a tirar (spec/05-reglas-de-negocio.md).
func (l *Limiter) RecordSuccess(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()

	actual, ok := l.delays[key]
	if !ok {
		return // ya está en el mínimo, nada que decaer
	}
	nuevo := time.Duration(float64(actual) * 0.75)
	if nuevo < l.min {
		nuevo = l.min
	}
	l.delays[key] = nuevo
}
