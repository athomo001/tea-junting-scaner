package ratelimit_test

import (
	"context"
	"testing"
	"time"

	"tjscan/internal/ratelimit"
)

func TestDelay_UnaKeyNuevaArrancaEnElMinimo(t *testing.T) {
	l := ratelimit.New(1*time.Second, 32*time.Second)

	if got := l.Delay("shodan"); got != 1*time.Second {
		t.Errorf("Delay = %v, se esperaba %v", got, 1*time.Second)
	}
}

func TestRecordFailure_DuplicaElDelayConJitterDelVeinticincoPorciento(t *testing.T) {
	l := ratelimit.New(1*time.Second, 32*time.Second)

	l.RecordFailure("shodan")
	got := l.Delay("shodan")

	// base 1s duplicado = 2s, jitter ±25% → rango [1.5s, 2.5s].
	minEsperado := 1500 * time.Millisecond
	maxEsperado := 2500 * time.Millisecond
	if got < minEsperado || got > maxEsperado {
		t.Errorf("Delay tras 1 fallo = %v, se esperaba entre %v y %v", got, minEsperado, maxEsperado)
	}
}

func TestRecordFailure_ElDelayNuncaSupereElMaximoTrasFallosRepetidos(t *testing.T) {
	l := ratelimit.New(1*time.Second, 10*time.Second)

	for i := 0; i < 10; i++ {
		l.RecordFailure("shodan")
	}

	if got := l.Delay("shodan"); got > 10*time.Second {
		t.Errorf("Delay tras 10 fallos = %v, no debería superar el máximo de %v", got, 10*time.Second)
	}
}

func TestRecordSuccess_DecaeElDelayGradualmenteEnVezDeResetearDeGolpe(t *testing.T) {
	l := ratelimit.New(1*time.Second, 32*time.Second)

	// Forzamos un delay alto sin pasar por el jitter aleatorio: 3 fallos
	// consecutivos garantizan que estemos bien por encima del mínimo.
	l.RecordFailure("shodan")
	l.RecordFailure("shodan")
	l.RecordFailure("shodan")
	antesDeExito := l.Delay("shodan")

	l.RecordSuccess("shodan")
	despuesDeExito := l.Delay("shodan")

	if despuesDeExito >= antesDeExito {
		t.Errorf("Delay tras éxito = %v, se esperaba menor que %v (antes del éxito)", despuesDeExito, antesDeExito)
	}
	if despuesDeExito <= 1*time.Second {
		t.Errorf("Delay tras un solo éxito = %v, no debería resetear de golpe al mínimo (%v)", despuesDeExito, 1*time.Second)
	}
}

// TestWait_CancelaDeInmediatoAunqueElDelaySeaLargo es la regresión del bug
// real: un run quedaba colgado indefinidamente porque el patrón usado en
// producción, time.Sleep(limiter.Delay(key)), no puede interrumpirse por
// cancelación de contexto — Wait sí debe poder, devolviendo ctx.Err() sin
// esperar el delay completo.
func TestWait_CancelaDeInmediatoAunqueElDelaySeaLargo(t *testing.T) {
	l := ratelimit.New(200*time.Millisecond, 2*time.Second)

	// Forzamos varios fallos consecutivos para empujar el delay cerca del
	// máximo (2s) — el mismo mecanismo que en producción, tras varios
	// fallos reales de WHOIS/RDAP, llevaba el delay a los 32s de cap.
	for i := 0; i < 6; i++ {
		l.RecordFailure("whois")
	}
	if d := l.Delay("whois"); d < 1*time.Second {
		t.Fatalf("precondición: Delay tras 6 fallos = %v, se esperaba un delay grande para que el test sea significativo", d)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	inicio := time.Now()
	err := l.Wait(ctx, "whois")
	transcurrido := time.Since(inicio)

	if err == nil {
		t.Fatal("Wait con contexto ya cancelado = nil, se esperaba context.Canceled")
	}
	if transcurrido > 100*time.Millisecond {
		t.Errorf("Wait tardó %v en retornar tras cancelación, se esperaba que retornara casi de inmediato (bug real: bloqueaba el delay completo)", transcurrido)
	}
}

// TestWait_EsperaElDelayCompletoCuandoNoHayCancelacion confirma que Wait
// sigue respetando el rate limit en el caso normal (sin cancelación) —
// evita que el fix de cancelación rompa el comportamiento de backoff.
func TestWait_EsperaElDelayCompletoCuandoNoHayCancelacion(t *testing.T) {
	l := ratelimit.New(50*time.Millisecond, 1*time.Second)

	inicio := time.Now()
	err := l.Wait(context.Background(), "shodan")
	transcurrido := time.Since(inicio)

	if err != nil {
		t.Fatalf("Wait sin cancelación = %v, se esperaba nil", err)
	}
	if transcurrido < 50*time.Millisecond {
		t.Errorf("Wait retornó tras %v, se esperaba esperar al menos el delay mínimo (%v)", transcurrido, 50*time.Millisecond)
	}
}
