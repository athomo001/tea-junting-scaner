package scanner

import (
	"context"
	"sync"
	"time"
)

// DefaultConcurrency es la concurrencia por defecto del escaneo activo —
// spec/05-reglas-de-negocio.md, "Timeouts y concurrencia".
const DefaultConcurrency = 50

// ScanTarget agrupa lo que el engine necesita para escanear un Asset: su IP
// ya validada/fijada + hostname (para el header Host/SNI, "" si el Asset es
// una IP pura) + los puertos a probar (ya resueltos al perfil elegido, ver
// profiles.go).
type ScanTarget struct {
	AssetID  int64
	IP       string
	Hostname string
	Puertos  []int
}

// EngineConfig agrupa concurrencia + timeouts del escaneo activo.
type EngineConfig struct {
	Concurrencia     int           // 0 usa DefaultConcurrency
	PrefilterTimeout time.Duration // 0 usa DefaultPrefilterTimeout
	HTTPProbe        HTTPProbeConfig
}

func (c EngineConfig) concurrencia() int {
	if c.Concurrencia > 0 {
		return c.Concurrencia
	}
	return DefaultConcurrency
}

func (c EngineConfig) prefilterTimeout() time.Duration {
	if c.PrefilterTimeout > 0 {
		return c.PrefilterTimeout
	}
	return DefaultPrefilterTimeout
}

// httpProbe rellena con los defaults de DefaultHTTPProbeConfig cualquier
// campo en cero de c.HTTPProbe — mismo criterio que concurrencia()/
// prefilterTimeout(): un EngineConfig{} armado a mano (sin pasar por
// runner.Deps.httpProbeConfig(), que ya rellena todo) no debería hacer que
// Probe falle instantáneamente con "context deadline exceeded" por un
// TotalTimeout en cero.
func (c EngineConfig) httpProbe() HTTPProbeConfig {
	def := DefaultHTTPProbeConfig()
	p := c.HTTPProbe
	if p.ConnTimeout <= 0 {
		p.ConnTimeout = def.ConnTimeout
	}
	if p.HeaderTimeout <= 0 {
		p.HeaderTimeout = def.HeaderTimeout
	}
	if p.TotalTimeout <= 0 {
		p.TotalTimeout = def.TotalTimeout
	}
	return p
}

// FindingResult es un IP:puerto que pasó el pre-filtro y respondió HTTP —
// el llamador (internal/runner) arma el domain.Finding completo (RunID).
type FindingResult struct {
	AssetID int64
	ProbeResult
}

// PuertoAbiertoSinHTTP es un IP:puerto que pasó el pre-filtro TCP
// (PuertoAbierto) pero no respondió como servidor HTTP — el caso típico es
// un servicio no-web (SSH/RDP/una base de datos/etc., cualquiera de los
// puertos de configs/ports.default.yaml sección "extendidos" que no habla
// HTTP). Antes de esto esos puertos se descartaban en silencio junto con los
// que de verdad estaban cerrados/filtrados — sin distinguir "cerrado" de
// "abierto pero no-HTTP", perdiendo evidencia real de un servicio expuesto
// (spec/07-superficie-de-amenaza.md sección C).
type PuertoAbiertoSinHTTP struct {
	AssetID int64
	Puerto  int
}

type trabajo struct {
	target ScanTarget
	puerto int
}

// Escanear corre el pre-filtro TCP + fingerprint HTTP sobre cada
// IP:puerto de targets, en paralelo (acotado por cfg.Concurrencia) — ningún
// puerto llega al fingerprint HTTP sin pasar antes por el pre-filtro
// (spec/05-reglas-de-negocio.md, "Pre-filtro obligatorio antes de HTTP").
// Cancelable vía ctx: al cancelarse dejan de arrancarse trabajos nuevos,
// pero los que ya estaban en curso se dejan terminar y lo ya recolectado se
// devuelve igual (spec/05, "Cancelación": "conserva todo lo ya recolectado
// ... hasta ese punto").
func Escanear(ctx context.Context, targets []ScanTarget, cfg EngineConfig) ([]FindingResult, []PuertoAbiertoSinHTTP) {
	trabajos := make(chan trabajo)
	go func() {
		defer close(trabajos)
		for _, t := range targets {
			for _, puerto := range t.Puertos {
				select {
				case <-ctx.Done():
					return
				case trabajos <- trabajo{target: t, puerto: puerto}:
				}
			}
		}
	}()

	var mu sync.Mutex
	var resultados []FindingResult
	var sinHTTP []PuertoAbiertoSinHTTP
	var wg sync.WaitGroup
	for i := 0; i < cfg.concurrencia(); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for tr := range trabajos {
				if ctx.Err() != nil {
					continue // drena el canal sin arrancar más conexiones
				}
				r, estado := escanearUnPuerto(ctx, tr, cfg)
				switch estado {
				case estadoHTTP:
					mu.Lock()
					resultados = append(resultados, r)
					mu.Unlock()
				case estadoAbiertoSinHTTP:
					mu.Lock()
					sinHTTP = append(sinHTTP, PuertoAbiertoSinHTTP{AssetID: tr.target.AssetID, Puerto: tr.puerto})
					mu.Unlock()
				case estadoCerrado:
					// ni abrió la conexión TCP: no es evidencia de nada.
				}
			}
		}()
	}
	wg.Wait()

	return resultados, sinHTTP
}

type estadoPuerto int

const (
	estadoCerrado estadoPuerto = iota
	estadoHTTP
	estadoAbiertoSinHTTP
)

// escanearUnPuerto aplica el pre-filtro y, si pasa, el fingerprint HTTP a un
// único IP:puerto — distingue los 3 estados posibles (cerrado/filtrado vs.
// abierto sin HTTP vs. HTTP real) en vez de colapsar los dos últimos en un
// solo "no sirvió", que perdía la evidencia de un servicio no-web expuesto.
func escanearUnPuerto(ctx context.Context, tr trabajo, cfg EngineConfig) (FindingResult, estadoPuerto) {
	// PuertoAbierto ya aplica su propio timeout vía net.Dialer.Timeout, no
	// hace falta envolver ctx de nuevo acá.
	if !PuertoAbierto(ctx, tr.target.IP, tr.puerto, cfg.prefilterTimeout()) {
		return FindingResult{}, estadoCerrado
	}

	protocolo := "http"
	if EsPuertoTLS(tr.puerto) {
		protocolo = "https"
	}
	httpProbeCfg := cfg.httpProbe()
	// El TotalTimeout queda acotado dos veces (acá y de nuevo dentro de
	// Probe vía http.Client.Timeout) — no es una redundancia accidental:
	// envolver ctx acá es lo que hace que este Probe puntual también corte
	// si el ctx del run entero se cancela (Ctrl+C) antes de agotar su
	// propio TotalTimeout, algo que http.Client.Timeout por sí solo no
	// lograría si se le pasara el ctx padre directo sin este wrapper.
	probeCtx, cancel := context.WithTimeout(ctx, httpProbeCfg.TotalTimeout)
	defer cancel()
	res, err := Probe(probeCtx, tr.target.IP, tr.puerto, tr.target.Hostname, protocolo, httpProbeCfg)
	if err != nil {
		return FindingResult{}, estadoAbiertoSinHTTP
	}
	return FindingResult{AssetID: tr.target.AssetID, ProbeResult: res}, estadoHTTP
}
