package report

import (
	"encoding/json"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

// Los tipos *JSON de este archivo son la proyección a JSON de
// store.RunDetail — spec/03-modelo-de-datos.md, "Formato de exportación
// JSON". Es el cuarto formato de export junto con TXT/CSV/PDF (los otros
// tres archivos de este paquete): vive acá, no en api/ ni en cli/, para que
// GET /api/v1/runs/{id}, GET /api/v1/runs/{id}/export?format=json y
// `tjscan run/show --output *.json` compartan una sola fuente de verdad en
// vez de cada capa armando su propia vista.

type TargetJSON struct {
	ID    int64  `json:"id"`
	Value string `json:"value"`
	Type  string `json:"type"`
}

type RunJSON struct {
	ID                int64      `json:"id"`
	StartedAt         time.Time  `json:"started_at"`
	FinishedAt        *time.Time `json:"finished_at"`
	Status            string     `json:"status"`
	Error             *string    `json:"error"`
	ProvidersQueried  []string   `json:"providers_queried"`
	ChecksSelected    []string   `json:"checks_selected"`
	ActiveScanEnabled bool       `json:"active_scan_enabled"`
	PortProfile       *string    `json:"port_profile"`
	CacheMode         string     `json:"cache_mode"`
}

type FindingJSON struct {
	Port         int     `json:"port"`
	Protocolo    string  `json:"protocolo"`
	URL          string  `json:"url"`
	StatusHTTP   int     `json:"status_http"`
	Titulo       *string `json:"titulo"`
	ServerHeader *string `json:"server_header"`
}

type IntelJSON struct {
	Provider  string          `json:"provider"`
	Summary   json.RawMessage `json:"summary"`
	FromCache bool            `json:"from_cache"`
}

type SignalJSON struct {
	Category string `json:"category"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Passive  bool   `json:"passive"`
	// Port/Service solo se completan para category=="exposed_ports"
	// (checks.CheckPuertoExpuesto): extraídos de Signal.Detail para que web/
	// pueda armar la tabla de puertos (templates/detail.html) sin tener que
	// parsear ese JSON crudo del lado del template.
	Port    *int    `json:"port,omitempty"`
	Service *string `json:"service,omitempty"`
	// Detail es el JSON crudo de Signal.Detail, sin interpretar — spec/06-ui-ux.md
	// (pantalla 4) pide mostrarlo "colapsado por defecto" junto a cada señal.
	// Antes de esto no viajaba a la web en absoluto (solo Category/Severity/
	// Title), así que el detalle real de una señal (qué CVE, qué cookie sin
	// SameSite, qué variante de typosquatting, cuántos días para expirar un
	// certificado) era invisible en la interfaz aunque estuviera guardado.
	Detail json.RawMessage `json:"detail,omitempty"`
}

type AssetJSON struct {
	Hostname *string       `json:"hostname"`
	IP       *string       `json:"ip"`
	Source   string        `json:"source"`
	Findings []FindingJSON `json:"findings"`
	Intel    []IntelJSON   `json:"intel"`
	Signals  []SignalJSON  `json:"signals"`
}

// RunDetailJSON es el Run completo, listo para serializar tal cual con
// encoding/json — mismo shape que el ejemplo de spec/03-modelo-de-datos.md.
type RunDetailJSON struct {
	Target           TargetJSON   `json:"target"`
	Run              RunJSON      `json:"run"`
	Assets           []AssetJSON  `json:"assets"`
	SignalsDelTarget []SignalJSON `json:"signals_del_target"`
	IntelDelTarget   []IntelJSON  `json:"intel_del_target"`
}

// signalToJSON proyecta un domain.Signal, agregando Port/Service cuando la
// categoría es "exposed_ports" — checks.CheckPuertoExpuesto (internal/checks
// /exposedports.go) guarda el puerto/servicio en Detail (JSON crudo,
// {"puerto":N,"servicio":"..."}) porque domain.Signal no tiene esos campos
// tipados; se decodifican acá, al armar la proyección pública, en vez de en
// domain (que se mantiene como el schema mínimo compartido por todos los
// checks) o en el template de web/ (que no debería parsear JSON crudo).
func signalToJSON(sg domain.Signal) SignalJSON {
	sj := SignalJSON{Category: string(sg.Category), Severity: string(sg.Severity), Title: sg.Title, Passive: sg.Passive, Detail: json.RawMessage(sg.Detail)}
	if sg.Category == domain.SignalCategoryExposedPorts {
		var d struct {
			Puerto   int    `json:"puerto"`
			Servicio string `json:"servicio"`
		}
		if err := json.Unmarshal(sg.Detail, &d); err == nil && d.Puerto != 0 {
			sj.Port = &d.Puerto
			sj.Service = &d.Servicio
		}
	}
	return sj
}

// ToRunDetailJSON proyecta un store.RunDetail a su forma serializable.
func ToRunDetailJSON(detail store.RunDetail) RunDetailJSON {
	view := RunDetailJSON{
		Target: TargetJSON{ID: detail.Target.ID, Value: detail.Target.Value, Type: string(detail.Target.Type)},
		Run: RunJSON{
			ID: detail.Run.ID, StartedAt: detail.Run.StartedAt, FinishedAt: detail.Run.FinishedAt,
			Status: string(detail.Run.Status), Error: detail.Run.Error,
			ProvidersQueried: detail.Run.ProvidersQueried, ChecksSelected: detail.Run.ChecksSelected,
			ActiveScanEnabled: detail.Run.ActiveScanEnabled, PortProfile: detail.Run.PortProfile,
			CacheMode: string(detail.Run.CacheMode),
		},
	}
	for _, ad := range detail.Assets {
		av := AssetJSON{Hostname: ad.Asset.Hostname, IP: ad.Asset.IP, Source: string(ad.Asset.Source)}
		for _, f := range ad.Findings {
			av.Findings = append(av.Findings, FindingJSON{
				Port: f.Port, Protocolo: f.Protocolo, URL: f.URL, StatusHTTP: f.StatusHTTP,
				Titulo: f.Titulo, ServerHeader: f.ServerHeader,
			})
		}
		for _, rec := range ad.Intel {
			av.Intel = append(av.Intel, IntelJSON{Provider: string(rec.Provider), Summary: json.RawMessage(rec.Summary), FromCache: rec.FromCache})
		}
		for _, sg := range ad.Signals {
			av.Signals = append(av.Signals, signalToJSON(sg))
		}
		view.Assets = append(view.Assets, av)
	}
	for _, sg := range detail.SignalsDelTarget {
		view.SignalsDelTarget = append(view.SignalsDelTarget, signalToJSON(sg))
	}
	for _, rec := range detail.IntelDelTarget {
		view.IntelDelTarget = append(view.IntelDelTarget, IntelJSON{Provider: string(rec.Provider), Summary: json.RawMessage(rec.Summary), FromCache: rec.FromCache})
	}
	return view
}

// RenderJSON serializa el RunDetail al formato de export JSON, indentado
// (pensado también para `--output *.json`, donde un humano puede abrir el
// archivo directamente).
func RenderJSON(detail store.RunDetail) ([]byte, error) {
	return json.MarshalIndent(ToRunDetailJSON(detail), "", "  ")
}
