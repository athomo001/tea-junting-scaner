package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

// LineKind distingue el tipo de línea del reporte — cada fase de
// spec/08-plan-de-implementacion.md agrega su propio tipo acá, nunca
// reestructura lo que ya existe.
type LineKind string

const (
	LineKindBanner  LineKind = "banner"
	LineKindAsset   LineKind = "asset"
	LineKindFinding LineKind = "finding"
	LineKindIntel   LineKind = "intel"
	LineKindSignal  LineKind = "signal"
	LineKindWarning LineKind = "warning"
	LineKindDone    LineKind = "done"
)

// Line es una entrada de la transcripción de consola compartida entre la
// vista en vivo (SSE), el TXT y el PDF — spec/03-modelo-de-datos.md. Icon y
// Label van separados (en vez de un único Text con el ícono ya embebido)
// porque cada renderer los usa distinto: text.go concatena Icon+Label tal
// cual, pdf.go en cambio dibuja su propia marca de color a partir de
// Severity — las fuentes core de fpdf (Helvetica/Times/Courier) no tienen
// glifos de emoji, así que no puede reusar el carácter de Icon directamente.
type Line struct {
	Kind LineKind
	Icon string
	// Label es el texto sin ícono. Text() lo antepone con Icon para
	// consumidores que solo quieren una línea de texto plana (text.go, SSE).
	Label string
	// Severity solo es significativo para LineKindSignal — permite que un
	// renderer elija color/estilo sin tener que parsear Icon.
	Severity domain.SignalSeverity
}

// Text devuelve la línea lista para imprimir: ícono + espacio + label, o
// solo el label si esta línea no tiene ícono asociado.
func (l Line) Text() string {
	if l.Icon == "" {
		return l.Label
	}
	return l.Icon + " " + l.Label
}

// BuildLines arma la lista ordenada de líneas a partir de un RunDetail ya
// completo (store.GetRunDetail) — spec/03-modelo-de-datos.md: "un solo tipo
// de datos interno arma una lista ordenada de líneas... a partir del JSON de
// un Run". El orden sigue, a grandes rasgos, el de ejecución real de
// spec/02-arquitectura.md ("El flujo de un run"): banner, intel/señales a
// nivel Target (whois, DMARC — lo primero que resuelve recon), y recién
// después el detalle por Asset (que depende de crt.sh/providers/scanner,
// posteriores en el flujo). Ninguna tabla guarda un timestamp por
// Finding/Signal individual, así que un orden estrictamente cronológico no
// es reconstruible después de los hechos — el orden por Asset (ID
// ascendente, ya lo deja así store.GetRunDetail) es la aproximación estable
// y determinista que se usa en su lugar.
func BuildLines(detail store.RunDetail) []Line {
	var lines []Line
	lines = append(lines, lineDeBanner(detail))

	// Inyectar diagnóstico de conectores OSINT en la parte superior
	lines = append(lines, Line{Kind: LineKindBanner, Label: "Estado de conectores OSINT:"})
	for _, stLine := range ObtenerEstadoConectores(detail) {
		lines = append(lines, Line{Kind: LineKindBanner, Label: stLine})
	}
	lines = append(lines, Line{Kind: LineKindBanner, Label: ""})

	for _, rec := range detail.IntelDelTarget {
		lines = append(lines, lineDeIntel(nil, rec))
	}
	for _, sg := range detail.SignalsDelTarget {
		lines = append(lines, lineDeSignal(nil, sg))
		if sg.Category == domain.SignalCategoryStorage {
			lines = append(lines, expandirBlobs(sg)...)
		} else if len(sg.Detail) > 0 {
			for _, detLine := range formatearDetail(sg.Detail) {
				lines = append(lines, Line{Kind: LineKindSignal, Icon: "", Label: detLine})
			}
		}
	}

	for _, ad := range detail.Assets {
		asset := ad.Asset
		lines = append(lines, lineDeAsset(asset))
		for _, f := range ad.Findings {
			lines = append(lines, lineDeFinding(asset, f))
		}
		for _, rec := range ad.Intel {
			lines = append(lines, lineDeIntel(&asset, rec))
		}
		for _, sg := range ad.Signals {
			lines = append(lines, lineDeSignal(&asset, sg))
			if sg.Category == domain.SignalCategoryStorage {
				lines = append(lines, expandirBlobs(sg)...)
			} else if len(sg.Detail) > 0 {
				for _, detLine := range formatearDetail(sg.Detail) {
					lines = append(lines, Line{Kind: LineKindSignal, Icon: "", Label: detLine})
				}
			}
		}
	}

	if detail.Run.Error != nil {
		lines = append(lines, Line{Kind: LineKindWarning, Icon: iconoAdvertencia, Label: fmt.Sprintf("Advertencias: %s", *detail.Run.Error)})
	}

	lines = append(lines, lineDeCierre(detail))
	return lines
}

type blobInfoReport struct {
	Path         string `json:"path"`
	LastModified string `json:"last_modified"`
	SizeHuman    string `json:"size_human"`
}

type bucketDetailReport struct {
	Proveedor  string           `json:"proveedor"`
	Bucket     string           `json:"bucket"`
	URL        string           `json:"url"`
	BucketHost string           `json:"bucket_host"`
	Blobs      []blobInfoReport `json:"blobs"`
}

// expandirBlobs recibe una Signal de tipo storage e inserta las líneas de sus blobs si existen.
func expandirBlobs(sg domain.Signal) []Line {
	var detail bucketDetailReport
	if err := json.Unmarshal(sg.Detail, &detail); err != nil {
		return nil
	}
	if len(detail.Blobs) == 0 {
		return nil
	}

	var lines []Line
	for _, b := range detail.Blobs {
		proveedorMapeado := detail.Proveedor
		switch strings.ToLower(detail.Proveedor) {
		case "s3":
			proveedorMapeado = "S3"
		case "azure":
			proveedorMapeado = "Azure"
		case "gcs":
			proveedorMapeado = "GCS"
		case "dos":
			proveedorMapeado = "Dos"
		}

		// Linea 1: El path del archivo
		lines = append(lines, Line{
			Kind:  LineKindSignal,
			Icon:  "",
			Label: b.Path,
		})
		// Linea 2: La fecha de modificacion
		lines = append(lines, Line{
			Kind:  LineKindSignal,
			Icon:  "",
			Label: fmt.Sprintf("File - %s", b.LastModified),
		})
		// Linea 3: El tipo, tamaño y host del bucket
		lines = append(lines, Line{
			Kind:  LineKindSignal,
			Icon:  "",
			Label: fmt.Sprintf("Type: %s | Size: %s | Bucket: %s", proveedorMapeado, b.SizeHuman, detail.BucketHost),
		})
	}
	return lines
}

// formatearDetail convierte el JSON del detalle de una señal en líneas de texto estructuradas y legibles.
func formatearDetail(detail []byte) []string {
	if len(detail) == 0 {
		return nil
	}

	// Intentar des-serializar como mapa para formatear pares clave-valor de forma limpia
	var m map[string]any
	if err := json.Unmarshal(detail, &m); err == nil && len(m) > 0 {
		var lines []string
		for k, v := range m {
			// Ignorar la clave blobs si la señal es de almacenamiento
			if k == "blobs" {
				continue
			}
			valStr := ""
			switch val := v.(type) {
			case string:
				valStr = val
			case []any:
				var items []string
				for _, it := range val {
					items = append(items, fmt.Sprintf("%v", it))
				}
				valStr = strings.Join(items, ", ")
			default:
				valStr = fmt.Sprintf("%v", val)
			}
			if valStr != "" {
				lines = append(lines, fmt.Sprintf("    %s: %s", k, valStr))
			}
		}
		return lines
	}

	// Si no es un mapa (por ejemplo, una lista), intentar pretty-printed indentado
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, detail, "    ", "  "); err == nil {
		lines := strings.Split(pretty.String(), "\n")
		var out []string
		for _, l := range lines {
			if strings.TrimSpace(l) != "" {
				out = append(out, "    "+l)
			}
		}
		return out
	}

	return nil
}

func lineDeBanner(detail store.RunDetail) Line {
	return Line{
		Kind: LineKindBanner,
		Label: fmt.Sprintf("Run #%d sobre %s (%s) — status: %s",
			detail.Run.ID, detail.Target.Value, detail.Target.Type, detail.Run.Status),
	}
}

// etiquetaAsset arma "hostname (ip)" con "-" como relleno para el campo que
// falte — mismo formato que ya usaba cli/run.go antes de esta fase.
func etiquetaAsset(a domain.Asset) string {
	host := "-"
	if a.Hostname != nil {
		host = *a.Hostname
	}
	ip := "-"
	if a.IP != nil {
		ip = *a.IP
	}
	return fmt.Sprintf("%s (%s)", host, ip)
}

func lineDeAsset(a domain.Asset) Line {
	return Line{
		Kind:  LineKindAsset,
		Label: fmt.Sprintf("Asset descubierto [%s]: %s", a.Source, etiquetaAsset(a)),
	}
}

func lineDeFinding(a domain.Asset, f domain.Finding) Line {
	titulo := ""
	if f.Titulo != nil && *f.Titulo != "" {
		titulo = " — " + *f.Titulo
	}
	return Line{
		Kind: LineKindFinding,
		Label: fmt.Sprintf("Puerto abierto en %s: [%s] %s (%d)%s",
			etiquetaAsset(a), f.Protocolo, f.URL, f.StatusHTTP, titulo),
	}
}

// lineDeIntel: asset nil indica intel a nivel Target (ej. whois).
func lineDeIntel(a *domain.Asset, rec domain.IntelRecord) Line {
	resumen := FormatearIntelSummary(string(rec.Provider), rec.Summary)
	if a == nil {
		return Line{Kind: LineKindIntel, Label: fmt.Sprintf("Intel [%s]: %s", rec.Provider, resumen)}
	}
	return Line{Kind: LineKindIntel, Label: fmt.Sprintf("Intel [%s] sobre %s: %s", rec.Provider, etiquetaAsset(*a), resumen)}
}

// lineDeSignal: asset nil indica señal a nivel Target (ej. DMARC del
// dominio).
func lineDeSignal(a *domain.Asset, sg domain.Signal) Line {
	icon := IconForSeverity(sg.Severity)
	if a == nil {
		return Line{Kind: LineKindSignal, Icon: icon, Severity: sg.Severity,
			Label: fmt.Sprintf("[%s/%s] %s", sg.Category, sg.Severity, sg.Title)}
	}
	return Line{Kind: LineKindSignal, Icon: icon, Severity: sg.Severity,
		Label: fmt.Sprintf("[%s/%s] %s sobre %s", sg.Category, sg.Severity, sg.Title, etiquetaAsset(*a))}
}

func lineDeCierre(detail store.RunDetail) Line {
	run := detail.Run
	conteos := contarSeverities(detail)
	duracion := "-"
	if run.FinishedAt != nil {
		duracion = run.FinishedAt.Sub(run.StartedAt).Round(1e9 /* segundo */).String()
	}
	return Line{
		Kind: LineKindDone,
		Icon: IconForRunStatus(run.Status, run.Error != nil),
		Label: fmt.Sprintf("Run #%d finalizado — status: %s | duración: %s | assets: %d | señales: %d (alta: %d, media: %d, baja: %d, info: %d)",
			run.ID, run.Status, duracion, len(detail.Assets),
			conteos.total, conteos.alta, conteos.media, conteos.baja, conteos.info),
	}
}

type conteoSeverities struct {
	total, alta, media, baja, info int
}

func contarSeverities(detail store.RunDetail) conteoSeverities {
	var c conteoSeverities
	contar := func(sg domain.Signal) {
		c.total++
		switch sg.Severity {
		case domain.SeverityHigh:
			c.alta++
		case domain.SeverityMedium:
			c.media++
		case domain.SeverityLow:
			c.baja++
		case domain.SeverityInfo:
			c.info++
		}
	}
	for _, sg := range detail.SignalsDelTarget {
		contar(sg)
	}
	for _, ad := range detail.Assets {
		for _, sg := range ad.Signals {
			contar(sg)
		}
	}
	return c
}

// ObtenerEstadoConectores deduce el estado de los conectores OSINT en la corrida
func ObtenerEstadoConectores(detail store.RunDetail) []string {
	proveedores := []string{"shodan", "virustotal", "abuseipdb", "hunterio", "hibp", "dehashed"}
	var statusLines []string

	tieneRegistros := make(map[string]bool)
	tieneDatos := make(map[string]bool)

	// Revisar target intel
	for _, rec := range detail.IntelDelTarget {
		tieneRegistros[string(rec.Provider)] = true
		sumStr := string(rec.Summary)
		if len(rec.Summary) > 2 && sumStr != `{"org":"","isp":"","os":"","tags":null,"ports":null,"vulns":null}` &&
			sumStr != `{"emails_found":0}` && sumStr != `{"records_found":0}` &&
			sumStr != `{"malicious_votes":0}` && sumStr != `{"abuse_confidence_score":0}` {
			tieneDatos[string(rec.Provider)] = true
		}
	}
	// Revisar asset intel
	for _, ad := range detail.Assets {
		for _, rec := range ad.Intel {
			tieneRegistros[string(rec.Provider)] = true
			sumStr := string(rec.Summary)
			if len(rec.Summary) > 2 && sumStr != `{"org":"","isp":"","os":"","tags":null,"ports":null,"vulns":null}` &&
				sumStr != `{"emails_found":0}` && sumStr != `{"records_found":0}` &&
				sumStr != `{"malicious_votes":0}` && sumStr != `{"abuse_confidence_score":0}` {
				tieneDatos[string(rec.Provider)] = true
			}
		}
	}

	errStr := ""
	if detail.Run.Error != nil {
		errStr = strings.ToLower(*detail.Run.Error)
	}

	for _, p := range proveedores {
		consultado := false
		for _, pq := range detail.Run.ProvidersQueried {
			if pq == p {
				consultado = true
				break
			}
		}

		if !consultado {
			statusLines = append(statusLines, fmt.Sprintf("  %s: NO CONFIGURADO (falta API key)", p))
			continue
		}

		if strings.Contains(errStr, p+":") || strings.Contains(errStr, p+" ") {
			statusLines = append(statusLines, fmt.Sprintf("  %s: ERROR (falló la consulta, revisar advertencias)", p))
		} else if tieneDatos[p] {
			statusLines = append(statusLines, fmt.Sprintf("  %s: ACTIVO (datos obtenidos con éxito)", p))
		} else {
			statusLines = append(statusLines, fmt.Sprintf("  %s: ACTIVO (sin datos indexados para este objetivo)", p))
		}
	}

	return statusLines
}

// FormatearIntelSummary traduce un JSON de resumen de proveedor OSINT a texto plano amigable
func FormatearIntelSummary(provider string, summary []byte) string {
	if len(summary) == 0 {
		return ""
	}
	switch provider {
	case "shodan":
		var s struct {
			Org   string   `json:"org,omitempty"`
			ISP   string   `json:"isp,omitempty"`
			OS    string   `json:"os,omitempty"`
			Ports []int    `json:"ports,omitempty"`
			Vulns []string `json:"vulns,omitempty"`
		}
		if err := json.Unmarshal(summary, &s); err == nil {
			if len(s.Vulns) > 0 {
				texto := s.Vulns[0]
				if len(s.Vulns) > 1 {
					texto += fmt.Sprintf(" (+%d)", len(s.Vulns)-1)
				}
				return fmt.Sprintf("Vulnerabilidades: %s", texto)
			}
			if len(s.Ports) > 0 {
				var portsStr []string
				for _, p := range s.Ports {
					portsStr = append(portsStr, fmt.Sprintf("%d", p))
				}
				return fmt.Sprintf("puertos conocidos: %s", strings.Join(portsStr, ", "))
			}
			if s.Org != "" || s.ISP != "" {
				return fmt.Sprintf("Org: %s | ISP: %s", s.Org, s.ISP)
			}
			return "sin datos indexados"
		}
	case "virustotal":
		var s struct {
			MaliciousVotes int `json:"malicious_votes"`
		}
		if err := json.Unmarshal(summary, &s); err == nil {
			if s.MaliciousVotes > 0 {
				return fmt.Sprintf("%d votos maliciosos", s.MaliciousVotes)
			}
			return "sin votos maliciosos"
		}
	case "abuseipdb":
		var s struct {
			AbuseConfidenceScore int `json:"abuse_confidence_score"`
		}
		if err := json.Unmarshal(summary, &s); err == nil {
			return fmt.Sprintf("score de confianza de abuso: %d/100", s.AbuseConfidenceScore)
		}
	case "hunterio":
		var s struct {
			EmailsFound int `json:"emails_found"`
		}
		if err := json.Unmarshal(summary, &s); err == nil {
			return fmt.Sprintf("%d emails encontrados", s.EmailsFound)
		}
	case "hibp":
		var s struct {
			EmailsChecked  int `json:"emails_checked"`
			EmailsBreached int `json:"emails_breached"`
		}
		if err := json.Unmarshal(summary, &s); err == nil {
			if s.EmailsBreached > 0 {
				return fmt.Sprintf("%d/%d emails en brechas conocidas", s.EmailsBreached, s.EmailsChecked)
			}
			return "sin brechas conocidas"
		}
	case "dehashed":
		var s struct {
			RecordsFound int `json:"records_found"`
		}
		if err := json.Unmarshal(summary, &s); err == nil {
			if s.RecordsFound > 0 {
				return fmt.Sprintf("%d registros filtrados", s.RecordsFound)
			}
			return "sin registros filtrados"
		}
	}
	return string(summary)
}
