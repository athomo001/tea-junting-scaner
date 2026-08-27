package web

import (
	"fmt"
	"sort"
	"strings"
)

// portRow es una fila de la tabla "Puertos/servicios" de templates/detail.html
// — la vista que pidió el usuario "fácil de ver como nmap, no como hoy" en
// vez de la lista plana de URLs que había antes (un Finding por línea, sin
// alinear puerto/estado/servicio en columnas). Junta dos fuentes que hoy
// viven separadas en la API: apiFinding (puertos que hablan HTTP/HTTPS) y
// las apiSignal categoría "exposed_ports" (puertos sensibles sin HTTP, ej.
// SSH/RDP/MySQL — antes solo aparecían mezclados en la lista genérica de
// señales, invisibles como "puerto abierto").
type portRow struct {
	Port        int
	Proto       string
	Service     string
	Detail      string
	IsHTTPS     bool
	Sensitive   bool
	Severity    string
	TLSNote     string
	TLSSeverity string
}

// nombresPuertoConocidos son los nombres de servicio que nmap ya muestra por
// default (vía /etc/services) para los puertos más comunes — se listan a
// mano en vez de vendorizar ese archivo completo porque acá solo hace falta
// una etiqueta legible para un puñado de puertos típicos, no una resolución
// exhaustiva.
var nombresPuertoConocidos = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
	80: "http", 110: "pop3", 143: "imap", 161: "snmp", 389: "ldap",
	443: "https", 445: "smb", 465: "smtps", 587: "smtp-submission",
	993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle-db",
	2049: "nfs", 3000: "http-alt", 3306: "mysql", 3389: "rdp",
	5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http-alt",
	8080: "http-proxy", 8443: "https-alt", 8888: "http-alt",
	9200: "elasticsearch", 27017: "mongodb",
}

func nombrePuerto(port int, protocolo string) string {
	if nombre, ok := nombresPuertoConocidos[port]; ok {
		return nombre
	}
	if protocolo != "" {
		return protocolo
	}
	return "?"
}

func findingDetail(f apiFinding) string {
	partes := []string{fmt.Sprintf("HTTP %d", f.StatusHTTP)}
	if f.Titulo != nil && *f.Titulo != "" {
		partes = append(partes, *f.Titulo)
	}
	if f.ServerHeader != nil && *f.ServerHeader != "" {
		partes = append(partes, *f.ServerHeader)
	}
	return strings.Join(partes, " — ")
}

var severityRank = map[string]int{"info": 0, "low": 1, "medium": 2, "high": 3}

// tlsSummary junta todas las señales categoría "tls" de un asset en una sola
// nota (Signal no tiene un puerto propio — spec/03-modelo-de-datos.md solo
// le da AssetID — así que se le atribuye a todas las filas HTTPS de ese
// asset, que en la práctica casi siempre es una sola). Excluye puntualmente
// "Fingerprint TLS calculado" (checks.CalcularFingerprintTLS, corre siempre
// que corren los checks TLS activos): es un dato de correlación entre
// hosts, no algo que el usuario necesite ver junto al puerto — el resto,
// incluida la señal informativa "Versiones TLS soportadas: ..." (siempre
// presente si el handshake funcionó, aunque no haya nada débil), sí se
// muestra siempre: es exactamente el detalle ("¿cuál TLS, 1.0? ¿1.2?") que
// antes faltaba en esta columna.
func tlsSummary(signals []apiSignal) (nota string, severidad string) {
	var titulos []string
	for _, sg := range signals {
		if sg.Category != "tls" || strings.HasPrefix(sg.Title, "Fingerprint TLS") {
			continue
		}
		titulos = append(titulos, sg.Title)
		if severidad == "" || severityRank[sg.Severity] > severityRank[severidad] {
			severidad = sg.Severity
		}
	}
	return strings.Join(titulos, "; "), severidad
}

// portRows arma la tabla de puertos de un asset — registrada en funcMap
// (handlers.go) para que detail.html la invoque como {{range (portRows .)}}
// dentro de un {{range .Detail.Assets}}.
func portRows(a apiAsset) []portRow {
	tlsNota, tlsSeveridad := tlsSummary(a.Signals)

	var rows []portRow
	for _, f := range a.Findings {
		row := portRow{
			Port: f.Port, Proto: "tcp", Service: nombrePuerto(f.Port, f.Protocolo),
			Detail: findingDetail(f), IsHTTPS: f.Protocolo == "https",
		}
		if row.IsHTTPS {
			row.TLSNote, row.TLSSeverity = tlsNota, tlsSeveridad
		}
		rows = append(rows, row)
	}
	for _, sg := range a.Signals {
		if sg.Category != "exposed_ports" || sg.Port == nil {
			continue
		}
		servicio := "?"
		if sg.Service != nil && *sg.Service != "" {
			servicio = strings.ToLower(*sg.Service)
		}
		rows = append(rows, portRow{
			Port: *sg.Port, Proto: "tcp", Service: servicio,
			Detail: sg.Title, Sensitive: true, Severity: sg.Severity,
		})
	}

	sort.Slice(rows, func(i, j int) bool { return rows[i].Port < rows[j].Port })
	return rows
}

// tlsChecked indica si esta corrida efectivamente pudo haber corrido los
// checks TLS de internal/checks/tlsinspect.go — necesita escaneo activo
// habilitado y la categoría "tls" seleccionada (runner/scan.go). Sirve para
// que detail.html distinga "sin hallazgos porque se revisó y está bien" de
// "no se revisó" — mostrar lo primero cuando en realidad es lo segundo daría
// una falsa sensación de seguridad.
func tlsChecked(activeScanEnabled bool, checksSelected []string) bool {
	if !activeScanEnabled {
		return false
	}
	for _, c := range checksSelected {
		if c == "all" || c == "tls" {
			return true
		}
	}
	return false
}
