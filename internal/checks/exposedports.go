package checks

import (
	"encoding/json"
	"fmt"

	"tjscan/internal/domain"
)

// puertosSensibles nombra los puertos de configs/ports.default.yaml sección
// "extendidos" que corresponden a un servicio de administración/datos que
// nunca debería quedar expuesto a internet abierto — spec/07-superficie-de-amenaza.md
// sección C ("puertos sensibles"). No es la lista completa de "extendidos"
// (ej. SMTP/IMAP/POP3 se excluyen: son servicios de correo pensados para
// exponerse públicamente, a diferencia de un panel de administración remota
// o una base de datos).
var puertosSensibles = map[int]string{
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	161:   "SNMP",
	389:   "LDAP",
	445:   "SMB",
	1433:  "MSSQL",
	1521:  "Oracle DB",
	2049:  "NFS",
	3306:  "MySQL",
	3389:  "RDP",
	5432:  "PostgreSQL",
	5900:  "VNC",
	6379:  "Redis",
	9200:  "Elasticsearch",
	27017: "MongoDB",
}

// CheckPuertoExpuesto evalúa un único puerto que pasó el pre-filtro TCP pero
// no respondió como servidor HTTP (scanner.PuertoAbiertoSinHTTP) — si es uno
// de puertosSensibles, genera una Signal de severidad alta: a diferencia de
// un puerto HTTP (que al menos expone una superficie inspeccionable con el
// resto de los checks activos), un servicio de administración remota o una
// base de datos alcanzable desde internet es una exposición grave en sí
// misma, sin necesitar ningún hallazgo adicional. Devuelve la Signal vacía
// (zero value) si el puerto no está en la lista — el llamador debe chequear
// el segundo valor de retorno antes de usarla.
func CheckPuertoExpuesto(puerto int) (domain.Signal, bool) {
	nombre, ok := puertosSensibles[puerto]
	if !ok {
		return domain.Signal{}, false
	}
	detail, _ := json.Marshal(map[string]any{"puerto": puerto, "servicio": nombre})
	return domain.Signal{
		Category: domain.SignalCategoryExposedPorts, Severity: domain.SeverityHigh,
		Title: fmt.Sprintf("Puerto sensible expuesto: %s (%d)", nombre, puerto), Detail: detail, Passive: false,
	}, true
}
