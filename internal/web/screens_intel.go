package web

import (
	"encoding/json"
	"strconv"
)

// intelBadgeView es el resumen legible de un IntelRecord — spec/06-ui-ux.md
// (pantalla 4) pide mostrar "Shodan: CVE-2024-... en rojo", "VirusTotal: 2
// votos maliciosos", "AbuseIPDB: score 0 en verde si es limpio" en vez de
// solo el nombre del provider con el JSON crudo al lado. Class es una clase
// CSS ya lista para el template ("sev-high" | "status-ok" | "" para dato
// meramente informativo) — nunca decidida en el template mismo, mismo
// criterio que report/icons.go para severidad de Signal.
type intelBadgeView struct {
	Text  string
	Class string
}

// intelBadge decodifica el Summary normalizado de cada provider (ver los
// tipos *Summary de internal/providers/*.go — duplicados acá a propósito,
// mismo motivo que apiSignal/apiFinding: "web solo llama a api", nunca
// importa internal/providers directo) en un resumen de una línea. provider
// desconocido o Summary que no matchea ninguno de los shapes conocidos
// devuelve Text vacío — el template sigue mostrando el badge con el nombre
// del provider igual, solo sin el resumen adicional.
func intelBadge(provider string, raw json.RawMessage) intelBadgeView {
	switch provider {
	case "shodan":
		var s struct {
			Ports []int    `json:"ports"`
			Vulns []string `json:"vulns"`
		}
		json.Unmarshal(raw, &s)
		if len(s.Vulns) > 0 {
			texto := s.Vulns[0]
			if len(s.Vulns) > 1 {
				texto += " (+" + strconv.Itoa(len(s.Vulns)-1) + ")"
			}
			return intelBadgeView{Text: texto, Class: "sev-high"}
		}
		if len(s.Ports) > 0 {
			return intelBadgeView{Text: strconv.Itoa(len(s.Ports)) + " puertos conocidos"}
		}
		return intelBadgeView{Text: "sin datos indexados", Class: "muted"}
	case "virustotal":
		var s struct {
			MaliciousVotes int `json:"malicious_votes"`
		}
		json.Unmarshal(raw, &s)
		if s.MaliciousVotes > 0 {
			return intelBadgeView{Text: strconv.Itoa(s.MaliciousVotes) + " votos maliciosos", Class: "sev-high"}
		}
		return intelBadgeView{Text: "sin votos maliciosos", Class: "status-ok"}
	case "abuseipdb":
		var s struct {
			AbuseConfidenceScore int `json:"abuse_confidence_score"`
		}
		json.Unmarshal(raw, &s)
		if s.AbuseConfidenceScore == 0 {
			return intelBadgeView{Text: "score 0 (limpio)", Class: "status-ok"}
		}
		clase := "sev-medium"
		if s.AbuseConfidenceScore >= 50 {
			clase = "sev-high"
		}
		return intelBadgeView{Text: "score " + strconv.Itoa(s.AbuseConfidenceScore) + "/100", Class: clase}
	case "hunterio":
		var s struct {
			EmailsFound int `json:"emails_found"`
		}
		json.Unmarshal(raw, &s)
		return intelBadgeView{Text: strconv.Itoa(s.EmailsFound) + " emails encontrados"}
	case "hibp":
		var s struct {
			EmailsChecked  int `json:"emails_checked"`
			EmailsBreached int `json:"emails_breached"`
		}
		json.Unmarshal(raw, &s)
		if s.EmailsBreached > 0 {
			return intelBadgeView{Text: strconv.Itoa(s.EmailsBreached) + "/" + strconv.Itoa(s.EmailsChecked) + " emails en brechas conocidas", Class: "sev-high"}
		}
		return intelBadgeView{Text: "sin brechas conocidas", Class: "status-ok"}
	case "dehashed":
		var s struct {
			RecordsFound int `json:"records_found"`
		}
		json.Unmarshal(raw, &s)
		if s.RecordsFound > 0 {
			return intelBadgeView{Text: strconv.Itoa(s.RecordsFound) + " registros filtrados", Class: "sev-high"}
		}
		return intelBadgeView{Text: "sin registros filtrados", Class: "status-ok"}
	}
	return intelBadgeView{}
}
