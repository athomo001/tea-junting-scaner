package web

import "testing"

func TestIntelBadge(t *testing.T) {
	casos := []struct {
		nombre   string
		provider string
		raw      string
		texto    string
		clase    string
	}{
		{"shodan con CVE", "shodan", `{"vulns":["CVE-2024-1234","CVE-2024-5678"]}`, "CVE-2024-1234 (+1)", "sev-high"},
		{"shodan sin vulns con puertos", "shodan", `{"ports":[80,443]}`, "2 puertos conocidos", ""},
		{"virustotal con votos maliciosos", "virustotal", `{"malicious_votes":2}`, "2 votos maliciosos", "sev-high"},
		{"virustotal limpio", "virustotal", `{"malicious_votes":0}`, "sin votos maliciosos", "status-ok"},
		{"abuseipdb limpio", "abuseipdb", `{"abuse_confidence_score":0}`, "score 0 (limpio)", "status-ok"},
		{"abuseipdb score alto", "abuseipdb", `{"abuse_confidence_score":80}`, "score 80/100", "sev-high"},
		{"abuseipdb score bajo", "abuseipdb", `{"abuse_confidence_score":10}`, "score 10/100", "sev-medium"},
		{"hibp con brechas", "hibp", `{"emails_checked":3,"emails_breached":1}`, "1/3 emails en brechas conocidas", "sev-high"},
		{"hibp sin brechas", "hibp", `{"emails_checked":3,"emails_breached":0}`, "sin brechas conocidas", "status-ok"},
		{"dehashed con registros", "dehashed", `{"records_found":5}`, "5 registros filtrados", "sev-high"},
		{"provider desconocido", "otro", `{}`, "", ""},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			got := intelBadge(c.provider, []byte(c.raw))
			if got.Text != c.texto || got.Class != c.clase {
				t.Errorf("intelBadge(%q, %q) = %+v, se esperaba {%q, %q}", c.provider, c.raw, got, c.texto, c.clase)
			}
		})
	}
}
