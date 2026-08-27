package web

import "testing"

func strPtr(s string) *string { return &s }
func intPtr(n int) *int       { return &n }

func TestPortRows_CombinaFindingsYPuertosSensiblesOrdenadoPorPuerto(t *testing.T) {
	asset := apiAsset{
		Findings: []apiFinding{
			{Port: 8443, Protocolo: "https", StatusHTTP: 200},
			{Port: 80, Protocolo: "http", StatusHTTP: 200},
		},
		Signals: []apiSignal{
			{Category: "exposed_ports", Severity: "high", Title: "Puerto sensible expuesto: SSH (22)", Port: intPtr(22), Service: strPtr("SSH")},
			{Category: "email", Severity: "medium", Title: "DMARC ausente"}, // no es un puerto: se ignora
		},
	}

	rows := portRows(asset)
	if len(rows) != 3 {
		t.Fatalf("len(rows) = %d, se esperaba 3", len(rows))
	}
	if rows[0].Port != 22 || !rows[0].Sensitive || rows[0].Service != "ssh" {
		t.Errorf("rows[0] = %+v, se esperaba puerto 22 sensible ssh", rows[0])
	}
	if rows[1].Port != 80 || rows[1].Service != "http" || rows[1].IsHTTPS {
		t.Errorf("rows[1] = %+v, se esperaba puerto 80 http", rows[1])
	}
	if rows[2].Port != 8443 || rows[2].Service != "https-alt" || !rows[2].IsHTTPS {
		t.Errorf("rows[2] = %+v, se esperaba puerto 8443 https-alt", rows[2])
	}
}

func TestPortRows_AtaTLSNoteALasFilasHTTPS(t *testing.T) {
	asset := apiAsset{
		Findings: []apiFinding{{Port: 443, Protocolo: "https", StatusHTTP: 200}},
		Signals: []apiSignal{
			{Category: "tls", Severity: "medium", Title: "Certificado TLS vence en 10 días"},
			{Category: "tls", Severity: "high", Title: "Certificado TLS vencido"},
		},
	}

	rows := portRows(asset)
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, se esperaba 1", len(rows))
	}
	if rows[0].TLSSeverity != "high" {
		t.Errorf("TLSSeverity = %q, se esperaba \"high\" (la más severa)", rows[0].TLSSeverity)
	}
	if rows[0].TLSNote == "" {
		t.Error("TLSNote vacío, se esperaba el resumen de las señales tls")
	}
}

func TestPortRows_IgnoraSeñalesTLSInfoEnElResumen(t *testing.T) {
	asset := apiAsset{
		Findings: []apiFinding{{Port: 443, Protocolo: "https", StatusHTTP: 200}},
		Signals: []apiSignal{
			{Category: "tls", Severity: "info", Title: "Fingerprint TLS calculado"},
		},
	}

	rows := portRows(asset)
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, se esperaba 1", len(rows))
	}
	if rows[0].TLSNote != "" || rows[0].TLSSeverity != "" {
		t.Errorf("rows[0] = %+v, se esperaba TLSNote/TLSSeverity vacíos (solo hay una señal info)", rows[0])
	}
}

func TestPortRows_MuestraElInventarioDeVersionesTLSAunqueSeaInfo(t *testing.T) {
	asset := apiAsset{
		Findings: []apiFinding{{Port: 443, Protocolo: "https", StatusHTTP: 200}},
		Signals: []apiSignal{
			{Category: "tls", Severity: "info", Title: "Fingerprint TLS calculado"},
			{Category: "tls", Severity: "info", Title: "Versiones TLS soportadas: TLS 1.2, TLS 1.3"},
		},
	}

	rows := portRows(asset)
	if len(rows) != 1 {
		t.Fatalf("len(rows) = %d, se esperaba 1", len(rows))
	}
	if rows[0].TLSNote != "Versiones TLS soportadas: TLS 1.2, TLS 1.3" {
		t.Errorf("TLSNote = %q, se esperaba el inventario de versiones (sin el fingerprint)", rows[0].TLSNote)
	}
	if rows[0].TLSSeverity != "info" {
		t.Errorf("TLSSeverity = %q, se esperaba info", rows[0].TLSSeverity)
	}
}

func TestPortRows_SinFindingsNiPuertosSensibles_DevuelveVacio(t *testing.T) {
	rows := portRows(apiAsset{Signals: []apiSignal{{Category: "headers", Severity: "low", Title: "Falta CSP"}}})
	if len(rows) != 0 {
		t.Errorf("rows = %+v, se esperaba vacío", rows)
	}
}

func TestTLSChecked(t *testing.T) {
	casos := []struct {
		nombre            string
		activeScanEnabled bool
		checksSelected    []string
		esperado          bool
	}{
		{"escaneo activo apagado", false, []string{"all"}, false},
		{"activo con \"all\"", true, []string{"all"}, true},
		{"activo con tls explícito", true, []string{"ports", "tls"}, true},
		{"activo sin tls seleccionado", true, []string{"ports", "headers"}, false},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if got := tlsChecked(c.activeScanEnabled, c.checksSelected); got != c.esperado {
				t.Errorf("tlsChecked(%v, %v) = %v, se esperaba %v", c.activeScanEnabled, c.checksSelected, got, c.esperado)
			}
		})
	}
}
