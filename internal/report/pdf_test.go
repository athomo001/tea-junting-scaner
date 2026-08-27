package report_test

import (
	"bytes"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/report"
	"tjscan/internal/store"
)

// La salida de un generador de PDF no es estable byte a byte entre corridas
// (timestamps embebidos, IDs de objeto) — se valida por estructura
// (cabecera %PDF, tamaño no vacío, crece con más contenido), mismo criterio
// que spec/02-arquitectura.md fija para report/pdf.go.

func TestRenderPDF_DevuelveUnDocumentoPDFValido(t *testing.T) {
	detail := detalleDePrueba()

	got, err := report.RenderPDF(detail)
	if err != nil {
		t.Fatalf("RenderPDF: %v", err)
	}
	if len(got) == 0 {
		t.Fatal("se esperaba contenido no vacío")
	}
	if !bytes.HasPrefix(got, []byte("%PDF-")) {
		t.Errorf("se esperaba que empezara con la cabecera %%PDF-, primeros bytes: %q", got[:min(20, len(got))])
	}
}

func TestRenderPDF_ConMasContenidoGeneraMasBytes(t *testing.T) {
	vacio := detalleDePrueba()
	conContenido := detalleDePrueba()
	hostname := "app.example.com"
	ip := "203.0.113.10"
	titulo := "Ejemplo"
	conContenido.Assets = []store.AssetDetail{{
		Asset: domain.Asset{Hostname: &hostname, IP: &ip, Source: domain.AssetSourceDNS},
		Findings: []domain.Finding{
			{Port: 443, Protocolo: "https", URL: "https://app.example.com:443/", StatusHTTP: 200, Titulo: &titulo},
		},
		Signals: []domain.Signal{
			{Category: domain.SignalCategoryHeaders, Severity: domain.SeverityHigh, Title: "CSP ausente"},
		},
	}}

	pdfVacio, err := report.RenderPDF(vacio)
	if err != nil {
		t.Fatalf("RenderPDF(vacio): %v", err)
	}
	pdfConContenido, err := report.RenderPDF(conContenido)
	if err != nil {
		t.Fatalf("RenderPDF(conContenido): %v", err)
	}
	if len(pdfConContenido) <= len(pdfVacio) {
		t.Errorf("len(conContenido)=%d, se esperaba mayor que len(vacio)=%d", len(pdfConContenido), len(pdfVacio))
	}
}

func TestRenderPDF_ConCaracteresAcentuadosNoFalla(t *testing.T) {
	detail := detalleDePrueba()
	detail.SignalsDelTarget = []domain.Signal{
		{Category: domain.SignalCategoryTyposquat, Severity: domain.SeverityMedium, Title: "Dominio típosquat con año de creación reciente — atención"},
	}

	if _, err := report.RenderPDF(detail); err != nil {
		t.Fatalf("RenderPDF con acentos: %v", err)
	}
}
