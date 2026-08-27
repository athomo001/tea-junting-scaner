package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/go-pdf/fpdf"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

// colorSeverity da el color RGB para cada severidad — mismo criterio de
// "único mapa severity → algo visual" que iconosSeverity (icons.go), pero
// como color en vez de emoji: las fuentes core de fpdf (Helvetica) no traen
// glifos de emoji, así que el PDF no puede reusar el ícono de Line tal cual.
var colorSeverity = map[domain.SignalSeverity][3]int{
	domain.SeverityHigh:   {200, 30, 30},
	domain.SeverityMedium: {200, 150, 0},
	domain.SeverityLow:    {200, 150, 0},
	domain.SeverityInfo:   {30, 90, 200},
}

const colorTextoNormal = 30

// RenderPDF renderiza el mismo reporte legible que RenderText, con formato:
// portada (objetivo/fecha/status), resumen de señales por severidad, y
// detalle por asset — spec/03-modelo-de-datos.md. Usa go-pdf/fpdf (pura Go,
// sin CGO ni binarios externos, ver spec/02-arquitectura.md), la única
// dependencia externa nueva de esta fase junto con gopkg.in/yaml.v3 (Fase 4).
func RenderPDF(detail store.RunDetail) ([]byte, error) {
	pdf := fpdf.New("P", "mm", "A4", "")
	tr := pdf.UnicodeTranslatorFromDescriptor("cp1252")
	pdf.SetAutoPageBreak(true, 15)
	pdf.AddPage()

	escribirPortada(pdf, tr, detail)
	escribirResumen(pdf, tr, detail)
	escribirDetalle(pdf, tr, detail)

	var buf bytes.Buffer
	if err := pdf.Output(&buf); err != nil {
		return nil, fmt.Errorf("pdf: %w", err)
	}
	return buf.Bytes(), nil
}

func escribirPortada(pdf *fpdf.Fpdf, tr func(string) string, detail store.RunDetail) {
	pdf.SetFont("Helvetica", "B", 20)
	pdf.SetTextColor(colorTextoNormal, colorTextoNormal, colorTextoNormal)
	pdf.CellFormat(0, 12, tr("tjscan — reporte de investigación"), "", 1, "L", false, 0, "")

	pdf.SetFont("Helvetica", "", 12)
	pdf.CellFormat(0, 8, tr(fmt.Sprintf("Objetivo: %s (%s)", detail.Target.Value, detail.Target.Type)), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 8, tr(fmt.Sprintf("Run #%d — status: %s", detail.Run.ID, detail.Run.Status)), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 8, tr(fmt.Sprintf("Inicio: %s", detail.Run.StartedAt.Format("2006-01-02 15:04:05 MST"))), "", 1, "L", false, 0, "")
	if detail.Run.FinishedAt != nil {
		pdf.CellFormat(0, 8, tr(fmt.Sprintf("Fin: %s", detail.Run.FinishedAt.Format("2006-01-02 15:04:05 MST"))), "", 1, "L", false, 0, "")
	}
	if detail.Run.Error != nil {
		pdf.SetTextColor(colorSeverity[domain.SeverityMedium][0], colorSeverity[domain.SeverityMedium][1], colorSeverity[domain.SeverityMedium][2])
		pdf.MultiCell(0, 6, tr(fmt.Sprintf("Advertencias: %s", *detail.Run.Error)), "", "L", false)
		pdf.SetTextColor(colorTextoNormal, colorTextoNormal, colorTextoNormal)
	}
	pdf.Ln(4)
}

func escribirResumen(pdf *fpdf.Fpdf, tr func(string) string, detail store.RunDetail) {
	conteos := contarSeverities(detail)

	pdf.SetFont("Helvetica", "B", 14)
	pdf.CellFormat(0, 10, tr("Resumen"), "", 1, "L", false, 0, "")

	pdf.SetFont("Helvetica", "", 11)
	pdf.CellFormat(0, 6, tr(fmt.Sprintf("Assets con novedades: %d", len(detail.Assets))), "", 1, "L", false, 0, "")
	pdf.CellFormat(0, 6, tr(fmt.Sprintf("Señales totales: %d", conteos.total)), "", 1, "L", false, 0, "")

	filaSeveridad(pdf, tr, "Alta", conteos.alta, domain.SeverityHigh)
	filaSeveridad(pdf, tr, "Media", conteos.media, domain.SeverityMedium)
	filaSeveridad(pdf, tr, "Baja", conteos.baja, domain.SeverityLow)
	filaSeveridad(pdf, tr, "Info", conteos.info, domain.SeverityInfo)
	pdf.Ln(4)

	// Agregar diagnóstico de estado de los conectores OSINT
	pdf.SetFont("Helvetica", "B", 12)
	pdf.CellFormat(0, 8, tr("Estado de Conectores OSINT"), "", 1, "L", false, 0, "")
	pdf.SetFont("Helvetica", "", 10)
	for _, stLine := range ObtenerEstadoConectores(detail) {
		pdf.CellFormat(0, 5, tr(stLine), "", 1, "L", false, 0, "")
	}
	pdf.Ln(4)
}

func filaSeveridad(pdf *fpdf.Fpdf, tr func(string) string, etiqueta string, n int, sev domain.SignalSeverity) {
	c := colorSeverity[sev]
	pdf.SetTextColor(c[0], c[1], c[2])
	pdf.CellFormat(0, 6, tr(fmt.Sprintf("  %s: %d", etiqueta, n)), "", 1, "L", false, 0, "")
	pdf.SetTextColor(colorTextoNormal, colorTextoNormal, colorTextoNormal)
}

func escribirDetalle(pdf *fpdf.Fpdf, tr func(string) string, detail store.RunDetail) {
	pdf.SetFont("Helvetica", "B", 14)
	pdf.CellFormat(0, 10, tr("Detalle"), "", 1, "L", false, 0, "")

	if len(detail.IntelDelTarget) > 0 || len(detail.SignalsDelTarget) > 0 {
		pdf.SetFont("Helvetica", "B", 12)
		pdf.CellFormat(0, 8, tr(fmt.Sprintf("A nivel de %s", detail.Target.Value)), "", 1, "L", false, 0, "")
		for _, rec := range detail.IntelDelTarget {
			escribirIntel(pdf, tr, rec)
		}
		for _, sg := range detail.SignalsDelTarget {
			escribirSignal(pdf, tr, sg)
		}
		pdf.Ln(2)
	}

	for _, ad := range detail.Assets {
		pdf.SetFont("Helvetica", "B", 12)
		pdf.CellFormat(0, 8, tr(etiquetaAsset(ad.Asset)+" ["+string(ad.Asset.Source)+"]"), "", 1, "L", false, 0, "")

		pdf.SetFont("Helvetica", "", 10)
		for _, f := range ad.Findings {
			titulo := ""
			if f.Titulo != nil && *f.Titulo != "" {
				titulo = " — " + *f.Titulo
			}
			pdf.MultiCell(0, 5.5, tr(fmt.Sprintf("  [%s] %s (%d)%s", f.Protocolo, f.URL, f.StatusHTTP, titulo)), "", "L", false)
		}
		for _, rec := range ad.Intel {
			escribirIntel(pdf, tr, rec)
		}
		for _, sg := range ad.Signals {
			escribirSignal(pdf, tr, sg)
		}
		pdf.Ln(2)
	}
}

func escribirIntel(pdf *fpdf.Fpdf, tr func(string) string, rec domain.IntelRecord) {
	resumen := FormatearIntelSummary(string(rec.Provider), rec.Summary)
	pdf.SetFont("Helvetica", "", 10)
	pdf.MultiCell(0, 5.5, tr(fmt.Sprintf("  Intel [%s]: %s", rec.Provider, resumen)), "", "L", false)
}

func escribirSignal(pdf *fpdf.Fpdf, tr func(string) string, sg domain.Signal) {
	c := colorSeverity[sg.Severity]
	pdf.SetFont("Helvetica", "", 10)
	pdf.SetTextColor(c[0], c[1], c[2])
	pdf.MultiCell(0, 5.5, tr(fmt.Sprintf("  [%s/%s] %s", sg.Category, sg.Severity, sg.Title)), "", "L", false)
	pdf.SetTextColor(colorTextoNormal, colorTextoNormal, colorTextoNormal)

	// Dibujar los blobs de almacenamiento en el PDF si es público
	if sg.Category == domain.SignalCategoryStorage {
		var detail bucketDetailReport
		if err := json.Unmarshal(sg.Detail, &detail); err == nil && len(detail.Blobs) > 0 {
			pdf.SetFont("Helvetica", "I", 9)
			pdf.SetTextColor(100, 100, 100)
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

				pdf.MultiCell(0, 4.5, tr(fmt.Sprintf("    %s", b.Path)), "", "L", false)
				pdf.MultiCell(0, 4.5, tr(fmt.Sprintf("    File - %s", b.LastModified)), "", "L", false)
				pdf.MultiCell(0, 4.5, tr(fmt.Sprintf("    Type: %s | Size: %s | Bucket: %s", proveedorMapeado, b.SizeHuman, detail.BucketHost)), "", "L", false)
			}
			pdf.SetTextColor(colorTextoNormal, colorTextoNormal, colorTextoNormal)
		}
	} else if len(sg.Detail) > 0 {
		// Mostrar detalles de otras señales con letra pequeña cursiva
		detalles := formatearDetail(sg.Detail)
		if len(detalles) > 0 {
			pdf.SetFont("Helvetica", "I", 9)
			pdf.SetTextColor(100, 100, 100)
			for _, detLine := range detalles {
				pdf.MultiCell(0, 4.5, tr(detLine), "", "L", false)
			}
			pdf.SetTextColor(colorTextoNormal, colorTextoNormal, colorTextoNormal)
		}
	}
}
