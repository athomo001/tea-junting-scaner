package report

import (
	"bytes"
	"encoding/csv"
	"fmt"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

// csvColumnas es el encabezado único de RenderCSV — spec/03-modelo-de-datos.md:
// "aplanado, una fila por Finding y una fila por Signal, con las columnas de
// Asset... repetidas". Finding y Signal tienen forma distinta, así que en vez
// de dos archivos separados se usa una columna "type" (finding|signal) como
// discriminador y se dejan vacías las columnas que no aplican a esa fila —
// sigue abriendo en una sola hoja de Excel/Sheets, que es el objetivo
// explícito del formato (no dos hojas, no un JSON).
var csvColumnas = []string{
	"type", "asset_hostname", "asset_ip", "asset_source",
	"port", "protocolo", "url", "status_http", "finding_titulo", "server_header", "content_type", "response_time_ms",
	"category", "severity", "signal_title", "passive", "detail",
}

// RenderCSV aplana un RunDetail a filas CSV — no comparte el modelo de Line
// de model.go/text.go (spec/03: "no comparte model.go, es tabular"), lee
// directo del RunDetail porque necesita las columnas propias de Finding/
// Signal, no el texto ya redactado para consola.
func RenderCSV(detail store.RunDetail) ([]byte, error) {
	var buf bytes.Buffer
	w := csv.NewWriter(&buf)
	if err := w.Write(csvColumnas); err != nil {
		return nil, fmt.Errorf("csv: escribiendo encabezado: %w", err)
	}

	escribirFindings := func(asset domain.Asset, findings []domain.Finding) error {
		for _, f := range findings {
			if err := w.Write(filaFinding(asset, f)); err != nil {
				return fmt.Errorf("csv: escribiendo finding %d: %w", f.ID, err)
			}
		}
		return nil
	}
	escribirSignals := func(asset *domain.Asset, signals []domain.Signal) error {
		for _, sg := range signals {
			if err := w.Write(filaSignal(asset, sg)); err != nil {
				return fmt.Errorf("csv: escribiendo signal %d: %w", sg.ID, err)
			}
		}
		return nil
	}

	if err := escribirSignals(nil, detail.SignalsDelTarget); err != nil {
		return nil, err
	}
	for _, ad := range detail.Assets {
		asset := ad.Asset
		if err := escribirFindings(asset, ad.Findings); err != nil {
			return nil, err
		}
		if err := escribirSignals(&asset, ad.Signals); err != nil {
			return nil, err
		}
	}

	w.Flush()
	if err := w.Error(); err != nil {
		return nil, fmt.Errorf("csv: %w", err)
	}
	return buf.Bytes(), nil
}

func filaFinding(a domain.Asset, f domain.Finding) []string {
	hostname, ip := camposAsset(a)
	titulo := ""
	if f.Titulo != nil {
		titulo = *f.Titulo
	}
	serverHeader := ""
	if f.ServerHeader != nil {
		serverHeader = *f.ServerHeader
	}
	contentType := ""
	if f.ContentType != nil {
		contentType = *f.ContentType
	}
	return []string{
		"finding", hostname, ip, string(a.Source),
		fmt.Sprintf("%d", f.Port), f.Protocolo, f.URL, fmt.Sprintf("%d", f.StatusHTTP), titulo, serverHeader, contentType, fmt.Sprintf("%d", f.ResponseTimeMs),
		"", "", "", "", "",
	}
}

func filaSignal(a *domain.Asset, sg domain.Signal) []string {
	hostname, ip, source := "", "", ""
	if a != nil {
		hostname, ip = camposAsset(*a)
		source = string(a.Source)
	}
	return []string{
		"signal", hostname, ip, source,
		"", "", "", "", "", "", "", "",
		string(sg.Category), string(sg.Severity), sg.Title, fmt.Sprintf("%t", sg.Passive), string(sg.Detail),
	}
}

func camposAsset(a domain.Asset) (hostname, ip string) {
	if a.Hostname != nil {
		hostname = *a.Hostname
	}
	if a.IP != nil {
		ip = *a.IP
	}
	return hostname, ip
}
