package report_test

import (
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/report"
	"tjscan/internal/store"
)

func TestRenderCSV_UnaFilaPorFindingYPorSignalConColumnasDeAssetRepetidas(t *testing.T) {
	hostname := "app.example.com"
	ip := "203.0.113.10"
	titulo := "Ejemplo"
	asset := domain.Asset{Hostname: &hostname, IP: &ip, Source: domain.AssetSourceDNS}

	detail := store.RunDetail{
		SignalsDelTarget: []domain.Signal{
			{Category: domain.SignalCategoryEmail, Severity: domain.SeverityHigh, Title: "DMARC ausente", Passive: true, Detail: []byte(`{}`)},
		},
		Assets: []store.AssetDetail{{
			Asset: asset,
			Findings: []domain.Finding{
				{Port: 443, Protocolo: "https", URL: "https://app.example.com:443/", StatusHTTP: 200, Titulo: &titulo, ResponseTimeMs: 120},
			},
			Signals: []domain.Signal{
				{Category: domain.SignalCategoryHeaders, Severity: domain.SeverityMedium, Title: "CSP ausente", Passive: false, Detail: []byte(`{}`)},
			},
		}},
	}

	got, err := report.RenderCSV(detail)
	if err != nil {
		t.Fatalf("RenderCSV: %v", err)
	}

	want := "type,asset_hostname,asset_ip,asset_source,port,protocolo,url,status_http,finding_titulo,server_header,content_type,response_time_ms,category,severity,signal_title,passive,detail\n" +
		"signal,,,,,,,,,,,,email,high,DMARC ausente,true,{}\n" +
		"finding,app.example.com,203.0.113.10,dns,443,https,https://app.example.com:443/,200,Ejemplo,,,120,,,,,\n" +
		"signal,app.example.com,203.0.113.10,dns,,,,,,,,,headers,medium,CSP ausente,false,{}\n"

	if string(got) != want {
		t.Errorf("RenderCSV() =\n%s\nse esperaba:\n%s", got, want)
	}
}

func TestRenderCSV_SinDatosSoloElEncabezado(t *testing.T) {
	got, err := report.RenderCSV(store.RunDetail{})
	if err != nil {
		t.Fatalf("RenderCSV: %v", err)
	}
	want := "type,asset_hostname,asset_ip,asset_source,port,protocolo,url,status_http,finding_titulo,server_header,content_type,response_time_ms,category,severity,signal_title,passive,detail\n"
	if string(got) != want {
		t.Errorf("RenderCSV() = %q, se esperaba solo el encabezado %q", got, want)
	}
}
