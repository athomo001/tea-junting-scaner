package report_test

import (
	"encoding/json"
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/report"
	"tjscan/internal/store"
)

func TestToRunDetailJSON_AnidaFindingsIntelYSignalsBajoElAsset(t *testing.T) {
	hostname := "app.example.com"
	ip := "203.0.113.10"
	detail := detalleDePrueba()
	detail.Assets = []store.AssetDetail{{
		Asset:    domain.Asset{Hostname: &hostname, IP: &ip, Source: domain.AssetSourceDNS},
		Findings: []domain.Finding{{Port: 443, Protocolo: "https", URL: "https://app.example.com/", StatusHTTP: 200}},
		Intel:    []domain.IntelRecord{{Provider: domain.IntelProviderShodan, Summary: []byte(`{"org":"Ejemplo"}`)}},
		Signals:  []domain.Signal{{Category: domain.SignalCategoryHeaders, Severity: domain.SeverityMedium, Title: "CSP ausente"}},
	}}

	view := report.ToRunDetailJSON(detail)

	if len(view.Assets) != 1 {
		t.Fatalf("len(Assets) = %d, se esperaba 1", len(view.Assets))
	}
	a := view.Assets[0]
	if a.Hostname == nil || *a.Hostname != hostname {
		t.Errorf("Hostname = %v, se esperaba %q", a.Hostname, hostname)
	}
	if len(a.Findings) != 1 || a.Findings[0].Port != 443 {
		t.Errorf("Findings = %+v", a.Findings)
	}
	if len(a.Intel) != 1 || a.Intel[0].Provider != "shodan" {
		t.Errorf("Intel = %+v", a.Intel)
	}
	if len(a.Signals) != 1 || a.Signals[0].Title != "CSP ausente" {
		t.Errorf("Signals = %+v", a.Signals)
	}
}

func TestRenderJSON_ProduceJSONValido(t *testing.T) {
	detail := detalleDePrueba()

	got, err := report.RenderJSON(detail)
	if err != nil {
		t.Fatalf("RenderJSON: %v", err)
	}
	var decoded report.RunDetailJSON
	if err := json.Unmarshal(got, &decoded); err != nil {
		t.Fatalf("el JSON producido no es válido: %v\n%s", err, got)
	}
	if decoded.Run.ID != detail.Run.ID {
		t.Errorf("Run.ID = %d, se esperaba %d", decoded.Run.ID, detail.Run.ID)
	}
	if decoded.Target.Value != detail.Target.Value {
		t.Errorf("Target.Value = %q, se esperaba %q", decoded.Target.Value, detail.Target.Value)
	}
}
