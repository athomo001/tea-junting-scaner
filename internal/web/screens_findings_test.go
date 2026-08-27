package web

import "testing"

func TestFindingGroups_AgrupaPorCategoriaYTitulo(t *testing.T) {
	hostA, hostB := "a.example.com", "b.example.com"
	detail := apiRunDetail{
		Assets: []apiAsset{
			{Hostname: &hostA, Signals: []apiSignal{
				{Category: "headers", Severity: "medium", Title: "Strict-Transport-Security ausente"},
			}},
			{Hostname: &hostB, Signals: []apiSignal{
				{Category: "headers", Severity: "medium", Title: "Strict-Transport-Security ausente"},
				{Category: "tls", Severity: "high", Title: "Certificado TLS vencido"},
			}},
		},
	}

	groups := findingGroups(detail)
	if len(groups) != 2 {
		t.Fatalf("len(groups) = %d, se esperaba 2", len(groups))
	}
	// Orden: severidad desc primero (high antes que medium).
	if groups[0].Title != "Certificado TLS vencido" || len(groups[0].Assets) != 1 {
		t.Errorf("groups[0] = %+v, se esperaba el TLS vencido con 1 asset", groups[0])
	}
	if groups[1].Title != "Strict-Transport-Security ausente" || len(groups[1].Assets) != 2 {
		t.Errorf("groups[1] = %+v, se esperaba HSTS ausente con 2 assets", groups[1])
	}
}

func TestFindingGroups_IncluyeSenalesDelTargetComoObjetivo(t *testing.T) {
	detail := apiRunDetail{
		SignalsDelTarget: []apiSignal{{Category: "email", Severity: "medium", Title: "DMARC ausente"}},
	}

	groups := findingGroups(detail)
	if len(groups) != 1 {
		t.Fatalf("len(groups) = %d, se esperaba 1", len(groups))
	}
	if len(groups[0].Assets) != 1 || groups[0].Assets[0].Label != "(objetivo)" {
		t.Errorf("groups[0].Assets = %+v, se esperaba [(objetivo)]", groups[0].Assets)
	}
}

func TestFindingGroups_SinSenales_DevuelveVacio(t *testing.T) {
	groups := findingGroups(apiRunDetail{})
	if len(groups) != 0 {
		t.Errorf("groups = %+v, se esperaba vacío", groups)
	}
}

func TestAssetLabel(t *testing.T) {
	host, ip := "app.example.com", "10.0.0.1"
	casos := []struct {
		nombre   string
		asset    apiAsset
		esperado string
	}{
		{"con hostname e ip", apiAsset{Hostname: &host, IP: &ip}, "app.example.com (10.0.0.1)"},
		{"solo ip", apiAsset{IP: &ip}, "- (10.0.0.1)"},
		{"sin nada", apiAsset{}, "- (-)"},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if got := assetLabel(c.asset); got != c.esperado {
				t.Errorf("assetLabel(%+v) = %q, se esperaba %q", c.asset, got, c.esperado)
			}
		})
	}
}
