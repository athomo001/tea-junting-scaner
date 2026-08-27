package checks_test

import (
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

func TestCheckSRI_ScriptExternoSinIntegrity_GeneraSenal(t *testing.T) {
	html := `<html><head><script src="https://cdn.externo.net/lib.js"></script></head></html>`

	signals := checks.CheckSRI([]byte(html), "https://ejemplo.com/")

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
	s := signals[0]
	if s.Category != domain.SignalCategorySRI || s.Passive {
		t.Errorf("signal mal formada: %+v", s)
	}
	if s.Title != "Script externo sin integrity: https://cdn.externo.net/lib.js" {
		t.Errorf("title = %q", s.Title)
	}
}

func TestCheckSRI_ScriptExternoConIntegrity_NoGeneraSenal(t *testing.T) {
	html := `<script src="https://cdn.externo.net/lib.js" integrity="sha384-abc123" crossorigin="anonymous"></script>`

	signals := checks.CheckSRI([]byte(html), "https://ejemplo.com/")

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckSRI_ScriptMismoOrigen_NoGeneraSenal(t *testing.T) {
	html := `<script src="https://ejemplo.com/app.js"></script>`

	signals := checks.CheckSRI([]byte(html), "https://ejemplo.com/")

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales para script del mismo origen, obtuve %+v", signals)
	}
}

func TestCheckSRI_ScriptRelativo_NoGeneraSenal(t *testing.T) {
	html := `<script src="/static/app.js"></script>`

	signals := checks.CheckSRI([]byte(html), "https://ejemplo.com/")

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales para un script relativo, obtuve %+v", signals)
	}
}

func TestCheckSRI_StylesheetExternoSinIntegrity_GeneraSenal(t *testing.T) {
	html := `<link rel="stylesheet" href="https://cdn.externo.net/estilos.css">`

	signals := checks.CheckSRI([]byte(html), "https://ejemplo.com/")

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
	if signals[0].Title != "Stylesheet externo sin integrity: https://cdn.externo.net/estilos.css" {
		t.Errorf("title = %q", signals[0].Title)
	}
}

func TestCheckSRI_LinkNoStylesheet_NoGeneraSenal(t *testing.T) {
	html := `<link rel="icon" href="https://cdn.externo.net/favicon.ico">`

	signals := checks.CheckSRI([]byte(html), "https://ejemplo.com/")

	if len(signals) != 0 {
		t.Errorf("un link rel=icon no es un stylesheet, esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckSRI_VariosRecursos_GeneraUnaSenalPorCadaUnoSinIntegrity(t *testing.T) {
	html := `
		<script src="https://a.externo.net/1.js"></script>
		<script src="https://ejemplo.com/local.js"></script>
		<script src="https://b.externo.net/2.js" integrity="sha384-x"></script>
		<link rel="stylesheet" href="https://c.externo.net/style.css">
	`

	signals := checks.CheckSRI([]byte(html), "https://ejemplo.com/")

	if len(signals) != 2 {
		t.Fatalf("signals = %+v, se esperaban 2 (1.js sin integrity + style.css sin integrity)", signals)
	}
}
