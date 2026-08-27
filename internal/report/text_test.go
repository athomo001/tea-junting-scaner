package report_test

import (
	"testing"

	"tjscan/internal/report"
)

func TestRenderText_UneLasLineasConSaltoDeLineaYAntepneElIcono(t *testing.T) {
	lines := []report.Line{
		{Kind: report.LineKindBanner, Label: "Run #1 — status: completed"},
		{Kind: report.LineKindSignal, Icon: "🔴", Label: "[headers/high] CSP ausente"},
	}

	got := report.RenderText(lines)
	want := "Run #1 — status: completed\n🔴 [headers/high] CSP ausente"
	if got != want {
		t.Errorf("RenderText() = %q, se esperaba %q", got, want)
	}
}

func TestRenderText_ListaVaciaDevuelveStringVacio(t *testing.T) {
	if got := report.RenderText(nil); got != "" {
		t.Errorf("RenderText(nil) = %q, se esperaba vacío", got)
	}
}
