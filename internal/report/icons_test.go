package report_test

import (
	"testing"

	"tjscan/internal/domain"
	"tjscan/internal/report"
)

func TestIconForSeverity_AltaEsRojo(t *testing.T) {
	if got := report.IconForSeverity(domain.SeverityHigh); got != "🔴" {
		t.Errorf("IconForSeverity(high) = %q, se esperaba 🔴", got)
	}
}

func TestIconForSeverity_InfoEsAzul(t *testing.T) {
	if got := report.IconForSeverity(domain.SeverityInfo); got != "🔵" {
		t.Errorf("IconForSeverity(info) = %q, se esperaba 🔵", got)
	}
}

func TestIconForRunStatus(t *testing.T) {
	casos := []struct {
		nombre   string
		status   domain.RunStatus
		hasError bool
		want     string
	}{
		{"completed sin error", domain.RunStatusCompleted, false, "✅"},
		{"completed con error", domain.RunStatusCompleted, true, "⚠️"},
		{"cancelled", domain.RunStatusCancelled, false, "⚠️"},
		{"failed", domain.RunStatusFailed, false, "❌"},
	}
	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			if got := report.IconForRunStatus(c.status, c.hasError); got != c.want {
				t.Errorf("IconForRunStatus(%s, %v) = %q, se esperaba %q", c.status, c.hasError, got, c.want)
			}
		})
	}
}
