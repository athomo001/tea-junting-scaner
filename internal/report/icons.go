// Package report arma el modelo de reporte compartido entre la vista en vivo
// (SSE), el TXT y el PDF — ver spec/03-modelo-de-datos.md.
package report

import "tjscan/internal/domain"

// iconosSeverity es la única fuente de verdad para severity → ícono. Ningún
// renderer (CLI/SSE/TXT/PDF/web) elige su propio ícono — spec/06-ui-ux.md.
var iconosSeverity = map[domain.SignalSeverity]string{
	domain.SeverityHigh:   "🔴",
	domain.SeverityMedium: "🟡",
	domain.SeverityLow:    "🟡",
	domain.SeverityInfo:   "🔵",
}

// IconForSeverity devuelve el ícono correspondiente a una severidad de Signal.
func IconForSeverity(severity domain.SignalSeverity) string {
	return iconosSeverity[severity]
}

// Íconos de status (spec/03-modelo-de-datos.md: "éxito→✅, advertencia→⚠️,
// error→❌") — misma única fuente de verdad que iconosSeverity, para el
// cierre de un Run (report/model.go) y cualquier otro renderer que necesite
// marcar éxito/advertencia/error sin elegir su propio símbolo.
const (
	iconoExito       = "✅"
	iconoAdvertencia = "⚠️"
	iconoError       = "❌"
)

// IconForRunStatus devuelve el ícono de cierre para el status final de un
// Run: completed sin advertencias es éxito, completed con advertencias
// (run.Error no nil, ver runner.RunPassive) o cancelled es advertencia,
// failed es error. "running" no debería llegar acá en la práctica (el
// reporte se arma sobre un Run ya cerrado) pero se trata como advertencia en
// vez de devolver un ícono vacío.
func IconForRunStatus(status domain.RunStatus, hasError bool) string {
	switch status {
	case domain.RunStatusCompleted:
		if hasError {
			return iconoAdvertencia
		}
		return iconoExito
	case domain.RunStatusFailed:
		return iconoError
	default:
		return iconoAdvertencia
	}
}
