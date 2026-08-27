package report

import "strings"

// RenderText renderiza las líneas como transcripción de consola —
// spec/03-modelo-de-datos.md: "no es un volcado de tablas... es el mismo
// texto que el usuario vio aparecer en vivo durante la investigación". Es el
// mismo texto que usan tanto el export TXT como la CLI para stdout y (Fase
// 7) cada evento de la vista SSE en vivo — una sola redacción, nunca tres.
func RenderText(lines []Line) string {
	var sb strings.Builder
	for i, l := range lines {
		if i > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString(l.Text())
	}
	return sb.String()
}
