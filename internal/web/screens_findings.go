package web

import "sort"

// findingGroupAsset identifica dónde apareció una entrada dentro de un
// findingGroup — el objetivo completo ("(objetivo)") o un asset puntual.
type findingGroupAsset struct {
	Label string
}

// findingGroup junta todas las apariciones de una misma señal (Category +
// Title exactos) a lo largo de todos los assets de un run. spec/06-ui-ux.md
// pide la vista "correlacionado por asset" como principal, pero un objetivo
// con muchos subdominios (el caso típico de una organización grande)
// también necesita la vista inversa: "¿a cuántos de mis assets afecta este
// problema puntual?" — hoy eso exige abrir cada asset uno por uno para
// notar el patrón. Esta vista es un complemento, no un reemplazo: la
// correlación por asset de detail.html sigue intacta más abajo.
type findingGroup struct {
	Category string
	Severity string
	Title    string
	Assets   []findingGroupAsset
}

// findingGroups arma la vista "por tipo" a partir de un apiRunDetail ya
// resuelto — agrupa por (Category, Title) exactos: para la enorme mayoría
// de las señales del catálogo (spec/07-superficie-de-amenaza.md) el Title
// es una etiqueta fija por tipo de problema (ej. "Strict-Transport-Security
// ausente"), así que agrupar por Title exacto ya consolida bien; los pocos
// casos con un valor dinámico en el Title (ej. "Certificado TLS vence en N
// días") arman un grupo por cada valor distinto de N, que sigue siendo
// legible (son también los casos donde ese valor concreto importa).
func findingGroups(detail apiRunDetail) []findingGroup {
	idx := make(map[string]*findingGroup)
	var orden []string

	agregar := func(sg apiSignal, label string) {
		clave := sg.Category + "\x00" + sg.Title
		g, ok := idx[clave]
		if !ok {
			g = &findingGroup{Category: sg.Category, Severity: sg.Severity, Title: sg.Title}
			idx[clave] = g
			orden = append(orden, clave)
		}
		if severityRank[sg.Severity] > severityRank[g.Severity] {
			g.Severity = sg.Severity
		}
		g.Assets = append(g.Assets, findingGroupAsset{Label: label})
	}

	for _, sg := range detail.SignalsDelTarget {
		agregar(sg, "(objetivo)")
	}
	for _, a := range detail.Assets {
		label := assetLabel(a)
		for _, sg := range a.Signals {
			agregar(sg, label)
		}
	}

	sort.SliceStable(orden, func(i, j int) bool {
		gi, gj := idx[orden[i]], idx[orden[j]]
		if severityRank[gi.Severity] != severityRank[gj.Severity] {
			return severityRank[gi.Severity] > severityRank[gj.Severity]
		}
		return len(gi.Assets) > len(gj.Assets)
	})

	grupos := make([]findingGroup, len(orden))
	for i, clave := range orden {
		grupos[i] = *idx[clave]
	}
	return grupos
}

// assetLabel arma "hostname (ip)" con "-" como relleno para el campo que
// falte — mismo formato que report.etiquetaAsset, duplicado acá a propósito
// (apiAsset, no domain.Asset: "web solo llama a api", ver apiclient.go).
func assetLabel(a apiAsset) string {
	host := "-"
	if a.Hostname != nil {
		host = *a.Hostname
	}
	ip := "-"
	if a.IP != nil {
		ip = *a.IP
	}
	return host + " (" + ip + ")"
}
