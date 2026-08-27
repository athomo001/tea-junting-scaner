package checks

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"tjscan/internal/domain"
)

var (
	reScriptTag     = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	reLinkTag       = regexp.MustCompile(`(?is)<link\b([^>]*)/?>`)
	reAttrSrc       = regexp.MustCompile(`(?is)\bsrc\s*=\s*"([^"]*)"|\bsrc\s*=\s*'([^']*)'`)
	reAttrHref      = regexp.MustCompile(`(?is)\bhref\s*=\s*"([^"]*)"|\bhref\s*=\s*'([^']*)'`)
	reAttrRel       = regexp.MustCompile(`(?is)\brel\s*=\s*"([^"]*)"|\brel\s*=\s*'([^']*)'`)
	reAttrIntegrity = regexp.MustCompile(`(?is)\bintegrity\s*=`)
)

// CheckSRI es una función pura sobre el HTML ya descargado por httpprobe —
// sin I/O propio, "activo pero sin requests adicionales"
// (spec/07-superficie-de-amenaza.md sección C). Detecta <script src=...>/
// <link rel="stylesheet" href=...> que apuntan a un origen distinto al de
// pageURL y no tienen atributo integrity — riesgo de cadena de suministro.
func CheckSRI(body []byte, pageURL string) []domain.Signal {
	origen := ""
	if u, err := url.Parse(pageURL); err == nil {
		origen = u.Hostname()
	}

	var signals []domain.Signal
	html := string(body)

	for _, m := range reScriptTag.FindAllStringSubmatch(html, -1) {
		attrs := m[1]
		if reAttrIntegrity.MatchString(attrs) {
			continue
		}
		src := valorAtributo(reAttrSrc, attrs)
		if src == "" || esMismoOrigen(src, origen) {
			continue
		}
		signals = append(signals, signalSRI(src, "Script"))
	}

	for _, m := range reLinkTag.FindAllStringSubmatch(html, -1) {
		attrs := m[1]
		if !esStylesheet(reAttrRel, attrs) || reAttrIntegrity.MatchString(attrs) {
			continue
		}
		href := valorAtributo(reAttrHref, attrs)
		if href == "" || esMismoOrigen(href, origen) {
			continue
		}
		signals = append(signals, signalSRI(href, "Stylesheet"))
	}

	return signals
}

func valorAtributo(re *regexp.Regexp, attrs string) string {
	m := re.FindStringSubmatch(attrs)
	if m == nil {
		return ""
	}
	if m[1] != "" {
		return m[1]
	}
	return m[2]
}

func esStylesheet(re *regexp.Regexp, attrs string) bool {
	rel := valorAtributo(re, attrs)
	for _, v := range strings.Fields(rel) {
		if strings.EqualFold(v, "stylesheet") {
			return true
		}
	}
	return false
}

// esMismoOrigen trata cualquier URL relativa (sin host propio) como del
// mismo origen — solo una URL absoluta con un host distinto a origen cuenta
// como externa.
func esMismoOrigen(recurso, origen string) bool {
	u, err := url.Parse(recurso)
	if err != nil || u.Hostname() == "" {
		return true
	}
	return strings.EqualFold(u.Hostname(), origen)
}

func signalSRI(recurso, tipo string) domain.Signal {
	detail, _ := json.Marshal(map[string]string{"url": recurso, "tipo": tipo})
	return domain.Signal{
		Category: domain.SignalCategorySRI, Severity: domain.SeverityMedium,
		Title: fmt.Sprintf("%s externo sin integrity: %s", tipo, recurso), Detail: detail, Passive: false,
	}
}
