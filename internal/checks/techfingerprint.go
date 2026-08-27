package checks

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"tjscan/configs"
	"tjscan/internal/domain"
)

// technologyRuleJSON es una entrada cruda del dataset embebido
// (configs/technologies.json).
type technologyRuleJSON struct {
	Name                  string            `json:"name"`
	Category              string            `json:"category"`
	HTMLPatterns          []string          `json:"html_patterns"`
	HeaderPatterns        map[string]string `json:"header_patterns"`
	MetaGeneratorPatterns []string          `json:"meta_generator_patterns"`
	CookiePatterns        []string          `json:"cookie_patterns"`
	TitlePatterns         []string          `json:"title_patterns"`
}

type technologyDataset struct {
	Technologies  []technologyRuleJSON `json:"technologies"`
	WAFChallenges []technologyRuleJSON `json:"waf_challenges"`
}

// TechnologyRule es una entrada ya compilada del dataset — CargarDatasetTecnologias
// compila todos los regex una sola vez por run (no una vez por Finding);
// dejarlo así, en vez de un mapa de cache lazy compartido, evita cualquier
// duda de concurrencia si en el futuro los checks corrieran en paralelo
// entre sí (hoy no lo hacen, pero el dataset se recorre una vez por cada
// Finding activo de la corrida).
type TechnologyRule struct {
	Name          string
	Category      string
	HTML          []*regexp.Regexp
	Headers       map[string]*regexp.Regexp // "" (regex vacío) matchea cualquier valor no vacío
	MetaGenerator []*regexp.Regexp
	Cookies       []*regexp.Regexp
	Title         []*regexp.Regexp
}

var reMetaGenerator = regexp.MustCompile(`(?is)<meta\b[^>]*\bname\s*=\s*["']generator["'][^>]*\bcontent\s*=\s*["']([^"']+)["']|<meta\b[^>]*\bcontent\s*=\s*["']([^"']+)["'][^>]*\bname\s*=\s*["']generator["']`)

// CargarDatasetTecnologias parsea y compila el dataset embebido — separado
// de CheckTechFingerprint para que internal/runner lo cargue una sola vez
// por run, no una vez por Finding.
func CargarDatasetTecnologias() (tecnologias, wafChallenges []TechnologyRule, err error) {
	var doc technologyDataset
	if err := json.Unmarshal(configs.TechnologiesJSON, &doc); err != nil {
		return nil, nil, fmt.Errorf("parseando technologies.json: %w", err)
	}
	tecnologias = compilarReglas(doc.Technologies)
	wafChallenges = compilarReglas(doc.WAFChallenges)
	return tecnologias, wafChallenges, nil
}

func compilarReglas(crudas []technologyRuleJSON) []TechnologyRule {
	reglas := make([]TechnologyRule, 0, len(crudas))
	for _, r := range crudas {
		regla := TechnologyRule{Name: r.Name, Category: r.Category}
		for _, p := range r.HTMLPatterns {
			regla.HTML = append(regla.HTML, compilar(p))
		}
		for _, p := range r.MetaGeneratorPatterns {
			regla.MetaGenerator = append(regla.MetaGenerator, compilar(p))
		}
		for _, p := range r.CookiePatterns {
			regla.Cookies = append(regla.Cookies, compilar(p))
		}
		for _, p := range r.TitlePatterns {
			regla.Title = append(regla.Title, compilar(p))
		}
		if len(r.HeaderPatterns) > 0 {
			regla.Headers = make(map[string]*regexp.Regexp, len(r.HeaderPatterns))
			for nombre, patron := range r.HeaderPatterns {
				if patron == "" {
					regla.Headers[nombre] = nil // presencia alcanza, sin exigir un valor puntual
					continue
				}
				regla.Headers[nombre] = compilar(patron)
			}
		}
		reglas = append(reglas, regla)
	}
	return reglas
}

func compilar(patron string) *regexp.Regexp {
	return regexp.MustCompile("(?is)" + patron)
}

// CheckTechFingerprint es una función pura sobre lo que httpprobe ya
// descargó (headers/body/título) — sin I/O propio, "activo pero sin
// requests adicionales" (spec/07-superficie-de-amenaza.md secciones H y L).
// tecnologias/wafChallenges vienen de CargarDatasetTecnologias. La
// detección de página de bloqueo/challenge de WAF/CDN (sección L) NO
// suprime el resto de la interpretación — solo agrega su propia Signal
// informativa, spec explícito: "no se suprime el resto de los checks
// activos sobre esa respuesta".
func CheckTechFingerprint(headers http.Header, body []byte, titulo string, tecnologias, wafChallenges []TechnologyRule) []domain.Signal {
	html := string(body)
	generador := extraerMetaGenerator(html)
	cookies := nombresDeCookies(headers)

	var signals []domain.Signal
	for _, regla := range tecnologias {
		if !matcheaRegla(regla, html, headers, generador, cookies, titulo) {
			continue
		}
		detail, _ := json.Marshal(map[string]string{"categoria": regla.Category})
		signals = append(signals, domain.Signal{
			Category: domain.SignalCategoryTech, Severity: domain.SeverityInfo,
			Title: fmt.Sprintf("Tecnología detectada: %s", regla.Name), Detail: detail, Passive: false,
		})
	}

	for _, regla := range wafChallenges {
		if !matcheaRegla(regla, html, headers, generador, cookies, titulo) {
			continue
		}
		detail, _ := json.Marshal(map[string]string{"firma": regla.Name})
		signals = append(signals, domain.Signal{
			Category: domain.SignalCategoryTech, Severity: domain.SeverityInfo,
			Title:  fmt.Sprintf("Respuesta parece ser challenge/bloqueo de %s, no el origen", regla.Name),
			Detail: detail, Passive: false,
		})
	}

	return signals
}

func matcheaRegla(regla TechnologyRule, html string, headers http.Header, generador string, cookies []string, titulo string) bool {
	for _, re := range regla.HTML {
		if re.MatchString(html) {
			return true
		}
	}
	for nombre, re := range regla.Headers {
		valor := headers.Get(nombre)
		if valor == "" {
			continue
		}
		if re == nil || re.MatchString(valor) {
			return true
		}
	}
	for _, re := range regla.MetaGenerator {
		if generador != "" && re.MatchString(generador) {
			return true
		}
	}
	for _, re := range regla.Cookies {
		for _, c := range cookies {
			if re.MatchString(c) {
				return true
			}
		}
	}
	for _, re := range regla.Title {
		if titulo != "" && re.MatchString(titulo) {
			return true
		}
	}
	return false
}

// firmasProxyHTTP son firmas conocidas de software de proxy HTTP en el
// header Server — best-effort, mismo criterio que las firmas de WAF/CDN de
// arriba (sección L) y los selectores DKIM de emailsec.go: un puñado de
// firmas conocidas, no todo el software de proxy que existe. Un proxy HTTP
// expuesto en la superficie del objetivo (validado contra un informe real
// de SecurityScorecard) es un hallazgo de seguridad de red — el servidor
// puede reenviar tráfico a destinos internos, no solo servir su propio
// contenido — así que se reporta con severidad media, no info como el resto
// del fingerprinting de esta función (que solo identifica stack, no un
// riesgo en sí).
var firmasProxyHTTP = []string{"haproxy", "squid", "tinyproxy", "3proxy", "wingate", "ccproxy", "polipo"}

// CheckProxyExpuesto es una función pura sobre el header Server que
// httpprobe ya descargó — sin I/O propio, mismo criterio "activo, sin
// requests adicionales" que CheckTechFingerprint.
func CheckProxyExpuesto(headers http.Header) (domain.Signal, bool) {
	server := headers.Get("Server")
	serverLower := strings.ToLower(server)
	for _, firma := range firmasProxyHTTP {
		if strings.Contains(serverLower, firma) {
			detail, _ := json.Marshal(map[string]string{"server": server})
			return domain.Signal{
				Category: domain.SignalCategoryTech, Severity: domain.SeverityMedium,
				Title: fmt.Sprintf("Servicio de proxy HTTP expuesto (%s)", server), Detail: detail, Passive: false,
			}, true
		}
	}
	return domain.Signal{}, false
}

func extraerMetaGenerator(html string) string {
	m := reMetaGenerator.FindStringSubmatch(html)
	if m == nil {
		return ""
	}
	if m[1] != "" {
		return m[1]
	}
	return m[2]
}

func nombresDeCookies(headers http.Header) []string {
	var nombres []string
	for _, linea := range headers.Values("Set-Cookie") {
		if cookie, err := http.ParseSetCookie(linea); err == nil && cookie.Name != "" {
			nombres = append(nombres, cookie.Name)
		}
	}
	return nombres
}
