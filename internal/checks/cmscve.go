package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
)

// NVDBaseURL es el endpoint real de la API pública de NVD (National
// Vulnerability Database) — no requiere key para keywordSearch, verificado
// contra la API real antes de implementar (mismo criterio que la
// verificación de Dehashed en la Fase 2): un GET con
// "?keywordSearch=WordPress+6.4.2" contra este endpoint devuelve JSON real,
// sin autenticación. Sin key, NVD documenta un límite de 5 requests/30s (con
// key, 50/30s) — no hay key configurable acá porque no la pide el checklist
// de referencia de esta función, y este check solo se llama una vez por
// Asset con generador detectado, no en un loop.
const NVDBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

const nvdTimeout = 10 * time.Second

// reVersionGenerador busca "Nombre X.Y[.Z[.W]]" al final de un string de
// generador ya recortado de ruido (CutTrailingRuido) — cubre el formato más
// común de meta generator de CMS (ej. "WordPress 6.4.2", "WooCommerce
// 8.3.1"), no un parser exhaustivo de cada esquema de versionado posible
// (best-effort, mismo criterio que rutasComunes/selectores DKIM).
var reVersionGenerador = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9 .+!'-]*?)\s+v?(\d+(?:\.\d+){1,3})$`)

// ExtraerVersionCMS busca el meta generator del body (mismo extractor que
// techfingerprint.go usa para matchear tecnologías) y, si su contenido tiene
// forma "Producto X.Y.Z", separa nombre y versión — spec/07-superficie-de-amenaza.md
// sección H/L, ítem de checklist "versión de CMS". ok=false si no hay meta
// generator o no tiene una versión reconocible al final (ej. "WordPress" sin
// versión, o "Joomla! - Open Source Content Management" sin número).
func ExtraerVersionCMS(body []byte) (producto, version string, ok bool) {
	generador := extraerMetaGenerator(string(body))
	if generador == "" {
		return "", "", false
	}
	// Recorta ruido después de un separador típico (ej.
	// "WordPress 6.4.2 - https://wordpress.org/" o "Joomla! (v4.4, released...)")
	// antes de aplicar el regex de versión al final del string.
	limpio := generador
	for _, sep := range []string{" - ", " (", ", "} {
		if i := strings.Index(limpio, sep); i >= 0 {
			limpio = limpio[:i]
		}
	}
	limpio = strings.TrimSpace(limpio)

	m := reVersionGenerador.FindStringSubmatch(limpio)
	if m == nil {
		return "", "", false
	}
	return strings.TrimSpace(m[1]), m[2], true
}

// CMSCVEDeps agrupa las dependencias de CheckCMSVersionCVE.
type CMSCVEDeps struct {
	HTTPClient *http.Client
	Limiter    *ratelimit.Limiter
	NVDBaseURL string // "" usa el NVDBaseURL real de producción
}

type nvdCVE struct {
	ID      string `json:"id"`
	Metrics struct {
		CvssMetricV31 []struct {
			CvssData struct {
				BaseSeverity string `json:"baseSeverity"`
			} `json:"cvssData"`
		} `json:"cvssMetricV31"`
		CvssMetricV2 []struct {
			BaseSeverity string `json:"baseSeverity"`
		} `json:"cvssMetricV2"`
	} `json:"metrics"`
}

type nvdResponse struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

func severidadNVD(c nvdCVE) string {
	if len(c.Metrics.CvssMetricV31) > 0 {
		return c.Metrics.CvssMetricV31[0].CvssData.BaseSeverity
	}
	if len(c.Metrics.CvssMetricV2) > 0 {
		return c.Metrics.CvssMetricV2[0].BaseSeverity
	}
	return ""
}

// maxCVEsEnDetail acota cuántos IDs de CVE se listan en el detail de la
// Signal — un producto muy citado puede tener docenas de coincidencias de
// keywordSearch (que es texto libre, no un match exacto de CPE), y el total
// real ya queda en el campo "total" del detail.
const maxCVEsEnDetail = 10

// CheckCMSVersionCVE busca en NVD, por keywordSearch (best-effort: texto
// libre, no un match exacto de CPE/producto+versión — puede traer falsos
// positivos de otro software que mencione las mismas palabras), CVEs que
// mencionen producto+version — spec/07-superficie-de-amenaza.md sección H/L.
// Se llama una sola vez por Asset con generador+versión detectados (no en un
// loop), igual criterio de "opcional, se omite en silencio si falla" que el
// resto de fuentes externas sin key de la Fase 3 (Feodo/KEV). totalResults==0
// no genera Signal (nada que reportar, no es una falla).
func CheckCMSVersionCVE(ctx context.Context, deps CMSCVEDeps, producto, version string) []domain.Signal {
	baseURL := conBaseURLPredeterminada(deps.NVDBaseURL, NVDBaseURL)
	query := fmt.Sprintf("%s %s", producto, version)
	reqURL := fmt.Sprintf("%s?keywordSearch=%s&resultsPerPage=%d", baseURL, url.QueryEscape(query), maxCVEsEnDetail)

	fetchCtx, cancel := context.WithTimeout(ctx, nvdTimeout)
	defer cancel()
	raw, err := hacerGET(fetchCtx, deps.HTTPClient, deps.Limiter, "nvd", reqURL, nil)
	if err != nil {
		return nil
	}

	var doc nvdResponse
	if err := json.Unmarshal(raw, &doc); err != nil || doc.TotalResults == 0 {
		return nil
	}

	var ids []string
	severidadMax := domain.SeverityLow
	for _, v := range doc.Vulnerabilities {
		ids = append(ids, v.CVE.ID)
		switch severidadNVD(v.CVE) {
		case "CRITICAL", "HIGH":
			severidadMax = domain.SeverityHigh
		case "MEDIUM":
			if severidadMax != domain.SeverityHigh {
				severidadMax = domain.SeverityMedium
			}
		}
	}

	detail, _ := json.Marshal(map[string]any{
		"producto": producto, "version": version, "total": doc.TotalResults, "cve_ids": ids,
	})
	return []domain.Signal{{
		Category: domain.SignalCategoryTech, Severity: severidadMax,
		Title:  fmt.Sprintf("Posibles CVE para %s %s (revisar manualmente, %d resultado(s) en NVD)", producto, version, doc.TotalResults),
		Detail: detail, Passive: false,
	}}
}
