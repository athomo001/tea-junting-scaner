package checks_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

func TestExtraerVersionCMS_GeneradorConVersionAlFinal(t *testing.T) {
	casos := map[string]struct {
		producto, version string
	}{
		`<meta name="generator" content="WordPress 6.4.2" />`:                          {"WordPress", "6.4.2"},
		`<meta name="generator" content="WooCommerce 8.3.1">`:                          {"WooCommerce", "8.3.1"},
		`<meta name="generator" content="WordPress 6.4.2 - https://wordpress.org/" />`: {"WordPress", "6.4.2"},
		`<meta name="generator" content="Drupal 10.1" />`:                              {"Drupal", "10.1"},
	}
	for html, esperado := range casos {
		producto, version, ok := checks.ExtraerVersionCMS([]byte(html))
		if !ok {
			t.Errorf("html=%q: ok = false, se esperaba true", html)
			continue
		}
		if producto != esperado.producto || version != esperado.version {
			t.Errorf("html=%q: producto=%q version=%q, se esperaba %q %q", html, producto, version, esperado.producto, esperado.version)
		}
	}
}

func TestExtraerVersionCMS_SinVersion_DevuelveFalse(t *testing.T) {
	casos := []string{
		``,
		`<meta name="generator" content="WordPress" />`,
		`<meta name="generator" content="Joomla! - Open Source Content Management" />`,
	}
	for _, html := range casos {
		if _, _, ok := checks.ExtraerVersionCMS([]byte(html)); ok {
			t.Errorf("html=%q: ok = true, se esperaba false (sin versión reconocible)", html)
		}
	}
}

func TestCheckCMSVersionCVE_ConResultados_GeneraSenalConSeveridadMaxima(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("keywordSearch"); q != "WordPress 6.4.2" {
			t.Errorf("keywordSearch = %q, esperaba %q", q, "WordPress 6.4.2")
		}
		json.NewEncoder(w).Encode(map[string]any{
			"totalResults": 2,
			"vulnerabilities": []map[string]any{
				{"cve": map[string]any{"id": "CVE-2024-0001", "metrics": map[string]any{
					"cvssMetricV31": []map[string]any{{"cvssData": map[string]any{"baseSeverity": "MEDIUM"}}},
				}}},
				{"cve": map[string]any{"id": "CVE-2024-0002", "metrics": map[string]any{
					"cvssMetricV31": []map[string]any{{"cvssData": map[string]any{"baseSeverity": "CRITICAL"}}},
				}}},
			},
		})
	}))
	defer srv.Close()

	deps := checks.CMSCVEDeps{HTTPClient: srv.Client(), Limiter: limiterDePruebaChecks(), NVDBaseURL: srv.URL}
	signals := checks.CheckCMSVersionCVE(t.Context(), deps, "WordPress", "6.4.2")

	if len(signals) != 1 {
		t.Fatalf("signals = %+v, se esperaba 1", signals)
	}
	s := signals[0]
	if s.Severity != domain.SeverityHigh {
		t.Errorf("Severity = %s, esperaba high (por la CVE CRITICAL)", s.Severity)
	}
	if s.Category != domain.SignalCategoryTech || s.Passive {
		t.Errorf("signal mal formada: %+v", s)
	}
	if !strings.Contains(string(s.Detail), "CVE-2024-0001") || !strings.Contains(string(s.Detail), "CVE-2024-0002") {
		t.Errorf("detail = %s, esperaba ambos CVE IDs", s.Detail)
	}
}

func TestCheckCMSVersionCVE_SinResultados_NoGeneraSenal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"totalResults": 0, "vulnerabilities": []any{}})
	}))
	defer srv.Close()

	deps := checks.CMSCVEDeps{HTTPClient: srv.Client(), Limiter: limiterDePruebaChecks(), NVDBaseURL: srv.URL}
	signals := checks.CheckCMSVersionCVE(t.Context(), deps, "TechnologyInventada", "1.0.0")

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales sin resultados en NVD, obtuve %+v", signals)
	}
}

func TestCheckCMSVersionCVE_BackendCaido_NoGeneraSenalNiError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	deps := checks.CMSCVEDeps{HTTPClient: srv.Client(), Limiter: limiterDePruebaChecks(), NVDBaseURL: srv.URL}
	signals := checks.CheckCMSVersionCVE(t.Context(), deps, "WordPress", "6.4.2")

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales cuando NVD no responde (best-effort), obtuve %+v", signals)
	}
}
