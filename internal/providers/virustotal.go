package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"tjscan/internal/domain"
)

// VirusTotalBaseURL es el endpoint real de VirusTotal API v3.
const VirusTotalBaseURL = "https://www.virustotal.com/api/v3"

type virusTotalResponse struct {
	Data struct {
		Attributes struct {
			LastAnalysisStats struct {
				Malicious int `json:"malicious"`
				Harmless  int `json:"harmless"`
			} `json:"last_analysis_stats"`
			Categories map[string]string `json:"categories"`
		} `json:"attributes"`
	} `json:"data"`
}

// VirusTotalSummary son los campos normalizados de VirusTotal —
// spec/03-modelo-de-datos.md.
type VirusTotalSummary struct {
	MaliciousVotes int      `json:"malicious_votes"`
	HarmlessVotes  int      `json:"harmless_votes"`
	Categories     []string `json:"categories,omitempty"`
}

// FetchVirusTotal hace la llamada HTTP real y devuelve el cuerpo crudo sin
// parsear — separado de ParseVirusTotal para reconstruir desde cache.
func FetchVirusTotal(ctx context.Context, deps QueryDeps, baseURL, ip string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/ip_addresses/%s", baseURL, url.PathEscape(ip))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("armando request a virustotal: %w", err)
	}
	req.Header.Set("x-apikey", deps.Config.VirusTotalAPIKey)

	if err := deps.Limiter.Wait(ctx, "virustotal"); err != nil {
		return nil, err
	}
	resp, err := deps.HTTPClient.Do(req)
	if err != nil {
		deps.Limiter.RecordFailure("virustotal")
		return nil, fmt.Errorf("consultando virustotal para %q: %w", ip, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		deps.Limiter.RecordFailure("virustotal")
		return nil, fmt.Errorf("virustotal respondió %d para %q", resp.StatusCode, ip)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		deps.Limiter.RecordFailure("virustotal")
		return nil, fmt.Errorf("leyendo respuesta de virustotal: %w", err)
	}
	deps.Limiter.RecordSuccess("virustotal")
	return raw, nil
}

// ParseVirusTotal normaliza una respuesta cruda de VirusTotal a
// VirusTotalSummary.
func ParseVirusTotal(raw []byte) (VirusTotalSummary, error) {
	var doc virusTotalResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return VirusTotalSummary{}, fmt.Errorf("parseando respuesta de virustotal: %w", err)
	}

	s := VirusTotalSummary{
		MaliciousVotes: doc.Data.Attributes.LastAnalysisStats.Malicious,
		HarmlessVotes:  doc.Data.Attributes.LastAnalysisStats.Harmless,
	}
	for _, categoria := range doc.Data.Attributes.Categories {
		s.Categories = append(s.Categories, categoria)
	}
	return s, nil
}

// VirusTotalProvider implementa Provider — consulta VirusTotal por la IP de
// cada Asset. BaseURL vacío usa VirusTotalBaseURL; los tests lo fijan a un
// httptest.Server.
type VirusTotalProvider struct {
	BaseURL string
}

func (VirusTotalProvider) Name() string { return string(domain.IntelProviderVirusTotal) }

func (VirusTotalProvider) Enabled(cfg Config) bool { return cfg.VirusTotalAPIKey != "" }

func (p VirusTotalProvider) Query(ctx context.Context, deps QueryDeps, asset domain.Asset) (Result, error) {
	if asset.IP == nil {
		return Result{}, fmt.Errorf("virustotal: el asset no tiene IP")
	}
	baseURL := p.BaseURL
	if baseURL == "" {
		baseURL = VirusTotalBaseURL
	}
	raw, err := FetchVirusTotal(ctx, deps, baseURL, *asset.IP)
	if err != nil {
		return Result{}, err
	}
	summary, err := ParseVirusTotal(raw)
	if err != nil {
		return Result{}, err
	}
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return Result{}, fmt.Errorf("virustotal: serializando summary: %w", err)
	}
	return Result{Summary: summaryJSON, Raw: raw}, nil
}
