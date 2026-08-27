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

// AbuseIPDBBaseURL es el endpoint real de AbuseIPDB API v2.
const AbuseIPDBBaseURL = "https://api.abuseipdb.com/api/v2"

type abuseIPDBResponse struct {
	Data struct {
		AbuseConfidenceScore int  `json:"abuseConfidenceScore"`
		TotalReports         int  `json:"totalReports"`
		IsWhitelisted        bool `json:"isWhitelisted"`
	} `json:"data"`
}

// AbuseIPDBSummary son los campos normalizados de AbuseIPDB —
// spec/03-modelo-de-datos.md.
type AbuseIPDBSummary struct {
	AbuseConfidenceScore int  `json:"abuse_confidence_score"`
	TotalReports         int  `json:"total_reports"`
	IsWhitelisted        bool `json:"is_whitelisted"`
}

// FetchAbuseIPDB hace la llamada HTTP real y devuelve el cuerpo crudo sin
// parsear — separado de ParseAbuseIPDB para reconstruir desde cache.
func FetchAbuseIPDB(ctx context.Context, deps QueryDeps, baseURL, ip string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/check?ipAddress=%s&maxAgeInDays=90", baseURL, url.QueryEscape(ip))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("armando request a abuseipdb: %w", err)
	}
	req.Header.Set("Key", deps.Config.AbuseIPDBAPIKey)
	req.Header.Set("Accept", "application/json")

	if err := deps.Limiter.Wait(ctx, "abuseipdb"); err != nil {
		return nil, err
	}
	resp, err := deps.HTTPClient.Do(req)
	if err != nil {
		deps.Limiter.RecordFailure("abuseipdb")
		return nil, fmt.Errorf("consultando abuseipdb para %q: %w", ip, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		deps.Limiter.RecordFailure("abuseipdb")
		return nil, fmt.Errorf("abuseipdb respondió %d para %q", resp.StatusCode, ip)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		deps.Limiter.RecordFailure("abuseipdb")
		return nil, fmt.Errorf("leyendo respuesta de abuseipdb: %w", err)
	}
	deps.Limiter.RecordSuccess("abuseipdb")
	return raw, nil
}

// ParseAbuseIPDB normaliza una respuesta cruda de AbuseIPDB a
// AbuseIPDBSummary.
func ParseAbuseIPDB(raw []byte) (AbuseIPDBSummary, error) {
	var doc abuseIPDBResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return AbuseIPDBSummary{}, fmt.Errorf("parseando respuesta de abuseipdb: %w", err)
	}
	return AbuseIPDBSummary{
		AbuseConfidenceScore: doc.Data.AbuseConfidenceScore,
		TotalReports:         doc.Data.TotalReports,
		IsWhitelisted:        doc.Data.IsWhitelisted,
	}, nil
}

// AbuseIPDBProvider implementa Provider — consulta AbuseIPDB por la IP de
// cada Asset. BaseURL vacío usa AbuseIPDBBaseURL; los tests lo fijan a un
// httptest.Server.
type AbuseIPDBProvider struct {
	BaseURL string
}

func (AbuseIPDBProvider) Name() string { return string(domain.IntelProviderAbuseIPDB) }

func (AbuseIPDBProvider) Enabled(cfg Config) bool { return cfg.AbuseIPDBAPIKey != "" }

func (p AbuseIPDBProvider) Query(ctx context.Context, deps QueryDeps, asset domain.Asset) (Result, error) {
	if asset.IP == nil {
		return Result{}, fmt.Errorf("abuseipdb: el asset no tiene IP")
	}
	baseURL := p.BaseURL
	if baseURL == "" {
		baseURL = AbuseIPDBBaseURL
	}
	raw, err := FetchAbuseIPDB(ctx, deps, baseURL, *asset.IP)
	if err != nil {
		return Result{}, err
	}
	summary, err := ParseAbuseIPDB(raw)
	if err != nil {
		return Result{}, err
	}
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return Result{}, fmt.Errorf("abuseipdb: serializando summary: %w", err)
	}
	return Result{Summary: summaryJSON, Raw: raw}, nil
}
