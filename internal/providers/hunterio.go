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

// HunterIOBaseURL es el endpoint real de Hunter.io API v2.
const HunterIOBaseURL = "https://api.hunter.io/v2"

type hunterIOResponse struct {
	Data struct {
		Pattern string `json:"pattern"`
		Emails  []struct {
			Value string `json:"value"`
		} `json:"emails"`
	} `json:"data"`
}

// HunterIOSummary son los campos normalizados de Hunter.io —
// spec/03-modelo-de-datos.md. A diferencia del resto de los providers,
// busca por dominio del Target completo, no por Asset puntual.
type HunterIOSummary struct {
	Pattern     string   `json:"pattern,omitempty"`
	EmailsFound int      `json:"emails_found"`
	Emails      []string `json:"emails,omitempty"`
}

// FetchHunterIO hace la llamada HTTP real y devuelve el cuerpo crudo sin
// parsear — separado de ParseHunterIO para reconstruir desde cache.
func FetchHunterIO(ctx context.Context, deps QueryDeps, baseURL, domainName string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/domain-search?domain=%s&api_key=%s", baseURL, url.QueryEscape(domainName), url.QueryEscape(deps.Config.HunterAPIKey))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("armando request a hunter.io: %w", err)
	}

	if err := deps.Limiter.Wait(ctx, "hunterio"); err != nil {
		return nil, err
	}
	resp, err := deps.HTTPClient.Do(req)
	if err != nil {
		deps.Limiter.RecordFailure("hunterio")
		return nil, fmt.Errorf("consultando hunter.io para %q: %w", domainName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		deps.Limiter.RecordFailure("hunterio")
		return nil, fmt.Errorf("hunter.io respondió %d para %q", resp.StatusCode, domainName)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		deps.Limiter.RecordFailure("hunterio")
		return nil, fmt.Errorf("leyendo respuesta de hunter.io: %w", err)
	}
	deps.Limiter.RecordSuccess("hunterio")
	return raw, nil
}

// ParseHunterIO normaliza una respuesta cruda de Hunter.io a
// HunterIOSummary. El pattern crudo de Hunter.io no incluye el dominio (ej.
// "{first}.{last}"); domainName se concatena para que el summary coincida
// con el formato de spec/03-modelo-de-datos.md ("{first}.{last}@ejemplo.com").
func ParseHunterIO(raw []byte, domainName string) (HunterIOSummary, error) {
	var doc hunterIOResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return HunterIOSummary{}, fmt.Errorf("parseando respuesta de hunter.io: %w", err)
	}

	s := HunterIOSummary{EmailsFound: len(doc.Data.Emails)}
	if doc.Data.Pattern != "" {
		s.Pattern = doc.Data.Pattern + "@" + domainName
	}
	for _, e := range doc.Data.Emails {
		if e.Value != "" {
			s.Emails = append(s.Emails, e.Value)
		}
	}
	return s, nil
}

// HunterIOProvider implementa Provider — pero, a diferencia de
// Shodan/VirusTotal/AbuseIPDB, se consulta una única vez por Target (no por
// cada Asset), pasándole el asset "raíz" del Target (el que tiene su
// Hostname); el IntelRecord resultante se guarda con asset_id=null (ver
// registry.go, KindPerTarget). BaseURL vacío usa HunterIOBaseURL.
type HunterIOProvider struct {
	BaseURL string
}

func (HunterIOProvider) Name() string { return string(domain.IntelProviderHunterIO) }

func (HunterIOProvider) Enabled(cfg Config) bool { return cfg.HunterAPIKey != "" }

func (p HunterIOProvider) Query(ctx context.Context, deps QueryDeps, asset domain.Asset) (Result, error) {
	if asset.Hostname == nil {
		return Result{}, fmt.Errorf("hunterio: se necesita un hostname/dominio")
	}
	baseURL := p.BaseURL
	if baseURL == "" {
		baseURL = HunterIOBaseURL
	}
	raw, err := FetchHunterIO(ctx, deps, baseURL, *asset.Hostname)
	if err != nil {
		return Result{}, err
	}
	summary, err := ParseHunterIO(raw, *asset.Hostname)
	if err != nil {
		return Result{}, err
	}
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return Result{}, fmt.Errorf("hunterio: serializando summary: %w", err)
	}
	return Result{Summary: summaryJSON, Raw: raw}, nil
}
