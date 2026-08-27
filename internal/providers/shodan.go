package providers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"tjscan/internal/domain"
)

// ShodanBaseURL es el endpoint real de Shodan. Valor por defecto en
// producción; los tests apuntan a un httptest.Server.
const ShodanBaseURL = "https://api.shodan.io"

// ErrShodanNotFound se devuelve cuando Shodan no tiene datos para esa IP
// (404) — no es un fallo de red, es información válida (host no indexado).
var ErrShodanNotFound = errors.New("shodan no tiene datos para esta IP")

type shodanHostResponse struct {
	Org   string          `json:"org"`
	ISP   string          `json:"isp"`
	OS    string          `json:"os"`
	Tags  []string        `json:"tags"`
	Ports []int           `json:"ports"`
	Vulns json.RawMessage `json:"vulns"`
}

// ShodanSummary son los campos normalizados de Shodan — spec/03-modelo-de-datos.md.
type ShodanSummary struct {
	Org   string   `json:"org,omitempty"`
	ISP   string   `json:"isp,omitempty"`
	OS    string   `json:"os,omitempty"`
	Tags  []string `json:"tags,omitempty"`
	Ports []int    `json:"ports,omitempty"`
	Vulns []string `json:"vulns,omitempty"`
}

// FetchShodan hace la llamada HTTP real y devuelve el cuerpo crudo sin
// parsear — separado de ParseShodan para reconstruir desde un hit de cache
// sin repetir la llamada (mismo patrón que recon/whois.go).
func FetchShodan(ctx context.Context, deps QueryDeps, baseURL, ip string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/shodan/host/%s?key=%s", baseURL, url.PathEscape(ip), url.QueryEscape(deps.Config.ShodanAPIKey))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("armando request a shodan: %w", err)
	}

	if err := deps.Limiter.Wait(ctx, "shodan"); err != nil {
		return nil, err
	}
	resp, err := deps.HTTPClient.Do(req)
	if err != nil {
		deps.Limiter.RecordFailure("shodan")
		return nil, fmt.Errorf("consultando shodan para %q: %w", ip, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		deps.Limiter.RecordSuccess("shodan")
		return nil, ErrShodanNotFound
	}
	if resp.StatusCode != http.StatusOK {
		deps.Limiter.RecordFailure("shodan")
		return nil, fmt.Errorf("shodan respondió %d para %q", resp.StatusCode, ip)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		deps.Limiter.RecordFailure("shodan")
		return nil, fmt.Errorf("leyendo respuesta de shodan: %w", err)
	}
	deps.Limiter.RecordSuccess("shodan")
	return raw, nil
}

// ParseShodan normaliza una respuesta cruda de Shodan (de una llamada real
// o de un hit de cache) a ShodanSummary. "vulns" puede llegar como array de
// strings o, en algunas respuestas, como objeto {cve: {...}} — se tolera
// cualquiera de las dos formas.
func ParseShodan(raw []byte) (ShodanSummary, error) {
	var doc shodanHostResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return ShodanSummary{}, fmt.Errorf("parseando respuesta de shodan: %w", err)
	}

	s := ShodanSummary{Org: doc.Org, ISP: doc.ISP, OS: doc.OS, Tags: doc.Tags, Ports: doc.Ports}
	if len(doc.Vulns) > 0 {
		var comoLista []string
		if err := json.Unmarshal(doc.Vulns, &comoLista); err == nil {
			s.Vulns = comoLista
		} else {
			var comoMapa map[string]json.RawMessage
			if err := json.Unmarshal(doc.Vulns, &comoMapa); err == nil {
				for cve := range comoMapa {
					s.Vulns = append(s.Vulns, cve)
				}
			}
		}
	}
	return s, nil
}

// ShodanProvider implementa Provider — consulta Shodan por la IP de cada
// Asset. BaseURL vacío (el zero value, el que usa registry.go en
// producción) apunta a ShodanBaseURL; los tests lo fijan a un
// httptest.Server.
type ShodanProvider struct {
	BaseURL string
}

func (ShodanProvider) Name() string { return string(domain.IntelProviderShodan) }

func (ShodanProvider) Enabled(cfg Config) bool { return cfg.ShodanAPIKey != "" }

func (p ShodanProvider) Query(ctx context.Context, deps QueryDeps, asset domain.Asset) (Result, error) {
	if asset.IP == nil {
		return Result{}, fmt.Errorf("shodan: el asset no tiene IP")
	}
	baseURL := p.BaseURL
	if baseURL == "" {
		baseURL = ShodanBaseURL
	}
	raw, err := FetchShodan(ctx, deps, baseURL, *asset.IP)
	if errors.Is(err, ErrShodanNotFound) {
		// La IP no está indexada en Shodan — es el caso más común (Shodan
		// solo tiene datos de las IPs que efectivamente escaneó alguna
		// vez, y muchas, sobre todo detrás de un CDN como Cloudflare,
		// nunca lo estuvieron), un resultado válido, no una falla. Antes
		// esto se propagaba como error: consultarProviderPorAsset
		// (runner/providers.go) nunca llegaba a persistir un
		// IntelRecord, así que el reporte no mostraba nada de Shodan para
		// ese asset ni explicaba por qué — indistinguible de "la key no
		// está configurada" o "shodan nunca se consultó".
		summaryJSON, _ := json.Marshal(ShodanSummary{})
		return Result{Summary: summaryJSON, Raw: []byte(`{"info":"sin datos indexados en Shodan para esta IP"}`)}, nil
	}
	if err != nil {
		return Result{}, err
	}
	summary, err := ParseShodan(raw)
	if err != nil {
		return Result{}, err
	}
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return Result{}, fmt.Errorf("shodan: serializando summary: %w", err)
	}
	return Result{Summary: summaryJSON, Raw: raw}, nil
}
