package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
)

// Endpoints reales de cada backend de dorking — spec/07-superficie-de-amenaza.md
// sección J. Valores por defecto en producción; los tests apuntan a un
// httptest.Server.
const (
	GoogleCSEBaseURL        = "https://www.googleapis.com/customsearch/v1"
	BraveSearchBaseURL      = "https://api.search.brave.com/res/v1/web/search"
	GitHubCodeSearchBaseURL = "https://api.github.com/search/code"
)

// dorkingTimeout es el timeout por llamada a cada backend — mismo bucket
// que "provider" (spec/05-reglas-de-negocio.md agrupa ahí cualquier consulta
// HTTP a una fuente externa opcional).
const dorkingTimeout = 10 * time.Second

// DorkResult es un documento/resultado indexado encontrado por un backend.
type DorkResult struct {
	Backend string
	Dork    string
	URL     string
	Titulo  string
}

// dorksGenericos son los dorks que se prueban contra Google CSE/Brave — set
// corto y fijo por corrida, no arbitrario (spec/07-J). El tercero (paneles de
// administración indexados) replica un ítem estándar de un checklist manual
// de pentesting: un panel de login que Google/Brave ya indexaron es en sí
// mismo información de reconocimiento (existencia + tecnología del panel),
// más allá de si el panel está bien protegido.
func dorksGenericos(dominio string) []string {
	return []string{
		fmt.Sprintf(`site:%s filetype:(pdf|xls|xlsx|sql|env|log)`, dominio),
		fmt.Sprintf(`site:%s intext:("password" OR "api_key" OR "secret_key")`, dominio),
		fmt.Sprintf(`site:%s inurl:(admin|wp-admin|login|panel|phpmyadmin)`, dominio),
	}
}

func dorkGitHub(dominio string) string {
	return fmt.Sprintf(`"%s" AND (apikey OR secret OR password OR token)`, dominio)
}

// FetchGoogleCSE hace la llamada real a la Custom Search JSON API — separada
// de ParseGoogleCSE mismo patrón Fetch/Parse que el resto del proyecto.
func FetchGoogleCSE(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL, apiKey, cx, query string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s?key=%s&cx=%s&q=%s", baseURL, url.QueryEscape(apiKey), url.QueryEscape(cx), url.QueryEscape(query))
	return hacerGET(ctx, client, limiter, "google_cse", reqURL, nil)
}

type googleCSEResponse struct {
	Items []struct {
		Title string `json:"title"`
		Link  string `json:"link"`
	} `json:"items"`
}

// ParseGoogleCSE normaliza una respuesta cruda de Google CSE.
func ParseGoogleCSE(raw []byte) ([]DorkResult, error) {
	var doc googleCSEResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parseando respuesta de google cse: %w", err)
	}
	resultados := make([]DorkResult, 0, len(doc.Items))
	for _, it := range doc.Items {
		resultados = append(resultados, DorkResult{Backend: "google_cse", URL: it.Link, Titulo: it.Title})
	}
	return resultados, nil
}

// FetchBraveSearch hace la llamada real a la Brave Search API.
func FetchBraveSearch(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL, apiKey, query string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s?q=%s", baseURL, url.QueryEscape(query))
	headers := map[string]string{"X-Subscription-Token": apiKey, "Accept": "application/json"}
	return hacerGET(ctx, client, limiter, "brave_search", reqURL, headers)
}

type braveSearchResponse struct {
	Web struct {
		Results []struct {
			Title string `json:"title"`
			URL   string `json:"url"`
		} `json:"results"`
	} `json:"web"`
}

// ParseBraveSearch normaliza una respuesta cruda de Brave Search.
func ParseBraveSearch(raw []byte) ([]DorkResult, error) {
	var doc braveSearchResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parseando respuesta de brave search: %w", err)
	}
	resultados := make([]DorkResult, 0, len(doc.Web.Results))
	for _, it := range doc.Web.Results {
		resultados = append(resultados, DorkResult{Backend: "brave_search", URL: it.URL, Titulo: it.Title})
	}
	return resultados, nil
}

// FetchGitHubCodeSearch hace la llamada real a la GitHub Code Search API.
func FetchGitHubCodeSearch(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL, token, query string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s?q=%s", baseURL, url.QueryEscape(query))
	headers := map[string]string{"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json"}
	return hacerGET(ctx, client, limiter, "github_code_search", reqURL, headers)
}

type githubCodeSearchResponse struct {
	Items []struct {
		HTMLURL    string `json:"html_url"`
		Path       string `json:"path"`
		Repository struct {
			FullName string `json:"full_name"`
		} `json:"repository"`
	} `json:"items"`
}

// ParseGitHubCodeSearch normaliza una respuesta cruda de GitHub Code Search.
func ParseGitHubCodeSearch(raw []byte) ([]DorkResult, error) {
	var doc githubCodeSearchResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parseando respuesta de github code search: %w", err)
	}
	resultados := make([]DorkResult, 0, len(doc.Items))
	for _, it := range doc.Items {
		resultados = append(resultados, DorkResult{
			Backend: "github_code_search", URL: it.HTMLURL,
			Titulo: fmt.Sprintf("%s: %s", it.Repository.FullName, it.Path),
		})
	}
	return resultados, nil
}

// hacerGET es el cliente HTTP mínimo compartido por los 3 backends de
// dorking — mismo patrón de rate limit que providers/recon (Delay antes,
// RecordSuccess/RecordFailure después).
func hacerGET(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, limiterKey, reqURL string, headers map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("armando request a %s: %w", limiterKey, err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	if err := limiter.Wait(ctx, limiterKey); err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		limiter.RecordFailure(limiterKey)
		return nil, fmt.Errorf("consultando %s: %w", limiterKey, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		limiter.RecordFailure(limiterKey)
		return nil, fmt.Errorf("%s respondió %d", limiterKey, resp.StatusCode)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		limiter.RecordFailure(limiterKey)
		return nil, fmt.Errorf("leyendo respuesta de %s: %w", limiterKey, err)
	}
	limiter.RecordSuccess(limiterKey)
	return raw, nil
}

// DorkingDeps agrupa las dependencias de CheckDorking — cada BaseURL vacío
// usa el endpoint real de producción; los tests los fijan a un
// httptest.Server.
type DorkingDeps struct {
	HTTPClient              *http.Client
	Limiter                 *ratelimit.Limiter
	Config                  Config
	GoogleCSEBaseURL        string
	BraveSearchBaseURL      string
	GitHubCodeSearchBaseURL string
}

// CheckDorking corre los dorks predefinidos contra cada backend habilitado
// (con key configurada) — todos opcionales, sin ninguna key configurada no
// genera ninguna señal ni error (spec/07-superficie-de-amenaza.md sección
// J). Cada resultado nuevo de cada backend genera un Signal propio.
func CheckDorking(ctx context.Context, deps DorkingDeps, dominio string) []domain.Signal {
	var resultados []DorkResult

	if deps.Config.GoogleCSEAPIKey != "" && deps.Config.GoogleCSECX != "" {
		baseURL := conBaseURLPredeterminada(deps.GoogleCSEBaseURL, GoogleCSEBaseURL)
		for _, dork := range dorksGenericos(dominio) {
			fetchCtx, cancel := context.WithTimeout(ctx, dorkingTimeout)
			raw, err := FetchGoogleCSE(fetchCtx, deps.HTTPClient, deps.Limiter, baseURL, deps.Config.GoogleCSEAPIKey, deps.Config.GoogleCSECX, dork)
			cancel()
			if err != nil {
				continue
			}
			if items, err := ParseGoogleCSE(raw); err == nil {
				resultados = append(resultados, conDork(items, dork)...)
			}
		}
	}

	if deps.Config.BraveSearchAPIKey != "" {
		baseURL := conBaseURLPredeterminada(deps.BraveSearchBaseURL, BraveSearchBaseURL)
		for _, dork := range dorksGenericos(dominio) {
			fetchCtx, cancel := context.WithTimeout(ctx, dorkingTimeout)
			raw, err := FetchBraveSearch(fetchCtx, deps.HTTPClient, deps.Limiter, baseURL, deps.Config.BraveSearchAPIKey, dork)
			cancel()
			if err != nil {
				continue
			}
			if items, err := ParseBraveSearch(raw); err == nil {
				resultados = append(resultados, conDork(items, dork)...)
			}
		}
	}

	if deps.Config.GitHubToken != "" {
		baseURL := conBaseURLPredeterminada(deps.GitHubCodeSearchBaseURL, GitHubCodeSearchBaseURL)
		dork := dorkGitHub(dominio)
		fetchCtx, cancel := context.WithTimeout(ctx, dorkingTimeout)
		raw, err := FetchGitHubCodeSearch(fetchCtx, deps.HTTPClient, deps.Limiter, baseURL, deps.Config.GitHubToken, dork)
		cancel()
		if err == nil {
			if items, err := ParseGitHubCodeSearch(raw); err == nil {
				resultados = append(resultados, conDork(items, dork)...)
			}
		}
	}

	signals := make([]domain.Signal, 0, len(resultados))
	for _, r := range resultados {
		titulo := r.Titulo
		if titulo == "" {
			titulo = r.URL
		}
		detail, _ := json.Marshal(map[string]string{"url": r.URL, "dork": r.Dork, "backend": r.Backend})
		signals = append(signals, domain.Signal{
			Category: domain.SignalCategoryDorking,
			Severity: domain.SeverityMedium,
			Title:    fmt.Sprintf("Documento indexado (%s): %s", r.Backend, titulo),
			Detail:   detail,
			Passive:  true,
		})
	}
	return signals
}

func conDork(items []DorkResult, dork string) []DorkResult {
	for i := range items {
		items[i].Dork = dork
	}
	return items
}

func conBaseURLPredeterminada(configurada, porDefecto string) string {
	if configurada != "" {
		return configurada
	}
	return porDefecto
}
