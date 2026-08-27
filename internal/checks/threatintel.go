package checks

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
)

// Endpoints reales de cada feed — spec/07-superficie-de-amenaza.md sección
// K. Feodo Tracker y CISA KEV siguen sin requerir autenticación; ThreatFox
// y URLhaus la exigen ahora (Auth-Key gratuito) — ver nota de desvío en ese
// documento y en checks.Config.
const (
	FeodoBlocklistURL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
	ThreatFoxAPIURL   = "https://threatfox-api.abuse.ch/api/v1/"
	URLhausHostAPIURL = "https://urlhaus-api.abuse.ch/v1/host/"
	CISAKEVURL        = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)

const threatIntelTimeout = 10 * time.Second

// --- Feodo Tracker: descarga una vez por run, sin auth (bulk, no query API) ---

type feodoEntry struct {
	IPAddress string `json:"ip_address"`
	Malware   string `json:"malware"`
}

// FetchFeodoBlocklist descarga el blocklist completo de IPs de C2 — sin
// autenticación, mismo criterio "una vez por run" que el spec original
// preveía para los tres feeds de abuse.ch.
func FetchFeodoBlocklist(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL string) ([]byte, error) {
	return hacerGET(ctx, client, limiter, "feodotracker", baseURL, nil)
}

// ParseFeodoBlocklist devuelve un mapa ip -> familia de malware.
func ParseFeodoBlocklist(raw []byte) (map[string]string, error) {
	var entries []feodoEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("parseando blocklist de feodo tracker: %w", err)
	}
	m := make(map[string]string, len(entries))
	for _, e := range entries {
		m[e.IPAddress] = e.Malware
	}
	return m, nil
}

// --- ThreatFox: query por IOC puntual, requiere Auth-Key ---

type threatFoxRequest struct {
	Query      string `json:"query"`
	SearchTerm string `json:"search_term"`
	ExactMatch bool   `json:"exact_match"`
}

type threatFoxIOC struct {
	IOC       string `json:"ioc"`
	Malware   string `json:"malware_printable"`
	FirstSeen string `json:"first_seen"`
}

type threatFoxResponse struct {
	QueryStatus string         `json:"query_status"`
	Data        []threatFoxIOC `json:"data"`
}

// FetchThreatFoxIOC busca searchTerm (una IP o un hostname) como IOC exacto.
func FetchThreatFoxIOC(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL, authKey, searchTerm string) ([]byte, error) {
	body, err := json.Marshal(threatFoxRequest{Query: "search_ioc", SearchTerm: searchTerm, ExactMatch: true})
	if err != nil {
		return nil, fmt.Errorf("armando request a threatfox: %w", err)
	}
	return hacerPOST(ctx, client, limiter, "threatfox", baseURL, authKey, body)
}

// ParseThreatFoxIOC normaliza la respuesta — "no_results" es un
// query_status válido (0 coincidencias, no un error).
func ParseThreatFoxIOC(raw []byte) ([]threatFoxIOC, error) {
	var doc threatFoxResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parseando respuesta de threatfox: %w", err)
	}
	if doc.QueryStatus != "ok" {
		return nil, nil
	}
	return doc.Data, nil
}

// --- URLhaus: query por host puntual, requiere Auth-Key ---

type urlhausHostRequest struct {
	Host string `json:"host"`
}

type urlhausURLEntry struct {
	URL       string `json:"url"`
	URLStatus string `json:"url_status"`
}

type urlhausHostResponse struct {
	QueryStatus string            `json:"query_status"`
	URLs        []urlhausURLEntry `json:"urls"`
}

// FetchURLhausHost busca host (IP, hostname o dominio) en URLhaus.
func FetchURLhausHost(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL, authKey, host string) ([]byte, error) {
	body, err := json.Marshal(urlhausHostRequest{Host: host})
	if err != nil {
		return nil, fmt.Errorf("armando request a urlhaus: %w", err)
	}
	return hacerPOST(ctx, client, limiter, "urlhaus", baseURL, authKey, body)
}

// ParseURLhausHost normaliza la respuesta — "no_results" es válido.
func ParseURLhausHost(raw []byte) ([]urlhausURLEntry, error) {
	var doc urlhausHostResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parseando respuesta de urlhaus: %w", err)
	}
	if doc.QueryStatus != "ok" {
		return nil, nil
	}
	return doc.URLs, nil
}

// --- CISA KEV: descarga una vez por run, sin auth ---

type kevEntry struct {
	CveID     string `json:"cveID"`
	DateAdded string `json:"dateAdded"`
}

type kevCatalog struct {
	Vulnerabilities []kevEntry `json:"vulnerabilities"`
}

// FetchKEVCatalog descarga el catálogo completo de CVEs explotados
// activamente — sin autenticación.
func FetchKEVCatalog(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL string) ([]byte, error) {
	return hacerGET(ctx, client, limiter, "cisa_kev", baseURL, nil)
}

// ParseKEVCatalog devuelve un mapa CVE (mayúsculas) -> fecha en la que se
// agregó al catálogo.
func ParseKEVCatalog(raw []byte) (map[string]string, error) {
	var doc kevCatalog
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parseando catálogo CISA KEV: %w", err)
	}
	m := make(map[string]string, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		m[strings.ToUpper(v.CveID)] = v.DateAdded
	}
	return m, nil
}

// hacerPOST es el cliente HTTP mínimo compartido por ThreatFox/URLhaus
// (POST + JSON body + header Auth-Key).
func hacerPOST(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, limiterKey, reqURL, authKey string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("armando request a %s: %w", limiterKey, err)
	}
	req.Header.Set("Auth-Key", authKey)
	req.Header.Set("Content-Type", "application/json")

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

// ThreatIntelDeps agrupa las dependencias de CheckThreatIntel.
type ThreatIntelDeps struct {
	HTTPClient       *http.Client
	Limiter          *ratelimit.Limiter
	Config           Config
	FeodoBaseURL     string
	ThreatFoxBaseURL string
	URLhausBaseURL   string
	KEVBaseURL       string
}

// CheckThreatIntel cruza los Asset de un Target contra los feeds públicos de
// abuse.ch (Feodo Tracker siempre; ThreatFox/URLhaus solo si su Auth-Key
// está configurado) y contra el catálogo CISA KEV, cruzado contra
// vulnsPorAsset (los CVE que Shodan ya trajo para cada asset en este mismo
// run — spec/07-superficie-de-amenaza.md sección K). Cada fuente es
// best-effort de forma independiente: una caída no afecta a las demás.
func CheckThreatIntel(ctx context.Context, deps ThreatIntelDeps, assets []domain.Asset, vulnsPorAsset map[int64][]string) []domain.Signal {
	var signals []domain.Signal
	signals = append(signals, consultarFeodo(ctx, deps, assets)...)
	signals = append(signals, consultarThreatFox(ctx, deps, assets)...)
	signals = append(signals, consultarURLhaus(ctx, deps, assets)...)
	signals = append(signals, consultarKEV(ctx, deps, vulnsPorAsset)...)
	return signals
}

// consultarFeodo cruza la IP de cada asset contra el blocklist de C2 —
// siempre corre, sin key.
func consultarFeodo(ctx context.Context, deps ThreatIntelDeps, assets []domain.Asset) []domain.Signal {
	baseURL := conBaseURLPredeterminada(deps.FeodoBaseURL, FeodoBlocklistURL)
	fetchCtx, cancel := context.WithTimeout(ctx, threatIntelTimeout)
	raw, err := FetchFeodoBlocklist(fetchCtx, deps.HTTPClient, deps.Limiter, baseURL)
	cancel()
	if err != nil {
		return nil
	}
	feodoIPs, err := ParseFeodoBlocklist(raw)
	if err != nil {
		return nil
	}

	var signals []domain.Signal
	for i := range assets {
		a := assets[i]
		if a.IP == nil {
			continue
		}
		if malware, ok := feodoIPs[*a.IP]; ok {
			signals = append(signals, signalThreatIntel(&a.ID, fmt.Sprintf("IP coincide con C2 de %s (Feodo Tracker)", malware),
				map[string]string{"feed": "feodotracker", "ioc": *a.IP, "malware": malware}))
		}
	}
	return signals
}

// consultarThreatFox busca cada IOC (IP/hostname) de cada asset — opcional,
// solo si hay Auth-Key configurado.
func consultarThreatFox(ctx context.Context, deps ThreatIntelDeps, assets []domain.Asset) []domain.Signal {
	if deps.Config.ThreatFoxAuthKey == "" {
		return nil
	}
	baseURL := conBaseURLPredeterminada(deps.ThreatFoxBaseURL, ThreatFoxAPIURL)

	var signals []domain.Signal
	for i := range assets {
		a := assets[i]
		for _, termino := range terminosIOCDeAsset(a) {
			fetchCtx, cancel := context.WithTimeout(ctx, threatIntelTimeout)
			raw, err := FetchThreatFoxIOC(fetchCtx, deps.HTTPClient, deps.Limiter, baseURL, deps.Config.ThreatFoxAuthKey, termino)
			cancel()
			if err != nil {
				continue
			}
			iocs, err := ParseThreatFoxIOC(raw)
			if err != nil {
				continue
			}
			for _, ioc := range iocs {
				signals = append(signals, signalThreatIntel(&a.ID, fmt.Sprintf("Coincide con IOC de %s (ThreatFox)", ioc.Malware),
					map[string]string{"feed": "threatfox", "ioc": ioc.IOC, "malware": ioc.Malware, "first_seen": ioc.FirstSeen}))
			}
		}
	}
	return signals
}

// consultarURLhaus busca el host (hostname o IP) de cada asset — opcional,
// solo si hay Auth-Key configurado.
func consultarURLhaus(ctx context.Context, deps ThreatIntelDeps, assets []domain.Asset) []domain.Signal {
	if deps.Config.URLhausAuthKey == "" {
		return nil
	}
	baseURL := conBaseURLPredeterminada(deps.URLhausBaseURL, URLhausHostAPIURL)

	var signals []domain.Signal
	for i := range assets {
		a := assets[i]
		host := terminoHostDeAsset(a)
		if host == "" {
			continue
		}
		fetchCtx, cancel := context.WithTimeout(ctx, threatIntelTimeout)
		raw, err := FetchURLhausHost(fetchCtx, deps.HTTPClient, deps.Limiter, baseURL, deps.Config.URLhausAuthKey, host)
		cancel()
		if err != nil {
			continue
		}
		urls, err := ParseURLhausHost(raw)
		if err != nil {
			continue
		}
		for _, u := range urls {
			signals = append(signals, signalThreatIntel(&a.ID, "URL de distribución de malware conocida (URLhaus)",
				map[string]string{"feed": "urlhaus", "url": u.URL, "estado": u.URLStatus}))
		}
	}
	return signals
}

// consultarKEV cruza vulnsPorAsset (los CVE que Shodan ya trajo en este
// mismo run) contra el catálogo CISA KEV — siempre corre si hay al menos un
// CVE que cruzar, sin key.
func consultarKEV(ctx context.Context, deps ThreatIntelDeps, vulnsPorAsset map[int64][]string) []domain.Signal {
	if len(vulnsPorAsset) == 0 {
		return nil
	}
	baseURL := conBaseURLPredeterminada(deps.KEVBaseURL, CISAKEVURL)
	fetchCtx, cancel := context.WithTimeout(ctx, threatIntelTimeout)
	raw, err := FetchKEVCatalog(fetchCtx, deps.HTTPClient, deps.Limiter, baseURL)
	cancel()
	if err != nil {
		return nil
	}
	kev, err := ParseKEVCatalog(raw)
	if err != nil {
		return nil
	}

	var signals []domain.Signal
	for assetID, vulns := range vulnsPorAsset {
		for _, cve := range vulns {
			if fecha, ok := kev[strings.ToUpper(cve)]; ok {
				signals = append(signals, signalThreatIntel(&assetID, fmt.Sprintf("%s está en el catálogo CISA KEV (explotación activa confirmada)", cve),
					map[string]string{"feed": "cisa_kev", "cve": cve, "agregado_el": fecha}))
			}
		}
	}
	return signals
}

// terminosIOCDeAsset devuelve los valores (IP, hostname) de un Asset a
// probar contra ThreatFox — puede traer los dos si el asset tiene ambos.
func terminosIOCDeAsset(a domain.Asset) []string {
	var terminos []string
	if a.IP != nil {
		terminos = append(terminos, *a.IP)
	}
	if a.Hostname != nil {
		terminos = append(terminos, *a.Hostname)
	}
	return terminos
}

// terminoHostDeAsset devuelve el valor a pasarle a URLhaus (host, que acepta
// IP o hostname) — prioriza el hostname; si no hay, usa la IP.
func terminoHostDeAsset(a domain.Asset) string {
	if a.Hostname != nil {
		return *a.Hostname
	}
	if a.IP != nil {
		return *a.IP
	}
	return ""
}

func signalThreatIntel(assetID *int64, titulo string, detalleMap map[string]string) domain.Signal {
	detail, _ := json.Marshal(detalleMap)
	return domain.Signal{
		AssetID: assetID, Category: domain.SignalCategoryThreatIntel, Severity: domain.SeverityHigh,
		Title: titulo, Detail: detail, Passive: true,
	}
}
