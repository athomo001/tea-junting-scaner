package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"tjscan/internal/ratelimit"
)

// CrtShBaseURL es el endpoint público de crt.sh — Certificate Transparency,
// sin API key (ver spec/05-reglas-de-negocio.md). Valor por defecto en
// producción; los tests apuntan a un httptest.Server.
const CrtShBaseURL = "https://crt.sh"

type crtShEntry struct {
	NameValue string `json:"name_value"`
}

// FetchCrtSH hace la llamada HTTP real a baseURL y devuelve el cuerpo crudo
// sin parsear — separado de ParseCrtSH para que un hit de cache reconstruya
// la lista de hostnames sin repetir la llamada de red.
func FetchCrtSH(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL, domainName string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/?q=%s&output=json", baseURL, url.QueryEscape("%."+domainName))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("armando request a crt.sh: %w", err)
	}

	if err := limiter.Wait(ctx, "crtsh"); err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		limiter.RecordFailure("crtsh")
		return nil, fmt.Errorf("consultando crt.sh para %q: %w", domainName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		limiter.RecordFailure("crtsh")
		return nil, fmt.Errorf("crt.sh respondió %d para %q", resp.StatusCode, domainName)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		limiter.RecordFailure("crtsh")
		return nil, fmt.Errorf("leyendo respuesta de crt.sh: %w", err)
	}
	limiter.RecordSuccess("crtsh")
	return raw, nil
}

// ParseCrtSH extrae los hostnames únicos (en minúscula, sin el "*." de
// wildcards) de una respuesta cruda de crt.sh. Un cuerpo vacío es una
// respuesta válida de "sin certificados encontrados", no un error.
func ParseCrtSH(raw []byte) ([]string, error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, nil
	}

	var entries []crtShEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("parseando respuesta de crt.sh: %w", err)
	}

	vistos := make(map[string]bool)
	var hosts []string
	for _, e := range entries {
		for _, linea := range strings.Split(e.NameValue, "\n") {
			h := strings.ToLower(strings.TrimSpace(linea))
			h = strings.TrimPrefix(h, "*.")
			if h == "" || vistos[h] {
				continue
			}
			vistos[h] = true
			hosts = append(hosts, h)
		}
	}
	sort.Strings(hosts)
	return hosts, nil
}

// EnumerateSubdomains consulta crt.sh buscando certificados emitidos para
// *.domainName y devuelve los hostnames únicos encontrados, sin resolver su
// IP — eso lo hace el llamador vía dns.go. Combina FetchCrtSH + ParseCrtSH
// para el caso sin cache.
func EnumerateSubdomains(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL, domainName string) ([]string, error) {
	raw, err := FetchCrtSH(ctx, client, limiter, baseURL, domainName)
	if err != nil {
		return nil, err
	}
	return ParseCrtSH(raw)
}
