package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"

	"tjscan/internal/domain"
)

// DehashedBaseURL es el endpoint real de Dehashed. Autentica con HTTP Basic
// Auth (email de cuenta + API key) — confirmado contra implementaciones de
// referencia al momento de implementar, ver spec/02-arquitectura.md.
const DehashedBaseURL = "https://api.dehashed.com"

type dehashedEntry struct {
	Email          string `json:"email"`
	Username       string `json:"username"`
	Password       string `json:"password"`
	HashedPassword string `json:"hashed_password"`
	IPAddress      string `json:"ip_address"`
	Name           string `json:"name"`
	Phone          string `json:"phone"`
}

type dehashedResponse struct {
	Total   int             `json:"total"`
	Entries []dehashedEntry `json:"entries"`
}

// DehashedSummary son los campos normalizados de Dehashed —
// spec/03-modelo-de-datos.md. Deliberadamente nunca incluye el valor real
// de ningún campo filtrado (contraseña en texto plano o hasheada); solo qué
// *tipos* de campo aparecieron. El dato real, si Dehashed lo devuelve, queda
// solo en Result.Raw (pensado para inspección manual, nunca para mostrarse
// por defecto — ver spec/06-ui-ux.md).
type DehashedSummary struct {
	Domain        string   `json:"domain"`
	RecordsFound  int      `json:"records_found"`
	FieldsExposed []string `json:"fields_exposed,omitempty"`
}

// FetchDehashed hace la llamada HTTP real y devuelve el cuerpo crudo sin
// parsear — separado de ParseDehashed para reconstruir desde cache.
func FetchDehashed(ctx context.Context, deps QueryDeps, baseURL, domainName string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/search?query=%s&size=100", baseURL, url.QueryEscape("domain:"+domainName))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("armando request a dehashed: %w", err)
	}
	req.SetBasicAuth(deps.Config.DehashedEmail, deps.Config.DehashedAPIKey)
	req.Header.Set("Accept", "application/json")

	if err := deps.Limiter.Wait(ctx, "dehashed"); err != nil {
		return nil, err
	}
	resp, err := deps.HTTPClient.Do(req)
	if err != nil {
		deps.Limiter.RecordFailure("dehashed")
		return nil, fmt.Errorf("consultando dehashed para %q: %w", domainName, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		deps.Limiter.RecordFailure("dehashed")
		return nil, fmt.Errorf("dehashed respondió %d para %q", resp.StatusCode, domainName)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		deps.Limiter.RecordFailure("dehashed")
		return nil, fmt.Errorf("leyendo respuesta de dehashed: %w", err)
	}
	deps.Limiter.RecordSuccess("dehashed")
	return raw, nil
}

// ParseDehashed normaliza una respuesta cruda de Dehashed a DehashedSummary.
func ParseDehashed(raw []byte, domainName string) (DehashedSummary, error) {
	var doc dehashedResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return DehashedSummary{}, fmt.Errorf("parseando respuesta de dehashed: %w", err)
	}

	tipos := make(map[string]bool)
	for _, e := range doc.Entries {
		if e.Email != "" {
			tipos["email"] = true
		}
		if e.Username != "" {
			tipos["username"] = true
		}
		if e.Password != "" || e.HashedPassword != "" {
			tipos["password_hash"] = true
		}
		if e.IPAddress != "" {
			tipos["ip_address"] = true
		}
		if e.Name != "" {
			tipos["name"] = true
		}
		if e.Phone != "" {
			tipos["phone"] = true
		}
	}
	var fieldsExposed []string
	for t := range tipos {
		fieldsExposed = append(fieldsExposed, t)
	}
	sort.Strings(fieldsExposed)

	return DehashedSummary{
		Domain:        domainName,
		RecordsFound:  len(doc.Entries),
		FieldsExposed: fieldsExposed,
	}, nil
}

// DehashedProvider implementa Provider — igual que Hunter.io, se consulta
// una única vez por Target (no por Asset), directamente por dominio (ver
// registry.go, KindPerTarget). BaseURL vacío usa DehashedBaseURL.
type DehashedProvider struct {
	BaseURL string
}

func (DehashedProvider) Name() string { return string(domain.IntelProviderDehashed) }

func (DehashedProvider) Enabled(cfg Config) bool {
	return cfg.DehashedEmail != "" && cfg.DehashedAPIKey != ""
}

func (p DehashedProvider) Query(ctx context.Context, deps QueryDeps, asset domain.Asset) (Result, error) {
	if asset.Hostname == nil {
		return Result{}, fmt.Errorf("dehashed: se necesita un hostname/dominio")
	}
	baseURL := p.BaseURL
	if baseURL == "" {
		baseURL = DehashedBaseURL
	}
	raw, err := FetchDehashed(ctx, deps, baseURL, *asset.Hostname)
	if err != nil {
		return Result{}, err
	}
	summary, err := ParseDehashed(raw, *asset.Hostname)
	if err != nil {
		return Result{}, err
	}
	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return Result{}, fmt.Errorf("dehashed: serializando summary: %w", err)
	}
	return Result{Summary: summaryJSON, Raw: raw}, nil
}
