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

// HIBPBaseURL es el endpoint real de Have I Been Pwned API v3.
const HIBPBaseURL = "https://haveibeenpwned.com/api/v3"

// ErrHIBPSinEmails se devuelve cuando no hay ningún email para consultar —
// Hunter.io deshabilitado o sin resultados en este run. Mismo criterio de
// "sin insumo, se omite" que un provider sin key (spec/05-reglas-de-negocio.md).
var ErrHIBPSinEmails = errors.New("hibp: no hay emails de hunter.io para consultar en este run")

type hibpBreach struct {
	Name string `json:"Name"`
}

// FetchHIBPAccount consulta HIBP para un único email y devuelve el cuerpo
// crudo (array JSON de breaches). HIBP responde 404 cuando el email no
// aparece en ninguna brecha conocida — se normaliza acá a "[]" para no
// tener que distinguir "sin brechas" de "error de red" en capas más arriba.
func FetchHIBPAccount(ctx context.Context, deps QueryDeps, baseURL, email string) ([]byte, error) {
	reqURL := fmt.Sprintf("%s/breachedaccount/%s?truncateResponse=false", baseURL, url.PathEscape(email))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("armando request a hibp: %w", err)
	}
	req.Header.Set("hibp-api-key", deps.Config.HIBPAPIKey)
	req.Header.Set("User-Agent", "tjscan")

	if err := deps.Limiter.Wait(ctx, "hibp"); err != nil {
		return nil, err
	}
	resp, err := deps.HTTPClient.Do(req)
	if err != nil {
		deps.Limiter.RecordFailure("hibp")
		return nil, fmt.Errorf("consultando hibp para %q: %w", email, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		deps.Limiter.RecordSuccess("hibp")
		return []byte("[]"), nil
	}
	if resp.StatusCode != http.StatusOK {
		deps.Limiter.RecordFailure("hibp")
		return nil, fmt.Errorf("hibp respondió %d para %q", resp.StatusCode, email)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		deps.Limiter.RecordFailure("hibp")
		return nil, fmt.Errorf("leyendo respuesta de hibp: %w", err)
	}
	deps.Limiter.RecordSuccess("hibp")
	return raw, nil
}

// ParseHIBPAccount extrae los nombres de brecha de la respuesta cruda de un
// único email.
func ParseHIBPAccount(raw []byte) ([]string, error) {
	var breaches []hibpBreach
	if err := json.Unmarshal(raw, &breaches); err != nil {
		return nil, fmt.Errorf("parseando respuesta de hibp: %w", err)
	}
	var nombres []string
	for _, b := range breaches {
		nombres = append(nombres, b.Name)
	}
	return nombres, nil
}

// HIBPBreachEntry es lo que encontró HIBP para un email puntual, dentro del
// summary agregado — spec/03-modelo-de-datos.md.
type HIBPBreachEntry struct {
	Email       string   `json:"email"`
	BreachNames []string `json:"breach_names"`
	BreachCount int      `json:"breach_count"`
}

// HIBPSummary agrega el resultado de consultar HIBP para varios emails en
// un único IntelRecord (asset_id=null, uno por run) —
// spec/03-modelo-de-datos.md.
type HIBPSummary struct {
	EmailsChecked  int               `json:"emails_checked"`
	EmailsBreached int               `json:"emails_breached"`
	Breaches       []HIBPBreachEntry `json:"breaches,omitempty"`
}

// QueryHIBPBatch consulta HIBP para cada email de emails (los que ya
// encontró Hunter.io en el mismo run — ver spec/02-arquitectura.md, "Caso
// particular: hibp.go") y arma un único Result agregando todos los
// resultados. Un email puntual que falle (rate limit, timeout) no aborta el
// lote completo — se omite y se sigue con el resto (mismo criterio de
// resiliencia que el resto de los providers); si absolutamente ninguno se
// pudo consultar, se devuelve error para que el llamador no persista un
// resultado "limpio" engañoso.
func QueryHIBPBatch(ctx context.Context, deps QueryDeps, baseURL string, emails []string) (Result, error) {
	if len(emails) == 0 {
		return Result{}, ErrHIBPSinEmails
	}

	var summary HIBPSummary
	rawPorEmail := make(map[string]json.RawMessage, len(emails))
	var errs []error
	for _, email := range emails {
		raw, err := FetchHIBPAccount(ctx, deps, baseURL, email)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", email, err))
			continue
		}
		nombres, err := ParseHIBPAccount(raw)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", email, err))
			continue
		}
		summary.EmailsChecked++
		rawPorEmail[email] = raw
		if len(nombres) > 0 {
			summary.EmailsBreached++
			summary.Breaches = append(summary.Breaches, HIBPBreachEntry{
				Email: email, BreachNames: nombres, BreachCount: len(nombres),
			})
		}
	}

	if summary.EmailsChecked == 0 {
		return Result{}, fmt.Errorf("hibp: no se pudo consultar ningún email: %w", errors.Join(errs...))
	}

	summaryJSON, err := json.Marshal(summary)
	if err != nil {
		return Result{}, fmt.Errorf("hibp: serializando summary: %w", err)
	}
	rawJSON, err := json.Marshal(rawPorEmail)
	if err != nil {
		return Result{}, fmt.Errorf("hibp: serializando raw: %w", err)
	}
	return Result{Summary: summaryJSON, Raw: rawJSON}, nil
}

// HIBPProvider solo implementa Named (nombre + Enabled) — a diferencia del
// resto, no implementa Provider: su Query real (QueryHIBPBatch) depende de
// los emails que ya encontró Hunter.io en el mismo run, no de un Asset
// puntual (ver spec/02-arquitectura.md, "Caso particular: hibp.go — el
// único provider con una dependencia de datos de otro provider").
type HIBPProvider struct{}

func (HIBPProvider) Name() string { return string(domain.IntelProviderHIBP) }

func (HIBPProvider) Enabled(cfg Config) bool { return cfg.HIBPAPIKey != "" }
