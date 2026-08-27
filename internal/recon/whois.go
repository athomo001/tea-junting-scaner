package recon

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
)

// RDAPBaseURL apunta al bootstrap público de rdap.org, que redirige a la
// autoridad RDAP correcta según el TLD (dominios) o el RIR (IPs) — evita
// mantener a mano el mapa IANA de bootstrap servers. Es el valor por
// defecto en producción; los tests apuntan a un httptest.Server.
const RDAPBaseURL = "https://rdap.org"

// ErrWhoisNotFound se devuelve cuando el registro RDAP del target no existe
// (404) — no es un fallo de red, es información válida (ej. dominio libre).
var ErrWhoisNotFound = fmt.Errorf("no se encontró registro RDAP para el target")

// WhoisSummary son los campos normalizados que la UI puede mostrar sin
// parsear el JSON crudo — ver ejemplos en spec/03-modelo-de-datos.md.
type WhoisSummary struct {
	Registrar string `json:"registrar,omitempty"`
	Org       string `json:"org,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"`
	Netblock  string `json:"netblock,omitempty"`
}

// WhoisResult es lo que devuelve WhoisLookup: el resumen normalizado + la
// respuesta cruda (RDAP JSON), mismo shape que persiste el llamador como
// IntelRecord (provider="whois", asset_id=nil).
type WhoisResult struct {
	Summary WhoisSummary
	Raw     []byte
}

// FetchWhoisRDAP hace la llamada HTTP real a baseURL y devuelve el cuerpo
// crudo sin parsear — separado de ParseWhoisRDAP para que un hit de cache
// (que ya tiene el raw guardado) pueda reconstruir el summary sin repetir la
// llamada de red (ver spec/05-reglas-de-negocio.md, cache de whois).
func FetchWhoisRDAP(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL, target string, targetType domain.TargetType) ([]byte, error) {
	path := "domain"
	if targetType == domain.TargetTypeIP {
		path = "ip"
	}
	reqURL := fmt.Sprintf("%s/%s/%s", baseURL, path, url.PathEscape(target))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, fmt.Errorf("armando request RDAP: %w", err)
	}
	req.Header.Set("Accept", "application/rdap+json")

	if err := limiter.Wait(ctx, "whois"); err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		limiter.RecordFailure("whois")
		return nil, fmt.Errorf("consultando RDAP para %q: %w", target, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		limiter.RecordSuccess("whois")
		return nil, ErrWhoisNotFound
	}
	if resp.StatusCode != http.StatusOK {
		limiter.RecordFailure("whois")
		return nil, fmt.Errorf("RDAP respondió %d para %q", resp.StatusCode, target)
	}

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		limiter.RecordFailure("whois")
		return nil, fmt.Errorf("leyendo respuesta RDAP: %w", err)
	}
	limiter.RecordSuccess("whois")
	return raw, nil
}

// rdapEvent es una entrada del array "events" de una respuesta RDAP (RFC 9083).
type rdapEvent struct {
	EventAction string `json:"eventAction"`
	EventDate   string `json:"eventDate"`
}

// rdapEntity es una entrada del array "entities" — registrar/registrant/etc.
type rdapEntity struct {
	Roles      []string        `json:"roles"`
	VCardArray json.RawMessage `json:"vcardArray"`
}

// rdapCIDR describe un bloque de red en la extensión "cidr0" de RDAP para IPs.
type rdapCIDR struct {
	V4Prefix string `json:"v4prefix"`
	V6Prefix string `json:"v6prefix"`
	Length   int    `json:"length"`
}

type rdapResponse struct {
	Name         string       `json:"name"`
	StartAddress string       `json:"startAddress"`
	EndAddress   string       `json:"endAddress"`
	Events       []rdapEvent  `json:"events"`
	Entities     []rdapEntity `json:"entities"`
	Cidr0Cidrs   []rdapCIDR   `json:"cidr0_cidrs"`
}

// ParseWhoisRDAP normaliza una respuesta RDAP cruda (de una llamada real o
// de un hit de cache) a WhoisSummary.
func ParseWhoisRDAP(raw []byte, targetType domain.TargetType) (WhoisSummary, error) {
	var doc rdapResponse
	if err := json.Unmarshal(raw, &doc); err != nil {
		return WhoisSummary{}, fmt.Errorf("parseando respuesta RDAP: %w", err)
	}

	var s WhoisSummary
	for _, e := range doc.Events {
		switch e.EventAction {
		case "registration":
			s.CreatedAt = e.EventDate
		case "expiration":
			s.ExpiresAt = e.EventDate
		}
	}
	for _, ent := range doc.Entities {
		nombre := vcardNombre(ent.VCardArray)
		if nombre == "" {
			continue
		}
		for _, rol := range ent.Roles {
			switch rol {
			case "registrar":
				s.Registrar = nombre
			case "registrant":
				s.Org = nombre
			}
		}
	}

	if targetType == domain.TargetTypeIP {
		switch {
		case len(doc.Cidr0Cidrs) > 0:
			c := doc.Cidr0Cidrs[0]
			prefix := c.V4Prefix
			if prefix == "" {
				prefix = c.V6Prefix
			}
			s.Netblock = fmt.Sprintf("%s/%d", prefix, c.Length)
		case doc.StartAddress != "" && doc.EndAddress != "":
			s.Netblock = doc.StartAddress + " - " + doc.EndAddress
		case doc.Name != "":
			s.Netblock = doc.Name
		}
	}

	return s, nil
}

// vcardNombre extrae "fn" (o "org" si no hay "fn") de un vcardArray RDAP —
// formato jCard: ["vcard", [["fn",{},"text","Ejemplo Corp"], ...]].
func vcardNombre(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(raw, &arr); err != nil || len(arr) < 2 {
		return ""
	}
	var props [][]json.RawMessage
	if err := json.Unmarshal(arr[1], &props); err != nil {
		return ""
	}

	var org string
	for _, p := range props {
		if len(p) < 4 {
			continue
		}
		var campo string
		if err := json.Unmarshal(p[0], &campo); err != nil {
			continue
		}
		var valor string
		if err := json.Unmarshal(p[3], &valor); err != nil || valor == "" {
			continue
		}
		switch campo {
		case "fn":
			return valor
		case "org":
			org = valor
		}
	}
	return org
}

// WhoisLookup consulta RDAP para target y devuelve el resumen normalizado +
// la respuesta cruda. Combina FetchWhoisRDAP + ParseWhoisRDAP para el caso
// sin cache; el orquestador (cli.RunPassive) usa cada mitad por separado
// para reconstruir desde un hit de cache sin repetir la llamada real.
func WhoisLookup(ctx context.Context, client *http.Client, limiter *ratelimit.Limiter, baseURL, target string, targetType domain.TargetType) (WhoisResult, error) {
	raw, err := FetchWhoisRDAP(ctx, client, limiter, baseURL, target, targetType)
	if err != nil {
		return WhoisResult{}, err
	}
	summary, err := ParseWhoisRDAP(raw, targetType)
	if err != nil {
		return WhoisResult{}, err
	}
	return WhoisResult{Summary: summary, Raw: raw}, nil
}
