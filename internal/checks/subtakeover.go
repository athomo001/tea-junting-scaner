package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"tjscan/internal/domain"
	"tjscan/internal/scanner"
)

// serviciosConocidosPorToma es un listado corto (best-effort, no exhaustivo
// — mismo criterio que los selectores DKIM) de sufijos de CNAME de
// servicios conocidos por permitir la toma de un subdominio cuando el
// nombre de destino no está reclamado (spec/07-superficie-de-amenaza.md
// sección F). FingerprintNoReclamado es la cadena que la página de "este
// nombre no está reclamado" de ese servicio muestra — "" para los servicios
// sin un fingerprint público confiable conocido, en cuyo caso
// CheckSubtakeoverActivo no tiene nada que confirmar y no hace ningún
// request (el candidato pasivo queda como única señal disponible).
var serviciosConocidosPorToma = []struct {
	Sufijo                 string
	Servicio               string
	FingerprintNoReclamado string
}{
	{"github.io", "GitHub Pages", "There isn't a GitHub Pages site here"},
	{"herokuapp.com", "Heroku", "no-such-app"},
	{"azurewebsites.net", "Azure Web Apps", ""},
	{"trafficmanager.net", "Azure Traffic Manager", ""},
	{"cloudapp.net", "Azure Cloud Service", ""},
	{"s3.amazonaws.com", "Amazon S3", "NoSuchBucket"},
	{"s3-website", "Amazon S3 (sitio estático)", "NoSuchBucket"},
	{"fastly.net", "Fastly", "Fastly error: unknown domain"},
	{"elasticbeanstalk.com", "AWS Elastic Beanstalk", ""},
	{"wordpress.com", "WordPress.com", "Do you want to register"},
}

// CNAMEResolver es el seam mínimo que necesita CheckSubtakeoverPasivo —
// definido acá, no en recon, porque recon.DNSResolver no necesita CNAME
// para nada de lo que ya hace (mismo criterio que TXTResolver en
// emailsec.go). recon.SystemResolver lo implementa.
type CNAMEResolver interface {
	LookupCNAME(ctx context.Context, host string) (string, error)
}

// CheckSubtakeoverPasivo revisa el CNAME de un Asset con hostname — si
// apunta a un servicio conocido por permitir toma de subdominios, genera un
// Signal de *candidato sin confirmar*: la confirmación con un GET adicional
// para verificar que el nombre realmente no está reclamado es activa (Fase
// 5, ver spec/07-superficie-de-amenaza.md sección F) — acá solo se hace la
// consulta DNS, que es pasiva.
func CheckSubtakeoverPasivo(ctx context.Context, resolver CNAMEResolver, asset domain.Asset) []domain.Signal {
	if asset.Hostname == nil {
		return nil
	}

	cname, err := resolver.LookupCNAME(ctx, *asset.Hostname)
	if err != nil || cname == "" {
		return nil
	}
	cname = strings.ToLower(strings.TrimSuffix(cname, "."))
	// net.Resolver.LookupCNAME devuelve el propio host (sin punto final) si
	// no hay un CNAME real — no es un candidato.
	if cname == strings.ToLower(*asset.Hostname) {
		return nil
	}

	servicio, _, ok := servicioParaCNAME(cname)
	if !ok {
		return nil
	}
	detail, _ := json.Marshal(map[string]string{"cname": cname, "servicio": servicio})
	assetID := asset.ID
	return []domain.Signal{{
		AssetID:  &assetID,
		Category: domain.SignalCategorySubtakeover,
		// info, la severidad más baja del catálogo (domain.SeverityInfo
		// < Low < Medium < High) — spec/07-superficie-de-amenaza.md
		// sección F es explícito: "candidatos sin confirmar (Signal de
		// severidad más baja)". La confirmación activa (Fase 5) sí es
		// "uno de los hallazgos de mayor severidad posibles" (high).
		Severity: domain.SeverityInfo,
		Title:    fmt.Sprintf("CNAME apunta a %s — candidato a toma de subdominio (sin confirmar)", servicio),
		Detail:   detail,
		Passive:  true,
	}}
}

// servicioParaCNAME devuelve el nombre del servicio + su fingerprint de "no
// reclamado" (puede ser "") si cname matchea un sufijo conocido — compartido
// entre CheckSubtakeoverPasivo y CheckSubtakeoverActivo para no duplicar el
// recorrido de serviciosConocidosPorToma.
func servicioParaCNAME(cname string) (servicio, fingerprint string, ok bool) {
	for _, s := range serviciosConocidosPorToma {
		if strings.HasSuffix(cname, s.Sufijo) {
			return s.Servicio, s.FingerprintNoReclamado, true
		}
	}
	return "", "", false
}

// CheckSubtakeoverActivo confirma con un único GET adicional (dial-pinned al
// asset ya resuelto — el hostname vulnerable sigue siendo el del propio
// Target, aunque la IP detrás del CNAME sea de un tercero) si la página
// "este nombre no está reclamado" del servicio matcheado realmente aparece
// — spec/07-superficie-de-amenaza.md sección F: "confirmar con un solo GET
// adicional... activo, de bajo impacto (una sola request)". Si el servicio
// matcheado no tiene un fingerprint conocido (FingerprintNoReclamado=""), no
// hay nada que confirmar y no se hace ningún request — el candidato pasivo
// sigue siendo la única señal disponible para ese caso. cname es el que ya
// resolvió CheckSubtakeoverPasivo en el mismo run, para no repetir el
// lookup DNS acá. puerto es 443 en producción (estos servicios sirven
// dominios propios por HTTPS) — parametrizado para poder testear contra un
// listener de loopback en un puerto efímero.
func CheckSubtakeoverActivo(ctx context.Context, asset domain.Asset, cname string, puerto int, cfg scanner.HTTPProbeConfig) []domain.Signal {
	if asset.IP == nil || asset.Hostname == nil {
		return nil
	}
	servicio, fingerprint, ok := servicioParaCNAME(cname)
	if !ok || fingerprint == "" {
		return nil
	}

	client, autoridad, url := scanner.ClientePinned(*asset.IP, puerto, *asset.Hostname, "https", cfg)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil
	}
	req.Host = autoridad
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))

	if !strings.Contains(string(body), fingerprint) {
		return nil
	}

	detail, _ := json.Marshal(map[string]string{"cname": cname, "servicio": servicio})
	assetID := asset.ID
	return []domain.Signal{{
		AssetID:  &assetID,
		Category: domain.SignalCategorySubtakeover,
		// high: confirmado, no un candidato — spec/07-F: "uno de los
		// hallazgos de mayor severidad posibles".
		Severity: domain.SeverityHigh,
		Title:    fmt.Sprintf("CNAME apunta a %s no reclamado — toma de subdominio confirmada", servicio),
		Detail:   detail,
		Passive:  false,
	}}
}
