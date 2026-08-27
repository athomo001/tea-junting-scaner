package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"tjscan/internal/domain"
	"tjscan/internal/scanner"
)

// maxSaltosRedirect acota cuántos redirects 3xx se siguen — una cadena más
// larga que esto casi seguro es un loop o un patrón roto, no vale la pena
// seguir gastando requests en ella.
const maxSaltosRedirect = 5

// redirectHop es un salto dentro de una cadena de redirects 3xx.
type redirectHop struct {
	URL     string
	Esquema string // "http" | "https" (esquema de este salto puntual)
	Status  int
}

// CheckCadenaRedirects sigue hasta maxSaltosRedirect redirects 3xx a partir
// de la respuesta que httpprobe ya obtuvo — spec/07-superficie-de-amenaza.md
// sección B ("la cadena de redireccionamiento contiene HTTP" / "patrón de
// redireccionamiento HTTPS inseguro"): Probe/ClientePinned deliberadamente
// no siguen redirects por su cuenta (seguir un Location saltaría fuera del
// dial pinning hacia un host no validado, ver httpprobe.go), así que hoy
// tjscan solo ve el primer salto de cualquier cadena — este chequeo es lo
// que efectivamente audita el resto.
//
// Sigue siendo dial-pinned: usa scanner.ClientePinned igual que
// CheckRutasComunes (exposure.go), cuyo Transport.DialContext ignora la
// autoridad de cada request entrante y siempre dialea la dirección fijada
// al construirlo — cada salto de este bucle sigue golpeando el mismo
// ip:puerto ya validado, nunca abre una conexión TCP nueva hacia el host
// que diga un Location. Si un salto apunta a un host distinto del original,
// se registra ese último salto (para saber a dónde termina apuntando la
// cadena) pero no se sigue más allá: cruzar de dominio ahí sí sería un
// salto sin validar, aunque la conexión física siga pinneada al servidor
// original.
func CheckCadenaRedirects(ctx context.Context, ip string, puerto int, hostname, protocolo string, statusInicial int, headersIniciales http.Header, urlInicial string, probeCfg scanner.HTTPProbeConfig) []domain.Signal {
	if !esRedirectHTTP(statusInicial) {
		return nil
	}
	location := headersIniciales.Get("Location")
	if location == "" {
		return nil
	}
	hostComparar := hostname
	if hostComparar == "" {
		hostComparar = ip
	}

	client, _, _ := scanner.ClientePinned(ip, puerto, hostname, protocolo, probeCfg)
	hops := []redirectHop{{URL: urlInicial, Esquema: protocolo, Status: statusInicial}}
	base := urlInicial
	for i := 0; i < maxSaltosRedirect && location != "" && esRedirectHTTP(hops[len(hops)-1].Status); i++ {
		siguiente, err := resolverURLRelativa(base, location)
		if err != nil {
			break
		}
		u, err := url.Parse(siguiente)
		if err != nil {
			break
		}
		hop := redirectHop{URL: siguiente, Esquema: u.Scheme}
		if !strings.EqualFold(u.Hostname(), hostComparar) {
			hops = append(hops, hop)
			break
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, siguiente, nil)
		if err != nil {
			hops = append(hops, hop)
			break
		}
		resp, err := client.Do(req)
		if err != nil {
			hops = append(hops, hop)
			break
		}
		resp.Body.Close()
		hop.Status = resp.StatusCode
		hops = append(hops, hop)
		location = resp.Header.Get("Location")
		base = siguiente
	}

	return clasificarCadenaRedirect(hops)
}

func esRedirectHTTP(status int) bool { return status >= 300 && status < 400 }

func resolverURLRelativa(base, ref string) (string, error) {
	baseURL, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	refURL, err := url.Parse(ref)
	if err != nil {
		return "", err
	}
	return baseURL.ResolveReference(refURL).String(), nil
}

// clasificarCadenaRedirect distingue dos casos: un downgrade (la cadena
// empezó en https y en algún momento vuelve a http) es el más grave, porque
// deshace una conexión que ya era segura; una cadena que simplemente tarda
// más de un salto en llegar a https (típico de una migración http→https
// mal encadenada, ej. http→http→https en vez de http→https directo) es más
// leve pero sigue siendo una ventana de interceptación evitable.
func clasificarCadenaRedirect(hops []redirectHop) []domain.Signal {
	if len(hops) < 2 {
		return nil
	}
	empezoEnHTTPS := hops[0].Esquema == "https"

	saltosHTTP := 0
	huboDowngrade := false
	for i := 1; i < len(hops); i++ {
		if hops[i].Esquema != "http" {
			continue
		}
		saltosHTTP++
		if empezoEnHTTPS {
			huboDowngrade = true
		}
	}
	if saltosHTTP == 0 {
		return nil
	}

	urls := make([]string, len(hops))
	for i, h := range hops {
		urls[i] = h.URL
	}
	detail, _ := json.Marshal(map[string]any{"cadena": urls})

	if huboDowngrade {
		return []domain.Signal{{
			Category: domain.SignalCategoryHeaders, Severity: domain.SeverityMedium,
			Title: "Patrón de redireccionamiento HTTPS inseguro (la cadena vuelve a HTTP)", Detail: detail, Passive: false,
		}}
	}
	return []domain.Signal{{
		Category: domain.SignalCategoryHeaders, Severity: domain.SeverityLow,
		Title: fmt.Sprintf("La cadena de redireccionamiento contiene HTTP (%d salto/s)", saltosHTTP), Detail: detail, Passive: false,
	}}
}
