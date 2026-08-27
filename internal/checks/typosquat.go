package checks

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"tjscan/internal/domain"
	"tjscan/internal/ratelimit"
	"tjscan/internal/recon"
)

// teclasAdyacentes es el mapa de teclado QWERTY usado para la técnica de
// "sustitución por tecla adyacente" (spec/07-superficie-de-amenaza.md
// sección I). Caracteres fuera de a-z (dígitos, guiones) no tienen entrada:
// simplemente no generan variantes de esta técnica para esa posición.
var teclasAdyacentes = map[byte]string{
	'a': "qwsz", 'b': "vghn", 'c': "xdfv", 'd': "erfcxs", 'e': "wsdr",
	'f': "rtgdcv", 'g': "tyhbvf", 'h': "yujnbg", 'i': "ujko", 'j': "uikmnh",
	'k': "iolmj", 'l': "kop", 'm': "njk", 'n': "bhjm", 'o': "iklp",
	'p': "ol", 'q': "wa", 'r': "edft", 's': "awedxz", 't': "rfgy",
	'u': "yhji", 'v': "cfgb", 'w': "qeas", 'x': "zsdc", 'y': "tghu", 'z': "asx",
}

// paresHomoglifos son los pares de homóglifos comunes de la sección I —
// cada aparición de "De" en el SLD genera una variante con esa aparición
// puntual reemplazada por "A" (una sustitución por variante, no todas a la
// vez, mismo criterio que dnstwist).
var paresHomoglifos = []struct{ De, A string }{
	{"rn", "m"}, {"m", "rn"},
	{"l", "1"}, {"1", "l"},
	{"0", "o"}, {"o", "0"},
}

// tldsComunes son los TLD que se prueban en la técnica de swap.
var tldsComunes = []string{"com", "net", "org", "info", "biz", "io"}

// Variante es un dominio typosquat generado + la técnica que lo produjo.
type Variante struct {
	Dominio string
	Tecnica string
}

// GenerarVariantesTyposquat aplica las técnicas de
// spec/07-superficie-de-amenaza.md sección I (omisión, sustitución por
// tecla adyacente, transposición, inserción, homóglifos, swap de TLD) sobre
// dominioCompleto — función pura, sin I/O, es el seam principal de este
// archivo para TDD. dominioCompleto debe ser un dominio (no una IP); el
// llamador es responsable de esa distinción (spec: "se omite para targets
// tipo IP").
func GenerarVariantesTyposquat(dominioCompleto string) []Variante {
	sld, tld, ok := separarSLDyTLD(strings.ToLower(dominioCompleto))
	if !ok {
		return nil
	}

	vistos := map[string]bool{sld + "." + tld: true}
	var variantes []Variante
	agregar := func(sldVariante, tldVariante, tecnica string) {
		if sldVariante == "" {
			return
		}
		d := sldVariante + "." + tldVariante
		if vistos[d] {
			return
		}
		vistos[d] = true
		variantes = append(variantes, Variante{Dominio: d, Tecnica: tecnica})
	}

	for i := range sld {
		agregar(sld[:i]+sld[i+1:], tld, "omision")
	}
	for i := 0; i < len(sld); i++ {
		for _, a := range teclasAdyacentes[sld[i]] {
			agregar(sld[:i]+string(a)+sld[i+1:], tld, "sustitucion_adyacente")
		}
	}
	for i := 0; i < len(sld)-1; i++ {
		b := []byte(sld)
		b[i], b[i+1] = b[i+1], b[i]
		agregar(string(b), tld, "transposicion")
	}
	for i := 0; i <= len(sld); i++ {
		for c := byte('a'); c <= 'z'; c++ {
			agregar(sld[:i]+string(c)+sld[i:], tld, "insercion")
		}
	}
	for _, h := range generarHomoglifos(sld) {
		agregar(h, tld, "homoglifo")
	}
	for _, t := range tldsComunes {
		if t != tld {
			agregar(sld, t, "swap_tld")
		}
	}

	return variantes
}

func generarHomoglifos(sld string) []string {
	var variantes []string
	for _, par := range paresHomoglifos {
		idx := 0
		for {
			pos := strings.Index(sld[idx:], par.De)
			if pos == -1 {
				break
			}
			pos += idx
			variantes = append(variantes, sld[:pos]+par.A+sld[pos+len(par.De):])
			idx = pos + 1
		}
	}
	return variantes
}

// separarSLDyTLD parte "example.com" en ("example", "com"). Simplificación
// deliberada (no usa una public suffix list, spec/02-arquitectura.md:
// "mínimas dependencias") — para un TLD compuesto como "co.uk" queda
// sld="example", tld="co.uk", que sigue produciendo variantes razonables
// (el swap de TLD reemplaza "co.uk" entero por un TLD simple).
func separarSLDyTLD(dominio string) (sld, tld string, ok bool) {
	i := strings.Index(dominio, ".")
	if i <= 0 || i == len(dominio)-1 {
		return "", "", false
	}
	return dominio[:i], dominio[i+1:], true
}

// maxTyposquatConcurrency acota cuántas resoluciones DNS de variantes
// corren al mismo tiempo — un dominio largo puede generar varios cientos de
// variantes (sobre todo por inserción), sin cota eso sería una ráfaga de
// igual tamaño contra el resolver DNS configurado.
const maxTyposquatConcurrency = 10

// WhoisFn resuelve WHOIS/RDAP para dominio y devuelve (resumen, encontrado).
// Inyectable en TyposquatDeps para que el llamador (internal/runner) pueda
// envolverlo con la misma cache que ya usa el WHOIS del propio Target
// (spec/05-reglas-de-negocio.md, "Cache de fuentes externas" agrupa
// "WHOIS/RDAP" en general — no solo el del Target — entre las fuentes con
// TTL 24h) sin que este paquete dependa de store. nil (el zero value) usa
// recon.FetchWhoisRDAP/ParseWhoisRDAP directo, sin cache — lo que usan los
// tests de este paquete, que no conocen ningún store.
type WhoisFn func(ctx context.Context, dominio string) (recon.WhoisSummary, bool)

// TyposquatDeps agrupa las dependencias de CheckTyposquat — mismo criterio
// que runner.Deps: separa "con qué investigar" (Now inyectable) de la
// investigación puntual.
type TyposquatDeps struct {
	Resolver     recon.DNSResolver
	HTTPClient   *http.Client
	Limiter      *ratelimit.Limiter
	RDAPBaseURL  string
	DNSTimeout   time.Duration
	WhoisTimeout time.Duration
	Now          func() time.Time // nil en producción: usa time.Now().UTC()
	WhoisLookup  WhoisFn          // nil usa recon.FetchWhoisRDAP/ParseWhoisRDAP directo, sin cache
}

func (d TyposquatDeps) whoisLookup(ctx context.Context, dominio string) (recon.WhoisSummary, bool) {
	if d.WhoisLookup != nil {
		return d.WhoisLookup(ctx, dominio)
	}
	whoisCtx, cancel := context.WithTimeout(ctx, d.WhoisTimeout)
	defer cancel()
	raw, err := recon.FetchWhoisRDAP(whoisCtx, d.HTTPClient, d.Limiter, d.RDAPBaseURL, dominio, domain.TargetTypeDomain)
	if err != nil {
		return recon.WhoisSummary{}, false
	}
	resumen, err := recon.ParseWhoisRDAP(raw, domain.TargetTypeDomain)
	if err != nil {
		return recon.WhoisSummary{}, false
	}
	return resumen, true
}

func (d TyposquatDeps) ahora() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now().UTC()
}

// CheckTyposquat genera las variantes de dominio (GenerarVariantesTyposquat),
// resuelve A/AAAA de cada una en paralelo (acotado por
// maxTyposquatConcurrency) y, para las que resuelven, hace un WHOIS/RDAP
// liviano (misma fuente que recon/whois.go, reusada directamente) para traer
// la fecha de registro — spec/07-superficie-de-amenaza.md sección I. A
// diferencia de GenerarVariantesTyposquat, hace su propio I/O (ver nota de
// checks/ en spec/02-arquitectura.md).
func CheckTyposquat(ctx context.Context, deps TyposquatDeps, dominio string) []domain.Signal {
	variantes := GenerarVariantesTyposquat(dominio)

	type resuelta struct {
		variante Variante
		ip       string
	}
	var mu sync.Mutex
	var resueltas []resuelta
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxTyposquatConcurrency)

	for _, v := range variantes {
		wg.Add(1)
		sem <- struct{}{}
		go func(v Variante) {
			defer wg.Done()
			defer func() { <-sem }()
			lookupCtx, cancel := context.WithTimeout(ctx, deps.DNSTimeout)
			defer cancel()
			ips, err := deps.Resolver.LookupIP(lookupCtx, v.Dominio)
			if err != nil || len(ips) == 0 {
				return
			}
			mu.Lock()
			resueltas = append(resueltas, resuelta{variante: v, ip: ips[0].String()})
			mu.Unlock()
		}(v)
	}
	wg.Wait()

	var signals []domain.Signal
	for _, r := range resueltas {
		detalleMap := map[string]string{"variante": r.variante.Dominio, "tecnica": r.variante.Tecnica, "ip": r.ip}
		severidad := domain.SeverityMedium

		if resumen, ok := deps.whoisLookup(ctx, r.variante.Dominio); ok && resumen.CreatedAt != "" {
			detalleMap["registrado_el"] = resumen.CreatedAt
			if esRegistroReciente(resumen.CreatedAt, deps.ahora()) {
				severidad = domain.SeverityHigh
			}
		}

		detail, _ := json.Marshal(detalleMap)
		signals = append(signals, domain.Signal{
			Category: domain.SignalCategoryTyposquat,
			Severity: severidad,
			Title:    fmt.Sprintf("Dominio similar registrado: %s", r.variante.Dominio),
			Detail:   detail,
			Passive:  true,
		})
	}
	return signals
}

// esRegistroReciente considera "reciente" un registro de menos de 30 días
// (spec/07-superficie-de-amenaza.md sección I: "high si el registro es
// reciente (< 30 días)").
func esRegistroReciente(fechaISO string, ahora time.Time) bool {
	t, err := time.Parse(time.RFC3339, fechaISO)
	if err != nil {
		return false
	}
	return ahora.Sub(t) < 30*24*time.Hour
}
