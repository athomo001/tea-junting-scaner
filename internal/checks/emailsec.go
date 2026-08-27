package checks

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"tjscan/internal/domain"
)

// selectoresDKIMComunes son los selectores que se prueban contra
// <selector>._domainkey.<dominio> — best-effort, no exhaustivo: sin acceso a
// un correo real enviado por el dominio no se puede enumerar el selector
// real si es custom (spec/07-superficie-de-amenaza.md sección A).
var selectoresDKIMComunes = []string{"default", "google", "selector1", "selector2", "k1", "mail"}

// TXTResolver es el seam mínimo que necesita CheckEmailSec — subconjunto de
// recon.DNSResolver, definido acá (no importado de recon) siguiendo el
// criterio idiomático de Go "accept interfaces, define them where used".
// recon.SystemResolver ya lo implementa.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// CheckEmailSec corre los 5 chequeos de spec/07-superficie-de-amenaza.md
// sección A sobre dominio. A diferencia de los checks activos de la Fase 5
// (función pura sobre una respuesta ya obtenida), este hace su propio I/O
// (TXT + un GET HTTPS para MTA-STS) — ver nota en spec/02-arquitectura.md.
// mtaSTSBaseURL vacío usa la URL real de producción
// (https://mta-sts.<dominio>/.well-known/mta-sts.txt, RFC 8461); los tests
// lo fijan a un httptest.Server. Best-effort: un sub-chequeo que falla
// (timeout, TXT ausente) no aborta el resto.
func CheckEmailSec(ctx context.Context, resolver TXTResolver, httpClient *http.Client, mtaSTSBaseURL, dominio string) []domain.Signal {
	var signals []domain.Signal
	signals = append(signals, checkSPF(ctx, resolver, dominio)...)
	signals = append(signals, checkDMARC(ctx, resolver, dominio)...)
	signals = append(signals, checkDKIM(ctx, resolver, dominio)...)
	signals = append(signals, checkMTASTS(ctx, resolver, httpClient, mtaSTSBaseURL, dominio)...)
	signals = append(signals, checkBIMI(ctx, resolver, dominio)...)
	return signals
}

// fueCancelado distingue "el contexto expiró/se canceló antes de terminar
// la consulta" (no sabemos si el registro existe o no, best-effort: no se
// afirma nada) de cualquier otro error de resolución, que — igual que
// recon.ResolveDNS con MX/TXT/NS — se trata como "sin registro" (falso
// negativo tolerable, no un falso positivo de "ausente"). Sin esto, un
// timeout compartido entre varios sub-chequeos de CheckEmailSec (ver
// consultarEmailSec en internal/runner/checks.go) podía hacer que un
// sub-chequeo que ni siquiera llegó a completarse reportara "ausente" como
// si realmente hubiera verificado que no existe.
func fueCancelado(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled)
}

func checkSPF(ctx context.Context, resolver TXTResolver, dominio string) []domain.Signal {
	txt, err := resolver.LookupTXT(ctx, dominio)
	if fueCancelado(err) {
		return nil
	}
	registro := buscarRegistro(txt, "v=spf1")
	if registro == "" {
		return []domain.Signal{signalEmail(domain.SeverityMedium, "SPF ausente", nil)}
	}

	var signals []domain.Signal
	if strings.Contains(registro, "+all") {
		signals = append(signals, signalEmail(domain.SeverityHigh, "SPF permite cualquier IP (+all)", detalleTexto("record", registro)))
	}
	if contarLookupsSPF(registro) > 10 {
		signals = append(signals, signalEmail(domain.SeverityLow, "SPF supera 10 lookups DNS", detalleTexto("record", registro)))
	}
	return signals
}

// contarLookupsSPF cuenta los mecanismos del registro SPF que disparan una
// resolución DNS adicional (include/a/mx/ptr/exists/redirect) — un SPF con
// más de 10 rompe el estándar (RFC 7208).
func contarLookupsSPF(registro string) int {
	causanLookup := map[string]bool{"include": true, "a": true, "mx": true, "ptr": true, "exists": true, "redirect": true}
	n := 0
	for _, campo := range strings.Fields(registro) {
		campo = strings.TrimLeft(campo, "+-~?")
		mecanismo := campo
		if i := strings.IndexAny(campo, ":/="); i >= 0 {
			mecanismo = campo[:i]
		}
		if causanLookup[strings.ToLower(mecanismo)] {
			n++
		}
	}
	return n
}

func checkDMARC(ctx context.Context, resolver TXTResolver, dominio string) []domain.Signal {
	txt, err := resolver.LookupTXT(ctx, "_dmarc."+dominio)
	if fueCancelado(err) {
		return nil
	}
	registro := buscarRegistro(txt, "v=dmarc1")
	if registro == "" {
		return []domain.Signal{signalEmail(domain.SeverityHigh, "DMARC ausente", nil)}
	}
	if strings.EqualFold(tagValor(registro, "p"), "none") {
		return []domain.Signal{signalEmail(domain.SeverityMedium, "DMARC en modo monitoreo (p=none)", detalleTexto("record", registro))}
	}
	return nil
}

// tagValor extrae el valor de un tag "clave=valor" de un registro TXT tipo
// SPF/DMARC (campos separados por ";").
func tagValor(registro, tag string) string {
	for _, parte := range strings.Split(registro, ";") {
		parte = strings.TrimSpace(parte)
		if i := strings.IndexByte(parte, '='); i > 0 && strings.EqualFold(parte[:i], tag) {
			return parte[i+1:]
		}
	}
	return ""
}

func checkDKIM(ctx context.Context, resolver TXTResolver, dominio string) []domain.Signal {
	for _, selector := range selectoresDKIMComunes {
		txt, err := resolver.LookupTXT(ctx, selector+"._domainkey."+dominio)
		if err == nil && len(txt) > 0 {
			return nil
		}
		if fueCancelado(err) {
			return nil // no se pudo completar la ronda de selectores, no se afirma nada
		}
	}
	return []domain.Signal{signalEmail(domain.SeverityLow, "DKIM: ningún selector común respondió", nil)}
}

func checkMTASTS(ctx context.Context, resolver TXTResolver, httpClient *http.Client, mtaSTSBaseURL, dominio string) []domain.Signal {
	txt, err := resolver.LookupTXT(ctx, "_mta-sts."+dominio)
	if fueCancelado(err) {
		return nil
	}
	tieneTXT := buscarRegistro(txt, "v=stsv1") != ""

	wellKnownURL := mtaSTSBaseURL
	if wellKnownURL == "" {
		wellKnownURL = fmt.Sprintf("https://mta-sts.%s", dominio)
	}
	wellKnownURL += "/.well-known/mta-sts.txt"

	tienePolicy := false
	if httpClient != nil {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, wellKnownURL, nil)
		if reqErr == nil {
			resp, respErr := httpClient.Do(req)
			if respErr == nil {
				resp.Body.Close()
				tienePolicy = resp.StatusCode == http.StatusOK
			} else if fueCancelado(respErr) {
				return nil
			}
		}
	}

	if !tieneTXT || !tienePolicy {
		return []domain.Signal{signalEmail(domain.SeverityLow, "MTA-STS ausente", nil)}
	}
	return nil
}

func checkBIMI(ctx context.Context, resolver TXTResolver, dominio string) []domain.Signal {
	txt, _ := resolver.LookupTXT(ctx, "default._bimi."+dominio)
	registro := buscarRegistro(txt, "v=bimi1")
	if registro == "" {
		return nil // informativo únicamente: no es una falla, no genera señal si falta
	}
	return []domain.Signal{signalEmail(domain.SeverityInfo, "BIMI configurado", detalleTexto("record", registro))}
}

// buscarRegistro devuelve el primer TXT que empieza con prefijo (case
// insensitive), o "" si ninguno matchea.
func buscarRegistro(txt []string, prefijo string) string {
	for _, t := range txt {
		if strings.HasPrefix(strings.ToLower(t), prefijo) {
			return t
		}
	}
	return ""
}

func signalEmail(severidad domain.SignalSeverity, titulo string, detail []byte) domain.Signal {
	if detail == nil {
		detail = []byte(`{}`)
	}
	return domain.Signal{Category: domain.SignalCategoryEmail, Severity: severidad, Title: titulo, Detail: detail, Passive: true}
}

func detalleTexto(clave, valor string) []byte {
	b, err := json.Marshal(map[string]string{clave: valor})
	if err != nil {
		return []byte(`{}`)
	}
	return b
}
