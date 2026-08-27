package checks_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

// resolverTXTFake implementa checks.TXTResolver devolviendo lo que haya en
// registros, indexado por nombre exacto — nunca habla con DNS real
// (spec/02-arquitectura.md).
type resolverTXTFake struct {
	registros map[string][]string
}

func (r resolverTXTFake) LookupTXT(_ context.Context, name string) ([]string, error) {
	if v, ok := r.registros[name]; ok {
		return v, nil
	}
	return nil, nil
}

func tieneCategoria(signals []domain.Signal, titulo string) bool {
	for _, s := range signals {
		if s.Title == titulo {
			return true
		}
	}
	return false
}

func TestCheckEmailSec_DominioSinNadaConfiguradoGeneraTodasLasAusencias(t *testing.T) {
	resolver := resolverTXTFake{registros: map[string][]string{}}
	mtaSTS := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer mtaSTS.Close()

	signals := checks.CheckEmailSec(context.Background(), resolver, mtaSTS.Client(), mtaSTS.URL, "ejemplo.com")

	for _, esperado := range []string{"SPF ausente", "DMARC ausente", "DKIM: ningún selector común respondió", "MTA-STS ausente"} {
		if !tieneCategoria(signals, esperado) {
			t.Errorf("esperaba señal %q, no está en %+v", esperado, signals)
		}
	}
	if tieneCategoria(signals, "BIMI configurado") {
		t.Errorf("BIMI ausente no debería generar señal (es informativo únicamente)")
	}
	for _, s := range signals {
		if s.Category != domain.SignalCategoryEmail {
			t.Errorf("categoría inesperada: %s", s.Category)
		}
		if !s.Passive {
			t.Errorf("emailsec debe ser siempre pasivo")
		}
	}
}

func TestCheckSPF_MasDe10LookupsGeneraSenal(t *testing.T) {
	spf := "v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com " +
		"include:f.com include:g.com include:h.com include:i.com include:j.com include:k.com ~all"
	resolver := resolverTXTFake{registros: map[string][]string{"ejemplo.com": {spf}}}

	signals := checks.CheckEmailSec(context.Background(), resolver, nil, "", "ejemplo.com")

	if !tieneCategoria(signals, "SPF supera 10 lookups DNS") {
		t.Errorf("esperaba señal de exceso de lookups, no está en %+v", signals)
	}
	if tieneCategoria(signals, "SPF ausente") {
		t.Errorf("no debería reportar SPF ausente cuando hay un registro válido")
	}
}

func TestCheckSPF_PermiteAllGeneraSenalAlta(t *testing.T) {
	resolver := resolverTXTFake{registros: map[string][]string{"ejemplo.com": {"v=spf1 +all"}}}

	signals := checks.CheckEmailSec(context.Background(), resolver, nil, "", "ejemplo.com")

	encontrado := false
	for _, s := range signals {
		if s.Title == "SPF permite cualquier IP (+all)" {
			encontrado = true
			if s.Severity != domain.SeverityHigh {
				t.Errorf("severidad = %s, esperaba high", s.Severity)
			}
		}
	}
	if !encontrado {
		t.Errorf("esperaba señal de +all, no está en %+v", signals)
	}
}

func TestCheckDMARC_PModoNoneGeneraSenal(t *testing.T) {
	resolver := resolverTXTFake{registros: map[string][]string{
		"_dmarc.ejemplo.com": {"v=DMARC1; p=none; rua=mailto:x@ejemplo.com"},
	}}

	signals := checks.CheckEmailSec(context.Background(), resolver, nil, "", "ejemplo.com")

	if !tieneCategoria(signals, "DMARC en modo monitoreo (p=none)") {
		t.Errorf("esperaba señal de p=none, no está en %+v", signals)
	}
	if tieneCategoria(signals, "DMARC ausente") {
		t.Errorf("no debería reportar DMARC ausente cuando hay un registro válido")
	}
}

func TestCheckDMARC_PReject_NoGeneraSenal(t *testing.T) {
	resolver := resolverTXTFake{registros: map[string][]string{
		"_dmarc.ejemplo.com": {"v=DMARC1; p=reject"},
	}}

	signals := checks.CheckEmailSec(context.Background(), resolver, nil, "", "ejemplo.com")

	if tieneCategoria(signals, "DMARC ausente") || tieneCategoria(signals, "DMARC en modo monitoreo (p=none)") {
		t.Errorf("p=reject no debería generar ninguna señal de DMARC, señales: %+v", signals)
	}
}

func TestCheckDKIM_SelectorComunResponde_NoGeneraSenal(t *testing.T) {
	resolver := resolverTXTFake{registros: map[string][]string{
		"google._domainkey.ejemplo.com": {"v=DKIM1; k=rsa; p=..."},
	}}

	signals := checks.CheckEmailSec(context.Background(), resolver, nil, "", "ejemplo.com")

	if tieneCategoria(signals, "DKIM: ningún selector común respondió") {
		t.Errorf("no debería reportar DKIM ausente cuando un selector común respondió")
	}
}

func TestCheckMTASTS_TXTYPolicyPresentes_NoGeneraSenal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("version: STSv1\nmode: enforce\n"))
	}))
	defer srv.Close()

	resolver := resolverTXTFake{registros: map[string][]string{
		"_mta-sts.ejemplo.com": {"v=STSv1; id=20230101"},
	}}

	signals := checks.CheckEmailSec(context.Background(), resolver, srv.Client(), srv.URL, "ejemplo.com")

	if tieneCategoria(signals, "MTA-STS ausente") {
		t.Errorf("no debería reportar MTA-STS ausente cuando TXT y policy están presentes")
	}
}

// resolverContextoCancelado devuelve context.DeadlineExceeded para
// cualquier lookup — simula un timeout compartido entre sub-chequeos sin
// esperar segundos reales.
type resolverContextoCancelado struct{}

func (resolverContextoCancelado) LookupTXT(_ context.Context, _ string) ([]string, error) {
	return nil, context.DeadlineExceeded
}

func TestCheckEmailSec_ContextoCanceladoNoReportaAusenciasFalsas(t *testing.T) {
	signals := checks.CheckEmailSec(context.Background(), resolverContextoCancelado{}, nil, "", "ejemplo.com")

	if len(signals) != 0 {
		t.Errorf("un timeout/cancelación no debería reportar ninguna ausencia como si fuera un hallazgo real, obtuve %+v", signals)
	}
}

func TestCheckBIMI_Presente_GeneraSenalInformativa(t *testing.T) {
	resolver := resolverTXTFake{registros: map[string][]string{
		"default._bimi.ejemplo.com": {"v=BIMI1; l=https://ejemplo.com/logo.svg"},
	}}

	signals := checks.CheckEmailSec(context.Background(), resolver, nil, "", "ejemplo.com")

	encontrado := false
	for _, s := range signals {
		if s.Title == "BIMI configurado" {
			encontrado = true
			if s.Severity != domain.SeverityInfo {
				t.Errorf("severidad = %s, esperaba info", s.Severity)
			}
		}
	}
	if !encontrado {
		t.Errorf("esperaba señal de BIMI configurado, no está en %+v", signals)
	}
}
