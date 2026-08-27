package checks_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
)

func TestCheckThreatIntel_FeodoSiempreCorre_MatchGeneraSenalAlta(t *testing.T) {
	feodo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]string{
			{"ip_address": "203.0.113.9", "malware": "TrickBot"},
		})
	}))
	defer feodo.Close()

	assets := []domain.Asset{{ID: 5, IP: strPtrTest("203.0.113.9")}}
	deps := checks.ThreatIntelDeps{
		HTTPClient: feodo.Client(), Limiter: limiterDePruebaChecks(),
		FeodoBaseURL: feodo.URL,
	}

	signals := checks.CheckThreatIntel(t.Context(), deps, assets, nil)

	if len(signals) != 1 {
		t.Fatalf("len(signals) = %d, esperaba 1: %+v", len(signals), signals)
	}
	s := signals[0]
	if s.Category != domain.SignalCategoryThreatIntel || s.Severity != domain.SeverityHigh || !s.Passive {
		t.Errorf("signal mal formada: %+v", s)
	}
	if s.AssetID == nil || *s.AssetID != 5 {
		t.Errorf("AssetID = %v, esperaba puntero a 5", s.AssetID)
	}
}

func TestCheckThreatIntel_SinAssetsConIPCoincidente_NoGeneraSenales(t *testing.T) {
	feodo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode([]map[string]string{{"ip_address": "203.0.113.9", "malware": "TrickBot"}})
	}))
	defer feodo.Close()

	assets := []domain.Asset{{ID: 5, IP: strPtrTest("198.51.100.1")}}
	deps := checks.ThreatIntelDeps{HTTPClient: feodo.Client(), Limiter: limiterDePruebaChecks(), FeodoBaseURL: feodo.URL}

	signals := checks.CheckThreatIntel(t.Context(), deps, assets, nil)

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales, obtuve %+v", signals)
	}
}

func TestCheckThreatIntel_ThreatFoxSinAuthKey_NoConsultaNada(t *testing.T) {
	llamado := false
	tf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llamado = true
	}))
	defer tf.Close()
	feodoVacio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer feodoVacio.Close()

	assets := []domain.Asset{{ID: 1, IP: strPtrTest("203.0.113.9")}}
	deps := checks.ThreatIntelDeps{
		HTTPClient: http.DefaultClient, Limiter: limiterDePruebaChecks(),
		FeodoBaseURL: feodoVacio.URL, ThreatFoxBaseURL: tf.URL,
	}

	checks.CheckThreatIntel(t.Context(), deps, assets, nil)

	if llamado {
		t.Errorf("no debería haber consultado ThreatFox sin Auth-Key configurado")
	}
}

func TestCheckThreatIntel_ThreatFoxConAuthKeyYMatch_GeneraSenal(t *testing.T) {
	feodoVacio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer feodoVacio.Close()

	tf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, esperaba POST", r.Method)
		}
		if got := r.Header.Get("Auth-Key"); got != "tfkey" {
			t.Errorf("Auth-Key = %q, esperaba tfkey", got)
		}
		var body map[string]any
		json.NewDecoder(r.Body).Decode(&body)
		json.NewEncoder(w).Encode(map[string]any{
			"query_status": "ok",
			"data": []map[string]string{
				{"ioc": body["search_term"].(string) + ":443", "malware_printable": "Cobalt Strike", "first_seen": "2020-12-06"},
			},
		})
	}))
	defer tf.Close()

	assets := []domain.Asset{{ID: 9, IP: strPtrTest("203.0.113.9")}}
	deps := checks.ThreatIntelDeps{
		HTTPClient: http.DefaultClient, Limiter: limiterDePruebaChecks(),
		Config:           checks.Config{ThreatFoxAuthKey: "tfkey"},
		FeodoBaseURL:     feodoVacio.URL,
		ThreatFoxBaseURL: tf.URL,
	}

	signals := checks.CheckThreatIntel(t.Context(), deps, assets, nil)

	if len(signals) != 1 {
		t.Fatalf("len(signals) = %d, esperaba 1: %+v", len(signals), signals)
	}
	if signals[0].AssetID == nil || *signals[0].AssetID != 9 {
		t.Errorf("AssetID = %v, esperaba puntero a 9", signals[0].AssetID)
	}
}

func TestCheckThreatIntel_URLhausConAuthKeyYMatch_GeneraSenal(t *testing.T) {
	feodoVacio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer feodoVacio.Close()

	uh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Auth-Key"); got != "uhkey" {
			t.Errorf("Auth-Key = %q, esperaba uhkey", got)
		}
		json.NewEncoder(w).Encode(map[string]any{
			"query_status": "ok",
			"urls":         []map[string]string{{"url": "http://malo.example/payload.exe", "url_status": "online"}},
		})
	}))
	defer uh.Close()

	assets := []domain.Asset{{ID: 3, Hostname: hostname("malo.ejemplo.com")}}
	deps := checks.ThreatIntelDeps{
		HTTPClient: http.DefaultClient, Limiter: limiterDePruebaChecks(),
		Config:         checks.Config{URLhausAuthKey: "uhkey"},
		FeodoBaseURL:   feodoVacio.URL,
		URLhausBaseURL: uh.URL,
	}

	signals := checks.CheckThreatIntel(t.Context(), deps, assets, nil)

	if len(signals) != 1 {
		t.Fatalf("len(signals) = %d, esperaba 1: %+v", len(signals), signals)
	}
}

func TestCheckThreatIntel_KEVCruzaVulnsDeShodanYGeneraSenal(t *testing.T) {
	feodoVacio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer feodoVacio.Close()

	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{
				{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"},
			},
		})
	}))
	defer kev.Close()

	assets := []domain.Asset{{ID: 2, IP: strPtrTest("203.0.113.1")}}
	vulnsPorAsset := map[int64][]string{2: {"CVE-2021-44228", "CVE-9999-00000"}}
	deps := checks.ThreatIntelDeps{
		HTTPClient: http.DefaultClient, Limiter: limiterDePruebaChecks(),
		FeodoBaseURL: feodoVacio.URL, KEVBaseURL: kev.URL,
	}

	signals := checks.CheckThreatIntel(t.Context(), deps, assets, vulnsPorAsset)

	if len(signals) != 1 {
		t.Fatalf("len(signals) = %d, esperaba 1 (solo el CVE que está en KEV): %+v", len(signals), signals)
	}
	if signals[0].AssetID == nil || *signals[0].AssetID != 2 {
		t.Errorf("AssetID = %v, esperaba puntero a 2", signals[0].AssetID)
	}
	var detail map[string]string
	json.Unmarshal(signals[0].Detail, &detail)
	if detail["cve"] != "CVE-2021-44228" || detail["feed"] != "cisa_kev" {
		t.Errorf("detail = %+v", detail)
	}
}

func TestCheckThreatIntel_SinVulnsPorAsset_NoConsultaKEV(t *testing.T) {
	llamadoKEV := false
	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llamadoKEV = true
	}))
	defer kev.Close()
	feodoVacio := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer feodoVacio.Close()

	deps := checks.ThreatIntelDeps{
		HTTPClient: http.DefaultClient, Limiter: limiterDePruebaChecks(),
		FeodoBaseURL: feodoVacio.URL, KEVBaseURL: kev.URL,
	}

	checks.CheckThreatIntel(t.Context(), deps, nil, nil)

	if llamadoKEV {
		t.Errorf("no debería consultar KEV cuando no hay vulns de ningún asset")
	}
}
