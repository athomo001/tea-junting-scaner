package checks_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tjscan/internal/checks"
)

func TestCheckDorking_SinNingunaKeyConfigurada_NoGeneraSenalesNiLlamaANadie(t *testing.T) {
	llamado := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		llamado = true
		w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	deps := checks.DorkingDeps{
		HTTPClient: srv.Client(), Limiter: limiterDePruebaChecks(),
		GoogleCSEBaseURL: srv.URL, BraveSearchBaseURL: srv.URL, GitHubCodeSearchBaseURL: srv.URL,
	}

	signals := checks.CheckDorking(t.Context(), deps, "ejemplo.com")

	if len(signals) != 0 {
		t.Errorf("esperaba 0 señales sin ninguna key, obtuve %+v", signals)
	}
	if llamado {
		t.Errorf("no debería haber llamado a ningún backend sin key configurada")
	}
}

func TestCheckDorking_GoogleCSEConResultados_GeneraUnaSenalPorResultado(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]string{
				{"title": "backup.sql expuesto", "link": "https://ejemplo.com/backup.sql"},
			},
		})
	}))
	defer srv.Close()

	deps := checks.DorkingDeps{
		HTTPClient: srv.Client(), Limiter: limiterDePruebaChecks(),
		Config:           checks.Config{GoogleCSEAPIKey: "key", GoogleCSECX: "cx"},
		GoogleCSEBaseURL: srv.URL,
	}

	signals := checks.CheckDorking(t.Context(), deps, "ejemplo.com")

	// dorksGenericos() define 3 dorks; el mismo resultado se repite por cada
	// consulta en este fake, así que se esperan 3 señales.
	if len(signals) != 3 {
		t.Fatalf("len(signals) = %d, esperaba 3: %+v", len(signals), signals)
	}
	for _, s := range signals {
		if s.Category != "dorking" {
			t.Errorf("category = %s, esperaba dorking", s.Category)
		}
		if !strings.Contains(s.Title, "backup.sql expuesto") {
			t.Errorf("title = %q, esperaba que incluya el título del resultado", s.Title)
		}
		if !s.Passive {
			t.Errorf("dorking debe ser siempre pasivo")
		}
		var detail map[string]string
		if err := json.Unmarshal(s.Detail, &detail); err != nil {
			t.Fatalf("detail no es JSON válido: %v", err)
		}
		if detail["url"] != "https://ejemplo.com/backup.sql" || detail["backend"] != "google_cse" || detail["dork"] == "" {
			t.Errorf("detail = %+v, incompleto", detail)
		}
	}
}

func TestCheckDorking_GitHubTokenConfigurado_UsaUnSoloDork(t *testing.T) {
	var queriesRecibidas []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queriesRecibidas = append(queriesRecibidas, r.URL.Query().Get("q"))
		auth := r.Header.Get("Authorization")
		if auth != "Bearer ghtoken" {
			t.Errorf("Authorization = %q, esperaba Bearer ghtoken", auth)
		}
		json.NewEncoder(w).Encode(map[string]any{
			"items": []map[string]any{
				{"html_url": "https://github.com/x/y/blob/main/config.py", "path": "config.py",
					"repository": map[string]string{"full_name": "x/y"}},
			},
		})
	}))
	defer srv.Close()

	deps := checks.DorkingDeps{
		HTTPClient: srv.Client(), Limiter: limiterDePruebaChecks(),
		Config:                  checks.Config{GitHubToken: "ghtoken"},
		GitHubCodeSearchBaseURL: srv.URL,
	}

	signals := checks.CheckDorking(t.Context(), deps, "ejemplo.com")

	if len(queriesRecibidas) != 1 {
		t.Fatalf("esperaba exactamente 1 query a GitHub, se hicieron %d: %+v", len(queriesRecibidas), queriesRecibidas)
	}
	if len(signals) != 1 {
		t.Fatalf("len(signals) = %d, esperaba 1: %+v", len(signals), signals)
	}
	if !strings.Contains(signals[0].Title, "x/y: config.py") {
		t.Errorf("title = %q, esperaba que incluya repo/path", signals[0].Title)
	}
}

func TestCheckDorking_BackendCaido_NoAbortaElResto(t *testing.T) {
	caido := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer caido.Close()
	ok := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"web": map[string]any{"results": []map[string]string{{"title": "t", "url": "https://ejemplo.com/x"}}},
		})
	}))
	defer ok.Close()

	deps := checks.DorkingDeps{
		HTTPClient: http.DefaultClient, Limiter: limiterDePruebaChecks(),
		Config:             checks.Config{GoogleCSEAPIKey: "k", GoogleCSECX: "cx", BraveSearchAPIKey: "b"},
		GoogleCSEBaseURL:   caido.URL,
		BraveSearchBaseURL: ok.URL,
	}

	signals := checks.CheckDorking(t.Context(), deps, "ejemplo.com")

	for _, s := range signals {
		var detail map[string]string
		json.Unmarshal(s.Detail, &detail)
		if detail["backend"] != "brave_search" {
			t.Errorf("esperaba solo resultados de brave_search (google caído), obtuve backend=%s", detail["backend"])
		}
	}
	if len(signals) == 0 {
		t.Errorf("esperaba que brave_search igual produjera señales pese a que google_cse cayó")
	}
}
