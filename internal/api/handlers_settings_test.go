package api_test

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestGETSettings_SinNadaConfigurado_Devuelve13KeysSinConfigurar(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Get(srv.URL + "/api/v1/settings")
	if err != nil {
		t.Fatalf("GET /api/v1/settings: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", resp.StatusCode)
	}

	var body []struct {
		Key        string `json:"key"`
		Configured bool   `json:"configured"`
		Source     string `json:"source"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if len(body) != 13 {
		t.Fatalf("len(body) = %d, se esperaba 13", len(body))
	}
	for _, s := range body {
		if s.Configured || s.Source != "" {
			t.Errorf("key %s ya aparece configurada sin haber guardado nada: %+v", s.Key, s)
		}
	}
}

func TestPOSTSettings_GuardaUnaKeyYQuedaConfiguradaConSourceUI(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/settings", "application/json",
		strings.NewReader(`{"TJSCAN_SHODAN_API_KEY": "una-key-de-prueba"}`))
	if err != nil {
		t.Fatalf("POST /api/v1/settings: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, se esperaba 204", resp.StatusCode)
	}

	getResp, err := http.Get(srv.URL + "/api/v1/settings")
	if err != nil {
		t.Fatalf("GET /api/v1/settings: %v", err)
	}
	defer getResp.Body.Close()
	var body []struct {
		Key        string `json:"key"`
		Configured bool   `json:"configured"`
		Source     string `json:"source"`
	}
	json.NewDecoder(getResp.Body).Decode(&body)
	var encontrada bool
	for _, s := range body {
		if s.Key == "TJSCAN_SHODAN_API_KEY" {
			encontrada = true
			if !s.Configured || s.Source != "ui" {
				t.Errorf("TJSCAN_SHODAN_API_KEY = %+v, se esperaba configured=true source=ui", s)
			}
		}
	}
	if !encontrada {
		t.Fatal("TJSCAN_SHODAN_API_KEY no apareció en la respuesta")
	}
}

func TestPOSTSettings_NuncaDevuelveElValorEnNingunaRespuesta(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	postResp, _ := http.Post(srv.URL+"/api/v1/settings", "application/json",
		strings.NewReader(`{"TJSCAN_SHODAN_API_KEY": "secreto-no-debe-aparecer"}`))
	postBody, _ := io.ReadAll(postResp.Body)
	postResp.Body.Close()
	if strings.Contains(string(postBody), "secreto-no-debe-aparecer") {
		t.Errorf("la respuesta de POST devolvió el valor: %s", postBody)
	}

	getResp, _ := http.Get(srv.URL + "/api/v1/settings")
	getBody, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if strings.Contains(string(getBody), "secreto-no-debe-aparecer") {
		t.Errorf("GET /api/v1/settings devolvió el valor: %s", getBody)
	}

	providersResp, _ := http.Get(srv.URL + "/api/v1/providers")
	providersBody, _ := io.ReadAll(providersResp.Body)
	providersResp.Body.Close()
	if strings.Contains(string(providersBody), "secreto-no-debe-aparecer") {
		t.Errorf("GET /api/v1/providers devolvió el valor: %s", providersBody)
	}
}

func TestPOSTSettings_KeyDesconocidaDevuelve400(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/settings", "application/json",
		strings.NewReader(`{"NO_ES_UNA_KEY_VALIDA": "x"}`))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", resp.StatusCode)
	}
}

func TestPOSTSettings_ValorEnBlancoNoTocaUnaKeyYaGuardada(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	http.Post(srv.URL+"/api/v1/settings", "application/json",
		strings.NewReader(`{"TJSCAN_SHODAN_API_KEY": "ya-guardada"}`))

	// Un segundo submit con esa key en blanco (ej. el usuario editó otra
	// key del mismo formulario y dejó esta vacía) no debe borrarla.
	resp, err := http.Post(srv.URL+"/api/v1/settings", "application/json",
		strings.NewReader(`{"TJSCAN_SHODAN_API_KEY": "", "TJSCAN_VIRUSTOTAL_API_KEY": "otra"}`))
	if err != nil {
		t.Fatalf("POST: %v", err)
	}
	resp.Body.Close()

	getResp, _ := http.Get(srv.URL + "/api/v1/settings")
	var body []struct {
		Key        string `json:"key"`
		Configured bool   `json:"configured"`
	}
	json.NewDecoder(getResp.Body).Decode(&body)
	getResp.Body.Close()
	for _, s := range body {
		if s.Key == "TJSCAN_SHODAN_API_KEY" && !s.Configured {
			t.Error("TJSCAN_SHODAN_API_KEY quedó sin configurar — un valor en blanco no debía borrarla")
		}
	}
}

func TestDELETESetting_QuitaElOverrideGuardado(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	http.Post(srv.URL+"/api/v1/settings", "application/json",
		strings.NewReader(`{"TJSCAN_SHODAN_API_KEY": "algo"}`))

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/settings/TJSCAN_SHODAN_API_KEY", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	defer resp.Body.Close()
	// 200, no 204: htmx nunca hace swap sobre una respuesta 204 sin importar
	// hx-swap (ver internal/api/handlers_settings.go, handleDeleteSetting).
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", resp.StatusCode)
	}

	getResp, _ := http.Get(srv.URL + "/api/v1/settings")
	var body []struct {
		Key        string `json:"key"`
		Configured bool   `json:"configured"`
	}
	json.NewDecoder(getResp.Body).Decode(&body)
	getResp.Body.Close()
	for _, s := range body {
		if s.Key == "TJSCAN_SHODAN_API_KEY" && s.Configured {
			t.Error("TJSCAN_SHODAN_API_KEY sigue configurada después de borrarla")
		}
	}
}

func TestDELETESetting_KeyDesconocidaDevuelve400(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/settings/NO_EXISTE", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, se esperaba 400", resp.StatusCode)
	}
}

func TestGETProviders_KeyGuardadaViaSettingsHabilitaElProvider(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	http.Post(srv.URL+"/api/v1/settings", "application/json",
		strings.NewReader(`{"TJSCAN_SHODAN_API_KEY": "algo"}`))

	resp, err := http.Get(srv.URL + "/api/v1/providers")
	if err != nil {
		t.Fatalf("GET /api/v1/providers: %v", err)
	}
	defer resp.Body.Close()
	var providers []struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	json.NewDecoder(resp.Body).Decode(&providers)
	var shodanEnabled bool
	for _, p := range providers {
		if p.Name == "shodan" {
			shodanEnabled = p.Enabled
		}
	}
	if !shodanEnabled {
		t.Errorf("shodan no quedó habilitado tras guardar la key vía /api/v1/settings: %+v", providers)
	}
}
