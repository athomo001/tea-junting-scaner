package web_test

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"tjscan/internal/api"
	"tjscan/internal/ratelimit"
	"tjscan/internal/runner"
	"tjscan/internal/store"
	"tjscan/internal/web"
)

type resolverFake struct {
	ips map[string][]net.IP
}

func (r resolverFake) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if ips, ok := r.ips[host]; ok {
		return ips, nil
	}
	return nil, fmt.Errorf("resolverFake: %q no configurado", host)
}
func (r resolverFake) LookupMX(ctx context.Context, name string) ([]*net.MX, error) { return nil, nil }
func (r resolverFake) LookupTXT(ctx context.Context, name string) ([]string, error) { return nil, nil }
func (r resolverFake) LookupNS(ctx context.Context, name string) ([]*net.NS, error) { return nil, nil }
func (r resolverFake) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return nil, nil
}

// servidorDePrueba arma api.NewRouter + web.New sobre el mismo store — la
// pila completa que corre `tjscan serve` (cmd/tjscan/main.go via
// cli/serve.go), pero contra un store en :memory: y fuentes externas
// fakeadas (mismo criterio que internal/api/handlers_runs_test.go: nunca
// red real en un test).
func servidorDePrueba(t *testing.T) *httptest.Server {
	t.Helper()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })

	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"events": [{"eventAction": "registration", "eventDate": "2015-03-12T00:00:00Z"}]}`))
	}))
	t.Cleanup(rdapSrv.Close)
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	t.Cleanup(crtShSrv.Close)

	deps := runner.Deps{
		Store:         s,
		Resolver:      resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}},
		HTTPClient:    http.DefaultClient,
		Limiter:       ratelimit.New(0, 0),
		RDAPBaseURL:   rdapSrv.URL,
		CrtShBaseURL:  crtShSrv.URL,
		MTASTSBaseURL: crtShSrv.URL,
		FeodoBaseURL:  crtShSrv.URL,
		KEVBaseURL:    crtShSrv.URL,
	}

	apiRouter := api.NewRouter(deps)
	webRouter := web.New(apiRouter)

	// Mismo combinado que cli/serve.go: /api/v1/* real además de montado en
	// proceso dentro de web.New — el navegador (SSE, cancel, export,
	// delete) le pega directo por HTTP, no a través de apiClient.
	mux := http.NewServeMux()
	mux.Handle("/api/v1/", apiRouter)
	mux.Handle("/", webRouter)

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, srv *httptest.Server, path string) (int, string) {
	t.Helper()
	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("leyendo body de %s: %v", path, err)
	}
	return resp.StatusCode, string(body)
}

// TestAPIMontadaEnElMismoServidor cubre un bug real encontrado al verificar
// esta fase a mano contra el binario compilado: web.New solo usa apiRouter
// en proceso (apiClient, para renderizar server-side) — si cli/serve.go no
// además *monta* ese mismo router bajo /api/v1/ en el servidor HTTP real,
// el navegador no tiene forma de llegar a SSE/cancel/export/delete
// (terminaba sirviendo la home page en vez del stream). servidorDePrueba
// replica el mismo combinado que cli/serve.go justamente para que este test
// lo detecte si vuelve a romperse.
func TestAPIMontadaEnElMismoServidor_EventsResponseEsSSENoHTML(t *testing.T) {
	srv := servidorDePrueba(t)

	resp, err := http.Post(srv.URL+"/api/v1/runs", "application/json", strings.NewReader(`{"target": "example.com", "checks": ["email"]}`))
	if err != nil {
		t.Fatalf("POST /api/v1/runs: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, se esperaba 202 (si esto da otra cosa, /api/v1 no está bien montado)", resp.StatusCode)
	}

	eventsResp, err := http.Get(srv.URL + "/api/v1/runs/1/events")
	if err != nil {
		t.Fatalf("GET /api/v1/runs/1/events: %v", err)
	}
	defer eventsResp.Body.Close()
	if ct := eventsResp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, se esperaba text/event-stream (¿la home HTML se sirvió en su lugar?)", ct)
	}
}

// TestConfig_GuardarYQuitarUnaAPIKey cubre el agregado de la Fase 9 (carga
// de API keys desde la pantalla de Configuración, ver
// internal/settings/settings.go para el desvío documentado respecto del
// spec original de esa pantalla): guardar una key la habilita como
// provider, el valor nunca aparece en el HTML devuelto, y "quitar" la
// vuelve a deshabilitar.
func TestConfig_GuardarYQuitarUnaAPIKey(t *testing.T) {
	srv := servidorDePrueba(t)
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := client.PostForm(srv.URL+"/config/settings", map[string][]string{
		"TJSCAN_SHODAN_API_KEY": {"secreto-de-prueba"},
	})
	if err != nil {
		t.Fatalf("POST /config/settings: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d, se esperaba 303", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/config?saved=1" {
		t.Errorf("Location = %q, se esperaba /config?saved=1", loc)
	}

	status, body := get(t, srv, "/config")
	if status != http.StatusOK {
		t.Fatalf("GET /config: status = %d", status)
	}
	if strings.Contains(body, "secreto-de-prueba") {
		t.Error("el HTML de /config expone el valor de la key guardada")
	}
	if !strings.Contains(body, "guardada acá") {
		t.Error("no se ve el origen 'guardada acá' para la key recién guardada")
	}

	providersResp, err := http.Get(srv.URL + "/api/v1/providers")
	if err != nil {
		t.Fatalf("GET /api/v1/providers: %v", err)
	}
	providersBody, _ := io.ReadAll(providersResp.Body)
	providersResp.Body.Close()
	if !strings.Contains(string(providersBody), `"name":"shodan","enabled":true`) {
		t.Errorf("shodan no aparece habilitado tras guardar la key: %s", providersBody)
	}

	delReq, _ := http.NewRequest(http.MethodDelete, srv.URL+"/api/v1/settings/TJSCAN_SHODAN_API_KEY", nil)
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("DELETE status = %d, se esperaba 200 (htmx no hace swap sobre 204)", delResp.StatusCode)
	}

	providersResp2, _ := http.Get(srv.URL + "/api/v1/providers")
	providersBody2, _ := io.ReadAll(providersResp2.Body)
	providersResp2.Body.Close()
	if !strings.Contains(string(providersBody2), `"name":"shodan","enabled":false`) {
		t.Errorf("shodan debería volver a estar deshabilitado tras borrar la key: %s", providersBody2)
	}
}

func TestHome_Vacio_Devuelve200(t *testing.T) {
	srv := servidorDePrueba(t)
	status, body := get(t, srv, "/")
	if status != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", status)
	}
	if !strings.Contains(body, "tjscan") {
		t.Errorf("body no menciona tjscan")
	}
}

func TestNewRunForm_Devuelve200ConElFormulario(t *testing.T) {
	srv := servidorDePrueba(t)
	status, body := get(t, srv, "/runs/new")
	if status != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", status)
	}
	if !strings.Contains(body, `name="target"`) {
		t.Errorf("body no tiene el campo target")
	}
	if !strings.Contains(body, `name="port_profile"`) {
		t.Errorf("body no tiene el selector de perfil de puertos")
	}
}

func TestConfig_Devuelve200(t *testing.T) {
	srv := servidorDePrueba(t)
	status, body := get(t, srv, "/config")
	if status != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", status)
	}
	if !strings.Contains(body, "shodan") {
		t.Errorf("body no lista providers")
	}
}

func TestStatic_SirveElCSS(t *testing.T) {
	srv := servidorDePrueba(t)
	resp, err := http.Get(srv.URL + "/static/style.css")
	if err != nil {
		t.Fatalf("GET /static/style.css: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "--accent") {
		t.Errorf("el CSS servido no parece el esperado")
	}
}

func TestStatic_SirveHtmxYAlpineVendorizados(t *testing.T) {
	srv := servidorDePrueba(t)
	for _, path := range []string{"/static/vendor/htmx.min.js", "/static/vendor/htmx-sse.js", "/static/vendor/alpine.min.js"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: status = %d, se esperaba 200", path, resp.StatusCode)
		}
	}
}

func TestSetLang_PersisteCookieYRedirige(t *testing.T) {
	srv := servidorDePrueba(t)
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(srv.URL + "/lang?lang=en&redirect=/config")
	if err != nil {
		t.Fatalf("GET /lang: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d, se esperaba 303", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "/config" {
		t.Errorf("Location = %q, se esperaba /config", loc)
	}
	var found bool
	for _, c := range resp.Cookies() {
		if c.Name == "tjscan_lang" && c.Value == "en" {
			found = true
		}
	}
	if !found {
		t.Errorf("no se seteó la cookie tjscan_lang=en, cookies=%v", resp.Cookies())
	}
}

func TestSetLang_RedirectAbsolutoSeIgnoraPorSeguridad(t *testing.T) {
	srv := servidorDePrueba(t)
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Get(srv.URL + "/lang?lang=es&redirect=" + "https%3A%2F%2Fevil.example%2F")
	if err != nil {
		t.Fatalf("GET /lang: %v", err)
	}
	defer resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "/" {
		t.Errorf("Location = %q, se esperaba / (open-redirect bloqueado)", loc)
	}
}

// TestFlujoCompleto_CrearRunVerProgresoYDetalle cubre el camino feliz de
// punta a punta: formulario -> POST /runs -> pantalla 3 (running) ->
// pantalla 4 (completado) -> historial -> export -> diff — el mismo
// recorrido que un usuario real haría en el navegador.
func TestFlujoCompleto_CrearRunVerProgresoYDetalle(t *testing.T) {
	srv := servidorDePrueba(t)

	// 1. Enviar el formulario de nueva investigación.
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.PostForm(srv.URL+"/runs", map[string][]string{
		"target": {"example.com"},
	})
	if err != nil {
		t.Fatalf("POST /runs: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("status = %d, se esperaba 303 (redirect a /runs/{id})", resp.StatusCode)
	}
	location := resp.Header.Get("Location")
	if !strings.HasPrefix(location, "/runs/") {
		t.Fatalf("Location = %q, se esperaba /runs/{id}", location)
	}

	// 2. La pantalla de detalle en /runs/{id}, apenas creado, debería
	// mostrar la vista "en curso" (consola SSE) o ya el detalle si terminó
	// muy rápido — ambas son 200 válidas, lo que no puede pasar es un error.
	status, body := get(t, srv, location)
	if status != http.StatusOK {
		t.Fatalf("GET %s: status = %d, se esperaba 200", location, status)
	}
	enCurso := strings.Contains(body, "sse-connect")

	// 3. Esperar a que termine (poll simple contra la propia pantalla).
	deadline := time.Now().Add(5 * time.Second)
	for enCurso && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		status, body = get(t, srv, location)
		if status != http.StatusOK {
			t.Fatalf("GET %s: status = %d", location, status)
		}
		enCurso = strings.Contains(body, "sse-connect")
	}
	if enCurso {
		t.Fatal("el run no terminó dentro del timeout")
	}
	if !strings.Contains(body, "example.com") {
		t.Errorf("la pantalla de detalle no menciona el target")
	}

	// 4. El historial del target debería listar ese run.
	homeStatus, homeBody := get(t, srv, "/")
	if homeStatus != http.StatusOK {
		t.Fatalf("GET /: status = %d", homeStatus)
	}
	if !strings.Contains(homeBody, "example.com") {
		t.Errorf("home no lista el target investigado")
	}

	// 5. Extraer el target_id real del link "ver historial" para poder
	// visitar /targets/{id} y /diff con un target_id válido.
	idx := strings.Index(homeBody, "/targets/")
	if idx == -1 {
		t.Fatal("home no tiene ningún link a /targets/{id}")
	}
	rest := homeBody[idx+len("/targets/"):]
	targetID := rest[:strings.IndexAny(rest, `"'`)]

	historyStatus, historyBody := get(t, srv, "/targets/"+targetID)
	if historyStatus != http.StatusOK {
		t.Fatalf("GET /targets/%s: status = %d", targetID, historyStatus)
	}
	if !strings.Contains(historyBody, "example.com") {
		t.Errorf("historial no menciona el target")
	}

	diffStatus, diffBody := get(t, srv, "/diff?target_id="+targetID)
	if diffStatus != http.StatusOK {
		t.Fatalf("GET /diff?target_id=%s: status = %d", targetID, diffStatus)
	}
	if !strings.Contains(diffBody, "Comparar") && !strings.Contains(diffBody, "Compare") {
		t.Errorf("pantalla de diff no se renderizó como se esperaba")
	}
}
