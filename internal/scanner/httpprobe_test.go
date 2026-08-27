package scanner_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"tjscan/internal/scanner"
)

func ipYPuerto(t *testing.T, addr string) (string, int) {
	t.Helper()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", portStr, err)
	}
	return host, port
}

func cfgDePrueba() scanner.HTTPProbeConfig {
	return scanner.HTTPProbeConfig{ConnTimeout: 2 * time.Second, HeaderTimeout: 2 * time.Second, TotalTimeout: 3 * time.Second}
}

func TestProbe_DialPinnedUsaHostnameEnElHeaderHost(t *testing.T) {
	var hostRecibido string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostRecibido = r.Host
		w.Header().Set("Server", "nginx")
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<html><head><title>Panel de Ejemplo</title></head><body></body></html>"))
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	result, err := scanner.Probe(context.Background(), ip, puerto, "custom.ejemplo.com", "http", cfgDePrueba())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	if !strings.HasPrefix(hostRecibido, "custom.ejemplo.com") {
		t.Errorf("Host recibido por el servidor = %q, esperaba que empezara con custom.ejemplo.com (dial pinned, Host propio)", hostRecibido)
	}
	if result.StatusHTTP != http.StatusOK {
		t.Errorf("StatusHTTP = %d, esperaba 200", result.StatusHTTP)
	}
	if result.Titulo == nil || *result.Titulo != "Panel de Ejemplo" {
		t.Errorf("Titulo = %v, esperaba \"Panel de Ejemplo\"", result.Titulo)
	}
	if result.ServerHeader == nil || *result.ServerHeader != "nginx" {
		t.Errorf("ServerHeader = %v, esperaba nginx", result.ServerHeader)
	}
	if result.ContentType == nil || *result.ContentType != "text/html" {
		t.Errorf("ContentType = %v, esperaba text/html", result.ContentType)
	}
	if result.Protocolo != "http" {
		t.Errorf("Protocolo = %q, esperaba http", result.Protocolo)
	}
}

func TestProbe_HTTPSConCertificadoAutofirmado_NoFalla(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<title>Seguro</title>"))
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	result, err := scanner.Probe(context.Background(), ip, puerto, "", "https", cfgDePrueba())
	if err != nil {
		t.Fatalf("Probe con cert autofirmado debería tolerarse (InsecureSkipVerify): %v", err)
	}
	if result.Protocolo != "https" {
		t.Errorf("Protocolo = %q, esperaba https", result.Protocolo)
	}
	if result.Titulo == nil || *result.Titulo != "Seguro" {
		t.Errorf("Titulo = %v, esperaba Seguro", result.Titulo)
	}
}

func TestProbe_IPv6SinHostname_ArmaURLYHostConCorchetes(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skipf("IPv6 loopback no disponible en este entorno: %v", err)
	}
	defer ln.Close()
	var hostRecibido string
	go http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostRecibido = r.Host
	}))
	_, puerto := ipYPuerto(t, ln.Addr().String())

	result, err := scanner.Probe(context.Background(), "::1", puerto, "", "http", cfgDePrueba())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}

	esperado := "http://[::1]:" + strconv.Itoa(puerto) + "/"
	if result.URL != esperado {
		t.Errorf("URL = %q, esperaba %q (con corchetes)", result.URL, esperado)
	}
	if hostRecibido != "[::1]:"+strconv.Itoa(puerto) {
		t.Errorf("Host recibido = %q, esperaba %q", hostRecibido, "[::1]:"+strconv.Itoa(puerto))
	}
}

func TestProbe_SinHostnameUsaLaIPComoHost(t *testing.T) {
	var hostRecibido string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostRecibido = r.Host
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	if _, err := scanner.Probe(context.Background(), ip, puerto, "", "http", cfgDePrueba()); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if !strings.HasPrefix(hostRecibido, ip) {
		t.Errorf("Host recibido = %q, esperaba que empezara con la IP %q", hostRecibido, ip)
	}
}

func TestProbe_NoSigueRedirects(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://otro-host-no-validado.invalid/", http.StatusFound)
	}))
	defer srv.Close()
	ip, puerto := ipYPuerto(t, srv.Listener.Addr().String())

	result, err := scanner.Probe(context.Background(), ip, puerto, "", "http", cfgDePrueba())
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if result.StatusHTTP != http.StatusFound {
		t.Errorf("StatusHTTP = %d, esperaba 302 (no debe seguir el redirect fuera del dial pinned)", result.StatusHTTP)
	}
}

func TestProbe_PuertoCerradoDevuelveError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	ip, puerto := ipYPuerto(t, ln.Addr().String())
	ln.Close()

	if _, err := scanner.Probe(context.Background(), ip, puerto, "", "http", cfgDePrueba()); err == nil {
		t.Errorf("esperaba error contra un puerto cerrado")
	}
}

func TestEsPuertoTLS(t *testing.T) {
	casos := map[int]bool{443: true, 8443: true, 9443: true, 8843: true, 80: false, 8080: false, 3000: false}
	for puerto, esperado := range casos {
		if got := scanner.EsPuertoTLS(puerto); got != esperado {
			t.Errorf("EsPuertoTLS(%d) = %v, esperaba %v", puerto, got, esperado)
		}
	}
}
