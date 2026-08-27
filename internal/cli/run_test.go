package cli

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// resolverFake resuelve solo lo configurado explícitamente — nunca habla
// con servidores DNS reales en un test (ver spec/02-arquitectura.md). Este
// archivo vive en package cli (no cli_test) solo para poder inyectarlo en
// executeRun, que no es exportado a propósito: en producción ExecuteRun
// siempre usa el resolver del sistema (ver run.go). El seam bajo test sigue
// siendo el mismo que usa ExecuteRun — parseo de flags, stdout/stderr,
// error de retorno — nunca se llama a runner.RunPassive directamente.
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

func TestExecuteRun_SinTargetDevuelveError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := ExecuteRun([]string{"--db", filepath.Join(t.TempDir(), "tjscan.db")}, &stdout, &stderr)
	if err == nil {
		t.Fatal("se esperaba error sin --target")
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, se esperaba vacío", stdout.String())
	}
}

func TestExecuteRun_TargetPrivadoDevuelveErrorSinTocarRed(t *testing.T) {
	var stdout, stderr bytes.Buffer
	dbPath := filepath.Join(t.TempDir(), "tjscan.db")
	err := ExecuteRun([]string{"--target", "127.0.0.1", "--db", dbPath}, &stdout, &stderr)
	if err == nil {
		t.Fatal("se esperaba error para un target privado")
	}
	if !strings.Contains(err.Error(), "privada") && !strings.Contains(err.Error(), "no ruteable") {
		t.Errorf("err = %v, se esperaba un mensaje sobre IP privada/no ruteable", err)
	}
}

func TestExecuteRun_ActiveSinIAmAuthorized_DevuelveErrorSinTocarRed(t *testing.T) {
	var stdout, stderr bytes.Buffer
	dbPath := filepath.Join(t.TempDir(), "tjscan.db")
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}

	err := executeRun(context.Background(), []string{"--target", "example.com", "--db", dbPath, "--active"}, &stdout, &stderr, resolver)
	if err == nil {
		t.Fatal("se esperaba error al pedir --active sin --i-am-authorized")
	}
	if !strings.Contains(err.Error(), "autorizaci") {
		t.Errorf("err = %v, se esperaba un mensaje sobre autorización", err)
	}
}

func TestExecuteRun_ActiveYPassiveOnlyJuntos_DevuelveError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	dbPath := filepath.Join(t.TempDir(), "tjscan.db")
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}

	err := executeRun(context.Background(), []string{"--target", "example.com", "--db", dbPath, "--active", "--passive-only"}, &stdout, &stderr, resolver)
	if err == nil {
		t.Fatal("se esperaba error al pedir --active y --passive-only juntos")
	}
}

func TestExecuteRun_ActiveConAutorizacion_ImprimeAdvertenciaTLS(t *testing.T) {
	var stdout, stderr bytes.Buffer
	dbPath := filepath.Join(t.TempDir(), "tjscan.db")
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}

	// --port-profile inválido hace que RunPassive falle *antes* de arrancar
	// ningún escaneo real (mismo punto de validación que
	// --i-am-authorized) — permite probar que la advertencia de TLS se
	// imprime sin necesidad de tocar red real.
	err := executeRun(context.Background(), []string{
		"--target", "example.com", "--db", dbPath, "--active", "--i-am-authorized", "--port-profile", "no-existe",
	}, &stdout, &stderr, resolver)
	if err == nil {
		t.Fatal("se esperaba error por --port-profile inválido")
	}
	if !strings.Contains(stdout.String(), "no verifica certificados TLS") {
		t.Errorf("stdout no incluye la advertencia de TLS — stdout=%q", stdout.String())
	}
}

func TestExecuteRun_ActiveSinAutorizacion_NoImprimeAdvertenciaTLS(t *testing.T) {
	var stdout, stderr bytes.Buffer
	dbPath := filepath.Join(t.TempDir(), "tjscan.db")
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}

	executeRun(context.Background(), []string{"--target", "example.com", "--db", dbPath, "--active"}, &stdout, &stderr, resolver)

	if strings.Contains(stdout.String(), "TLS") {
		t.Errorf("no debería imprimir la advertencia de TLS si el escaneo activo ni siquiera está autorizado — stdout=%q", stdout.String())
	}
}

func TestExecuteRun_TargetValidoImprimeRunActivosYWhois(t *testing.T) {
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"events": [{"eventAction": "registration", "eventDate": "2015-03-12T00:00:00Z"}],
			"entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "GoDaddy.com, LLC"]]]}]}`))
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer crtShSrv.Close()

	var stdout, stderr bytes.Buffer
	dbPath := filepath.Join(t.TempDir(), "tjscan.db")
	args := []string{
		"--target", "example.com",
		"--db", dbPath,
		"--rdap-base-url", rdapSrv.URL,
		"--crtsh-base-url", crtShSrv.URL,
		// Los checks pasivos de la Fase 3 (emailsec/threatintel) golpean
		// endpoints reales sin key si no se sobreescriben — crtShSrv ya
		// responde "[]" a cualquier request, válido para ambos usos (JSON
		// vacío para Feodo/KEV, 200 para el well-known de MTA-STS). Nunca
		// red real en un test (spec/02-arquitectura.md).
		"--mta-sts-base-url", crtShSrv.URL,
		"--feodo-base-url", crtShSrv.URL,
		"--kev-base-url", crtShSrv.URL,
	}

	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	if err := executeRun(context.Background(), args, &stdout, &stderr, resolver); err != nil {
		t.Fatalf("executeRun: %v\nstderr: %s", err, stderr.String())
	}

	salida := stdout.String()
	if !strings.Contains(salida, "status: completed") {
		t.Errorf("stdout no menciona status: completed — stdout=%q", salida)
	}
	if !strings.Contains(salida, "assets: 1") {
		t.Errorf("stdout no menciona 1 activo descubierto — stdout=%q", salida)
	}
	if !strings.Contains(salida, "93.184.216.34") {
		t.Errorf("stdout no menciona la IP resuelta — stdout=%q", salida)
	}
	if !strings.Contains(salida, "GoDaddy.com, LLC") {
		t.Errorf("stdout no menciona el registrar de whois — stdout=%q", salida)
	}
}

// TestExecuteRun_OutputInfiereElFormatoPorExtension cubre --output (Fase
// 7, spec/04-api-y-cli.md: "Formato de salida, inferido por extensión") en
// sus 4 variantes — un caso por formato en vez de una tabla, porque cada uno
// verifica una firma de archivo distinta.
func TestExecuteRun_OutputInfiereElFormatoPorExtension(t *testing.T) {
	casos := []struct {
		nombre    string
		extension string
		verificar func(t *testing.T, data []byte)
	}{
		{"json", ".json", func(t *testing.T, data []byte) {
			if !strings.HasPrefix(strings.TrimSpace(string(data)), "{") {
				t.Errorf("no parece JSON: %q", data[:min(40, len(data))])
			}
			if !strings.Contains(string(data), `"example.com"`) {
				t.Errorf("no menciona el target: %s", data)
			}
		}},
		{"csv", ".csv", func(t *testing.T, data []byte) {
			if !strings.HasPrefix(string(data), "type,asset_hostname") {
				t.Errorf("no empieza con el encabezado esperado: %q", data[:min(40, len(data))])
			}
		}},
		{"txt", ".txt", func(t *testing.T, data []byte) {
			if !strings.Contains(string(data), "example.com") {
				t.Errorf("no menciona el target: %s", data)
			}
		}},
		{"pdf", ".pdf", func(t *testing.T, data []byte) {
			if !bytes.HasPrefix(data, []byte("%PDF-")) {
				t.Errorf("no empieza con la cabecera %%PDF-: %q", data[:min(20, len(data))])
			}
		}},
	}

	for _, c := range casos {
		t.Run(c.nombre, func(t *testing.T) {
			rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(`{"events": [{"eventAction": "registration", "eventDate": "2015-03-12T00:00:00Z"}]}`))
			}))
			defer rdapSrv.Close()
			crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Write([]byte(`[]`))
			}))
			defer crtShSrv.Close()

			dir := t.TempDir()
			dbPath := filepath.Join(dir, "tjscan.db")
			outputPath := filepath.Join(dir, "reporte"+c.extension)
			args := []string{
				"--target", "example.com",
				"--db", dbPath,
				"--rdap-base-url", rdapSrv.URL,
				"--crtsh-base-url", crtShSrv.URL,
				"--mta-sts-base-url", crtShSrv.URL,
				"--feodo-base-url", crtShSrv.URL,
				"--kev-base-url", crtShSrv.URL,
				"--output", outputPath,
			}

			var stdout, stderr bytes.Buffer
			resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
			if err := executeRun(context.Background(), args, &stdout, &stderr, resolver); err != nil {
				t.Fatalf("executeRun: %v\nstderr: %s", err, stderr.String())
			}

			if !strings.Contains(stdout.String(), outputPath) {
				t.Errorf("stdout no confirma la ruta del reporte — stdout=%q", stdout.String())
			}
			data, err := os.ReadFile(outputPath)
			if err != nil {
				t.Fatalf("leyendo %s: %v", outputPath, err)
			}
			if len(data) == 0 {
				t.Fatal("el archivo de reporte quedó vacío")
			}
			c.verificar(t, data)
		})
	}
}

func TestExecuteRun_OutputConExtensionDesconocidaDevuelveError(t *testing.T) {
	rdapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"events": []}`))
	}))
	defer rdapSrv.Close()
	crtShSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`[]`))
	}))
	defer crtShSrv.Close()

	dir := t.TempDir()
	args := []string{
		"--target", "example.com",
		"--db", filepath.Join(dir, "tjscan.db"),
		"--rdap-base-url", rdapSrv.URL,
		"--crtsh-base-url", crtShSrv.URL,
		"--mta-sts-base-url", crtShSrv.URL,
		"--feodo-base-url", crtShSrv.URL,
		"--kev-base-url", crtShSrv.URL,
		"--output", filepath.Join(dir, "reporte.xml"),
	}

	var stdout, stderr bytes.Buffer
	resolver := resolverFake{ips: map[string][]net.IP{"example.com": {net.ParseIP("93.184.216.34")}}}
	if err := executeRun(context.Background(), args, &stdout, &stderr, resolver); err == nil {
		t.Fatal("se esperaba un error por extensión desconocida")
	}
}
