// Package cli implementa los subcomandos de tjscan. run.go es la puerta de
// entrada del subcomando `run`: parsea flags, arma las dependencias reales
// (o las que le pasen, para tests) y llama a internal/runner — no duplica
// la orquestación, que vive una sola vez ahí (spec/04-api-y-cli.md).
package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"tjscan/internal/checks"
	"tjscan/internal/domain"
	"tjscan/internal/providers"
	"tjscan/internal/ratelimit"
	"tjscan/internal/recon"
	"tjscan/internal/report"
	"tjscan/internal/runner"
	"tjscan/internal/settings"
	"tjscan/internal/store"
)

// ExecuteRun es el entrypoint real de `tjscan run` — usa el resolver DNS del
// sistema y cancela la corrida si el proceso recibe SIGINT (Ctrl+C):
// spec/05-reglas-de-negocio.md, "Cancelación" — lo ya recolectado hasta ese
// punto se conserva, el run queda en status=cancelled en vez de perderse.
// cmd/tjscan/main.go la invoca directamente.
func ExecuteRun(args []string, stdout, stderr io.Writer) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return executeRun(ctx, args, stdout, stderr, recon.NewSystemResolver())
}

// executeRun hace el trabajo real de ExecuteRun con el resolver DNS y el
// contexto inyectados — separado así porque es la unidad que se puede
// ejercitar en un test sin tocar DNS real ni registrar un handler de señales
// del proceso real: se le pasa un fake y un ctx propio (normalmente
// context.Background()) y se corre exactamente el mismo parseo de flags /
// llamada a runner.RunPassive / formateo de stdout que corre en producción
// (seam de "caja negra de proceso" de spec/02-arquitectura.md — se afirma
// sobre stdout/stderr/error, nunca sobre las funciones internas que invoca).
func executeRun(ctx context.Context, args []string, stdout, stderr io.Writer, resolver recon.DNSResolver) error {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	target := fs.String("target", "", "dominio o IP a investigar (obligatorio)")
	dbPath := fs.String("db", "./tjscan.db", "ruta del archivo SQLite")
	cacheMode := fs.String("cache-mode", string(domain.CacheModeEnabled), "enabled|bypass|disabled")
	rdapBaseURL := fs.String("rdap-base-url", recon.RDAPBaseURL, "bootstrap RDAP para WHOIS")
	crtShBaseURL := fs.String("crtsh-base-url", recon.CrtShBaseURL, "endpoint de crt.sh")
	providersFlag := fs.String("providers", "", "lista separada por comas (ej. shodan,virustotal); vacío = todos los que tengan API key")
	checksFlag := fs.String("checks", "", "lista separada por comas (ej. email,typosquat); vacío = todas las categorías pasivas implementadas")
	// *-base-url de internal/checks: mismo criterio que --rdap-base-url/
	// --crtsh-base-url — vacío usa el endpoint real de producción, existen
	// para poder apuntar a un httptest.Server en tests (nunca red real en
	// un test, spec/02-arquitectura.md).
	mtaSTSBaseURL := fs.String("mta-sts-base-url", "", "override del endpoint MTA-STS well-known (vacío = https://mta-sts.<dominio>)")
	feodoBaseURL := fs.String("feodo-base-url", "", "override del blocklist de Feodo Tracker (vacío = endpoint real)")
	kevBaseURL := fs.String("kev-base-url", "", "override del catálogo CISA KEV (vacío = endpoint real)")
	active := fs.Bool("active", false, "corre además la fase de escaneo activo (puertos/HTTP) — requiere --i-am-authorized")
	iAmAuthorized := fs.Bool("i-am-authorized", false, "confirma autorización explícita para el escaneo activo (spec/05-reglas-de-negocio.md)")
	passiveOnly := fs.Bool("passive-only", false, "explícito y equivalente a omitir --active — deja constancia de que esta corrida fue intencionalmente pasiva")
	portProfile := fs.String("port-profile", "", "rapido|normal|desarrollo|exhaustivo (default: normal, solo aplica con --active)")
	output := fs.String("output", "", "archivo.json|.csv|.txt|.pdf — formato inferido por extensión; vacío = imprime la transcripción a consola")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *target == "" {
		return fmt.Errorf("--target es obligatorio")
	}
	if *active && *passiveOnly {
		return fmt.Errorf("--active y --passive-only son mutuamente excluyentes")
	}
	if *active && *iAmAuthorized {
		// Advertencia visible en CLI/web (spec/05-reglas-de-negocio.md,
		// "TLS") — InsecureSkipVerify se documenta en el código
		// (internal/scanner/httpprobe.go) pero eso no lo hace visible para
		// quien corre la herramienta. Se imprime antes de arrancar
		// cualquier escaneo real, no solo si termina encontrando algo.
		fmt.Fprintln(stdout, "Advertencia: el escaneo activo no verifica certificados TLS (equivalente a --insecure) — necesario para leer servicios con certificados autofirmados o vencidos sin ocultar el hallazgo.")
	}

	s, err := store.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("abriendo store: %w", err)
	}
	defer s.Close()

	deps := runner.Deps{
		Store:        s,
		Resolver:     resolver,
		HTTPClient:   http.DefaultClient,
		Limiter:      ratelimit.New(1*time.Second, 32*time.Second),
		RDAPBaseURL:  *rdapBaseURL,
		CrtShBaseURL: *crtShBaseURL,
		// settings.Resolve*: una key guardada desde la pantalla de
		// Configuración (Fase 9, internal/settings) también aplica acá —
		// mismo store, misma resolución que usa la web.
		ProvidersConfig: settings.ResolveProviders(context.Background(), s, providers.ConfigFromEnv()),
		ChecksConfig:    settings.ResolveChecks(context.Background(), s, checks.ConfigFromEnv()),
		MTASTSBaseURL:   *mtaSTSBaseURL,
		FeodoBaseURL:    *feodoBaseURL,
		KEVBaseURL:      *kevBaseURL,
	}

	run, err := runner.RunPassive(ctx, deps, runner.RunParams{
		Target:            *target,
		CacheMode:         domain.CacheMode(*cacheMode),
		Providers:         parseListaComas(*providersFlag),
		Checks:            parseListaComas(*checksFlag),
		ActiveScanEnabled: *active,
		Authorized:        *iAmAuthorized,
		PortProfile:       *portProfile,
	})
	if err != nil {
		return err
	}

	detail, err := s.GetRunDetail(context.Background(), run.ID)
	if err != nil {
		return err
	}

	if *output == "" {
		fmt.Fprintln(stdout, report.RenderText(report.BuildLines(detail)))
		return nil
	}
	return escribirReporte(stdout, *output, detail)
}

// escribirReporte renderiza detail al formato inferido por la extensión de
// path (spec/04-api-y-cli.md: "--output <archivo.json|.csv|.txt|.pdf> —
// Formato de salida, inferido por extensión") y lo escribe a disco. Lo usan
// tanto `tjscan run --output` como `tjscan show --output` (show.go).
func escribirReporte(stdout io.Writer, path string, detail store.RunDetail) error {
	var data []byte
	var err error
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		data, err = report.RenderJSON(detail)
	case ".csv":
		data, err = report.RenderCSV(detail)
	case ".txt":
		data = []byte(report.RenderText(report.BuildLines(detail)))
	case ".pdf":
		data, err = report.RenderPDF(detail)
	default:
		return fmt.Errorf("--output: extensión desconocida en %q (se esperaba .json, .csv, .txt o .pdf)", path)
	}
	if err != nil {
		return fmt.Errorf("generando reporte: %w", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("escribiendo %q: %w", path, err)
	}
	fmt.Fprintf(stdout, "Reporte guardado en %s\n", path)
	return nil
}

// parseListaComas separa --providers/--checks por comas, ignorando espacios
// y entradas vacías. "" (flag no pasado) devuelve nil — sin restricción.
func parseListaComas(valor string) []string {
	if strings.TrimSpace(valor) == "" {
		return nil
	}
	var nombres []string
	for _, n := range strings.Split(valor, ",") {
		n = strings.TrimSpace(n)
		if n != "" {
			nombres = append(nombres, n)
		}
	}
	return nombres
}
