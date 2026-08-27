package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"time"

	"tjscan/internal/api"
	"tjscan/internal/checks"
	"tjscan/internal/providers"
	"tjscan/internal/ratelimit"
	"tjscan/internal/recon"
	"tjscan/internal/runner"
	"tjscan/internal/store"
	"tjscan/internal/web"
)

// ExecuteServe es el entrypoint de `tjscan serve` (spec/04-api-y-cli.md):
// levanta la API (/api/v1/...) y la interfaz web (spec/06-ui-ux.md) en el
// mismo *http.ServeMux — web.New recibe el router de api/ y lo invoca en
// proceso (internal/web/apiclient.go), nunca por un socket separado. Se
// apaga prolijamente con SIGINT/SIGTERM (Ctrl+C) en vez de matar conexiones
// en curso de golpe — mismo criterio de cancelación cuidada que
// cli.ExecuteRun ya aplica a una corrida individual.
func ExecuteServe(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", 8090, "puerto donde escuchar")
	dbPath := fs.String("db", "./tjscan.db", "ruta del archivo SQLite")
	if err := fs.Parse(args); err != nil {
		return err
	}

	s, err := store.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("abriendo store: %w", err)
	}
	defer s.Close()

	deps := newServeDeps(s)

	apiRouter := api.NewRouter(deps)
	webRouter := web.New(apiRouter)

	// mux combina ambos routers bajo el mismo puerto: /api/v1/* real (el
	// navegador le pega directo para SSE/cancel/export/delete — ver
	// templates/progress.html, templates/history.html, templates/detail.html)
	// y el resto a la web. web.New ya recibió apiRouter aparte para sus
	// propias lecturas server-side en proceso (internal/web/apiclient.go,
	// spec/02-arquitectura.md: "web solo llama a api") — ese uso interno no
	// pasa por este mux, es independiente de que /api/v1 también esté
	// montado acá para el navegador.
	mux := http.NewServeMux()
	mux.Handle("/api/v1/", apiRouter)
	mux.Handle("/", webRouter)

	addr := fmt.Sprintf(":%d", *port)
	srv := &http.Server{Addr: addr, Handler: mux}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()

	fmt.Fprintf(stdout, "tjscan escuchando en http://localhost%s (db: %s)\n", addr, *dbPath)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("sirviendo: %w", err)
		}
		return nil
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		fmt.Fprintln(stdout, "\napagando…")
		return srv.Shutdown(shutdownCtx)
	}
}

// newServeDeps arma el runner.Deps de producción para `tjscan serve` —
// separado de ExecuteServe para poder testear la parte que realmente
// importa (¿quedaron todos los defaults bien cableados?) sin tener que
// levantar un server HTTP real ni parsear flags.
//
// Bug real encontrado en producción (reportado por el usuario contra el
// contenedor real, no detectado por la suite): faltaban RDAPBaseURL/
// CrtShBaseURL acá. Los tests de api/cli siempre overridean esos dos campos
// con un httptest.Server propio en su propio Deps a mano
// (spec/02-arquitectura.md, "nunca red real en un test"), así que ningún
// test ejercitó jamás el default real de producción de *este* archivo.
// Sin ellos, RDAPBaseURL/CrtShBaseURL quedan en "" (zero value) y
// whois.go/subdomains.go arman una URL sin esquema/host ("unsupported
// protocol scheme") — WHOIS y crt.sh fallaban en cada corrida vía
// `tjscan serve`, silenciosamente (best-effort: quedaba en runs.error, no
// rompía el run, así que no era obvio sin leer las advertencias). A
// diferencia del resto de los campos *BaseURL de Deps (MTASTSBaseURL,
// FeodoBaseURL, KEVBaseURL, etc. — ver runner/run.go), donde "" sí
// significa "usa el endpoint real de producción" (lo resuelve el propio
// paquete checks), RDAPBaseURL/CrtShBaseURL no tienen ese fallback dentro
// de recon/ — hay que pasarlos explícitos. cli/run.go ya lo hacía bien
// (sus flags ya default a estas mismas constantes); a este archivo le
// faltaba. TestNewServeDeps_* de abajo existe justamente para que esto no
// pueda volver a faltar en silencio.
func newServeDeps(s *store.Store) runner.Deps {
	return runner.Deps{
		Store:           s,
		Resolver:        recon.NewSystemResolver(),
		HTTPClient:      http.DefaultClient,
		Limiter:         ratelimit.New(1*time.Second, 32*time.Second),
		RDAPBaseURL:     recon.RDAPBaseURL,
		CrtShBaseURL:    recon.CrtShBaseURL,
		ProvidersConfig: providers.ConfigFromEnv(),
		ChecksConfig:    checks.ConfigFromEnv(),
	}
}
