package cli

import (
	"flag"
	"fmt"
	"io"
	"net/http"
	"time"
)

// ExecuteHealthcheck es el entrypoint de `tjscan healthcheck [--port 8090]`
// (spec/04-api-y-cli.md) — pensado para el HEALTHCHECK del Dockerfile
// (spec/02-arquitectura.md), no para uso manual: la imagen final es
// `distroless/static`, sin shell ni curl/wget, así que el healthcheck no
// puede ser un one-liner de shell — tiene que ser un subcomando más de esta
// misma CLI. Hace un GET local contra /api/v1/targets (endpoint ya
// existente, no agrega superficie nueva) y devuelve error si no responde
// 200 dentro del timeout — cmd/tjscan/main.go ya traduce cualquier error a
// exit code 1, éxito a exit code 0, sin necesitar lógica extra acá.
func ExecuteHealthcheck(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	port := fs.Int("port", 8090, "puerto donde tjscan serve está escuchando")
	if err := fs.Parse(args); err != nil {
		return err
	}

	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(fmt.Sprintf("http://localhost:%d/api/v1/targets", *port))
	if err != nil {
		return fmt.Errorf("healthcheck: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: status %d", resp.StatusCode)
	}
	fmt.Fprintln(stdout, "ok")
	return nil
}
