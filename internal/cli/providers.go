package cli

import (
	"fmt"
	"io"

	"tjscan/internal/providers"
)

// ExecuteProviders imprime el catálogo de providers conocidos y si cada uno
// está habilitado (API key detectada en el entorno) — nunca muestra el
// valor de la key (spec/04-api-y-cli.md).
func ExecuteProviders(stdout io.Writer) error {
	cfg := providers.ConfigFromEnv()
	for _, p := range providers.AllNamed() {
		estado := "deshabilitado"
		if p.Enabled(cfg) {
			estado = "habilitado"
		}
		fmt.Fprintf(stdout, "%-12s %s\n", p.Name(), estado)
	}
	return nil
}
