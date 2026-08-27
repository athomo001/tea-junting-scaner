// Comando tjscan: entrypoint único, despacha a los subcomandos de
// internal/cli según spec/04-api-y-cli.md. `run`, `providers`, `diff`,
// `show`, `serve` y `healthcheck` existen desde las Fases 1-2-6-7-8-9;
// `list` queda para cuando haga falta (no lo usa ningún flujo todavía: la
// web ya cubre "listar investigaciones" vía la pantalla Home).
package main

import (
	"fmt"
	"os"

	"tjscan/internal/cli"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "uso: tjscan <comando> [flags]")
		fmt.Fprintln(os.Stderr, "comandos disponibles: run, providers, diff, show, serve, healthcheck")
		os.Exit(1)
	}

	var err error
	switch os.Args[1] {
	case "run":
		err = cli.ExecuteRun(os.Args[2:], os.Stdout, os.Stderr)
	case "providers":
		err = cli.ExecuteProviders(os.Stdout)
	case "diff":
		err = cli.ExecuteDiff(os.Args[2:], os.Stdout, os.Stderr)
	case "show":
		err = cli.ExecuteShow(os.Args[2:], os.Stdout, os.Stderr)
	case "serve":
		err = cli.ExecuteServe(os.Args[2:], os.Stdout, os.Stderr)
	case "healthcheck":
		err = cli.ExecuteHealthcheck(os.Args[2:], os.Stdout, os.Stderr)
	default:
		fmt.Fprintf(os.Stderr, "comando desconocido: %s\n", os.Args[1])
		os.Exit(1)
	}

	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
