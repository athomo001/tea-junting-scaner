package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"

	"tjscan/internal/domain"
	"tjscan/internal/store"
)

// ExecuteDiff es el entrypoint de `tjscan diff <run_id_from> <run_id_to>`
// (spec/04-api-y-cli.md) — abre el store real y delega la comparación a
// store.Diff, que es donde vive toda la lógica de spec/05-reglas-de-negocio.md
// ("Comparación (diff) entre dos Run del mismo Target"); esta capa solo
// parsea argumentos y formatea la salida a stdout, mismo criterio que
// ExecuteRun/ExecuteProviders.
func ExecuteDiff(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "./tjscan.db", "ruta del archivo SQLite")
	if err := fs.Parse(args); err != nil {
		return err
	}
	posicionales := fs.Args()
	if len(posicionales) != 2 {
		return fmt.Errorf("uso: tjscan diff [--db ruta] <run_id_from> <run_id_to>")
	}
	fromID, err := strconv.ParseInt(posicionales[0], 10, 64)
	if err != nil {
		return fmt.Errorf("run_id_from inválido: %w", err)
	}
	toID, err := strconv.ParseInt(posicionales[1], 10, 64)
	if err != nil {
		return fmt.Errorf("run_id_to inválido: %w", err)
	}

	s, err := store.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("abriendo store: %w", err)
	}
	defer s.Close()

	diff, err := s.Diff(context.Background(), fromID, toID)
	if err != nil {
		return err
	}

	imprimirDiff(stdout, diff)
	return nil
}

// imprimirDiff formatea el resultado como transcripción de consola — mismo
// estilo que executeRun (cli/run.go), sin JSON crudo (eso lo cubre
// GET /api/v1/diff para consumo por otras herramientas).
func imprimirDiff(stdout io.Writer, diff store.DiffResult) {
	fmt.Fprintf(stdout, "Diff run #%d -> run #%d\n", diff.FromRunID, diff.ToRunID)

	fmt.Fprintf(stdout, "Assets nuevos: %d\n", len(diff.AssetsNuevos))
	for _, a := range diff.AssetsNuevos {
		fmt.Fprintf(stdout, "  + [%s] %s\n", a.Source, nombreAssetDominio(a))
	}
	fmt.Fprintf(stdout, "Assets desaparecidos: %d\n", len(diff.AssetsDesaparecidos))
	for _, a := range diff.AssetsDesaparecidos {
		fmt.Fprintf(stdout, "  - [%s] %s\n", a.Source, nombreAssetDominio(a))
	}

	fmt.Fprintf(stdout, "Puertos nuevos: %d\n", len(diff.PuertosNuevos))
	for _, f := range diff.PuertosNuevos {
		fmt.Fprintf(stdout, "  + [%s] %s (%s)\n", f.Protocolo, f.URL, nombreAssetPorID(diff, f.AssetID))
	}
	fmt.Fprintf(stdout, "Puertos cerrados: %d\n", len(diff.PuertosCerrados))
	for _, f := range diff.PuertosCerrados {
		fmt.Fprintf(stdout, "  - [%s] %s (%s)\n", f.Protocolo, f.URL, nombreAssetPorID(diff, f.AssetID))
	}

	fmt.Fprintf(stdout, "Intel cambiada: %d\n", len(diff.IntelCambiada))
	for _, c := range diff.IntelCambiada {
		sujeto := "target"
		if c.AssetID != nil {
			sujeto = nombreAssetPorID(diff, *c.AssetID)
		}
		fmt.Fprintf(stdout, "  * %s / %s.%s: %s -> %s\n", sujeto, c.Provider, c.Campo, rawOrNull(c.Antes), rawOrNull(c.Despues))
	}

	fmt.Fprintf(stdout, "Signals nuevas: %d\n", len(diff.SignalsNuevas))
	for _, sg := range diff.SignalsNuevas {
		fmt.Fprintf(stdout, "  + [%s/%s] %s\n", sg.Category, sg.Severity, sg.Title)
	}
	fmt.Fprintf(stdout, "Signals resueltas: %d\n", len(diff.SignalsResueltas))
	for _, sg := range diff.SignalsResueltas {
		fmt.Fprintf(stdout, "  - [%s/%s] %s\n", sg.Category, sg.Severity, sg.Title)
	}

	if len(diff.CategoriasNoComparables) > 0 {
		fmt.Fprintf(stdout, "Categorías no comparables entre estas corridas (checks_selected distinto): %v\n", diff.CategoriasNoComparables)
	}
}

// nombreAssetDominio arma una etiqueta legible (hostname y/o IP) para un
// Asset — ninguno de los dos es obligatorio en el modelo de datos (spec/03),
// así que cae a "?" solo si de verdad no hay ninguno de los dos.
func nombreAssetDominio(a domain.Asset) string {
	switch {
	case a.Hostname != nil && a.IP != nil:
		return fmt.Sprintf("%s (%s)", *a.Hostname, *a.IP)
	case a.Hostname != nil:
		return *a.Hostname
	case a.IP != nil:
		return *a.IP
	default:
		return "?"
	}
}

func nombreAssetPorID(diff store.DiffResult, assetID int64) string {
	if a, ok := diff.Assets[assetID]; ok {
		return nombreAssetDominio(a)
	}
	return fmt.Sprintf("asset#%d", assetID)
}

func rawOrNull(raw []byte) string {
	if raw == nil {
		return "null"
	}
	return string(raw)
}
