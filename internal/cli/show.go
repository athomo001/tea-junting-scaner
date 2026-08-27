package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strconv"

	"tjscan/internal/report"
	"tjscan/internal/store"
)

// ExecuteShow es el entrypoint de `tjscan show <run_id>` (spec/04-api-y-cli.md):
// Run + assets + findings + intel, todo correlacionado por asset — imprime
// la misma transcripción de consola que `tjscan run` (report.RenderText), o
// exporta con --output al mismo formato/renderer que `tjscan run --output`
// (Fase 7) — ninguna redacción paralela para "mostrar un run ya corrido" vs.
// "mostrar uno recién terminado".
func ExecuteShow(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dbPath := fs.String("db", "./tjscan.db", "ruta del archivo SQLite")
	output := fs.String("output", "", "archivo.json|.csv|.txt|.pdf — formato inferido por extensión; vacío = imprime a consola")
	if err := fs.Parse(args); err != nil {
		return err
	}
	posicionales := fs.Args()
	if len(posicionales) != 1 {
		return fmt.Errorf("uso: tjscan show [--db ruta] [--output archivo] <run_id>")
	}
	runID, err := strconv.ParseInt(posicionales[0], 10, 64)
	if err != nil {
		return fmt.Errorf("run_id inválido: %w", err)
	}

	s, err := store.Open(*dbPath)
	if err != nil {
		return fmt.Errorf("abriendo store: %w", err)
	}
	defer s.Close()

	detail, err := s.GetRunDetail(context.Background(), runID)
	if err != nil {
		return err
	}

	if *output == "" {
		fmt.Fprintln(stdout, report.RenderText(report.BuildLines(detail)))
		return nil
	}
	return escribirReporte(stdout, *output, detail)
}
