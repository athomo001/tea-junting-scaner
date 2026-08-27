package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExecuteShow_SinArgumentoPosicionalDevuelveError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := ExecuteShow([]string{"--db", filepath.Join(t.TempDir(), "tjscan.db")}, &stdout, &stderr)
	if err == nil {
		t.Fatal("se esperaba error sin run_id")
	}
}

func TestExecuteShow_RunIDNoNumericoDevuelveError(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := ExecuteShow([]string{"--db", filepath.Join(t.TempDir(), "tjscan.db"), "abc"}, &stdout, &stderr)
	if err == nil {
		t.Fatal("se esperaba error con run_id no numérico")
	}
}

func TestExecuteShow_RunInexistenteDevuelveError(t *testing.T) {
	dbPath, _, toID := prepararDBConDosRuns(t)
	var stdout, stderr bytes.Buffer
	err := ExecuteShow([]string{"--db", dbPath, itoa(toID + 9999)}, &stdout, &stderr)
	if err == nil {
		t.Fatal("se esperaba error con run inexistente")
	}
}

func TestExecuteShow_CaminoFeliz_ImprimeLaTranscripcion(t *testing.T) {
	dbPath, _, toID := prepararDBConDosRuns(t)

	var stdout, stderr bytes.Buffer
	if err := ExecuteShow([]string{"--db", dbPath, itoa(toID)}, &stdout, &stderr); err != nil {
		t.Fatalf("ExecuteShow: %v (stderr=%s)", err, stderr.String())
	}

	salida := stdout.String()
	if !strings.Contains(salida, "new.example.com") {
		t.Errorf("salida no menciona el asset nuevo:\n%s", salida)
	}
	if !strings.Contains(salida, "status: completed") {
		t.Errorf("salida no menciona el status:\n%s", salida)
	}
}

func TestExecuteShow_ConOutputEscribeElArchivo(t *testing.T) {
	dbPath, _, toID := prepararDBConDosRuns(t)
	outputPath := filepath.Join(t.TempDir(), "reporte.txt")

	var stdout, stderr bytes.Buffer
	if err := ExecuteShow([]string{"--db", dbPath, "--output", outputPath, itoa(toID)}, &stdout, &stderr); err != nil {
		t.Fatalf("ExecuteShow: %v (stderr=%s)", err, stderr.String())
	}

	data, err := os.ReadFile(outputPath)
	if err != nil {
		t.Fatalf("leyendo %s: %v", outputPath, err)
	}
	if !strings.Contains(string(data), "new.example.com") {
		t.Errorf("el archivo no menciona el asset nuevo:\n%s", data)
	}
}
