package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestExecuteProviders_ListaLosSeisProvidersSinMostrarKeys(t *testing.T) {
	t.Setenv("TJSCAN_SHODAN_API_KEY", "clave-secreta-no-debe-aparecer")
	var stdout bytes.Buffer

	if err := ExecuteProviders(&stdout); err != nil {
		t.Fatalf("ExecuteProviders: %v", err)
	}

	salida := stdout.String()
	if strings.Contains(salida, "clave-secreta-no-debe-aparecer") {
		t.Error("la salida no debería incluir el valor de ninguna API key")
	}
	if !strings.Contains(salida, "shodan") || !strings.Contains(salida, "habilitado") {
		t.Errorf("se esperaba que shodan apareciera como habilitado — stdout=%q", salida)
	}
	if !strings.Contains(salida, "hibp") {
		t.Errorf("se esperaba que hibp apareciera en la lista — stdout=%q", salida)
	}
}
