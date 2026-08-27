package providers_test

import (
	"testing"

	"tjscan/internal/providers"
)

func TestRegistry_TieneLosCincoProvidersPorAssetOPorTarget(t *testing.T) {
	reg := providers.Registry()
	if len(reg) != 5 {
		t.Fatalf("Registry() = %d entradas, se esperaban 5 (HIBP queda fuera, ver hibp.go)", len(reg))
	}
	for _, r := range reg {
		if r.Kind != providers.KindPerAsset && r.Kind != providers.KindPerTarget {
			t.Errorf("provider %q tiene Kind inválido: %q", r.Provider.Name(), r.Kind)
		}
	}
}

func TestAllNamed_IncluyeLosSeisProvidersIncluidoHIBP(t *testing.T) {
	todos := providers.AllNamed()
	if len(todos) != 6 {
		t.Fatalf("AllNamed() = %d, se esperaban 6", len(todos))
	}
	var vistoHIBP bool
	for _, n := range todos {
		if n.Name() == "hibp" {
			vistoHIBP = true
		}
	}
	if !vistoHIBP {
		t.Error("se esperaba que hibp apareciera en AllNamed()")
	}
}
