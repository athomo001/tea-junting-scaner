package store_test

import (
	"context"
	"testing"
)

func TestSettings_SinNadaGuardadoListaVacia(t *testing.T) {
	s := abrirStoreDePrueba(t)
	out, err := s.ListSettings(context.Background())
	if err != nil {
		t.Fatalf("ListSettings: %v", err)
	}
	if len(out) != 0 {
		t.Errorf("out = %+v, se esperaba vacío", out)
	}
}

func TestSettings_SetLuegoListaLoDevuelve(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	if err := s.SetSetting(ctx, "TJSCAN_SHODAN_API_KEY", "abc123"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	out, err := s.ListSettings(ctx)
	if err != nil {
		t.Fatalf("ListSettings: %v", err)
	}
	if out["TJSCAN_SHODAN_API_KEY"] != "abc123" {
		t.Errorf("out = %+v, se esperaba TJSCAN_SHODAN_API_KEY=abc123", out)
	}
}

func TestSettings_SetDosVecesPisaElValorAnterior(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	s.SetSetting(ctx, "TJSCAN_SHODAN_API_KEY", "viejo")
	if err := s.SetSetting(ctx, "TJSCAN_SHODAN_API_KEY", "nuevo"); err != nil {
		t.Fatalf("SetSetting: %v", err)
	}
	out, _ := s.ListSettings(ctx)
	if out["TJSCAN_SHODAN_API_KEY"] != "nuevo" {
		t.Errorf("out = %+v, se esperaba el valor pisado a 'nuevo'", out)
	}
}

func TestSettings_DeleteLoQuitaDeLaLista(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	s.SetSetting(ctx, "TJSCAN_SHODAN_API_KEY", "abc123")
	if err := s.DeleteSetting(ctx, "TJSCAN_SHODAN_API_KEY"); err != nil {
		t.Fatalf("DeleteSetting: %v", err)
	}
	out, _ := s.ListSettings(ctx)
	if _, ok := out["TJSCAN_SHODAN_API_KEY"]; ok {
		t.Errorf("out = %+v, se esperaba que ya no esté", out)
	}
}

func TestSettings_DeleteDeUnaKeyInexistenteNoFalla(t *testing.T) {
	s := abrirStoreDePrueba(t)
	if err := s.DeleteSetting(context.Background(), "NO_EXISTE"); err != nil {
		t.Fatalf("DeleteSetting: %v", err)
	}
}
