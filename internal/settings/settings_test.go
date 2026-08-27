package settings_test

import (
	"context"
	"testing"

	"tjscan/internal/checks"
	"tjscan/internal/providers"
	"tjscan/internal/settings"
	"tjscan/internal/store"
)

func abrirStoreDePrueba(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func TestResolveProviders_SinOverrideDevuelveElBase(t *testing.T) {
	s := abrirStoreDePrueba(t)
	base := providers.Config{ShodanAPIKey: "de-env"}

	got := settings.ResolveProviders(context.Background(), s, base)

	if got.ShodanAPIKey != "de-env" {
		t.Errorf("ShodanAPIKey = %q, se esperaba %q", got.ShodanAPIKey, "de-env")
	}
}

func TestResolveProviders_OverrideGuardadoPisaAlBase(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	s.SetSetting(ctx, "TJSCAN_SHODAN_API_KEY", "de-la-web")
	base := providers.Config{ShodanAPIKey: "de-env"}

	got := settings.ResolveProviders(ctx, s, base)

	if got.ShodanAPIKey != "de-la-web" {
		t.Errorf("ShodanAPIKey = %q, se esperaba %q (el override debe ganar)", got.ShodanAPIKey, "de-la-web")
	}
}

func TestResolveProviders_OverrideVacioNoPisaAlBase(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	// Un override guardado con valor vacío (no debería pasar vía la API,
	// que trata blank como "no tocar" — ver internal/api/handlers_settings.go
	// — pero si pasara de cualquier forma, ResolveProviders no debe usarlo).
	s.SetSetting(ctx, "TJSCAN_SHODAN_API_KEY", "")
	base := providers.Config{ShodanAPIKey: "de-env"}

	got := settings.ResolveProviders(ctx, s, base)

	if got.ShodanAPIKey != "de-env" {
		t.Errorf("ShodanAPIKey = %q, se esperaba que un override vacío no pise el base", got.ShodanAPIKey)
	}
}

func TestResolveChecks_OverrideGuardadoPisaAlBase(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	s.SetSetting(ctx, "TJSCAN_GITHUB_TOKEN", "de-la-web")
	base := checks.Config{GitHubToken: "de-env"}

	got := settings.ResolveChecks(ctx, s, base)

	if got.GitHubToken != "de-la-web" {
		t.Errorf("GitHubToken = %q, se esperaba %q", got.GitHubToken, "de-la-web")
	}
}

func TestStatus_KeySoloEnEnvDevuelveEnv(t *testing.T) {
	s := abrirStoreDePrueba(t)
	env := map[string]string{"TJSCAN_SHODAN_API_KEY": "de-env"}

	out, err := settings.Status(context.Background(), s, env)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if out["TJSCAN_SHODAN_API_KEY"] != "env" {
		t.Errorf("source = %q, se esperaba env", out["TJSCAN_SHODAN_API_KEY"])
	}
}

func TestStatus_KeyGuardadaEnUIGanaAEnv(t *testing.T) {
	s := abrirStoreDePrueba(t)
	ctx := context.Background()
	s.SetSetting(ctx, "TJSCAN_SHODAN_API_KEY", "de-la-web")
	env := map[string]string{"TJSCAN_SHODAN_API_KEY": "de-env"}

	out, err := settings.Status(ctx, s, env)
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if out["TJSCAN_SHODAN_API_KEY"] != "ui" {
		t.Errorf("source = %q, se esperaba ui", out["TJSCAN_SHODAN_API_KEY"])
	}
}

func TestStatus_KeySinConfigurarDevuelveVacio(t *testing.T) {
	s := abrirStoreDePrueba(t)
	out, err := settings.Status(context.Background(), s, map[string]string{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if out["TJSCAN_SHODAN_API_KEY"] != "" {
		t.Errorf("source = %q, se esperaba vacío", out["TJSCAN_SHODAN_API_KEY"])
	}
}

func TestAllKeys_Tiene13ElementosSinDuplicados(t *testing.T) {
	keys := settings.AllKeys()
	if len(keys) != 13 {
		t.Fatalf("len(AllKeys()) = %d, se esperaba 13", len(keys))
	}
	visto := map[string]bool{}
	for _, k := range keys {
		if visto[k] {
			t.Errorf("key duplicada: %s", k)
		}
		visto[k] = true
	}
}
