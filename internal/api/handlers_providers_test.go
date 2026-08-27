package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
)

func TestGETProviders_ListaLosSeisConEnabledSegunConfig(t *testing.T) {
	srv, _ := servidorDePrueba(t)

	resp, err := http.Get(srv.URL + "/api/v1/providers")
	if err != nil {
		t.Fatalf("GET /api/v1/providers: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, se esperaba 200", resp.StatusCode)
	}

	var lista []struct {
		Name    string `json:"name"`
		Enabled bool   `json:"enabled"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&lista); err != nil {
		t.Fatalf("decodificando body: %v", err)
	}
	if len(lista) != 6 {
		t.Fatalf("lista = %+v, se esperaban 6 providers", lista)
	}
	for _, p := range lista {
		if p.Enabled {
			t.Errorf("%s aparece enabled=true, se esperaba false (servidorDePrueba no configura ninguna key)", p.Name)
		}
	}
}
