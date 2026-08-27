package scanner_test

import (
	"testing"

	"tjscan/internal/scanner"
)

func TestCargarPerfilesPuertos_ArchivoRealParseaSinError(t *testing.T) {
	perfiles, err := scanner.CargarPerfilesPuertos()
	if err != nil {
		t.Fatalf("CargarPerfilesPuertos: %v", err)
	}

	if len(perfiles[scanner.PortProfileRapido]) != 8 {
		t.Errorf("rapido tiene %d puertos, se esperaban 8", len(perfiles[scanner.PortProfileRapido]))
	}

	tamanos := map[scanner.PortProfile]int{}
	for _, p := range []scanner.PortProfile{scanner.PortProfileRapido, scanner.PortProfileNormal, scanner.PortProfileDesarrollo, scanner.PortProfileExhaustivo} {
		puertos, ok := perfiles[p]
		if !ok || len(puertos) == 0 {
			t.Fatalf("perfil %q vacío o ausente", p)
		}
		tamanos[p] = len(puertos)
	}

	if tamanos[scanner.PortProfileRapido] >= tamanos[scanner.PortProfileNormal] {
		t.Errorf("rapido (%d) debería ser más chico que normal (%d)", tamanos[scanner.PortProfileRapido], tamanos[scanner.PortProfileNormal])
	}
	if tamanos[scanner.PortProfileNormal] >= tamanos[scanner.PortProfileDesarrollo] {
		t.Errorf("normal (%d) debería ser más chico que desarrollo (%d)", tamanos[scanner.PortProfileNormal], tamanos[scanner.PortProfileDesarrollo])
	}
	if tamanos[scanner.PortProfileExhaustivo] < tamanos[scanner.PortProfileDesarrollo] {
		t.Errorf("exhaustivo (%d) debería ser >= desarrollo (%d)", tamanos[scanner.PortProfileExhaustivo], tamanos[scanner.PortProfileDesarrollo])
	}
}

func TestCargarPerfilesPuertos_RapidoIncluyePuertosWebComunes(t *testing.T) {
	perfiles, err := scanner.CargarPerfilesPuertos()
	if err != nil {
		t.Fatalf("CargarPerfilesPuertos: %v", err)
	}

	rapido := make(map[int]bool)
	for _, p := range perfiles[scanner.PortProfileRapido] {
		rapido[p] = true
	}
	for _, esperado := range []int{80, 443, 8080, 8443} {
		if !rapido[esperado] {
			t.Errorf("rapido no incluye el puerto %d", esperado)
		}
	}
}

func TestCargarPerfilesPuertos_SinDuplicadosEnNingunPerfil(t *testing.T) {
	perfiles, err := scanner.CargarPerfilesPuertos()
	if err != nil {
		t.Fatalf("CargarPerfilesPuertos: %v", err)
	}

	for nombre, puertos := range perfiles {
		vistos := make(map[int]bool, len(puertos))
		for _, p := range puertos {
			if vistos[p] {
				t.Errorf("perfil %q tiene el puerto %d duplicado", nombre, p)
			}
			vistos[p] = true
		}
	}
}

func TestEsPortProfileValido(t *testing.T) {
	casos := map[string]bool{
		"rapido": true, "normal": true, "desarrollo": true, "exhaustivo": true,
		"": false, "invalido": false, "RAPIDO": false,
	}
	for valor, esperado := range casos {
		if got := scanner.EsPortProfileValido(valor); got != esperado {
			t.Errorf("EsPortProfileValido(%q) = %v, se esperaba %v", valor, got, esperado)
		}
	}
}
