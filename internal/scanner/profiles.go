// Package scanner implementa el escaneo ACTIVO de tjscan: sí toca el
// objetivo, requiere autorización confirmada (ver spec/02-arquitectura.md,
// spec/05-reglas-de-negocio.md).
package scanner

import (
	"fmt"
	"sort"

	"gopkg.in/yaml.v3"

	"tjscan/configs"
)

// PortProfile identifica uno de los 4 perfiles de puertos —
// spec/05-reglas-de-negocio.md.
type PortProfile string

const (
	PortProfileRapido     PortProfile = "rapido"
	PortProfileNormal     PortProfile = "normal"
	PortProfileDesarrollo PortProfile = "desarrollo"
	PortProfileExhaustivo PortProfile = "exhaustivo"
)

// EsPortProfileValido reporta si perfil es uno de los 4 nombres conocidos.
func EsPortProfileValido(perfil string) bool {
	switch PortProfile(perfil) {
	case PortProfileRapido, PortProfileNormal, PortProfileDesarrollo, PortProfileExhaustivo:
		return true
	}
	return false
}

type rangoYAML struct {
	Inicio int `yaml:"inicio"`
	Fin    int `yaml:"fin"`
}

type perfilesYAML struct {
	Comunes          []int       `yaml:"comunes"`
	Extendidos       []int       `yaml:"extendidos"`
	RangosDesarrollo []rangoYAML `yaml:"rangos_desarrollo"`
}

// CargarPerfilesPuertos parsea configs/ports.default.yaml (embebido en el
// binario) y arma los 4 perfiles: rapido=comunes, normal=comunes∪extendidos,
// desarrollo=comunes∪rangos, exhaustivo=normal∪desarrollo — mismas fórmulas
// que spec/05-reglas-de-negocio.md.
func CargarPerfilesPuertos() (map[PortProfile][]int, error) {
	return parsearPerfiles(configs.PortsDefaultYAML)
}

// parsearPerfiles separado de CargarPerfilesPuertos para poder testear el
// parseo/armado de perfiles contra un YAML de prueba, sin depender del
// archivo real embebido (que se testea aparte, ver profiles_test.go).
func parsearPerfiles(raw []byte) (map[PortProfile][]int, error) {
	var doc perfilesYAML
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parseando ports.default.yaml: %w", err)
	}

	var rangos []int
	for _, r := range doc.RangosDesarrollo {
		for p := r.Inicio; p <= r.Fin; p++ {
			rangos = append(rangos, p)
		}
	}

	rapido := unicosOrdenados(doc.Comunes)
	normal := unicosOrdenados(concat(doc.Comunes, doc.Extendidos))
	desarrollo := unicosOrdenados(concat(doc.Comunes, rangos))
	exhaustivo := unicosOrdenados(concat(concat(doc.Comunes, doc.Extendidos), rangos))

	return map[PortProfile][]int{
		PortProfileRapido:     rapido,
		PortProfileNormal:     normal,
		PortProfileDesarrollo: desarrollo,
		PortProfileExhaustivo: exhaustivo,
	}, nil
}

func concat(a, b []int) []int {
	out := make([]int, 0, len(a)+len(b))
	out = append(out, a...)
	out = append(out, b...)
	return out
}

func unicosOrdenados(puertos []int) []int {
	vistos := make(map[int]bool, len(puertos))
	out := make([]int, 0, len(puertos))
	for _, p := range puertos {
		if !vistos[p] {
			vistos[p] = true
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out
}
