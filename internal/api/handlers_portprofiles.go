package api

import (
	"encoding/json"
	"net/http"
	"sort"

	"tjscan/internal/runner"
	"tjscan/internal/scanner"
)

// portProfileView es un perfil de puertos con su tamaño real — la pantalla
// "Nueva investigación" (spec/06-ui-ux.md) lo usa para mostrar "cantidad de
// puertos y tiempo estimado por perfil" sin hardcodear esos números en la
// web (que no importa scanner/ directamente, spec/02-arquitectura.md: "web
// solo llama a api"); la pantalla de Configuración lo reusa como vista de
// solo lectura de los perfiles activos.
type portProfileView struct {
	Name      string `json:"name"`
	PortCount int    `json:"port_count"`
}

// handlePortProfiles es GET /api/v1/port-profiles — no está en la tabla
// original de spec/04-api-y-cli.md (se agrega en la Fase 8, igual criterio
// que el resto de los endpoints nuevos que esta fase necesitó para que la
// web tuviera de dónde leer). Reusa deps.PortProfiles si algo lo overridea
// (tests), igual patrón que internal/runner/scan.go.
func handlePortProfiles(deps runner.Deps) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cargarPerfiles := deps.PortProfiles
		if cargarPerfiles == nil {
			cargarPerfiles = scanner.CargarPerfilesPuertos
		}
		perfiles, err := cargarPerfiles()
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		views := make([]portProfileView, 0, len(perfiles))
		for nombre, puertos := range perfiles {
			views = append(views, portProfileView{Name: string(nombre), PortCount: len(puertos)})
		}
		sort.Slice(views, func(i, j int) bool { return views[i].Name < views[j].Name })

		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(views)
	}
}
