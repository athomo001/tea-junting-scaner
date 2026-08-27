package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"

	"tjscan/internal/settings"
	"tjscan/internal/store"
)

// settingStatusView expone si una key está configurada y desde dónde —
// nunca el valor en sí (ver internal/settings, "Manejo de credenciales").
type settingStatusView struct {
	Key        string `json:"key"`
	Configured bool   `json:"configured"`
	Source     string `json:"source,omitempty"` // "env" | "ui"
}

func envBaseline() map[string]string {
	out := make(map[string]string, len(settings.AllKeys()))
	for _, k := range settings.AllKeys() {
		out[k] = os.Getenv(k)
	}
	return out
}

func validSettingKey(key string) bool {
	for _, k := range settings.AllKeys() {
		if k == key {
			return true
		}
	}
	return false
}

// handleGetSettings es GET /api/v1/settings — no está en la tabla original
// de spec/04-api-y-cli.md: la pantalla de Configuración (Fase 8) era
// pensada como solo lectura de variables de entorno; este endpoint (y
// POST/DELETE de abajo) se agregan en la Fase 9 a pedido explícito, ver
// internal/settings/settings.go para el desvío documentado.
func handleGetSettings(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		statuses, err := settings.Status(r.Context(), s, envBaseline())
		if err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		views := make([]settingStatusView, 0, len(settings.AllKeys()))
		for _, k := range settings.AllKeys() {
			src := statuses[k]
			views = append(views, settingStatusView{Key: k, Configured: src != "", Source: src})
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(views)
	}
}

// handlePostSettings es POST /api/v1/settings — body: {"TJSCAN_X": "valor",
// ...}. Una key ausente o en blanco significa "no tocar" (no "borrar"): el
// formulario de la web nunca repuebla los campos con el valor ya guardado
// (spec: nunca se devuelve el valor), así que si blank significara "borrar"
// cualquier submit parcial pisaría en silencio las keys que no se estaban
// editando en ese momento. Para borrar una key puntual está
// DELETE /api/v1/settings/{key}.
func handlePostSettings(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeError(w, http.StatusBadRequest, "invalid_body", err.Error())
			return
		}
		for key, value := range body {
			if !validSettingKey(key) {
				writeError(w, http.StatusBadRequest, "unknown_setting_key", fmt.Sprintf("key desconocida: %q", key))
				return
			}
			if strings.TrimSpace(value) == "" {
				continue
			}
			if err := s.SetSetting(r.Context(), key, value); err != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// handleDeleteSetting es DELETE /api/v1/settings/{key} — quita un override
// guardado; la key vuelve a depender solo de su variable de entorno (si la
// hay). Responde 200 (no 204) por el mismo motivo que handleDeleteRun
// (internal/api/handlers_runs.go): htmx nunca dispara un swap sobre una
// respuesta 204, y el botón "quitar" de templates/config.html usa
// hx-swap="delete" para sacar la fila del formulario al confirmarse.
func handleDeleteSetting(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := r.PathValue("key")
		if !validSettingKey(key) {
			writeError(w, http.StatusBadRequest, "unknown_setting_key", fmt.Sprintf("key desconocida: %q", key))
			return
		}
		if err := s.DeleteSetting(r.Context(), key); err != nil {
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			return
		}
		w.WriteHeader(http.StatusOK)
	}
}
