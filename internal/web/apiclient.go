package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"time"
)

// apiClient invoca el propio router de api/ en proceso (sin abrir un
// socket real) — es la única forma en que web/ lee o escribe datos,
// respetando "web solo llama a api" (spec/02-arquitectura.md: la única
// regla es que web/ no importe store/runner/etc. directamente; esto le da
// el mismo contrato HTTP —status codes, JSON— que ya usa la CLI/cualquier
// otro cliente de /api/v1, sin la latencia de un socket real dentro del
// mismo proceso). httptest.NewRecorder/NewRequest son parte de la stdlib,
// no exclusivos de tests — es el mecanismo estándar de Go para invocar un
// http.Handler en memoria.
type apiClient struct {
	handler http.Handler
}

// apiError es el error que devuelve apiClient para cualquier respuesta
// >=400 — envuelve el mismo sobre {code, message} que ya usa api/
// (writeError en handlers_runs.go), para que un handler de web/ pueda
// hacer un solo chequeo (`if err != nil`) en vez de mirar status+body por
// separado en cada call site.
type apiError struct {
	Status  int
	Code    string
	Message string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("api %d %s: %s", e.Status, e.Code, e.Message)
}

func (c apiClient) do(ctx context.Context, method, path string, body []byte, out any) (int, error) {
	var reader *bytes.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequestWithContext(ctx, method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	c.handler.ServeHTTP(rec, req)

	if rec.Code >= 400 {
		var body struct {
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		json.NewDecoder(rec.Body).Decode(&body)
		return rec.Code, &apiError{Status: rec.Code, Code: body.Error.Code, Message: body.Error.Message}
	}
	if out != nil && rec.Body.Len() > 0 {
		if err := json.NewDecoder(rec.Body).Decode(out); err != nil {
			return rec.Code, fmt.Errorf("decodificando respuesta de %s %s: %w", method, path, err)
		}
	}
	return rec.Code, nil
}

func (c apiClient) get(ctx context.Context, path string, out any) (int, error) {
	return c.do(ctx, http.MethodGet, path, nil, out)
}

func (c apiClient) post(ctx context.Context, path string, body []byte, out any) (int, error) {
	return c.do(ctx, http.MethodPost, path, body, out)
}

func (c apiClient) delete(ctx context.Context, path string) (int, error) {
	return c.do(ctx, http.MethodDelete, path, nil, nil)
}

// --- vistas: mismo shape que las respuestas JSON documentadas en
// spec/04-api-y-cli.md / spec/03-modelo-de-datos.md. Duplican los view
// types no exportados de internal/api a propósito — es el precio de la
// regla "web solo llama a api" en vez de compartir tipos Go directamente.

// apiSettingStatus refleja settingStatusView de internal/api/handlers_settings.go
// (Fase 9) — nunca trae el valor de la key, solo si está configurada y
// desde dónde ("env" | "ui").
type apiSettingStatus struct {
	Key        string `json:"key"`
	Configured bool   `json:"configured"`
	Source     string `json:"source"`
}

type apiTarget struct {
	ID            int64      `json:"id"`
	Value         string     `json:"value"`
	Type          string     `json:"type"`
	AssetCount    int        `json:"asset_count"`
	LastRunID     *int64     `json:"last_run_id"`
	LastRunAt     *time.Time `json:"last_run_at"`
	LastRunStatus *string    `json:"last_run_status"`
}

type apiRunSummary struct {
	ID                int64      `json:"id"`
	Status            string     `json:"status"`
	StartedAt         time.Time  `json:"started_at"`
	FinishedAt        *time.Time `json:"finished_at"`
	ActiveScanEnabled bool       `json:"active_scan_enabled"`
}

type apiProvider struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
}

type apiPortProfile struct {
	Name      string `json:"name"`
	PortCount int    `json:"port_count"`
}

type apiFinding struct {
	Port         int     `json:"port"`
	Protocolo    string  `json:"protocolo"`
	URL          string  `json:"url"`
	StatusHTTP   int     `json:"status_http"`
	Titulo       *string `json:"titulo"`
	ServerHeader *string `json:"server_header"`
}

type apiIntel struct {
	Provider  string          `json:"provider"`
	Summary   json.RawMessage `json:"summary"`
	FromCache bool            `json:"from_cache"`
}

type apiSignal struct {
	Category string          `json:"category"`
	Severity string          `json:"severity"`
	Title    string          `json:"title"`
	Passive  bool            `json:"passive"`
	Port     *int            `json:"port"`
	Service  *string         `json:"service"`
	Detail   json.RawMessage `json:"detail"`
}

type apiAsset struct {
	Hostname *string      `json:"hostname"`
	IP       *string      `json:"ip"`
	Source   string       `json:"source"`
	Findings []apiFinding `json:"findings"`
	Intel    []apiIntel   `json:"intel"`
	Signals  []apiSignal  `json:"signals"`
}

type apiRunDetail struct {
	Target struct {
		ID    int64  `json:"id"`
		Value string `json:"value"`
		Type  string `json:"type"`
	} `json:"target"`
	Run struct {
		ID                int64      `json:"id"`
		StartedAt         time.Time  `json:"started_at"`
		FinishedAt        *time.Time `json:"finished_at"`
		Status            string     `json:"status"`
		Error             *string    `json:"error"`
		ProvidersQueried  []string   `json:"providers_queried"`
		ChecksSelected    []string   `json:"checks_selected"`
		ActiveScanEnabled bool       `json:"active_scan_enabled"`
		PortProfile       *string    `json:"port_profile"`
		CacheMode         string     `json:"cache_mode"`
	} `json:"run"`
	Assets           []apiAsset  `json:"assets"`
	SignalsDelTarget []apiSignal `json:"signals_del_target"`
	IntelDelTarget   []apiIntel  `json:"intel_del_target"`
}

// apiDiffAsset/apiDiffFinding/apiDiffIntelChange/apiDiffSignal reflejan
// exactamente diffAssetView/diffFindingView/diffIntelChangeView/
// diffSignalView de internal/api/handlers_diff.go — hostname/ip ya
// resueltos por esa capa, no un asset_id crudo para mostrar.
type apiDiffAsset struct {
	Hostname *string `json:"hostname"`
	IP       *string `json:"ip"`
	Source   string  `json:"source"`
}

type apiDiffFinding struct {
	AssetID    int64   `json:"asset_id"`
	Hostname   *string `json:"hostname"`
	IP         *string `json:"ip"`
	Port       int     `json:"port"`
	Protocolo  string  `json:"protocolo"`
	URL        string  `json:"url"`
	StatusHTTP int     `json:"status_http"`
}

type apiDiffIntelChange struct {
	AssetID  *int64          `json:"asset_id"`
	Hostname *string         `json:"hostname"`
	IP       *string         `json:"ip"`
	Provider string          `json:"provider"`
	Campo    string          `json:"campo"`
	Antes    json.RawMessage `json:"antes"`
	Despues  json.RawMessage `json:"despues"`
}

type apiDiffSignal struct {
	AssetID  *int64  `json:"asset_id"`
	Hostname *string `json:"hostname"`
	IP       *string `json:"ip"`
	Category string  `json:"category"`
	Severity string  `json:"severity"`
	Title    string  `json:"title"`
}

type apiDiffResult struct {
	FromRunID               int64                `json:"from_run_id"`
	ToRunID                 int64                `json:"to_run_id"`
	AssetsNuevos            []apiDiffAsset       `json:"assets_nuevos"`
	AssetsDesaparecidos     []apiDiffAsset       `json:"assets_desaparecidos"`
	PuertosNuevos           []apiDiffFinding     `json:"puertos_nuevos"`
	PuertosCerrados         []apiDiffFinding     `json:"puertos_cerrados"`
	IntelCambiada           []apiDiffIntelChange `json:"intel_cambiada"`
	SignalsNuevas           []apiDiffSignal      `json:"signals_nuevas"`
	SignalsResueltas        []apiDiffSignal      `json:"signals_resueltas"`
	CategoriasNoComparables []string             `json:"categorias_no_comparables"`
}
