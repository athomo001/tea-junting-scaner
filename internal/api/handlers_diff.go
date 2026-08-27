package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"tjscan/internal/store"
)

type diffAssetView struct {
	Hostname *string `json:"hostname"`
	IP       *string `json:"ip"`
	Source   string  `json:"source"`
}

// diffFindingView/diffIntelChangeView/diffSignalView incluyen tanto AssetID
// (para correlacionar con assets_nuevos/assets_desaparecidos si hace falta)
// como Hostname/IP ya resueltos — sin esto último, quien consuma la API solo
// tenía el ID interno de SQLite sin ninguna forma de saber a qué host
// pertenece cada entrada (spec/03-modelo-de-datos.md muestra "asset": "..."
// como un identificador legible, no un ID crudo).
type diffFindingView struct {
	AssetID    int64   `json:"asset_id"`
	Hostname   *string `json:"hostname"`
	IP         *string `json:"ip"`
	Port       int     `json:"port"`
	Protocolo  string  `json:"protocolo"`
	URL        string  `json:"url"`
	StatusHTTP int     `json:"status_http"`
}

type diffIntelChangeView struct {
	AssetID  *int64          `json:"asset_id"`
	Hostname *string         `json:"hostname"`
	IP       *string         `json:"ip"`
	Provider string          `json:"provider"`
	Campo    string          `json:"campo"`
	Antes    json.RawMessage `json:"antes"`
	Despues  json.RawMessage `json:"despues"`
}

type diffSignalView struct {
	AssetID  *int64  `json:"asset_id"`
	Hostname *string `json:"hostname"`
	IP       *string `json:"ip"`
	Category string  `json:"category"`
	Severity string  `json:"severity"`
	Title    string  `json:"title"`
}

// diffResponse es el JSON de GET /api/v1/diff — mismo shape que "Formato de
// diff" en spec/03-modelo-de-datos.md, con categorias_no_comparables agregado
// (spec/05-reglas-de-negocio.md pide listar aparte las categorías de Signal
// que checks_selected no deja comparar entre from y to, ausente del ejemplo
// de 03 pero explícito en la regla de negocio de 05).
type diffResponse struct {
	FromRunID               int64                 `json:"from_run_id"`
	ToRunID                 int64                 `json:"to_run_id"`
	AssetsNuevos            []diffAssetView       `json:"assets_nuevos"`
	AssetsDesaparecidos     []diffAssetView       `json:"assets_desaparecidos"`
	PuertosNuevos           []diffFindingView     `json:"puertos_nuevos"`
	PuertosCerrados         []diffFindingView     `json:"puertos_cerrados"`
	IntelCambiada           []diffIntelChangeView `json:"intel_cambiada"`
	SignalsNuevas           []diffSignalView      `json:"signals_nuevas"`
	SignalsResueltas        []diffSignalView      `json:"signals_resueltas"`
	CategoriasNoComparables []string              `json:"categorias_no_comparables"`
}

// hostnameIP resuelve hostname/IP de un asset a partir de diff.Assets (mapa
// que store.Diff ya arma con todos los Asset del Target) — nil/nil si el ID
// no aparece ahí (no debería pasar en la práctica: todo AssetID que sale de
// store.Diff viene de un Finding/IntelRecord/Signal del mismo Target).
func hostnameIP(diff store.DiffResult, assetID int64) (hostname, ip *string) {
	a, ok := diff.Assets[assetID]
	if !ok {
		return nil, nil
	}
	return a.Hostname, a.IP
}

func hostnameIPPtr(diff store.DiffResult, assetID *int64) (hostname, ip *string) {
	if assetID == nil {
		return nil, nil
	}
	return hostnameIP(diff, *assetID)
}

// handleDiff es el equivalente HTTP de `tjscan diff` (spec/04-api-y-cli.md:
// GET /api/v1/diff?from={id}&to={id}) — delega toda la comparación a
// store.Diff, esta capa solo traduce query params <-> JSON.
func handleDiff(s *store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fromID, err := strconv.ParseInt(r.URL.Query().Get("from"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_query", "from debe ser un run_id numérico")
			return
		}
		toID, err := strconv.ParseInt(r.URL.Query().Get("to"), 10, 64)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid_query", "to debe ser un run_id numérico")
			return
		}

		diff, err := s.Diff(r.Context(), fromID, toID)
		if err != nil {
			switch {
			case errors.Is(err, store.ErrRunNotFound):
				writeError(w, http.StatusNotFound, "run_not_found", err.Error())
			case errors.Is(err, store.ErrDiffTargetMismatch):
				writeError(w, http.StatusBadRequest, "diff_target_mismatch", err.Error())
			case errors.Is(err, store.ErrDiffInvalidOrder):
				writeError(w, http.StatusBadRequest, "diff_invalid_order", err.Error())
			default:
				writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
			}
			return
		}

		resp := diffResponse{
			FromRunID:               diff.FromRunID,
			ToRunID:                 diff.ToRunID,
			CategoriasNoComparables: diff.CategoriasNoComparables,
		}
		for _, a := range diff.AssetsNuevos {
			resp.AssetsNuevos = append(resp.AssetsNuevos, diffAssetView{Hostname: a.Hostname, IP: a.IP, Source: string(a.Source)})
		}
		for _, a := range diff.AssetsDesaparecidos {
			resp.AssetsDesaparecidos = append(resp.AssetsDesaparecidos, diffAssetView{Hostname: a.Hostname, IP: a.IP, Source: string(a.Source)})
		}
		for _, f := range diff.PuertosNuevos {
			hostname, ip := hostnameIP(diff, f.AssetID)
			resp.PuertosNuevos = append(resp.PuertosNuevos, diffFindingView{
				AssetID: f.AssetID, Hostname: hostname, IP: ip, Port: f.Port, Protocolo: f.Protocolo, URL: f.URL, StatusHTTP: f.StatusHTTP,
			})
		}
		for _, f := range diff.PuertosCerrados {
			hostname, ip := hostnameIP(diff, f.AssetID)
			resp.PuertosCerrados = append(resp.PuertosCerrados, diffFindingView{
				AssetID: f.AssetID, Hostname: hostname, IP: ip, Port: f.Port, Protocolo: f.Protocolo, URL: f.URL, StatusHTTP: f.StatusHTTP,
			})
		}
		for _, c := range diff.IntelCambiada {
			hostname, ip := hostnameIPPtr(diff, c.AssetID)
			resp.IntelCambiada = append(resp.IntelCambiada, diffIntelChangeView{
				AssetID: c.AssetID, Hostname: hostname, IP: ip, Provider: string(c.Provider), Campo: c.Campo, Antes: c.Antes, Despues: c.Despues,
			})
		}
		for _, sg := range diff.SignalsNuevas {
			hostname, ip := hostnameIPPtr(diff, sg.AssetID)
			resp.SignalsNuevas = append(resp.SignalsNuevas, diffSignalView{
				AssetID: sg.AssetID, Hostname: hostname, IP: ip, Category: string(sg.Category), Severity: string(sg.Severity), Title: sg.Title,
			})
		}
		for _, sg := range diff.SignalsResueltas {
			hostname, ip := hostnameIPPtr(diff, sg.AssetID)
			resp.SignalsResueltas = append(resp.SignalsResueltas, diffSignalView{
				AssetID: sg.AssetID, Hostname: hostname, IP: ip, Category: string(sg.Category), Severity: string(sg.Severity), Title: sg.Title,
			})
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		json.NewEncoder(w).Encode(resp)
	}
}
