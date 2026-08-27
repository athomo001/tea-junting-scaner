package store

import (
	"context"
	"fmt"
	"sort"

	"tjscan/internal/domain"
)

// AssetDetail es un Asset con todo lo que este Run puntual encontró sobre
// él — spec/03-modelo-de-datos.md, "Formato de exportación JSON" (cada
// entrada de "assets" trae sus propios "findings"/"intel"/"signals" anidados).
type AssetDetail struct {
	Asset    domain.Asset
	Findings []domain.Finding
	Intel    []domain.IntelRecord
	Signals  []domain.Signal
}

// RunDetail es el Run completo, anidado por Asset — misma forma que el JSON
// de export de spec/03-modelo-de-datos.md. Única fuente de verdad para el
// endpoint de detalle (`GET /api/v1/runs/{id}`), el export en sus 4 formatos
// (`GET .../export`) y report.BuildLines (Fase 7): ninguno de los tres arma
// su propia lectura de la base por separado.
type RunDetail struct {
	Target domain.Target
	Run    domain.Run

	// Assets: no es "todo Asset alguna vez visto del Target" (eso ya lo da
	// ListAssetsByTarget) sino los relevantes *a este Run puntual* — un
	// Asset entra acá si este Run lo descubrió por primera vez
	// (first_seen_run_id) o si este Run agregó al menos un
	// Finding/IntelRecord/Signal sobre él. Un Asset ya conocido de una
	// corrida anterior sobre el que esta corrida no encontró nada nuevo no
	// aparece — decisión tomada al implementar (no explícita en el spec,
	// mismo criterio que otras decisiones de este tipo documentadas en fases
	// anteriores, ver mapa-mental.md): el reporte de un Run es "qué encontró
	// esta investigación puntual", no el inventario histórico completo del
	// Target.
	Assets           []AssetDetail
	SignalsDelTarget []domain.Signal
	IntelDelTarget   []domain.IntelRecord
}

// GetRunDetail arma el RunDetail completo de un Run ya persistido. Reusa
// getRunOrErr (diff.go) para que "run inexistente" devuelva ErrRunNotFound
// con el mismo criterio en todo el paquete.
func (s *Store) GetRunDetail(ctx context.Context, runID int64) (RunDetail, error) {
	run, err := s.getRunOrErr(ctx, runID)
	if err != nil {
		return RunDetail{}, err
	}
	target, err := s.GetTargetByID(ctx, run.TargetID)
	if err != nil {
		return RunDetail{}, fmt.Errorf("run detail %d: obteniendo target: %w", runID, err)
	}

	assets, err := s.ListAssetsByTarget(ctx, run.TargetID)
	if err != nil {
		return RunDetail{}, fmt.Errorf("run detail %d: listando assets: %w", runID, err)
	}
	findings, err := s.ListFindingsByRun(ctx, runID)
	if err != nil {
		return RunDetail{}, fmt.Errorf("run detail %d: listando findings: %w", runID, err)
	}
	intel, err := s.ListIntelRecordsByRun(ctx, runID)
	if err != nil {
		return RunDetail{}, fmt.Errorf("run detail %d: listando intel: %w", runID, err)
	}
	signals, err := s.ListSignalsByRunAll(ctx, runID)
	if err != nil {
		return RunDetail{}, fmt.Errorf("run detail %d: listando signals: %w", runID, err)
	}

	findingsPorAsset := map[int64][]domain.Finding{}
	for _, f := range findings {
		findingsPorAsset[f.AssetID] = append(findingsPorAsset[f.AssetID], f)
	}

	intelPorAsset := map[int64][]domain.IntelRecord{}
	var intelDelTarget []domain.IntelRecord
	for _, rec := range intel {
		if rec.AssetID == nil {
			intelDelTarget = append(intelDelTarget, rec)
			continue
		}
		intelPorAsset[*rec.AssetID] = append(intelPorAsset[*rec.AssetID], rec)
	}

	signalsPorAsset := map[int64][]domain.Signal{}
	var signalsDelTarget []domain.Signal
	for _, sg := range signals {
		if sg.AssetID == nil {
			signalsDelTarget = append(signalsDelTarget, sg)
			continue
		}
		signalsPorAsset[*sg.AssetID] = append(signalsPorAsset[*sg.AssetID], sg)
	}

	detail := RunDetail{Target: target, Run: run, SignalsDelTarget: signalsDelTarget, IntelDelTarget: intelDelTarget}
	for _, a := range assets {
		_, tieneFindings := findingsPorAsset[a.ID]
		_, tieneIntel := intelPorAsset[a.ID]
		_, tieneSignals := signalsPorAsset[a.ID]
		if a.FirstSeenRunID != runID && !tieneFindings && !tieneIntel && !tieneSignals {
			continue
		}
		detail.Assets = append(detail.Assets, AssetDetail{
			Asset:    a,
			Findings: findingsPorAsset[a.ID],
			Intel:    intelPorAsset[a.ID],
			Signals:  signalsPorAsset[a.ID],
		})
	}
	sort.Slice(detail.Assets, func(i, j int) bool { return detail.Assets[i].Asset.ID < detail.Assets[j].Asset.ID })

	return detail, nil
}
