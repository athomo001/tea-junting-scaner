package store

import (
	"context"
	"fmt"
	"time"

	"tjscan/internal/domain"
)

// TargetSummary es un Target con la metadata agregada que pide la pantalla
// Home (spec/06-ui-ux.md, Fase 8): "dominio/IP, fecha del último run,
// cantidad de assets conocidos".
type TargetSummary struct {
	Target        domain.Target
	AssetCount    int
	LastRunID     *int64
	LastRunAt     *time.Time
	LastRunStatus *domain.RunStatus
}

// ListTargets devuelve todos los Target investigados alguna vez, más
// reciente primero según su última corrida (o su propia fecha de creación
// si todavía no tiene ninguna) — subconsultas correlacionadas en vez de un
// JOIN+GROUP BY porque son tres agregados distintos (conteo de assets,
// último run por id, su status) sobre la misma fila de destino.
func (s *Store) ListTargets(ctx context.Context) ([]TargetSummary, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			t.id, t.value, t.type, t.created_at,
			(SELECT COUNT(*) FROM assets a WHERE a.target_id = t.id) AS asset_count,
			(SELECT r.id FROM runs r WHERE r.target_id = t.id ORDER BY r.id DESC LIMIT 1) AS last_run_id,
			(SELECT r.started_at FROM runs r WHERE r.target_id = t.id ORDER BY r.id DESC LIMIT 1) AS last_run_started_at,
			(SELECT r.status FROM runs r WHERE r.target_id = t.id ORDER BY r.id DESC LIMIT 1) AS last_run_status
		FROM targets t
		ORDER BY COALESCE(
			(SELECT r.started_at FROM runs r WHERE r.target_id = t.id ORDER BY r.id DESC LIMIT 1),
			t.created_at
		) DESC`)
	if err != nil {
		return nil, fmt.Errorf("listando targets: %w", err)
	}
	defer rows.Close()

	var out []TargetSummary
	for rows.Next() {
		var ts TargetSummary
		var tipo string
		var lastRunStatus *string
		if err := rows.Scan(&ts.Target.ID, &ts.Target.Value, &tipo, &ts.Target.CreatedAt,
			&ts.AssetCount, &ts.LastRunID, &ts.LastRunAt, &lastRunStatus); err != nil {
			return nil, fmt.Errorf("leyendo target: %w", err)
		}
		ts.Target.Type = domain.TargetType(tipo)
		if lastRunStatus != nil {
			st := domain.RunStatus(*lastRunStatus)
			ts.LastRunStatus = &st
		}
		out = append(out, ts)
	}
	return out, rows.Err()
}

// DeleteTarget borra un Target completo — toda la investigación acumulada
// sobre ese objetivo (todos sus Run, y todo lo que cuelga de cada Run:
// Finding/IntelRecord/Signal, más los Asset del propio Target) — a
// diferencia de DeleteRun (store.go), que solo borra una corrida puntual y
// conserva los Asset ya descubiertos. Acá no hay ese matiz: si se borra el
// Target no queda nada suyo por conservar. Mismo criterio que DeleteRun:
// borrado explícito por tabla dentro de una transacción, no ON DELETE
// CASCADE del schema (SQLite no aplica FKs por default en esta conexión).
func (s *Store) DeleteTarget(ctx context.Context, targetID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciando transacción: %w", err)
	}
	defer tx.Rollback()

	for _, tabla := range []string{"findings", "intel_records", "signals"} {
		if _, err := tx.ExecContext(ctx,
			`DELETE FROM `+tabla+` WHERE run_id IN (SELECT id FROM runs WHERE target_id = ?)`, targetID,
		); err != nil {
			return fmt.Errorf("borrando %s del target %d: %w", tabla, targetID, err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM runs WHERE target_id = ?`, targetID); err != nil {
		return fmt.Errorf("borrando runs del target %d: %w", targetID, err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM assets WHERE target_id = ?`, targetID); err != nil {
		return fmt.Errorf("borrando assets del target %d: %w", targetID, err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM targets WHERE id = ?`, targetID)
	if err != nil {
		return fmt.Errorf("borrando target %d: %w", targetID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("verificando filas borradas del target %d: %w", targetID, err)
	}
	if n == 0 {
		return fmt.Errorf("%w: target %d", ErrTargetNotFound, targetID)
	}
	return tx.Commit()
}
