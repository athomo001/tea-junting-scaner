// Package store implementa la persistencia de tjscan sobre SQLite (driver
// puro Go modernc.org/sqlite, sin CGO — ver spec/02-arquitectura.md).
package store

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"time"

	"tjscan/internal/domain"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaSQL string

// Store envuelve la conexión SQLite y expone el CRUD de tjscan.
type Store struct {
	db *sql.DB
}

// Open abre (o crea) la base en path y aplica el schema. path puede ser
// ":memory:" para tests o un archivo real para /data/tjscan.db.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("abriendo sqlite: %w", err)
	}
	// Una sola conexión: SQLite solo permite un escritor a la vez (el resto
	// de las conexiones fallarían con "database is locked" bajo escrituras
	// concurrentes, ej. desde internal/runner/providers.go), y ":memory:" es
	// una base distinta *por conexión* — con más de una, los tests contra
	// ":memory:" verían una base vacía en la segunda conexión.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schemaSQL); err != nil {
		db.Close()
		return nil, fmt.Errorf("aplicando schema: %w", err)
	}
	return &Store{db: db}, nil
}

// Close cierra la conexión subyacente.
func (s *Store) Close() error {
	return s.db.Close()
}

// CreateOrGetTarget crea el Target si no existe (por value), o devuelve el
// existente — un mismo Target acumula múltiples Run a lo largo del tiempo
// (spec/03-modelo-de-datos.md).
func (s *Store) CreateOrGetTarget(ctx context.Context, value string, tipo domain.TargetType) (domain.Target, error) {
	existente, err := s.GetTargetByValue(ctx, value)
	if err == nil {
		return existente, nil
	}

	ahora := time.Now().UTC()
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO targets (value, type, created_at) VALUES (?, ?, ?)`,
		value, string(tipo), ahora,
	)
	if err != nil {
		return domain.Target{}, fmt.Errorf("insertando target: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return domain.Target{}, fmt.Errorf("obteniendo id del target: %w", err)
	}
	return domain.Target{ID: id, Value: value, Type: tipo, CreatedAt: ahora}, nil
}

// GetTargetByValue busca un Target existente por su value exacto.
func (s *Store) GetTargetByValue(ctx context.Context, value string) (domain.Target, error) {
	var t domain.Target
	var tipo string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, value, type, created_at FROM targets WHERE value = ?`, value,
	).Scan(&t.ID, &t.Value, &tipo, &t.CreatedAt)
	if err != nil {
		return domain.Target{}, fmt.Errorf("target %q no encontrado: %w", value, err)
	}
	t.Type = domain.TargetType(tipo)
	return t, nil
}

// GetTargetByID busca un Target existente por su id — lo usa GetRunDetail
// (rundetail.go, Fase 7) para resolver el Target de un Run ya conocido, sin
// tener que ir por value como GetTargetByValue.
func (s *Store) GetTargetByID(ctx context.Context, id int64) (domain.Target, error) {
	var t domain.Target
	var tipo string
	err := s.db.QueryRowContext(ctx,
		`SELECT id, value, type, created_at FROM targets WHERE id = ?`, id,
	).Scan(&t.ID, &t.Value, &tipo, &t.CreatedAt)
	if err != nil {
		return domain.Target{}, fmt.Errorf("target %d no encontrado: %w", id, err)
	}
	t.Type = domain.TargetType(tipo)
	return t, nil
}

// CreateRun persiste una nueva investigación sobre un Target ya existente.
func (s *Store) CreateRun(ctx context.Context, run domain.Run) (domain.Run, error) {
	providersJSON, err := json.Marshal(run.ProvidersQueried)
	if err != nil {
		return domain.Run{}, fmt.Errorf("serializando providers_queried: %w", err)
	}
	checksJSON, err := json.Marshal(run.ChecksSelected)
	if err != nil {
		return domain.Run{}, fmt.Errorf("serializando checks_selected: %w", err)
	}

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO runs (target_id, started_at, status, active_scan_enabled,
			active_scan_authorized_at, providers_queried, checks_selected,
			port_profile, cache_mode)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		run.TargetID, run.StartedAt, string(run.Status), run.ActiveScanEnabled,
		run.ActiveScanAuthorizedAt, string(providersJSON), string(checksJSON),
		run.PortProfile, string(run.CacheMode),
	)
	if err != nil {
		return domain.Run{}, fmt.Errorf("insertando run: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return domain.Run{}, fmt.Errorf("obteniendo id del run: %w", err)
	}
	run.ID = id
	return run, nil
}

// UpdateRunStatus cierra el ciclo de vida de un Run que CreateRun deja en
// "running": fija su estado final (completed/cancelled/failed), finished_at,
// y opcionalmente un mensaje de error no fatal para dejar constancia sin
// tumbar la corrida (ver spec/05-reglas-de-negocio.md, resiliencia de
// recon/providers).
func (s *Store) UpdateRunStatus(ctx context.Context, runID int64, status domain.RunStatus, finishedAt time.Time, errMsg *string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE runs SET status = ?, finished_at = ?, error = ? WHERE id = ?`,
		string(status), finishedAt, errMsg, runID,
	)
	if err != nil {
		return fmt.Errorf("actualizando estado del run %d: %w", runID, err)
	}
	return nil
}

// runColumns son las columnas de `runs` en el orden que espera scanRun —
// una sola constante para que GetRun/ListRunsByTarget (y cualquier query
// futura sobre `runs`) no puedan desalinearse entre el SELECT y el Scan.
const runColumns = `id, target_id, started_at, finished_at, status, active_scan_enabled,
	active_scan_authorized_at, providers_queried, checks_selected,
	port_profile, cache_mode, error`

// rowScanner es el subconjunto de *sql.Row/*sql.Rows que necesita scanRun —
// permite compartir el mismo parseo entre una consulta de una sola fila
// (GetRun) y una de varias (ListRunsByTarget).
type rowScanner interface {
	Scan(dest ...any) error
}

func scanRun(row rowScanner) (domain.Run, error) {
	var r domain.Run
	var status, cacheMode, providersJSON, checksJSON string
	if err := row.Scan(&r.ID, &r.TargetID, &r.StartedAt, &r.FinishedAt, &status, &r.ActiveScanEnabled,
		&r.ActiveScanAuthorizedAt, &providersJSON, &checksJSON,
		&r.PortProfile, &cacheMode, &r.Error,
	); err != nil {
		return domain.Run{}, err
	}
	r.Status = domain.RunStatus(status)
	r.CacheMode = domain.CacheMode(cacheMode)
	if err := json.Unmarshal([]byte(providersJSON), &r.ProvidersQueried); err != nil {
		return domain.Run{}, fmt.Errorf("deserializando providers_queried: %w", err)
	}
	if err := json.Unmarshal([]byte(checksJSON), &r.ChecksSelected); err != nil {
		return domain.Run{}, fmt.Errorf("deserializando checks_selected: %w", err)
	}
	return r, nil
}

// GetRun recupera un Run por su ID.
func (s *Store) GetRun(ctx context.Context, id int64) (domain.Run, error) {
	row := s.db.QueryRowContext(ctx, `SELECT `+runColumns+` FROM runs WHERE id = ?`, id)
	r, err := scanRun(row)
	if err != nil {
		return domain.Run{}, fmt.Errorf("run %d no encontrado: %w", id, err)
	}
	return r, nil
}

// ListRunsByTarget devuelve los Run de un Target, más reciente primero —
// usa la pantalla Home (historial de runs) y el selector from/to de la
// pantalla de diff (spec/06-ui-ux.md, Fase 8).
func (s *Store) ListRunsByTarget(ctx context.Context, targetID int64) ([]domain.Run, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+runColumns+` FROM runs WHERE target_id = ? ORDER BY id DESC`, targetID)
	if err != nil {
		return nil, fmt.Errorf("listando runs del target %d: %w", targetID, err)
	}
	defer rows.Close()

	var runs []domain.Run
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, fmt.Errorf("leyendo run: %w", err)
		}
		runs = append(runs, r)
	}
	return runs, rows.Err()
}

// DeleteRun borra un Run del histórico junto con todo lo que le pertenece
// (Finding/IntelRecord/Signal de esa corrida puntual), en una transacción.
// Los Asset del Target no se tocan aunque su first_seen_run_id sea este
// run: un Asset ya descubierto sigue siendo parte del inventario conocido
// del Target aunque se borre el registro de la investigación que lo
// encontró primero — decisión tomada al implementar, spec/06-ui-ux.md solo
// pide "borrar un run del histórico" sin especificar qué pasa con sus
// assets. `assets.first_seen_run_id` es NOT NULL y el schema no le define
// ON DELETE CASCADE/SET NULL a propósito (03-modelo-de-datos.md) — cascadear
// ahí requeriría reasignar first_seen_run_id a la corrida anterior más
// cercana que también haya visto ese asset, lógica que ninguna parte del
// spec pide; se deja el valor histórico como está, igual criterio que un
// `git log` no reescribe commits viejos cuando se borra una rama.
func (s *Store) DeleteRun(ctx context.Context, runID int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("iniciando transacción: %w", err)
	}
	defer tx.Rollback()

	for _, tabla := range []string{"findings", "intel_records", "signals"} {
		if _, err := tx.ExecContext(ctx, `DELETE FROM `+tabla+` WHERE run_id = ?`, runID); err != nil {
			return fmt.Errorf("borrando %s del run %d: %w", tabla, runID, err)
		}
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM runs WHERE id = ?`, runID)
	if err != nil {
		return fmt.Errorf("borrando run %d: %w", runID, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("verificando filas borradas del run %d: %w", runID, err)
	}
	if n == 0 {
		return fmt.Errorf("%w: run %d", ErrRunNotFound, runID)
	}
	return tx.Commit()
}

// CreateAsset persiste un subdominio/host/IP descubierto.
func (s *Store) CreateAsset(ctx context.Context, asset domain.Asset) (domain.Asset, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO assets (target_id, hostname, ip, source, first_seen_run_id)
		VALUES (?, ?, ?, ?, ?)`,
		asset.TargetID, asset.Hostname, asset.IP, string(asset.Source), asset.FirstSeenRunID,
	)
	if err != nil {
		return domain.Asset{}, fmt.Errorf("insertando asset: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return domain.Asset{}, fmt.Errorf("obteniendo id del asset: %w", err)
	}
	asset.ID = id
	return asset, nil
}

// ListAssetsByTarget devuelve todos los Asset conocidos de un Target, sin
// importar en qué Run se descubrieron.
func (s *Store) ListAssetsByTarget(ctx context.Context, targetID int64) ([]domain.Asset, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, target_id, hostname, ip, source, first_seen_run_id
		FROM assets WHERE target_id = ?`, targetID,
	)
	if err != nil {
		return nil, fmt.Errorf("listando assets: %w", err)
	}
	defer rows.Close()

	var assets []domain.Asset
	for rows.Next() {
		var a domain.Asset
		var source string
		if err := rows.Scan(&a.ID, &a.TargetID, &a.Hostname, &a.IP, &source, &a.FirstSeenRunID); err != nil {
			return nil, fmt.Errorf("leyendo asset: %w", err)
		}
		a.Source = domain.AssetSource(source)
		assets = append(assets, a)
	}
	return assets, rows.Err()
}

// SaveIntelRecord persiste el dato crudo/normalizado de un provider (o de
// whois) sobre un Asset, o sobre el Target completo si assetID es nil.
func (s *Store) SaveIntelRecord(ctx context.Context, rec domain.IntelRecord) (domain.IntelRecord, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO intel_records (run_id, asset_id, provider, summary, raw, from_cache, queried_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		rec.RunID, rec.AssetID, string(rec.Provider), string(rec.Summary), string(rec.Raw),
		rec.FromCache, rec.QueriedAt,
	)
	if err != nil {
		return domain.IntelRecord{}, fmt.Errorf("insertando intel_record: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return domain.IntelRecord{}, fmt.Errorf("obteniendo id del intel_record: %w", err)
	}
	rec.ID = id
	return rec, nil
}

// ListIntelByRun devuelve los IntelRecord de un Run. Si assetID es nil, trae
// el intel a nivel Target (asset_id IS NULL); si no, el intel de ese asset
// puntual — mismo criterio de separación que usa el export JSON
// (spec/03-modelo-de-datos.md, "signals_del_target"/"intel_del_target").
func (s *Store) ListIntelByRun(ctx context.Context, runID int64, assetID *int64) ([]domain.IntelRecord, error) {
	var rows *sql.Rows
	var err error
	if assetID == nil {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, run_id, asset_id, provider, summary, raw, from_cache, queried_at
			FROM intel_records WHERE run_id = ? AND asset_id IS NULL`, runID)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, run_id, asset_id, provider, summary, raw, from_cache, queried_at
			FROM intel_records WHERE run_id = ? AND asset_id = ?`, runID, *assetID)
	}
	if err != nil {
		return nil, fmt.Errorf("listando intel_records: %w", err)
	}
	defer rows.Close()

	var registros []domain.IntelRecord
	for rows.Next() {
		var rec domain.IntelRecord
		var provider, summary, raw string
		if err := rows.Scan(&rec.ID, &rec.RunID, &rec.AssetID, &provider, &summary, &raw,
			&rec.FromCache, &rec.QueriedAt); err != nil {
			return nil, fmt.Errorf("leyendo intel_record: %w", err)
		}
		rec.Provider = domain.IntelProvider(provider)
		rec.Summary = []byte(summary)
		rec.Raw = []byte(raw)
		registros = append(registros, rec)
	}
	return registros, rows.Err()
}

// ListIntelRecordsByRun devuelve todos los IntelRecord de una corrida, sin
// filtrar por asset (a diferencia de ListIntelByRun) — los usa store/diff.go
// para comparar el intel de dos Run completos, no solo el de nivel Target.
func (s *Store) ListIntelRecordsByRun(ctx context.Context, runID int64) ([]domain.IntelRecord, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, run_id, asset_id, provider, summary, raw, from_cache, queried_at
		FROM intel_records WHERE run_id = ?`, runID)
	if err != nil {
		return nil, fmt.Errorf("listando intel_records del run %d: %w", runID, err)
	}
	defer rows.Close()

	var registros []domain.IntelRecord
	for rows.Next() {
		var rec domain.IntelRecord
		var provider, summary, raw string
		if err := rows.Scan(&rec.ID, &rec.RunID, &rec.AssetID, &provider, &summary, &raw,
			&rec.FromCache, &rec.QueriedAt); err != nil {
			return nil, fmt.Errorf("leyendo intel_record: %w", err)
		}
		rec.Provider = domain.IntelProvider(provider)
		rec.Summary = []byte(summary)
		rec.Raw = []byte(raw)
		registros = append(registros, rec)
	}
	return registros, rows.Err()
}

// CreateFinding persiste un servicio encontrado por el escaneo activo.
func (s *Store) CreateFinding(ctx context.Context, f domain.Finding) (domain.Finding, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO findings (run_id, asset_id, port, protocolo, url, status_http,
			titulo, server_header, content_type, response_time_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.RunID, f.AssetID, f.Port, f.Protocolo, f.URL, f.StatusHTTP,
		f.Titulo, f.ServerHeader, f.ContentType, f.ResponseTimeMs,
	)
	if err != nil {
		return domain.Finding{}, fmt.Errorf("insertando finding: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return domain.Finding{}, fmt.Errorf("obteniendo id del finding: %w", err)
	}
	f.ID = id
	return f, nil
}

// ListFindingsByRun devuelve los Finding de una corrida.
func (s *Store) ListFindingsByRun(ctx context.Context, runID int64) ([]domain.Finding, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, run_id, asset_id, port, protocolo, url, status_http,
			titulo, server_header, content_type, response_time_ms
		FROM findings WHERE run_id = ?`, runID,
	)
	if err != nil {
		return nil, fmt.Errorf("listando findings: %w", err)
	}
	defer rows.Close()

	var findings []domain.Finding
	for rows.Next() {
		var f domain.Finding
		if err := rows.Scan(&f.ID, &f.RunID, &f.AssetID, &f.Port, &f.Protocolo, &f.URL,
			&f.StatusHTTP, &f.Titulo, &f.ServerHeader, &f.ContentType, &f.ResponseTimeMs); err != nil {
			return nil, fmt.Errorf("leyendo finding: %w", err)
		}
		findings = append(findings, f)
	}
	return findings, rows.Err()
}

// CreateSignal persiste una observación derivada de un check o un provider.
func (s *Store) CreateSignal(ctx context.Context, sig domain.Signal) (domain.Signal, error) {
	res, err := s.db.ExecContext(ctx,
		`INSERT INTO signals (run_id, asset_id, category, severity, title, detail, passive)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		sig.RunID, sig.AssetID, string(sig.Category), string(sig.Severity), sig.Title,
		string(sig.Detail), sig.Passive,
	)
	if err != nil {
		return domain.Signal{}, fmt.Errorf("insertando signal: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return domain.Signal{}, fmt.Errorf("obteniendo id de la signal: %w", err)
	}
	sig.ID = id
	return sig, nil
}

// ListSignalsByRun devuelve las Signal de una corrida. Si assetID es nil,
// trae las señales a nivel Target (asset_id IS NULL); si no, las de ese
// asset puntual — mismo criterio que ListIntelByRun.
func (s *Store) ListSignalsByRun(ctx context.Context, runID int64, assetID *int64) ([]domain.Signal, error) {
	var rows *sql.Rows
	var err error
	if assetID == nil {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, run_id, asset_id, category, severity, title, detail, passive
			FROM signals WHERE run_id = ? AND asset_id IS NULL`, runID)
	} else {
		rows, err = s.db.QueryContext(ctx,
			`SELECT id, run_id, asset_id, category, severity, title, detail, passive
			FROM signals WHERE run_id = ? AND asset_id = ?`, runID, *assetID)
	}
	if err != nil {
		return nil, fmt.Errorf("listando signals: %w", err)
	}
	defer rows.Close()

	var signals []domain.Signal
	for rows.Next() {
		var sig domain.Signal
		var categoria, severidad, detail string
		if err := rows.Scan(&sig.ID, &sig.RunID, &sig.AssetID, &categoria, &severidad,
			&sig.Title, &detail, &sig.Passive); err != nil {
			return nil, fmt.Errorf("leyendo signal: %w", err)
		}
		sig.Category = domain.SignalCategory(categoria)
		sig.Severity = domain.SignalSeverity(severidad)
		sig.Detail = []byte(detail)
		signals = append(signals, sig)
	}
	return signals, rows.Err()
}

// ListSignalsByRunAll devuelve todas las Signal de una corrida, sin filtrar
// por asset (a diferencia de ListSignalsByRun) — la usa store/diff.go para
// comparar las señales de dos Run completos, no solo las de nivel Target.
func (s *Store) ListSignalsByRunAll(ctx context.Context, runID int64) ([]domain.Signal, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT id, run_id, asset_id, category, severity, title, detail, passive
		FROM signals WHERE run_id = ?`, runID)
	if err != nil {
		return nil, fmt.Errorf("listando signals del run %d: %w", runID, err)
	}
	defer rows.Close()

	var signals []domain.Signal
	for rows.Next() {
		var sig domain.Signal
		var categoria, severidad, detail string
		if err := rows.Scan(&sig.ID, &sig.RunID, &sig.AssetID, &categoria, &severidad,
			&sig.Title, &detail, &sig.Passive); err != nil {
			return nil, fmt.Errorf("leyendo signal: %w", err)
		}
		sig.Category = domain.SignalCategory(categoria)
		sig.Severity = domain.SignalSeverity(severidad)
		sig.Detail = []byte(detail)
		signals = append(signals, sig)
	}
	return signals, rows.Err()
}
