package store

import (
	"context"
	"fmt"
)

// ListSettings devuelve todos los overrides guardados (key -> value) — el
// llamador decide qué hacer con cada uno (armar un Config, o solo reportar
// cuáles están presentes sin exponer el valor, ver internal/api/settings.go).
func (s *Store) ListSettings(ctx context.Context) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT key, value FROM settings`)
	if err != nil {
		return nil, fmt.Errorf("listando settings: %w", err)
	}
	defer rows.Close()

	out := make(map[string]string)
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, fmt.Errorf("leyendo setting: %w", err)
		}
		out[k] = v
	}
	return out, rows.Err()
}

// SetSetting guarda (o reemplaza) el valor de key.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO settings (key, value) VALUES (?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
		key, value,
	)
	if err != nil {
		return fmt.Errorf("guardando setting %q: %w", key, err)
	}
	return nil
}

// DeleteSetting quita un override — el key vuelve a depender solo de su
// variable de entorno equivalente (si la hay).
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	if _, err := s.db.ExecContext(ctx, `DELETE FROM settings WHERE key = ?`, key); err != nil {
		return fmt.Errorf("borrando setting %q: %w", key, err)
	}
	return nil
}
