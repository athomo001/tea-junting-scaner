package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"tjscan/internal/domain"
)

// CacheGet busca una entrada fresca (no vencida) para (source, cacheKey).
// hit=false si no existe o si ya venció su TTL — spec/05-reglas-de-negocio.md.
func (s *Store) CacheGet(ctx context.Context, source, cacheKey string) (domain.CacheEntry, bool, error) {
	var e domain.CacheEntry
	var value string
	err := s.db.QueryRowContext(ctx,
		`SELECT source, cache_key, value, fetched_at, expires_at
		FROM cache_entries WHERE source = ? AND cache_key = ?`,
		source, cacheKey,
	).Scan(&e.Source, &e.CacheKey, &value, &e.FetchedAt, &e.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return domain.CacheEntry{}, false, nil
	}
	if err != nil {
		return domain.CacheEntry{}, false, fmt.Errorf("leyendo cache_entries: %w", err)
	}
	if time.Now().UTC().After(e.ExpiresAt) {
		return domain.CacheEntry{}, false, nil
	}
	e.Value = []byte(value)
	return e, true, nil
}

// CacheSet crea o reemplaza la entrada de cache para (source, cache_key) —
// no acumula historial, mismo criterio de spec/03-modelo-de-datos.md.
func (s *Store) CacheSet(ctx context.Context, entry domain.CacheEntry) error {
	_, err := s.db.ExecContext(ctx,
		`INSERT INTO cache_entries (source, cache_key, value, fetched_at, expires_at)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(source, cache_key) DO UPDATE SET
			value = excluded.value,
			fetched_at = excluded.fetched_at,
			expires_at = excluded.expires_at`,
		entry.Source, entry.CacheKey, string(entry.Value), entry.FetchedAt, entry.ExpiresAt,
	)
	if err != nil {
		return fmt.Errorf("guardando cache_entries: %w", err)
	}
	return nil
}
