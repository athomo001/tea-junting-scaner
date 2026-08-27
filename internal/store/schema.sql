-- Esquema SQLite de tjscan. Fuente de verdad: spec/03-modelo-de-datos.md.
-- Cualquier cambio de columnas/tablas debe reflejarse primero en ese documento.

CREATE TABLE IF NOT EXISTS targets (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    value      TEXT NOT NULL,
    type       TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    UNIQUE(value)
);

CREATE TABLE IF NOT EXISTS runs (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id                 INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    started_at                DATETIME NOT NULL,
    finished_at               DATETIME,
    status                    TEXT NOT NULL,
    active_scan_enabled       BOOLEAN NOT NULL DEFAULT 0,
    active_scan_authorized_at DATETIME,
    providers_queried         TEXT NOT NULL DEFAULT '[]',
    checks_selected           TEXT NOT NULL DEFAULT '["all"]',
    port_profile              TEXT,
    cache_mode                TEXT NOT NULL DEFAULT 'enabled',   -- enabled | bypass | disabled
    error                     TEXT
);

CREATE TABLE IF NOT EXISTS assets (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    target_id         INTEGER NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    hostname          TEXT,
    ip                TEXT,
    source            TEXT NOT NULL,
    first_seen_run_id INTEGER NOT NULL REFERENCES runs(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id           INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    asset_id         INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    port             INTEGER NOT NULL,
    protocolo        TEXT NOT NULL,
    url              TEXT NOT NULL,
    status_http      INTEGER NOT NULL,
    titulo           TEXT,
    server_header    TEXT,
    content_type     TEXT,
    response_time_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS intel_records (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    asset_id   INTEGER REFERENCES assets(id) ON DELETE CASCADE,   -- nullable: intel a nivel Target (ej. whois, hunterio, hibp, dehashed)
    provider   TEXT NOT NULL,   -- whois | shodan | virustotal | abuseipdb | hunterio | hibp | dehashed
    summary    TEXT NOT NULL,   -- JSON
    raw        TEXT NOT NULL,   -- JSON
    from_cache BOOLEAN NOT NULL DEFAULT 0,
    queried_at DATETIME NOT NULL
);

CREATE TABLE IF NOT EXISTS signals (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id     INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    asset_id   INTEGER REFERENCES assets(id) ON DELETE CASCADE,   -- nullable: señales a nivel Target (ej. DMARC)
    category   TEXT NOT NULL,   -- email | headers | sri | storage | exposed_paths | subtakeover | tls | tech | typosquat | dorking | threat_intel | breach
    severity   TEXT NOT NULL,   -- info | low | medium | high
    title      TEXT NOT NULL,
    detail     TEXT NOT NULL,   -- JSON
    passive    BOOLEAN NOT NULL
);

CREATE TABLE IF NOT EXISTS cache_entries (
    source     TEXT NOT NULL,   -- crtsh | whois | shodan | virustotal | abuseipdb | hunterio | hibp | dehashed
    cache_key  TEXT NOT NULL,   -- dominio/IP/hostname consultado dentro de esa fuente
    value      TEXT NOT NULL,   -- JSON, respuesta cruda sin normalizar
    fetched_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    PRIMARY KEY (source, cache_key)
);

-- settings: overrides de configuración cargados desde la interfaz web (Fase
-- 9, pedido explícito fuera del spec original — 06-ui-ux.md describía la
-- pantalla de Configuración como solo lectura). Hoy solo guarda las 13 API
-- keys de providers/checks (mismos nombres que sus variables de entorno,
-- ver internal/api/settings.go) para poder probarlas sin reiniciar el
-- contenedor — un valor acá pisa a la variable de entorno equivalente.
CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_assets_target ON assets(target_id);
CREATE INDEX IF NOT EXISTS idx_findings_run_asset ON findings(run_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_intel_run_asset ON intel_records(run_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_signals_run_asset ON signals(run_id, asset_id);
CREATE INDEX IF NOT EXISTS idx_signals_category ON signals(category);
CREATE INDEX IF NOT EXISTS idx_cache_expires ON cache_entries(expires_at);
