-- The metrics database is independent: its server_id names a server in main.db.
CREATE TABLE IF NOT EXISTS metric_def (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    is_core INTEGER NOT NULL CHECK (is_core IN (0, 1))
);
CREATE TABLE IF NOT EXISTS sample_raw (
    server_id INTEGER NOT NULL, metric_id INTEGER NOT NULL REFERENCES metric_def(id),
    ts INTEGER NOT NULL, value REAL NOT NULL, PRIMARY KEY (server_id, metric_id, ts)
);
CREATE TABLE IF NOT EXISTS sample_5m (
    server_id INTEGER NOT NULL, metric_id INTEGER NOT NULL REFERENCES metric_def(id),
    ts INTEGER NOT NULL, avg REAL NOT NULL, min REAL NOT NULL, max REAL NOT NULL,
    PRIMARY KEY (server_id, metric_id, ts)
);
CREATE TABLE IF NOT EXISTS snapshot (
    server_id INTEGER PRIMARY KEY, scraped_at TEXT NOT NULL, body BLOB NOT NULL
);
