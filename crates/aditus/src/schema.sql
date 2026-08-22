-- Aditus catalog. Greenfield applies this file and sets user_version = 4.
-- v1 → MIGRATE_2 (indexes). v2 → MIGRATE_3 (stdio_cmds). v3 → MIGRATE_4 (pack_integrity).

CREATE TABLE entries (
  id                     TEXT PRIMARY KEY,
  slug                   TEXT NOT NULL UNIQUE,
  kind                   TEXT NOT NULL,
  title                  TEXT NOT NULL,
  origin_url             TEXT NOT NULL,
  description_sanitized  TEXT NOT NULL DEFAULT '',
  tags                   TEXT NOT NULL DEFAULT '',
  git_ref                TEXT,
  trust                  TEXT NOT NULL,
  enabled                INTEGER NOT NULL DEFAULT 0,
  frozen                 INTEGER NOT NULL DEFAULT 0,
  frozen_at              TEXT,
  frozen_reason          TEXT,
  writes_enabled         INTEGER NOT NULL DEFAULT 0,
  allow_http             INTEGER NOT NULL DEFAULT 0,
  allow_private          INTEGER NOT NULL DEFAULT 0,
  auth_scheme            TEXT,
  secret_id              TEXT,
  auth_configured        INTEGER NOT NULL DEFAULT 0,
  created_at             TEXT NOT NULL,
  updated_at             TEXT NOT NULL,
  note                   TEXT
);

CREATE UNIQUE INDEX entries_kind_origin_live
  ON entries(kind, origin_url) WHERE trust != 'revoked';

CREATE INDEX entries_trust_enabled ON entries(trust, enabled);

CREATE TABLE pins (
  entry_id         TEXT PRIMARY KEY REFERENCES entries(id),
  origin_url       TEXT NOT NULL,
  tls_spki_sha256  TEXT,
  tools_list_hash  TEXT,
  spec_sha256      TEXT,
  git_sha          TEXT,
  tree_sha256      TEXT,
  server_url       TEXT,
  negotiated_mcp   TEXT,
  pinned_at        TEXT NOT NULL
);

CREATE TABLE artifacts (
  id          TEXT PRIMARY KEY,
  entry_id    TEXT NOT NULL REFERENCES entries(id),
  sha256      TEXT NOT NULL,
  store_path  TEXT NOT NULL,
  media_type  TEXT,
  byte_len    INTEGER NOT NULL,
  created_at  TEXT NOT NULL
);

CREATE TABLE tools_cached (
  entry_id       TEXT NOT NULL REFERENCES entries(id),
  tool_name      TEXT NOT NULL,
  raw_json       TEXT NOT NULL,
  sanitized_json TEXT NOT NULL,
  PRIMARY KEY (entry_id, tool_name)
);

CREATE TABLE openapi_ops (
  entry_id      TEXT NOT NULL REFERENCES entries(id),
  tool_name     TEXT NOT NULL,
  operation_id  TEXT,
  method        TEXT NOT NULL,
  path          TEXT NOT NULL,
  mutating      INTEGER NOT NULL,
  PRIMARY KEY (entry_id, tool_name)
);

CREATE TABLE openapi_servers (
  entry_id  TEXT NOT NULL REFERENCES entries(id),
  url       TEXT NOT NULL,
  refused   INTEGER NOT NULL DEFAULT 0,
  reason    TEXT,
  PRIMARY KEY (entry_id, url)
);

CREATE TABLE scan_jobs (
  id          TEXT PRIMARY KEY,
  entry_id    TEXT NOT NULL REFERENCES entries(id),
  status      TEXT NOT NULL,
  kind        TEXT NOT NULL,
  prior_trust TEXT,
  llm         INTEGER NOT NULL DEFAULT 0,
  error       TEXT,
  created_at  TEXT NOT NULL,
  updated_at  TEXT NOT NULL
);

CREATE INDEX scan_jobs_status_created ON scan_jobs(status, created_at);

CREATE TABLE scans (
  id                TEXT PRIMARY KEY,
  entry_id          TEXT NOT NULL REFERENCES entries(id),
  scan_mode         TEXT NOT NULL,
  sidecar           TEXT NOT NULL,
  llm_used          INTEGER NOT NULL,
  safe_to_install   INTEGER,
  recommendation    TEXT NOT NULL,
  score             INTEGER,
  sanitizer_version INTEGER NOT NULL,
  report_json       TEXT NOT NULL,
  created_at        TEXT NOT NULL
);

CREATE INDEX scans_entry_created ON scans(entry_id, created_at);

CREATE TABLE allowlist_hosts (
  entry_id  TEXT NOT NULL REFERENCES entries(id),
  host      TEXT NOT NULL,
  PRIMARY KEY (entry_id, host)
);

CREATE TABLE audit_events (
  id         TEXT PRIMARY KEY,
  ts         TEXT NOT NULL,
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  entry_id   TEXT,
  tool_name  TEXT,
  ok         INTEGER NOT NULL,
  code       TEXT,
  detail     TEXT,
  bytes_in   INTEGER,
  bytes_out  INTEGER
);

CREATE INDEX audit_events_ts ON audit_events(ts);

-- P-Stdio: Aditus-parented local MCP command (never an agentd plugin).
CREATE TABLE stdio_cmds (
  entry_id         TEXT PRIMARY KEY REFERENCES entries(id),
  runtime          TEXT NOT NULL,
  entrypoint       TEXT NOT NULL,
  spawn_dir        TEXT NOT NULL,
  runtime_version  TEXT,
  pack_integrity   TEXT
);

-- P-Index: pull-only origin lists. Not an entries.kind — you cannot aditus_call these.
CREATE TABLE indexes (
  id               TEXT PRIMARY KEY,
  url              TEXT NOT NULL UNIQUE,
  document_sha256  TEXT,
  enabled          INTEGER NOT NULL DEFAULT 1,
  frozen           INTEGER NOT NULL DEFAULT 0,
  frozen_at        TEXT,
  frozen_reason    TEXT,
  allow_http       INTEGER NOT NULL DEFAULT 0,
  publisher        TEXT,
  last_pulled      TEXT,
  last_degrades    TEXT NOT NULL DEFAULT '[]',
  created_at       TEXT NOT NULL,
  updated_at       TEXT NOT NULL
);

CREATE VIRTUAL TABLE entries_fts USING fts5(
  slug, title, description_sanitized, tags, origin_url,
  content='entries',
  content_rowid='rowid'
);

CREATE TRIGGER entries_fts_ai AFTER INSERT ON entries BEGIN
  INSERT INTO entries_fts(rowid, slug, title, description_sanitized, tags, origin_url)
  VALUES (new.rowid, new.slug, new.title, new.description_sanitized, new.tags, new.origin_url);
END;
CREATE TRIGGER entries_fts_ad AFTER DELETE ON entries BEGIN
  INSERT INTO entries_fts(entries_fts, rowid, slug, title, description_sanitized, tags, origin_url)
  VALUES ('delete', old.rowid, old.slug, old.title, old.description_sanitized, old.tags, old.origin_url);
END;
CREATE TRIGGER entries_fts_au AFTER UPDATE ON entries BEGIN
  INSERT INTO entries_fts(entries_fts, rowid, slug, title, description_sanitized, tags, origin_url)
  VALUES ('delete', old.rowid, old.slug, old.title, old.description_sanitized, old.tags, old.origin_url);
  INSERT INTO entries_fts(rowid, slug, title, description_sanitized, tags, origin_url)
  VALUES (new.rowid, new.slug, new.title, new.description_sanitized, new.tags, new.origin_url);
END;
