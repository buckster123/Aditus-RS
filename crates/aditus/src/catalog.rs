//! SQLite catalog. DB is truth. WAL + busy_timeout + FTS5.

use std::str::FromStr;

use rusqlite::{params, Connection, OptionalExtension};

use crate::error::{AditusError, ErrorCode};
use crate::origin::{canonicalize_origin, origin_is_file};
use crate::slug::{slug_from, slug_with_generation};
use crate::state::{self, Event, Transition};
use crate::types::{
    ArtifactKind, AuthScheme, EntryView, Face, JobKind, JobStatus, Recommendation, ScanMode,
    TrustState,
};

const SCHEMA: &str = include_str!("schema.sql");
const SCHEMA_VERSION: i32 = 4;
const MIGRATE_2: &str = r#"
CREATE TABLE IF NOT EXISTS indexes (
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
"#;
const MIGRATE_3: &str = r#"
CREATE TABLE IF NOT EXISTS stdio_cmds (
  entry_id         TEXT PRIMARY KEY REFERENCES entries(id),
  runtime          TEXT NOT NULL,
  entrypoint       TEXT NOT NULL,
  spawn_dir        TEXT NOT NULL,
  runtime_version  TEXT
);
"#;
const MIGRATE_4: &str = r#"
ALTER TABLE stdio_cmds ADD COLUMN pack_integrity TEXT;
"#;

fn now_rfc3339() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

fn new_id() -> String {
    ulid::Ulid::new().to_string()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub slug: String,
    pub kind: ArtifactKind,
    pub title: String,
    pub origin_url: String,
    pub description_sanitized: String,
    pub tags: String,
    pub git_ref: Option<String>,
    pub trust: TrustState,
    pub enabled: bool,
    pub frozen: bool,
    pub frozen_at: Option<String>,
    pub frozen_reason: Option<String>,
    pub writes_enabled: bool,
    pub allow_http: bool,
    pub allow_private: bool,
    pub auth_scheme: AuthScheme,
    pub secret_id: Option<String>,
    pub auth_configured: bool,
    pub created_at: String,
    pub updated_at: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanJob {
    pub id: String,
    pub entry_id: String,
    pub status: JobStatus,
    pub kind: JobKind,
    pub prior_trust: Option<TrustState>,
    pub llm: bool,
    pub error: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct AddOpts {
    pub kind: ArtifactKind,
    pub origin: String,
    pub title: String,
    pub face: Face,
    pub ssrf_ok: bool,
    pub refresh: bool,
    pub allow_http: bool,
    pub allow_private: bool,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddResult {
    pub entry: Entry,
    pub idempotent: bool,
    pub ingest: &'static str,
}

pub struct ScanRow<'a> {
    pub mode: ScanMode,
    pub sidecar: &'a str,
    pub rec: Recommendation,
    pub safe: Option<bool>,
    pub llm_used: bool,
    pub report_json: &'a str,
}

#[derive(Debug, Clone)]
pub struct ScanSnapshot {
    pub scan_mode: ScanMode,
    pub sidecar: String,
    pub llm_used: bool,
    pub safe_to_install: Option<bool>,
    pub recommendation: Recommendation,
    pub report_json: String,
}

#[derive(Debug, Clone)]
pub struct PinRow {
    pub origin_url: String,
    pub tools_list_hash: Option<String>,
    pub spec_sha256: Option<String>,
    pub git_sha: Option<String>,
    pub tree_sha256: Option<String>,
    pub server_url: Option<String>,
    pub negotiated_mcp: Option<String>,
    pub pinned_at: String,
}

#[derive(Debug, Clone)]
pub struct AuditRow {
    pub ts: String,
    pub actor: String,
    pub action: String,
    pub entry_id: Option<String>,
    pub ok: bool,
    pub code: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexRow {
    pub id: String,
    pub url: String,
    pub document_sha256: Option<String>,
    pub enabled: bool,
    pub frozen: bool,
    pub frozen_at: Option<String>,
    pub frozen_reason: Option<String>,
    pub allow_http: bool,
    pub publisher: Option<String>,
    pub last_pulled: Option<String>,
    pub last_degrades: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StdioCmd {
    pub entry_id: String,
    pub runtime: String,
    pub entrypoint: String,
    pub spawn_dir: String,
    pub runtime_version: Option<String>,
    pub pack_integrity: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ListFilter {
    pub kind: Option<ArtifactKind>,
    pub trust: Option<TrustState>,
    pub enabled: Option<bool>,
    pub frozen: Option<bool>,
    pub limit: i64,
}

pub struct Catalog {
    conn: Connection,
}

impl Catalog {
    pub fn open(path: &std::path::Path) -> Result<Self, AditusError> {
        let conn = Connection::open(path)?;
        Self::from_conn(conn)
    }

    pub fn open_memory() -> Result<Self, AditusError> {
        Self::from_conn(Connection::open_in_memory()?)
    }

    fn from_conn(conn: Connection) -> Result<Self, AditusError> {
        conn.pragma_update(None, "busy_timeout", 5000)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        let ver: i32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if ver == 0 {
            conn.execute_batch(SCHEMA)?;
        } else if ver > SCHEMA_VERSION {
            return Err(AditusError::new(
                ErrorCode::Db,
                format!("unsupported catalog user_version {ver}"),
            ));
        } else {
            if ver < 2 {
                conn.execute_batch(MIGRATE_2)?;
            }
            if ver < 3 {
                conn.execute_batch(MIGRATE_3)?;
            }
            if ver < 4 {
                conn.execute_batch(MIGRATE_4)?;
            }
        }
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        Ok(Self { conn })
    }

    pub fn schema_version(&self) -> Result<i32, AditusError> {
        Ok(self
            .conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))?)
    }

    pub fn add(&mut self, opts: AddOpts) -> Result<AddResult, AditusError> {
        let origin = canonicalize_origin(&opts.origin)?;
        if opts.face == Face::Mcp && origin_is_file(&opts.origin) {
            return Err(AditusError::new(
                ErrorCode::PathNotAllowed,
                "file:// / local path add is CLI-only",
            ));
        }
        if !origin_is_file(&opts.origin) && !opts.ssrf_ok {
            return Err(AditusError::new(ErrorCode::Ssrf, "ssrf"));
        }

        if let Some(existing) = self.find_live(opts.kind, &origin)? {
            if opts.refresh {
                if existing.trust == TrustState::Allowed
                    && existing.enabled
                    && opts.face == Face::Mcp
                {
                    return Err(AditusError::new(
                        ErrorCode::AlreadyEnabled,
                        "already_enabled: CLI --refresh only",
                    ));
                }
                let entry = self.apply(
                    &existing.id,
                    Event::Scan {
                        face: opts.face,
                        refresh: true,
                    },
                )?;
                return Ok(AddResult {
                    entry,
                    idempotent: true,
                    ingest: "queued",
                });
            }
            return Ok(AddResult {
                entry: existing,
                idempotent: true,
                ingest: "queued",
            });
        }

        let revoked_n = self.count_revoked(opts.kind, &origin)?;
        let id = new_id();
        let mut slug = slug_from(&opts.title, &id);
        if revoked_n > 0 {
            slug = slug_with_generation(&slug, revoked_n + 1);
        }
        slug = self.ensure_unique_slug(slug)?;
        let ts = now_rfc3339();
        self.conn.execute(
            "INSERT INTO entries (
                id, slug, kind, title, origin_url, description_sanitized, tags,
                trust, enabled, frozen, writes_enabled, allow_http, allow_private,
                auth_scheme, auth_configured, created_at, updated_at, note
            ) VALUES (?1,?2,?3,?4,?5,'','',?6,0,0,0,?7,?8,'none',0,?9,?9,?10)",
            params![
                id,
                slug,
                opts.kind.as_str(),
                opts.title,
                origin,
                TrustState::Discovered.as_str(),
                opts.allow_http as i32,
                opts.allow_private as i32,
                ts,
                opts.note,
            ],
        )?;
        self.enqueue_job(&id, JobKind::Ingest, None, false)?;
        self.audit(opts.face, "add", Some(&id), true, None, None)?;
        let entry = self.get(&id)?;
        Ok(AddResult {
            entry,
            idempotent: false,
            ingest: "queued",
        })
    }

    pub fn get(&self, id: &str) -> Result<Entry, AditusError> {
        self.load_one("SELECT * FROM entries WHERE id = ?1", params![id])?
            .ok_or_else(|| AditusError::new(ErrorCode::NotFound, format!("no entry {id}")))
    }

    pub fn get_by_slug(&self, slug: &str) -> Result<Entry, AditusError> {
        self.load_one("SELECT * FROM entries WHERE slug = ?1", params![slug])?
            .ok_or_else(|| AditusError::new(ErrorCode::NotFound, format!("no slug {slug}")))
    }

    pub fn apply(&mut self, id: &str, ev: Event) -> Result<Entry, AditusError> {
        let entry = self.get(id)?;
        let view = self.view(&entry)?;
        let ev = match ev {
            Event::Enable {
                face,
                secret_required,
                secret_ok,
                clean_rescan,
            } => Event::Enable {
                face,
                secret_required,
                secret_ok,
                clean_rescan: clean_rescan || view.clean_rescan,
            },
            other => other,
        };
        let tr = state::apply(&view, &ev)?;
        self.persist(id, &entry, &tr)?;
        if tr.enqueue_scan {
            self.enqueue_job(id, JobKind::ScanA, tr.prior_trust, false)?;
        }
        if tr.job_failed {
            if let Some(job) = self.latest_job(id)? {
                self.set_job_status(&job.id, JobStatus::Failed, tr.job_fail_reason)?;
            }
        }
        if tr.pins_now {
            self.touch_pins(id, &entry.origin_url)?;
        }
        if let Some(action) = tr.audit {
            self.audit(Face::System, action, Some(id), true, None, None)?;
        }
        self.get(id)
    }

    pub fn search_fts(&self, q: &str, limit: i64) -> Result<Vec<Entry>, AditusError> {
        let sql = "SELECT e.* FROM entries e
             JOIN entries_fts f ON e.rowid = f.rowid
             WHERE entries_fts MATCH ?1
             LIMIT ?2";
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params![q, limit], map_entry)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn enqueue_job(
        &mut self,
        entry_id: &str,
        kind: JobKind,
        prior: Option<TrustState>,
        llm: bool,
    ) -> Result<ScanJob, AditusError> {
        let id = new_id();
        let ts = now_rfc3339();
        let prior_s = prior.map(|t| t.as_str().to_string());
        self.conn.execute(
            "INSERT INTO scan_jobs (id, entry_id, status, kind, prior_trust, llm, created_at, updated_at)
             VALUES (?1,?2,'queued',?3,?4,?5,?6,?6)",
            params![id, entry_id, kind.as_str(), prior_s, llm as i32, ts],
        )?;
        self.get_job(&id)
    }

    pub fn get_job(&self, id: &str) -> Result<ScanJob, AditusError> {
        self.conn
            .query_row(
                "SELECT id, entry_id, status, kind, prior_trust, llm, error, created_at, updated_at
                 FROM scan_jobs WHERE id = ?1",
                params![id],
                map_job,
            )
            .map_err(|_| AditusError::new(ErrorCode::NotFound, format!("no job {id}")))
    }

    pub fn list_jobs(&self, status: JobStatus) -> Result<Vec<ScanJob>, AditusError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, entry_id, status, kind, prior_trust, llm, error, created_at, updated_at
             FROM scan_jobs WHERE status = ?1 ORDER BY created_at",
        )?;
        let rows = stmt.query_map(params![status.as_str()], map_job)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn set_job_status(
        &mut self,
        id: &str,
        status: JobStatus,
        error: Option<&str>,
    ) -> Result<(), AditusError> {
        let ts = now_rfc3339();
        self.conn.execute(
            "UPDATE scan_jobs SET status = ?1, error = ?2, updated_at = ?3 WHERE id = ?4",
            params![status.as_str(), error, ts, id],
        )?;
        Ok(())
    }

    pub fn record_scan(&mut self, entry_id: &str, row: ScanRow<'_>) -> Result<(), AditusError> {
        let id = new_id();
        let ts = now_rfc3339();
        let safe_i: Option<i32> = row.safe.map(i32::from);
        self.conn.execute(
            "INSERT INTO scans (
                id, entry_id, scan_mode, sidecar, llm_used, safe_to_install,
                recommendation, score, sanitizer_version, report_json, created_at
            ) VALUES (?1,?2,?3,?4,?5,?6,?7,NULL,1,?8,?9)",
            params![
                id,
                entry_id,
                row.mode.as_str(),
                row.sidecar,
                row.llm_used as i32,
                safe_i,
                row.rec.as_str(),
                row.report_json,
                ts
            ],
        )?;
        Ok(())
    }

    pub fn set_skill_meta(
        &mut self,
        entry_id: &str,
        title: &str,
        description: &str,
        git_ref: Option<&str>,
    ) -> Result<(), AditusError> {
        let ts = now_rfc3339();
        let n = self.conn.execute(
            "UPDATE entries SET title = ?1, description_sanitized = ?2, git_ref = ?3, updated_at = ?4
             WHERE id = ?5",
            params![title, description, git_ref, ts, entry_id],
        )?;
        if n == 0 {
            return Err(AditusError::new(
                ErrorCode::NotFound,
                format!("no entry {entry_id}"),
            ));
        }
        Ok(())
    }

    pub fn set_skill_pins(
        &mut self,
        entry_id: &str,
        git_sha: Option<&str>,
        tree_sha256: &str,
    ) -> Result<(), AditusError> {
        let ts = now_rfc3339();
        let origin: String = self
            .conn
            .query_row(
                "SELECT origin_url FROM entries WHERE id = ?1",
                params![entry_id],
                |r| r.get(0),
            )
            .map_err(|_| AditusError::new(ErrorCode::NotFound, format!("no entry {entry_id}")))?;
        self.conn.execute(
            "INSERT INTO pins (entry_id, origin_url, git_sha, tree_sha256, pinned_at)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(entry_id) DO UPDATE SET
               git_sha = excluded.git_sha,
               tree_sha256 = excluded.tree_sha256,
               pinned_at = excluded.pinned_at",
            params![entry_id, origin, git_sha, tree_sha256, ts],
        )?;
        Ok(())
    }

    pub fn resolve(&self, id_or_slug: &str) -> Result<Entry, AditusError> {
        if let Ok(e) = self.get(id_or_slug) {
            return Ok(e);
        }
        self.get_by_slug(id_or_slug)
    }

    pub fn list_live(&self) -> Result<Vec<Entry>, AditusError> {
        let mut stmt = self
            .conn
            .prepare("SELECT * FROM entries WHERE trust != 'revoked' ORDER BY updated_at DESC")?;
        let rows = stmt.query_map([], map_entry)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn list(&self, f: &ListFilter) -> Result<Vec<Entry>, AditusError> {
        let mut out = self.list_live()?;
        if let Some(k) = f.kind {
            out.retain(|e| e.kind == k);
        }
        if let Some(t) = f.trust {
            out.retain(|e| e.trust == t);
        }
        if let Some(en) = f.enabled {
            out.retain(|e| e.enabled == en);
        }
        if let Some(fr) = f.frozen {
            out.retain(|e| e.frozen == fr);
        }
        let lim = if f.limit <= 0 { 50 } else { f.limit as usize };
        out.truncate(lim.min(200));
        Ok(out)
    }

    pub fn latest_scan(&self, entry_id: &str) -> Result<Option<ScanSnapshot>, AditusError> {
        Ok(self
            .conn
            .query_row(
                "SELECT scan_mode, sidecar, llm_used, safe_to_install, recommendation, report_json
                 FROM scans WHERE entry_id = ?1 ORDER BY created_at DESC LIMIT 1",
                params![entry_id],
                |r| {
                    let mode: String = r.get(0)?;
                    let rec: String = r.get(4)?;
                    let safe: Option<i32> = r.get(3)?;
                    Ok(ScanSnapshot {
                        scan_mode: mode.parse().unwrap_or(ScanMode::RustStatic),
                        sidecar: r.get(1)?,
                        llm_used: r.get::<_, i32>(2)? != 0,
                        safe_to_install: safe.map(|i| i != 0),
                        recommendation: rec.parse().unwrap_or(Recommendation::Incomplete),
                        report_json: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn get_pins(&self, entry_id: &str) -> Result<Option<PinRow>, AditusError> {
        Ok(self
            .conn
            .query_row(
                "SELECT origin_url, tools_list_hash, spec_sha256, git_sha, tree_sha256,
                        server_url, negotiated_mcp, pinned_at
                 FROM pins WHERE entry_id = ?1",
                params![entry_id],
                |r| {
                    Ok(PinRow {
                        origin_url: r.get(0)?,
                        tools_list_hash: r.get(1)?,
                        spec_sha256: r.get(2)?,
                        git_sha: r.get(3)?,
                        tree_sha256: r.get(4)?,
                        server_url: r.get(5)?,
                        negotiated_mcp: r.get(6)?,
                        pinned_at: r.get(7)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn set_mcp_pins(
        &mut self,
        entry_id: &str,
        tools_list_hash: &str,
        negotiated: &str,
    ) -> Result<(), AditusError> {
        let ts = now_rfc3339();
        let origin: String = self
            .conn
            .query_row(
                "SELECT origin_url FROM entries WHERE id = ?1",
                params![entry_id],
                |r| r.get(0),
            )
            .map_err(|_| AditusError::new(ErrorCode::NotFound, format!("no entry {entry_id}")))?;
        self.conn.execute(
            "INSERT INTO pins (entry_id, origin_url, tools_list_hash, negotiated_mcp, pinned_at)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(entry_id) DO UPDATE SET
               tools_list_hash = excluded.tools_list_hash,
               negotiated_mcp = excluded.negotiated_mcp,
               pinned_at = excluded.pinned_at",
            params![entry_id, origin, tools_list_hash, negotiated, ts],
        )?;
        Ok(())
    }

    pub fn set_openapi_pins(
        &mut self,
        entry_id: &str,
        spec_sha256: &str,
        server_url: Option<&str>,
    ) -> Result<(), AditusError> {
        let ts = now_rfc3339();
        let origin: String = self
            .conn
            .query_row(
                "SELECT origin_url FROM entries WHERE id = ?1",
                params![entry_id],
                |r| r.get(0),
            )
            .map_err(|_| AditusError::new(ErrorCode::NotFound, format!("no entry {entry_id}")))?;
        self.conn.execute(
            "INSERT INTO pins (entry_id, origin_url, spec_sha256, server_url, pinned_at)
             VALUES (?1,?2,?3,?4,?5)
             ON CONFLICT(entry_id) DO UPDATE SET
               spec_sha256 = excluded.spec_sha256,
               server_url = excluded.server_url,
               pinned_at = excluded.pinned_at",
            params![entry_id, origin, spec_sha256, server_url, ts],
        )?;
        Ok(())
    }

    pub fn replace_tools(
        &mut self,
        entry_id: &str,
        tools: &[(String, String, String)],
    ) -> Result<(), AditusError> {
        self.conn.execute(
            "DELETE FROM tools_cached WHERE entry_id = ?1",
            params![entry_id],
        )?;
        for (name, raw, san) in tools {
            self.conn.execute(
                "INSERT INTO tools_cached (entry_id, tool_name, raw_json, sanitized_json)
                 VALUES (?1,?2,?3,?4)",
                params![entry_id, name, raw, san],
            )?;
        }
        Ok(())
    }

    pub fn list_tools_sanitized(&self, entry_id: &str) -> Result<Vec<String>, AditusError> {
        let mut stmt = self.conn.prepare(
            "SELECT sanitized_json FROM tools_cached WHERE entry_id = ?1 ORDER BY tool_name",
        )?;
        let rows = stmt.query_map(params![entry_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn replace_ops(
        &mut self,
        entry_id: &str,
        ops: &[crate::openapi::OpenApiOp],
    ) -> Result<(), AditusError> {
        self.conn.execute(
            "DELETE FROM openapi_ops WHERE entry_id = ?1",
            params![entry_id],
        )?;
        for op in ops {
            self.conn.execute(
                "INSERT INTO openapi_ops (entry_id, tool_name, operation_id, method, path, mutating)
                 VALUES (?1,?2,?3,?4,?5,?6)",
                params![
                    entry_id,
                    op.tool_name,
                    op.operation_id,
                    op.method,
                    op.path,
                    op.mutating as i32
                ],
            )?;
        }
        Ok(())
    }

    pub fn get_op(
        &self,
        entry_id: &str,
        tool_name: &str,
    ) -> Result<Option<crate::openapi::OpenApiOp>, AditusError> {
        Ok(self
            .conn
            .query_row(
                "SELECT tool_name, operation_id, method, path, mutating
                 FROM openapi_ops WHERE entry_id = ?1 AND tool_name = ?2",
                params![entry_id, tool_name],
                |r| {
                    Ok(crate::openapi::OpenApiOp {
                        tool_name: r.get(0)?,
                        operation_id: r.get(1)?,
                        method: r.get(2)?,
                        path: r.get(3)?,
                        mutating: r.get::<_, i32>(4)? != 0,
                    })
                },
            )
            .optional()?)
    }

    pub fn replace_servers(
        &mut self,
        entry_id: &str,
        servers: &[crate::openapi::OpenApiServer],
    ) -> Result<(), AditusError> {
        self.conn.execute(
            "DELETE FROM openapi_servers WHERE entry_id = ?1",
            params![entry_id],
        )?;
        for s in servers {
            self.conn.execute(
                "INSERT INTO openapi_servers (entry_id, url, refused, reason)
                 VALUES (?1,?2,?3,?4)",
                params![entry_id, s.url, s.refused as i32, s.reason],
            )?;
        }
        Ok(())
    }

    pub fn set_auth(
        &mut self,
        entry_id: &str,
        scheme: AuthScheme,
        configured: bool,
    ) -> Result<(), AditusError> {
        let ts = now_rfc3339();
        self.conn.execute(
            "UPDATE entries SET auth_scheme = ?1, auth_configured = ?2, secret_id = ?3, updated_at = ?4
             WHERE id = ?5",
            params![
                scheme.as_str(),
                configured as i32,
                if configured { Some(entry_id) } else { None },
                ts,
                entry_id
            ],
        )?;
        Ok(())
    }

    pub fn patch_flags(
        &mut self,
        entry_id: &str,
        allow_http: Option<bool>,
        allow_private: Option<bool>,
    ) -> Result<Entry, AditusError> {
        let e = self.get(entry_id)?;
        let http = allow_http.unwrap_or(e.allow_http);
        let priv_ = allow_private.unwrap_or(e.allow_private);
        let ts = now_rfc3339();
        self.conn.execute(
            "UPDATE entries SET allow_http = ?1, allow_private = ?2, updated_at = ?3 WHERE id = ?4",
            params![http as i32, priv_ as i32, ts, entry_id],
        )?;
        self.get(entry_id)
    }

    pub fn write_audit(
        &mut self,
        face: Face,
        action: &str,
        entry_id: Option<&str>,
        ok: bool,
        code: Option<&str>,
        detail: Option<&str>,
    ) -> Result<(), AditusError> {
        self.audit(face, action, entry_id, ok, code, detail)
    }

    pub fn list_audit(&self, limit: i64) -> Result<Vec<AuditRow>, AditusError> {
        let lim = if limit <= 0 { 50 } else { limit.min(200) };
        let mut stmt = self.conn.prepare(
            "SELECT ts, actor, action, entry_id, ok, code, detail
             FROM audit_events ORDER BY ts DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![lim], |r| {
            Ok(AuditRow {
                ts: r.get(0)?,
                actor: r.get(1)?,
                action: r.get(2)?,
                entry_id: r.get(3)?,
                ok: r.get::<_, i32>(4)? != 0,
                code: r.get(5)?,
                detail: r.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn insert_index(
        &mut self,
        url: &str,
        pin: Option<&str>,
        allow_http: bool,
        face: Face,
    ) -> Result<IndexRow, AditusError> {
        if face != Face::Cli {
            return Err(AditusError::new(
                ErrorCode::CliOnly,
                "index add is CLI-only",
            ));
        }
        let url = canonicalize_origin(url)?;
        if let Some(existing) = self.find_index_by_url(&url)? {
            return Ok(existing);
        }
        let id = new_id();
        let ts = now_rfc3339();
        self.conn.execute(
            "INSERT INTO indexes (
                id, url, document_sha256, enabled, frozen, allow_http,
                last_degrades, created_at, updated_at
             ) VALUES (?1,?2,?3,1,0,?4,'[]',?5,?5)",
            params![id, url, pin, allow_http as i32, ts],
        )?;
        self.audit(face, "index_add", None, true, None, Some(&url))?;
        self.get_index(&id)
    }

    pub fn get_index(&self, id: &str) -> Result<IndexRow, AditusError> {
        self.load_index("SELECT * FROM indexes WHERE id = ?1", params![id])?
            .ok_or_else(|| AditusError::new(ErrorCode::NotFound, format!("no index {id}")))
    }

    pub fn find_index_by_url(&self, url: &str) -> Result<Option<IndexRow>, AditusError> {
        self.load_index("SELECT * FROM indexes WHERE url = ?1", params![url])
    }

    pub fn list_indexes(&self) -> Result<Vec<IndexRow>, AditusError> {
        let mut stmt = self
            .conn
            .prepare("SELECT * FROM indexes ORDER BY created_at")?;
        let rows = stmt.query_map([], map_index)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn count_indexes(&self) -> Result<i64, AditusError> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM indexes", [], |r| r.get(0))?)
    }

    pub fn freeze_index(&mut self, id: &str, reason: &str) -> Result<IndexRow, AditusError> {
        let ts = now_rfc3339();
        self.conn.execute(
            "UPDATE indexes SET frozen = 1, frozen_at = ?1, frozen_reason = ?2, updated_at = ?1
             WHERE id = ?3",
            params![ts, reason, id],
        )?;
        self.audit(
            Face::System,
            "index_pin_drift",
            None,
            false,
            Some("pin_drift"),
            Some(id),
        )?;
        self.get_index(id)
    }

    pub fn unfreeze_index_with_pin(
        &mut self,
        id: &str,
        pin: &str,
    ) -> Result<IndexRow, AditusError> {
        let ts = now_rfc3339();
        self.conn.execute(
            "UPDATE indexes SET frozen = 0, frozen_at = NULL, frozen_reason = NULL,
                document_sha256 = ?1, updated_at = ?2
             WHERE id = ?3",
            params![pin, ts, id],
        )?;
        self.get_index(id)
    }

    pub fn set_index_pin(&mut self, id: &str, pin: &str) -> Result<IndexRow, AditusError> {
        let ts = now_rfc3339();
        self.conn.execute(
            "UPDATE indexes SET document_sha256 = ?1, updated_at = ?2 WHERE id = ?3",
            params![pin, ts, id],
        )?;
        self.get_index(id)
    }

    pub fn record_index_pull(
        &mut self,
        id: &str,
        publisher: Option<&str>,
        degrades: &str,
    ) -> Result<IndexRow, AditusError> {
        let ts = now_rfc3339();
        self.conn.execute(
            "UPDATE indexes SET publisher = COALESCE(?1, publisher), last_pulled = ?2,
                last_degrades = ?3, updated_at = ?2
             WHERE id = ?4",
            params![publisher, ts, degrades, id],
        )?;
        self.get_index(id)
    }

    pub fn set_stdio_cmd(
        &mut self,
        entry_id: &str,
        runtime: &str,
        entrypoint: &str,
        spawn_dir: &str,
        runtime_version: Option<&str>,
        pack_integrity: Option<&str>,
    ) -> Result<(), AditusError> {
        self.conn.execute(
            "INSERT INTO stdio_cmds (entry_id, runtime, entrypoint, spawn_dir, runtime_version, pack_integrity)
             VALUES (?1,?2,?3,?4,?5,?6)
             ON CONFLICT(entry_id) DO UPDATE SET
               runtime = excluded.runtime,
               entrypoint = excluded.entrypoint,
               spawn_dir = excluded.spawn_dir,
               runtime_version = excluded.runtime_version,
               pack_integrity = COALESCE(excluded.pack_integrity, stdio_cmds.pack_integrity)",
            params![entry_id, runtime, entrypoint, spawn_dir, runtime_version, pack_integrity],
        )?;
        Ok(())
    }

    pub fn get_stdio_cmd(&self, entry_id: &str) -> Result<Option<StdioCmd>, AditusError> {
        Ok(self
            .conn
            .query_row(
                "SELECT entry_id, runtime, entrypoint, spawn_dir, runtime_version, pack_integrity
                 FROM stdio_cmds WHERE entry_id = ?1",
                params![entry_id],
                |r| {
                    Ok(StdioCmd {
                        entry_id: r.get(0)?,
                        runtime: r.get(1)?,
                        entrypoint: r.get(2)?,
                        spawn_dir: r.get(3)?,
                        runtime_version: r.get(4)?,
                        pack_integrity: r.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn set_entry_tags(&mut self, entry_id: &str, tags: &str) -> Result<(), AditusError> {
        let ts = now_rfc3339();
        self.conn.execute(
            "UPDATE entries SET tags = ?1, updated_at = ?2 WHERE id = ?3",
            params![tags, ts, entry_id],
        )?;
        Ok(())
    }

    fn load_index(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<Option<IndexRow>, AditusError> {
        Ok(self.conn.query_row(sql, params, map_index).optional()?)
    }

    pub fn add_artifact(
        &mut self,
        entry_id: &str,
        sha256: &str,
        store_path: &str,
        media_type: &str,
        byte_len: i64,
    ) -> Result<(), AditusError> {
        self.conn.execute(
            "INSERT INTO artifacts (id, entry_id, sha256, store_path, media_type, byte_len, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            params![
                new_id(),
                entry_id,
                sha256,
                store_path,
                media_type,
                byte_len,
                now_rfc3339()
            ],
        )?;
        Ok(())
    }

    fn persist(&mut self, id: &str, before: &Entry, tr: &Transition) -> Result<(), AditusError> {
        let ts = now_rfc3339();
        let frozen_at = if tr.clear_frozen {
            None
        } else if tr.freeze_now {
            Some(ts.clone())
        } else {
            before.frozen_at.clone()
        };
        let frozen_reason = if tr.clear_frozen {
            None
        } else if tr.freeze_now {
            tr.audit.map(|s| s.to_string())
        } else {
            before.frozen_reason.clone()
        };
        self.conn.execute(
            "UPDATE entries SET
                trust = ?1, enabled = ?2, frozen = ?3, frozen_at = ?4, frozen_reason = ?5,
                writes_enabled = ?6, updated_at = ?7
             WHERE id = ?8",
            params![
                tr.trust.as_str(),
                tr.enabled as i32,
                tr.frozen as i32,
                frozen_at,
                frozen_reason,
                tr.writes_enabled as i32,
                ts,
                id,
            ],
        )?;
        Ok(())
    }

    fn view(&self, e: &Entry) -> Result<EntryView, AditusError> {
        let clean = if e.frozen {
            match (e.frozen_at.as_deref(), self.pin_pinned_at(&e.id)?) {
                (Some(fz), Some(pin)) => pin.as_str() >= fz,
                _ => false,
            }
        } else {
            false
        };
        Ok(EntryView {
            trust: e.trust,
            kind: e.kind,
            enabled: e.enabled,
            frozen: e.frozen,
            writes_enabled: e.writes_enabled,
            auth_scheme: e.auth_scheme,
            auth_configured: e.auth_configured,
            clean_rescan: clean,
        })
    }

    fn pin_pinned_at(&self, entry_id: &str) -> Result<Option<String>, AditusError> {
        Ok(self
            .conn
            .query_row(
                "SELECT pinned_at FROM pins WHERE entry_id = ?1",
                params![entry_id],
                |r| r.get(0),
            )
            .optional()?)
    }

    fn touch_pins(&mut self, entry_id: &str, origin: &str) -> Result<(), AditusError> {
        let ts = now_rfc3339();
        self.conn.execute(
            "INSERT INTO pins (entry_id, origin_url, pinned_at) VALUES (?1,?2,?3)
             ON CONFLICT(entry_id) DO UPDATE SET pinned_at = excluded.pinned_at",
            params![entry_id, origin, ts],
        )?;
        Ok(())
    }

    pub fn latest_job(&self, entry_id: &str) -> Result<Option<ScanJob>, AditusError> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, entry_id, status, kind, prior_trust, llm, error, created_at, updated_at
                 FROM scan_jobs WHERE entry_id = ?1 ORDER BY created_at DESC LIMIT 1",
                params![entry_id],
                map_job,
            )
            .optional()?)
    }

    fn find_live(&self, kind: ArtifactKind, origin: &str) -> Result<Option<Entry>, AditusError> {
        self.load_one(
            "SELECT * FROM entries WHERE kind = ?1 AND origin_url = ?2 AND trust != 'revoked'",
            params![kind.as_str(), origin],
        )
    }

    fn count_revoked(&self, kind: ArtifactKind, origin: &str) -> Result<u32, AditusError> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM entries WHERE kind = ?1 AND origin_url = ?2 AND trust = 'revoked'",
            params![kind.as_str(), origin],
            |r| r.get(0),
        )?;
        Ok(n as u32)
    }

    fn ensure_unique_slug(&self, mut slug: String) -> Result<String, AditusError> {
        let mut n = 2u32;
        while self
            .conn
            .query_row(
                "SELECT 1 FROM entries WHERE slug = ?1",
                params![&slug],
                |_| Ok(()),
            )
            .optional()?
            .is_some()
        {
            slug = slug_with_generation(&slug, n);
            n += 1;
        }
        Ok(slug)
    }

    fn audit(
        &mut self,
        face: Face,
        action: &str,
        entry_id: Option<&str>,
        ok: bool,
        code: Option<&str>,
        detail: Option<&str>,
    ) -> Result<(), AditusError> {
        self.conn.execute(
            "INSERT INTO audit_events (id, ts, actor, action, entry_id, ok, code, detail)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                new_id(),
                now_rfc3339(),
                face.as_str(),
                action,
                entry_id,
                ok as i32,
                code,
                detail,
            ],
        )?;
        Ok(())
    }

    fn load_one(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<Option<Entry>, AditusError> {
        Ok(self.conn.query_row(sql, params, map_entry).optional()?)
    }
}

fn parse_col<T: FromStr<Err = AditusError>>(s: String) -> rusqlite::Result<T> {
    s.parse().map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(0, rusqlite::types::Type::Text, Box::new(e))
    })
}

fn map_entry(r: &rusqlite::Row<'_>) -> rusqlite::Result<Entry> {
    let kind: String = r.get("kind")?;
    let trust: String = r.get("trust")?;
    let scheme: Option<String> = r.get("auth_scheme")?;
    Ok(Entry {
        id: r.get("id")?,
        slug: r.get("slug")?,
        kind: parse_col(kind)?,
        title: r.get("title")?,
        origin_url: r.get("origin_url")?,
        description_sanitized: r.get("description_sanitized")?,
        tags: r.get("tags")?,
        git_ref: r.get("git_ref")?,
        trust: parse_col(trust)?,
        enabled: r.get::<_, i32>("enabled")? != 0,
        frozen: r.get::<_, i32>("frozen")? != 0,
        frozen_at: r.get("frozen_at")?,
        frozen_reason: r.get("frozen_reason")?,
        writes_enabled: r.get::<_, i32>("writes_enabled")? != 0,
        allow_http: r.get::<_, i32>("allow_http")? != 0,
        allow_private: r.get::<_, i32>("allow_private")? != 0,
        auth_scheme: scheme
            .as_deref()
            .unwrap_or("none")
            .parse()
            .unwrap_or(AuthScheme::None),
        secret_id: r.get("secret_id")?,
        auth_configured: r.get::<_, i32>("auth_configured")? != 0,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
        note: r.get("note")?,
    })
}

fn map_index(r: &rusqlite::Row<'_>) -> rusqlite::Result<IndexRow> {
    Ok(IndexRow {
        id: r.get("id")?,
        url: r.get("url")?,
        document_sha256: r.get("document_sha256")?,
        enabled: r.get::<_, i32>("enabled")? != 0,
        frozen: r.get::<_, i32>("frozen")? != 0,
        frozen_at: r.get("frozen_at")?,
        frozen_reason: r.get("frozen_reason")?,
        allow_http: r.get::<_, i32>("allow_http")? != 0,
        publisher: r.get("publisher")?,
        last_pulled: r.get("last_pulled")?,
        last_degrades: r.get("last_degrades")?,
        created_at: r.get("created_at")?,
        updated_at: r.get("updated_at")?,
    })
}

fn map_job(r: &rusqlite::Row<'_>) -> rusqlite::Result<ScanJob> {
    let status: String = r.get(2)?;
    let kind: String = r.get(3)?;
    let prior: Option<String> = r.get(4)?;
    Ok(ScanJob {
        id: r.get(0)?,
        entry_id: r.get(1)?,
        status: status.parse().unwrap_or(JobStatus::Queued),
        kind: kind.parse().unwrap_or(JobKind::Ingest),
        prior_trust: prior.and_then(|s| s.parse().ok()),
        llm: r.get::<_, i32>(5)? != 0,
        error: r.get(6)?,
        created_at: r.get(7)?,
        updated_at: r.get(8)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn add_http(cat: &mut Catalog, origin: &str, title: &str) -> AddResult {
        cat.add(AddOpts {
            kind: ArtifactKind::HttpMcp,
            origin: origin.into(),
            title: title.into(),
            face: Face::Cli,
            ssrf_ok: true,
            refresh: false,
            allow_http: false,
            allow_private: false,
            note: None,
        })
        .unwrap()
    }

    fn land_caution(cat: &mut Catalog, id: &str) {
        cat.apply(id, Event::IngestStart).unwrap();
        cat.apply(
            id,
            Event::LayerADone {
                high: false,
                prior: None,
            },
        )
        .unwrap();
    }

    #[test]
    fn schema_version_is_four() {
        let cat = Catalog::open_memory().unwrap();
        assert_eq!(cat.schema_version().unwrap(), 4);
        assert_eq!(cat.count_indexes().unwrap(), 0);
    }

    #[test]
    fn tempfile_crud_and_fts5() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("aditus.db");
        let mut cat = Catalog::open(&path).unwrap();
        let r = add_http(&mut cat, "https://tools.example/mcp/", "Weather MCP");
        assert!(!r.idempotent);
        assert_eq!(r.ingest, "queued");
        assert_eq!(r.entry.trust, TrustState::Discovered);
        assert_eq!(r.entry.origin_url, "https://tools.example/mcp");
        assert!(r.entry.slug.contains("weather"));
        let jobs = cat.list_jobs(JobStatus::Queued).unwrap();
        assert_eq!(jobs.len(), 1);
        assert_eq!(jobs[0].kind, JobKind::Ingest);

        let hits = cat.search_fts("weather", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].id, r.entry.id);

        cat.conn
            .execute(
                "UPDATE entries SET description_sanitized = 'zxqvunique token' WHERE id = ?1",
                params![r.entry.id],
            )
            .unwrap();
        let hits = cat.search_fts("zxqvunique", 10).unwrap();
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn idempotent_add_same_origin() {
        let mut cat = Catalog::open_memory().unwrap();
        let a = add_http(&mut cat, "https://ex.com/mcp", "One");
        let b = add_http(&mut cat, "https://EX.com/mcp/", "Two");
        assert!(b.idempotent);
        assert_eq!(a.entry.id, b.entry.id);
    }

    #[test]
    fn mcp_file_origin_refused() {
        let mut cat = Catalog::open_memory().unwrap();
        let err = cat
            .add(AddOpts {
                kind: ArtifactKind::Skill,
                origin: "file:///tmp/SKILL.md".into(),
                title: "x".into(),
                face: Face::Mcp,
                ssrf_ok: true,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PathNotAllowed);
    }

    #[test]
    fn ssrf_guard_on_add() {
        let mut cat = Catalog::open_memory().unwrap();
        let err = cat
            .add(AddOpts {
                kind: ArtifactKind::HttpMcp,
                origin: "https://ex.com/mcp".into(),
                title: "x".into(),
                face: Face::Cli,
                ssrf_ok: false,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
            })
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Ssrf);
    }

    #[test]
    fn revoked_reuse_new_id() {
        let mut cat = Catalog::open_memory().unwrap();
        let a = add_http(&mut cat, "https://ex.com/mcp", "One");
        land_caution(&mut cat, &a.entry.id);
        cat.apply(
            &a.entry.id,
            Event::Allow {
                face: Face::Cli,
                force: false,
                require_layer_b: false,
                sidecar_present: false,
                latest_high: false,
            },
        )
        .unwrap();
        cat.apply(&a.entry.id, Event::Revoke).unwrap();
        let b = add_http(&mut cat, "https://ex.com/mcp", "One");
        assert!(!b.idempotent);
        assert_ne!(a.entry.id, b.entry.id);
        assert!(b.entry.slug.contains("-2") || b.entry.slug != a.entry.slug);
    }

    #[test]
    fn unfreeze_path_persisted() {
        let mut cat = Catalog::open_memory().unwrap();
        let r = add_http(&mut cat, "https://ex.com/mcp", "Mcp");
        let id = r.entry.id.clone();
        land_caution(&mut cat, &id);
        cat.apply(
            &id,
            Event::Allow {
                face: Face::Cli,
                force: false,
                require_layer_b: false,
                sidecar_present: false,
                latest_high: false,
            },
        )
        .unwrap();
        let e = cat
            .apply(
                &id,
                Event::Enable {
                    face: Face::Cli,
                    secret_required: false,
                    secret_ok: true,
                    clean_rescan: false,
                },
            )
            .unwrap();
        assert!(e.enabled);
        assert!(!e.frozen);

        let e = cat.apply(&id, Event::PinDrift).unwrap();
        assert!(e.frozen);
        assert!(e.frozen_at.is_some());

        let err = cat
            .apply(
                &id,
                Event::Enable {
                    face: Face::Cli,
                    secret_required: false,
                    secret_ok: true,
                    clean_rescan: false,
                },
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PinDrift);

        cat.apply(
            &id,
            Event::Scan {
                face: Face::Cli,
                refresh: true,
            },
        )
        .unwrap();
        let e = cat
            .apply(
                &id,
                Event::LayerADone {
                    high: false,
                    prior: Some(TrustState::Allowed),
                },
            )
            .unwrap();
        assert_eq!(e.trust, TrustState::Allowed);
        assert!(e.frozen);

        let e = cat
            .apply(
                &id,
                Event::Enable {
                    face: Face::Cli,
                    secret_required: false,
                    secret_ok: true,
                    clean_rescan: false,
                },
            )
            .unwrap();
        assert!(e.enabled);
        assert!(!e.frozen, "pins.pinned_at >= frozen_at unfreezes");
        assert!(e.frozen_at.is_none());
    }

    #[test]
    fn mcp_scan_enabled_blocked() {
        let mut cat = Catalog::open_memory().unwrap();
        let r = add_http(&mut cat, "https://ex.com/mcp", "Mcp");
        let id = r.entry.id.clone();
        land_caution(&mut cat, &id);
        cat.apply(
            &id,
            Event::Allow {
                face: Face::Cli,
                force: false,
                require_layer_b: false,
                sidecar_present: false,
                latest_high: false,
            },
        )
        .unwrap();
        cat.apply(
            &id,
            Event::Enable {
                face: Face::Mcp,
                secret_required: false,
                secret_ok: true,
                clean_rescan: false,
            },
        )
        .unwrap();
        let err = cat
            .apply(
                &id,
                Event::Scan {
                    face: Face::Mcp,
                    refresh: false,
                },
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::AlreadyEnabled);
    }

    #[test]
    fn record_scan_honesty() {
        let mut cat = Catalog::open_memory().unwrap();
        let r = add_http(&mut cat, "https://ex.com/mcp", "Mcp");
        cat.record_scan(
            &r.entry.id,
            ScanRow {
                mode: ScanMode::RustStatic,
                sidecar: "missing",
                rec: Recommendation::Incomplete,
                safe: None,
                llm_used: false,
                report_json: r#"{"recommendation":"incomplete","sidecar":"missing","safe_to_install":null}"#,
            },
        )
        .unwrap();
        let n: i64 = cat
            .conn
            .query_row("SELECT COUNT(*) FROM scans", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
        let safe: Option<i32> = cat
            .conn
            .query_row("SELECT safe_to_install FROM scans", [], |r| r.get(0))
            .unwrap();
        assert!(safe.is_none());
    }

    #[test]
    fn unique_live_origin_allows_revoked() {
        let mut cat = Catalog::open_memory().unwrap();
        let a = add_http(&mut cat, "https://ex.com/a", "A");
        land_caution(&mut cat, &a.entry.id);
        let e = cat.apply(&a.entry.id, Event::Revoke).unwrap();
        assert_eq!(e.trust, TrustState::Revoked);
        let b = add_http(&mut cat, "https://ex.com/a", "A");
        assert_ne!(a.entry.id, b.entry.id);
        assert_eq!(b.entry.trust, TrustState::Discovered);
    }
}
