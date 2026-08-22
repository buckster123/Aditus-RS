//! Aditus-RS core library.
//!
//! Types, trust state machine, and SQLite catalog. Faces (`aditus-mcp` / `aditus-cli` /
//! `aditus-api`) are thin adapters over this crate. See `docs/design.md` and
//! `docs/CHARTER.md`.

mod catalog;
mod config;
mod error;
mod git_clone;
mod http_mcp;
mod http_token;
mod index;
mod ingest;
mod jail;
mod jobs;
mod openapi;
pub mod ops;
mod origin;
mod pack;
mod pin;
mod proxy;
mod sanitize;
mod scan_a;
mod scan_b;
pub mod secrets;
mod skill;
mod slug;
mod ssrf;
mod state;
mod stdio;
mod stdio_client;
mod types;

pub use catalog::{
    AddOpts, AddResult, AuditRow, Catalog, Entry, IndexRow, ListFilter, PinRow, ScanJob, ScanRow,
    ScanSnapshot, StdioCmd,
};
pub use config::{confine_path, load_knobs_file, ssrf_policy, AditusPaths};
pub use error::{AditusError, ErrorCode};
pub use git_clone::{clone_shallow, ingest_git, ClonePins};
pub use http_mcp::{HttpMcpClient, PROTOCOL_TRY};
pub use http_token::{load_or_mint, token_eq};
pub use index::{
    document_sha256, normalize_pin, parse_index_bytes, IndexLine, ParsedIndex, INDEX_ENTRY_CAP,
    INDEX_FORMAT,
};
pub use ingest::IngestCaps;
pub use jail::{
    feature_compiled as jail_feature_compiled, spawn_preflight,
    system_check_fields as jail_system_check,
};
pub use jobs::{is_terminal, pump_once, pump_until_idle, pump_until_terminal, PumpCtx};
pub use openapi::{
    build_url, first_usable_server, import_spec, writes_gate, OpenApiImport, OpenApiOp, SpecDialect,
};
pub use origin::{canonicalize_origin, infer_kind, origin_is_file};
pub use pack::{is_pack_src, parse_integrity, parse_spec, PackSpec};
pub use pin::{sha256_hex_bytes, spec_sha256, tools_list_hash, ToolPin};
pub use proxy::{call_preflight, strip_secret_args};
pub use sanitize::{
    sanitize_param_desc, sanitize_text, sanitize_tool_name, Sanitized, PARAM_DESC_CAP,
    SANITIZER_VERSION,
};
pub use scan_a::{
    ingest_limit_finding, kind_applies, scan_openapi_text, scan_skill, scan_tools, LayerAReport,
    ToolDraft,
};
pub use scan_b::{merge_scans, CliSpector, CombinedScan, MissingSpector, Spector, SpectorOutcome};
pub use skill::{
    ingest_dir, ingest_zip, land_skill, parse_skill_md, scan_report_json, sidecar_missing_json,
    skill_get, store_object, SkillBundle, SkillComponent, SkillDoc, SkillGet,
};
pub use slug::{slug_from, slug_with_generation};
pub use ssrf::{is_blocked_ip, same_host, ssrf_check, SsrfPolicy};
pub use state::{apply, Event, Transition};
pub use stdio::{infer_runtime, refuse_supervisor, resolve_spec, StdioRuntime, StdioSpec};
pub use types::{
    ArtifactKind, AuthScheme, EntryView, Face, Finding, FindingId, JobKind, JobStatus,
    Recommendation, ScanMode, Severity, TrustState,
};
