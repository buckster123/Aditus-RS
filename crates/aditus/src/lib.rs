//! Aditus-RS core library.
//!
//! Types, trust state machine, and SQLite catalog. Faces (`aditus-mcp` / `aditus-cli` /
//! `aditus-api`) are thin adapters over this crate. See `docs/design.md` and
//! `docs/CHARTER.md`.

mod catalog;
mod error;
mod http_mcp;
mod ingest;
mod openapi;
mod origin;
mod pin;
mod sanitize;
mod scan_a;
mod slug;
mod ssrf;
mod state;
mod types;

pub use catalog::{AddOpts, AddResult, Catalog, Entry, ScanJob};
pub use error::{AditusError, ErrorCode};
pub use http_mcp::{HttpMcpClient, PROTOCOL_TRY};
pub use ingest::IngestCaps;
pub use openapi::{
    build_url, first_usable_server, import_spec, writes_gate, OpenApiImport, OpenApiOp, SpecDialect,
};
pub use origin::{canonicalize_origin, origin_is_file};
pub use pin::{sha256_hex_bytes, spec_sha256, tools_list_hash, ToolPin};
pub use sanitize::{
    sanitize_param_desc, sanitize_text, sanitize_tool_name, Sanitized, PARAM_DESC_CAP,
    SANITIZER_VERSION,
};
pub use scan_a::{
    ingest_limit_finding, kind_applies, scan_openapi_text, scan_skill, scan_tools, LayerAReport,
    ToolDraft,
};
pub use slug::{slug_from, slug_with_generation};
pub use ssrf::{is_blocked_ip, same_host, ssrf_check, SsrfPolicy};
pub use state::{apply, Event, Transition};
pub use types::{
    ArtifactKind, AuthScheme, EntryView, Face, Finding, FindingId, JobKind, JobStatus,
    Recommendation, ScanMode, Severity, TrustState,
};
