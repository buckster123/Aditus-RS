//! Shared enums and row snapshots. Serialization is snake_case on the wire.

use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{AditusError, ErrorCode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    HttpMcp,
    Openapi,
    Skill,
    StdioMcp,
}

impl ArtifactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HttpMcp => "http_mcp",
            Self::Openapi => "openapi",
            Self::Skill => "skill",
            Self::StdioMcp => "stdio_mcp",
        }
    }
}

impl FromStr for ArtifactKind {
    type Err = AditusError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "http_mcp" => Ok(Self::HttpMcp),
            "openapi" => Ok(Self::Openapi),
            "skill" => Ok(Self::Skill),
            "stdio_mcp" => Ok(Self::StdioMcp),
            other => Err(AditusError::new(
                ErrorCode::IllegalTransition,
                format!("unknown kind {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    Discovered,
    Scanning,
    Quarantined,
    Caution,
    Allowed,
    Denied,
    Revoked,
}

impl TrustState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Discovered => "discovered",
            Self::Scanning => "scanning",
            Self::Quarantined => "quarantined",
            Self::Caution => "caution",
            Self::Allowed => "allowed",
            Self::Denied => "denied",
            Self::Revoked => "revoked",
        }
    }
}

impl FromStr for TrustState {
    type Err = AditusError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "discovered" => Ok(Self::Discovered),
            "scanning" => Ok(Self::Scanning),
            "quarantined" => Ok(Self::Quarantined),
            "caution" => Ok(Self::Caution),
            "allowed" => Ok(Self::Allowed),
            "denied" => Ok(Self::Denied),
            "revoked" => Ok(Self::Revoked),
            other => Err(AditusError::new(
                ErrorCode::IllegalTransition,
                format!("unknown trust {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScanMode {
    RustStatic,
    SkillspectorStatic,
    SkillspectorLlm,
}

impl ScanMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RustStatic => "rust_static",
            Self::SkillspectorStatic => "skillspector_static",
            Self::SkillspectorLlm => "skillspector_llm",
        }
    }
}

impl FromStr for ScanMode {
    type Err = AditusError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "rust_static" => Ok(Self::RustStatic),
            "skillspector_static" => Ok(Self::SkillspectorStatic),
            "skillspector_llm" => Ok(Self::SkillspectorLlm),
            other => Err(AditusError::new(
                ErrorCode::IllegalTransition,
                format!("unknown scan_mode {other}"),
            )),
        }
    }
}

/// Ours plus NVIDIA's three. `Incomplete` is Aditus-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recommendation {
    Safe,
    Caution,
    DoNotInstall,
    Incomplete,
}

impl Recommendation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Caution => "caution",
            Self::DoNotInstall => "do_not_install",
            Self::Incomplete => "incomplete",
        }
    }

    /// Map SkillSpector `SAFE|CAUTION|DO_NOT_INSTALL`. Unknown → Incomplete.
    pub fn from_skillspector(s: &str) -> Self {
        match s {
            "SAFE" | "safe" => Self::Safe,
            "CAUTION" | "caution" => Self::Caution,
            "DO_NOT_INSTALL" | "do_not_install" => Self::DoNotInstall,
            _ => Self::Incomplete,
        }
    }
}

impl FromStr for Recommendation {
    type Err = AditusError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "safe" => Ok(Self::Safe),
            "caution" => Ok(Self::Caution),
            "do_not_install" => Ok(Self::DoNotInstall),
            "incomplete" => Ok(Self::Incomplete),
            other => Err(AditusError::new(
                ErrorCode::IllegalTransition,
                format!("unknown recommendation {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Face {
    Cli,
    Api,
    Mcp,
    System,
}

impl Face {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cli => "cli",
            Self::Api => "api",
            Self::Mcp => "mcp",
            Self::System => "system",
        }
    }

    pub fn is_operator(self) -> bool {
        matches!(self, Self::Cli | Self::Api)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobKind {
    Ingest,
    ScanA,
    ScanB,
}

impl JobKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ingest => "ingest",
            Self::ScanA => "scan_a",
            Self::ScanB => "scan_b",
        }
    }
}

impl FromStr for JobKind {
    type Err = AditusError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "ingest" => Ok(Self::Ingest),
            "scan_a" => Ok(Self::ScanA),
            "scan_b" => Ok(Self::ScanB),
            other => Err(AditusError::new(
                ErrorCode::IllegalTransition,
                format!("unknown job kind {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Done,
    Failed,
}

impl JobStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
}

impl FromStr for JobStatus {
    type Err = AditusError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "queued" => Ok(Self::Queued),
            "running" => Ok(Self::Running),
            "done" => Ok(Self::Done),
            "failed" => Ok(Self::Failed),
            other => Err(AditusError::new(
                ErrorCode::IllegalTransition,
                format!("unknown job status {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthScheme {
    None,
    Bearer,
    ApiKeyHeader,
    ApiKeyQuery,
    Basic,
}

impl AuthScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bearer => "bearer",
            Self::ApiKeyHeader => "api_key_header",
            Self::ApiKeyQuery => "api_key_query",
            Self::Basic => "basic",
        }
    }

    pub fn requires_secret(self) -> bool {
        !matches!(self, Self::None)
    }
}

impl FromStr for AuthScheme {
    type Err = AditusError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "none" | "" => Ok(Self::None),
            "bearer" => Ok(Self::Bearer),
            "api_key_header" => Ok(Self::ApiKeyHeader),
            "api_key_query" => Ok(Self::ApiKeyQuery),
            "basic" => Ok(Self::Basic),
            other => Err(AditusError::new(
                ErrorCode::IllegalTransition,
                format!("unknown auth_scheme {other}"),
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    High,
    Medium,
    Low,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Layer A finding ids. Overlap SkillSpector where we share a detector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FindingId {
    Tp1,
    Tp2,
    HiddenPayload,
    Sc2,
    HasExecutableScripts,
    IngestLimit,
    OpenapiCallbacksPresent,
    AuthUnsupported,
    SsrfServer,
}

impl FindingId {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tp1 => "TP1",
            Self::Tp2 => "TP2",
            Self::HiddenPayload => "hidden_payload",
            Self::Sc2 => "SC2",
            Self::HasExecutableScripts => "has_executable_scripts",
            Self::IngestLimit => "ingest_limit",
            Self::OpenapiCallbacksPresent => "openapi_callbacks_present",
            Self::AuthUnsupported => "auth_unsupported",
            Self::SsrfServer => "ssrf_server",
        }
    }

    pub fn default_severity(self) -> Severity {
        match self {
            Self::HasExecutableScripts | Self::OpenapiCallbacksPresent | Self::AuthUnsupported => {
                Severity::Medium
            }
            Self::IngestLimit
            | Self::Tp1
            | Self::Tp2
            | Self::HiddenPayload
            | Self::Sc2
            | Self::SsrfServer => Severity::High,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: FindingId,
    pub severity: Severity,
    pub msg: String,
}

impl Finding {
    pub fn new(id: FindingId, severity: Severity, msg: impl Into<String>) -> Self {
        Self {
            id,
            severity,
            msg: msg.into(),
        }
    }
}

/// Snapshot the state machine reads. Pure; no I/O.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryView {
    pub trust: TrustState,
    pub kind: ArtifactKind,
    pub enabled: bool,
    pub frozen: bool,
    pub writes_enabled: bool,
    pub auth_scheme: AuthScheme,
    pub auth_configured: bool,
    /// `pins.pinned_at >= frozen_at` after a clean `prior_trust=allowed` landing.
    pub clean_rescan: bool,
}

impl EntryView {
    pub fn fresh(kind: ArtifactKind) -> Self {
        Self {
            trust: TrustState::Discovered,
            kind,
            enabled: false,
            frozen: false,
            writes_enabled: false,
            auth_scheme: AuthScheme::None,
            auth_configured: false,
            clean_rescan: false,
        }
    }
}
