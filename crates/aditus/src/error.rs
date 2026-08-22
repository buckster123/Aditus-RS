//! Honest error codes. Tool failures carry `code`; never a fake success.

use std::fmt;

/// Wire/code string from the contract (`pin_drift`, `already_enabled`, …).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    PinDrift,
    TrustNotAllowable,
    IncompleteScan,
    SecretMissing,
    AlreadyEnabled,
    Denied,
    Revoked,
    CliOnly,
    NotFound,
    PathNotAllowed,
    Ssrf,
    IllegalTransition,
    InvalidOrigin,
    ServerUnspecified,
    WritesDisabled,
    KindIsSkill,
    IdempotentRefreshBlocked,
    IngestLimit,
    Upstream,
    Db,
    NotEnabled,
    Frozen,
    ToolUnknown,
    RateLimited,
    NotImplemented,
    NotCompiled,
    JailUnsupported,
    UntrustedSupervisor,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PinDrift => "pin_drift",
            Self::TrustNotAllowable => "trust_not_allowable",
            Self::IncompleteScan => "incomplete_scan",
            Self::SecretMissing => "secret_missing",
            Self::AlreadyEnabled => "already_enabled",
            Self::Denied => "denied",
            Self::Revoked => "revoked",
            Self::CliOnly => "cli_only",
            Self::NotFound => "not_found",
            Self::PathNotAllowed => "path_not_allowed",
            Self::Ssrf => "ssrf",
            Self::IllegalTransition => "illegal_transition",
            Self::InvalidOrigin => "invalid_origin",
            Self::ServerUnspecified => "server_unspecified",
            Self::WritesDisabled => "writes_disabled",
            Self::KindIsSkill => "kind_is_skill",
            Self::IdempotentRefreshBlocked => "already_enabled",
            Self::IngestLimit => "ingest_limit",
            Self::Upstream => "upstream",
            Self::Db => "db",
            Self::NotEnabled => "not_enabled",
            Self::Frozen => "frozen",
            Self::ToolUnknown => "tool_unknown",
            Self::RateLimited => "rate_limited",
            Self::NotImplemented => "not_implemented",
            Self::NotCompiled => "not_compiled",
            Self::JailUnsupported => "jail_unsupported",
            Self::UntrustedSupervisor => "untrusted_supervisor",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{code}: {message}")]
pub struct AditusError {
    pub code: ErrorCode,
    pub message: String,
}

impl AditusError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn kind(&self) -> ErrorCode {
        self.code
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "error": self.message,
            "code": self.code.as_str()
        })
    }

    /// CLI: 1 = policy/scan block, 2 = usage/infra.
    pub fn exit_code(&self) -> i32 {
        match self.code {
            ErrorCode::InvalidOrigin
            | ErrorCode::NotFound
            | ErrorCode::Db
            | ErrorCode::Upstream
            | ErrorCode::NotImplemented
            | ErrorCode::IllegalTransition => 2,
            _ => 1,
        }
    }
}

impl From<rusqlite::Error> for AditusError {
    fn from(e: rusqlite::Error) -> Self {
        Self::new(ErrorCode::Db, e.to_string())
    }
}

impl From<url::ParseError> for AditusError {
    fn from(e: url::ParseError) -> Self {
        Self::new(ErrorCode::InvalidOrigin, e.to_string())
    }
}
