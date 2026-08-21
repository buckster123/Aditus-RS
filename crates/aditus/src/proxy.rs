//! `aditus_call` argument stripping + enable/pin gates. I/O stays in jobs/ops.

use regex::Regex;
use serde_json::{Map, Value};

use crate::catalog::Entry;
use crate::error::{AditusError, ErrorCode};
use crate::types::ArtifactKind;

/// Drop keys that look like secrets. Returns the names dropped (no values).
pub fn strip_secret_args(args: &Value) -> (Value, Vec<String>) {
    let re = secret_key_re();
    match args {
        Value::Object(map) => {
            let mut out = Map::new();
            let mut dropped = Vec::new();
            for (k, v) in map {
                if re.is_match(k) {
                    dropped.push(k.clone());
                } else {
                    out.insert(k.clone(), v.clone());
                }
            }
            (Value::Object(out), dropped)
        }
        other => (other.clone(), Vec::new()),
    }
}

fn secret_key_re() -> Regex {
    Regex::new(r"(?i)authorization|api[_-]?key|token|secret|password").expect("regex")
}

/// Shared preflight for `aditus_call`. Does not talk to the network.
pub fn call_preflight(entry: &Entry) -> Result<(), AditusError> {
    if entry.kind == ArtifactKind::Skill {
        return Err(AditusError::new(
            ErrorCode::KindIsSkill,
            "skills are not callable; use aditus_skill_get",
        ));
    }
    if entry.trust != crate::types::TrustState::Allowed {
        return Err(AditusError::new(
            ErrorCode::TrustNotAllowable,
            "call requires trust=allowed",
        ));
    }
    if !entry.enabled {
        return Err(AditusError::new(
            ErrorCode::NotEnabled,
            "entry is not enabled",
        ));
    }
    if entry.frozen {
        return Err(AditusError::new(
            ErrorCode::Frozen,
            "entry is frozen; CLI --refresh then enable",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{AuthScheme, TrustState};
    use serde_json::json;

    fn entry(kind: ArtifactKind, trust: TrustState, enabled: bool, frozen: bool) -> Entry {
        Entry {
            id: "1".into(),
            slug: "x".into(),
            kind,
            title: "t".into(),
            origin_url: "https://ex.com".into(),
            description_sanitized: String::new(),
            tags: String::new(),
            git_ref: None,
            trust,
            enabled,
            frozen,
            frozen_at: None,
            frozen_reason: None,
            writes_enabled: false,
            allow_http: false,
            allow_private: false,
            auth_scheme: AuthScheme::None,
            secret_id: None,
            auth_configured: false,
            created_at: String::new(),
            updated_at: String::new(),
            note: None,
        }
    }

    #[test]
    fn strips_token_keys_keeps_others() {
        let (v, dropped) = strip_secret_args(&json!({
            "q": "hi",
            "Authorization": "Bearer x",
            "api_key": "k",
            "city": "oslo"
        }));
        assert_eq!(v["q"], "hi");
        assert_eq!(v["city"], "oslo");
        assert!(v.get("Authorization").is_none());
        assert!(dropped.iter().any(|k| k == "api_key"));
    }

    #[test]
    fn skill_call_refused() {
        let e = entry(ArtifactKind::Skill, TrustState::Allowed, true, false);
        assert_eq!(call_preflight(&e).unwrap_err().code, ErrorCode::KindIsSkill);
    }

    #[test]
    fn not_enabled_refused() {
        let e = entry(ArtifactKind::HttpMcp, TrustState::Allowed, false, false);
        assert_eq!(call_preflight(&e).unwrap_err().code, ErrorCode::NotEnabled);
    }
}
