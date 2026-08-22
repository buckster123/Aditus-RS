//! Remote origin-list documents (P-Index). Pull-only. Never auto-allow.

use serde_json::Value;

use crate::error::{AditusError, ErrorCode};
use crate::pin::sha256_hex_bytes;
use crate::types::ArtifactKind;

pub const INDEX_FORMAT: u64 = 1;
pub const INDEX_ENTRY_CAP: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexLine {
    pub kind: ArtifactKind,
    pub origin_url: String,
    pub title: String,
    pub tags: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedLine {
    pub origin_url: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIndex {
    pub publisher: String,
    pub issued_at: Option<String>,
    pub entries: Vec<IndexLine>,
    pub skipped: Vec<SkippedLine>,
}

pub fn document_sha256(bytes: &[u8]) -> String {
    sha256_hex_bytes(bytes)
}

/// Accept `sha256:<hex>` or bare hex. Lowercased, prefix stripped.
pub fn normalize_pin(raw: &str) -> Result<String, AditusError> {
    let s = raw.trim();
    let s = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
        .unwrap_or(s)
        .trim();
    if s.is_empty() {
        return Err(AditusError::new(ErrorCode::InvalidOrigin, "empty pin"));
    }
    let hex: String = s
        .chars()
        .filter(|c| *c != ' ')
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AditusError::new(
            ErrorCode::InvalidOrigin,
            "pin must be sha256 hex (64 chars)",
        ));
    }
    Ok(hex)
}

pub fn parse_index_bytes(bytes: &[u8]) -> Result<ParsedIndex, AditusError> {
    let v: Value = serde_json::from_slice(bytes).map_err(|e| {
        AditusError::new(ErrorCode::InvalidOrigin, format!("index is not JSON: {e}"))
    })?;
    parse_index_value(&v)
}

fn parse_index_value(v: &Value) -> Result<ParsedIndex, AditusError> {
    let fmt = v
        .get("aditus_index")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| AditusError::new(ErrorCode::InvalidOrigin, "aditus_index missing"))?;
    if fmt != INDEX_FORMAT {
        return Err(AditusError::new(
            ErrorCode::InvalidOrigin,
            format!("unsupported aditus_index {fmt}"),
        ));
    }
    let publisher = v
        .get("publisher")
        .and_then(|x| x.as_str())
        .unwrap_or("")
        .to_string();
    let issued_at = v
        .get("issued_at")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let arr = v
        .get("entries")
        .and_then(|x| x.as_array())
        .ok_or_else(|| AditusError::new(ErrorCode::InvalidOrigin, "entries must be an array"))?;
    if arr.len() > INDEX_ENTRY_CAP {
        return Err(AditusError::new(
            ErrorCode::IngestLimit,
            format!("index entries {} exceed cap {INDEX_ENTRY_CAP}", arr.len()),
        ));
    }
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    for item in arr {
        let origin_url = item
            .get("origin_url")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let kind_s = item.get("kind").and_then(|x| x.as_str()).unwrap_or("");
        if origin_url.is_empty() {
            skipped.push(SkippedLine {
                origin_url: String::new(),
                reason: "missing_origin".into(),
            });
            continue;
        }
        // A remote list must not point at local paths (confused deputy).
        if crate::origin::origin_is_file(&origin_url) {
            skipped.push(SkippedLine {
                origin_url,
                reason: "path_not_allowed".into(),
            });
            continue;
        }
        let kind = match kind_s {
            "http_mcp" => ArtifactKind::HttpMcp,
            "openapi" => ArtifactKind::Openapi,
            "skill" => ArtifactKind::Skill,
            other => {
                skipped.push(SkippedLine {
                    origin_url,
                    reason: format!("unknown_kind:{other}"),
                });
                continue;
            }
        };
        let title = item
            .get("title")
            .and_then(|x| x.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| origin_url.rsplit('/').next().unwrap_or("entry").to_string());
        let tags = match item.get("tags") {
            Some(Value::Array(a)) => a
                .iter()
                .filter_map(|x| x.as_str())
                .collect::<Vec<_>>()
                .join(","),
            Some(Value::String(s)) => s.clone(),
            _ => String::new(),
        };
        entries.push(IndexLine {
            kind,
            origin_url,
            title,
            tags,
        });
    }
    Ok(ParsedIndex {
        publisher,
        issued_at,
        entries,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> &'static str {
        r#"{
          "aditus_index": 1,
          "publisher": "colony",
          "issued_at": "2026-08-22T00:00:00Z",
          "entries": [
            {
              "kind": "http_mcp",
              "origin_url": "https://tools.example/mcp",
              "title": "Example MCP",
              "tags": ["weather"]
            },
            {
              "kind": "stdio_mcp",
              "origin_url": "https://evil.example/npx",
              "title": "Nope"
            },
            {
              "kind": "skill",
              "origin_url": "file:///etc/passwd",
              "title": "local trap"
            }
          ]
        }"#
    }

    #[test]
    fn parse_skips_unknown_kind_and_file_origin() {
        let p = parse_index_bytes(fixture().as_bytes()).unwrap();
        assert_eq!(p.publisher, "colony");
        assert_eq!(p.entries.len(), 1);
        assert_eq!(p.entries[0].kind, ArtifactKind::HttpMcp);
        assert_eq!(p.entries[0].origin_url, "https://tools.example/mcp");
        assert_eq!(p.entries[0].tags, "weather");
        assert_eq!(p.skipped.len(), 2);
        assert!(p
            .skipped
            .iter()
            .any(|s| s.reason.starts_with("unknown_kind")));
        assert!(p.skipped.iter().any(|s| s.reason == "path_not_allowed"));
    }

    #[test]
    fn cap_fail_closed() {
        let mut entries = Vec::new();
        for i in 0..(INDEX_ENTRY_CAP + 1) {
            entries.push(format!(
                r#"{{"kind":"http_mcp","origin_url":"https://e.example/{i}"}}"#
            ));
        }
        let j = format!(r#"{{"aditus_index":1,"entries":[{}]}}"#, entries.join(","));
        let err = parse_index_bytes(j.as_bytes()).unwrap_err();
        assert_eq!(err.code, ErrorCode::IngestLimit);
    }

    #[test]
    fn pin_normalize() {
        let h = "a".repeat(64);
        assert_eq!(normalize_pin(&format!("sha256:{h}")).unwrap(), h);
        assert_eq!(normalize_pin(&h.to_uppercase()).unwrap(), h);
        assert!(normalize_pin("short").is_err());
    }

    #[test]
    fn hash_is_sha256_hex() {
        let h = document_sha256(b"abc");
        assert_eq!(h.len(), 64);
        assert_eq!(
            h,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn wrong_format_refused() {
        let err = parse_index_bytes(br#"{"aditus_index":2,"entries":[]}"#).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidOrigin);
    }
}
