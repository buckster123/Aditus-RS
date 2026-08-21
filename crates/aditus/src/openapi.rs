//! OpenAPI 3.0 import. 3.1 is a stated degrade, never a panic.

use serde_json::Value;
use url::Url;

use crate::error::{AditusError, ErrorCode};
use crate::pin::spec_sha256;
use crate::scan_a::{scan_openapi_text, LayerAReport};
use crate::ssrf::{ssrf_check, SsrfPolicy};
use crate::types::{Finding, FindingId, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecDialect {
    V30,
    V31Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApiOp {
    pub tool_name: String,
    pub operation_id: Option<String>,
    pub method: String,
    pub path: String,
    pub mutating: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenApiServer {
    pub url: String,
    pub refused: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OpenApiImport {
    pub dialect: SpecDialect,
    pub spec_sha256: String,
    pub ops: Vec<OpenApiOp>,
    pub servers: Vec<OpenApiServer>,
    pub report: LayerAReport,
    pub oauth_only: bool,
}

pub fn import_spec(
    bytes: &[u8],
    spec_base: Option<&str>,
    policy: SsrfPolicy,
) -> Result<OpenApiImport, AditusError> {
    let hash = spec_sha256(bytes);
    let text = String::from_utf8_lossy(bytes);
    let v = match parse_value(bytes) {
        Ok(v) => v,
        Err(_) if is_openapi_31(&text) => {
            return Ok(unsupported_31(hash, &text, policy));
        }
        Err(e) => return Err(e),
    };
    if v.get("openapi")
        .and_then(|x| x.as_str())
        .is_some_and(|ver| ver.starts_with("3.1"))
    {
        return Ok(unsupported_31(hash, &text, policy));
    }
    let server_urls = collect_servers(&v, spec_base);
    let url_refs: Vec<&str> = server_urls.iter().map(|s| s.as_str()).collect();
    let report = scan_openapi_text(&text, &url_refs, policy);
    let servers: Vec<OpenApiServer> = server_urls
        .into_iter()
        .map(|url| match ssrf_check(&url, policy) {
            Ok(()) => OpenApiServer {
                url,
                refused: false,
                reason: None,
            },
            Err(e) => OpenApiServer {
                url,
                refused: true,
                reason: Some(e.message),
            },
        })
        .collect();
    let mut ops = collect_ops(&v);
    uniquify_tool_names(&mut ops);
    let oauth_only = looks_oauth_only(&v);
    Ok(OpenApiImport {
        dialect: SpecDialect::V30,
        spec_sha256: hash,
        ops,
        servers,
        report,
        oauth_only,
    })
}

pub fn first_usable_server(servers: &[OpenApiServer]) -> Option<&str> {
    servers.iter().find(|s| !s.refused).map(|s| s.url.as_str())
}

pub fn writes_gate(mutating: bool, writes_enabled: bool) -> Result<(), AditusError> {
    if mutating && !writes_enabled {
        return Err(AditusError::new(
            ErrorCode::WritesDisabled,
            "mutating OpenAPI op requires CLI writes enable",
        ));
    }
    Ok(())
}

/// Join pinned server + path. Reject `..`, absolute URLs, scheme-relative.
pub fn build_url(
    server: &str,
    path: &str,
    path_params: &[(&str, &str)],
) -> Result<String, AditusError> {
    if path.contains("..") {
        return Err(AditusError::new(ErrorCode::Ssrf, "path contains .."));
    }
    if path.starts_with("http://") || path.starts_with("https://") || path.starts_with("//") {
        return Err(AditusError::new(ErrorCode::Ssrf, "absolute path param"));
    }
    let mut p = path.to_string();
    for (k, v) in path_params {
        if v.contains("..") || v.contains("://") || v.starts_with("//") {
            return Err(AditusError::new(ErrorCode::Ssrf, "unsafe path param"));
        }
        p = p.replace(&format!("{{{k}}}"), v);
    }
    let base = if server.ends_with('/') {
        server.to_string()
    } else {
        format!("{server}/")
    };
    let rel = p.trim_start_matches('/');
    Url::parse(&base)
        .map_err(|e| AditusError::new(ErrorCode::InvalidOrigin, e.to_string()))?
        .join(rel)
        .map(|u| u.to_string())
        .map_err(|e| AditusError::new(ErrorCode::InvalidOrigin, e.to_string()))
}

fn unsupported_31(hash: String, text: &str, policy: SsrfPolicy) -> OpenApiImport {
    let mut report = scan_openapi_text(text, &[], policy);
    report.push(Finding::new(
        FindingId::AuthUnsupported,
        Severity::Medium,
        "spec_dialect=3.1_unsupported",
    ));
    OpenApiImport {
        dialect: SpecDialect::V31Unsupported,
        spec_sha256: hash,
        ops: Vec::new(),
        servers: Vec::new(),
        report,
        oauth_only: false,
    }
}

fn parse_value(bytes: &[u8]) -> Result<Value, AditusError> {
    if let Ok(v) = serde_json::from_slice::<Value>(bytes) {
        return Ok(v);
    }
    serde_yaml::from_slice::<Value>(bytes)
        .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("openapi parse: {e}")))
}

fn is_openapi_31(text: &str) -> bool {
    let t = text.trim_start();
    t.contains("\"openapi\"") && t.contains("3.1")
        || t.lines().any(|l| {
            let l = l.trim();
            l.starts_with("openapi:") && l.contains("3.1")
        })
}

fn collect_servers(v: &Value, spec_base: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(arr) = v.get("servers").and_then(|s| s.as_array()) {
        for s in arr {
            if let Some(url) = s.get("url").and_then(|u| u.as_str()) {
                out.push(resolve_server(url, spec_base));
            }
        }
    }
    if out.is_empty() {
        if let Some(b) = spec_base {
            if let Ok(u) = Url::parse(b) {
                let mut origin = format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""));
                if let Some(p) = u.port() {
                    origin.push(':');
                    origin.push_str(&p.to_string());
                }
                out.push(origin);
            }
        }
    }
    out
}

fn resolve_server(url: &str, spec_base: Option<&str>) -> String {
    if url.starts_with("http://") || url.starts_with("https://") {
        return url.trim_end_matches('/').to_string();
    }
    if let Some(b) = spec_base {
        if let Ok(base) = Url::parse(b) {
            if let Ok(j) = base.join(url) {
                return j.to_string().trim_end_matches('/').to_string();
            }
        }
    }
    url.to_string()
}

fn collect_ops(v: &Value) -> Vec<OpenApiOp> {
    let mut ops = Vec::new();
    let Some(paths) = v.get("paths").and_then(|p| p.as_object()) else {
        return ops;
    };
    for (path, item) in paths {
        let Some(item) = item.as_object() else {
            continue;
        };
        if item.contains_key("callbacks") {
            // still ignored; scan_openapi_text already flagged
        }
        for method in ["get", "post", "put", "patch", "delete", "head", "options"] {
            let Some(op) = item.get(method) else { continue };
            let operation_id = op
                .get("operationId")
                .and_then(|x| x.as_str())
                .map(|s| s.to_string());
            let mutating = matches!(method, "post" | "put" | "patch" | "delete");
            let tool_name = operation_id
                .as_deref()
                .and_then(sanitize_ident)
                .unwrap_or_else(|| fallback_name(method, path));
            ops.push(OpenApiOp {
                tool_name,
                operation_id,
                method: method.to_ascii_uppercase(),
                path: path.clone(),
                mutating,
            });
        }
    }
    ops
}

fn uniquify_tool_names(ops: &mut [OpenApiOp]) {
    let mut seen: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
    for op in ops.iter_mut() {
        let n = seen.entry(op.tool_name.clone()).or_insert(0);
        *n += 1;
        if *n > 1 {
            op.tool_name = format!("{}_{n}", op.tool_name);
        }
    }
}

fn sanitize_ident(raw: &str) -> Option<String> {
    let mut out = String::new();
    for c in raw.chars() {
        if out.is_empty() {
            if c.is_ascii_alphabetic() {
                out.push(c.to_ascii_lowercase());
            }
        } else if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if c == '_' || c == '-' {
            out.push('_');
        }
        if out.len() >= 64 {
            break;
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn fallback_name(method: &str, path: &str) -> String {
    let slug: String = path
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let mut s = format!("{method}_{slug}");
    s.truncate(64);
    s
}

fn looks_oauth_only(v: &Value) -> bool {
    let Some(schemes) = v
        .pointer("/components/securitySchemes")
        .and_then(|s| s.as_object())
    else {
        return false;
    };
    if schemes.is_empty() {
        return false;
    }
    schemes.values().all(|s| {
        matches!(
            s.get("type").and_then(|t| t.as_str()),
            Some("oauth2" | "openIdConnect")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC: &str = r#"{
      "openapi": "3.0.3",
      "info": {"title": "t", "version": "1"},
      "servers": [
        {"url": "https://8.8.8.8/api"},
        {"url": "http://169.254.169.254/"}
      ],
      "paths": {
        "/pets": {
          "get": {"operationId": "listPets"},
          "post": {"operationId": "createPets"}
        },
        "/pets/{id}": {
          "delete": {"operationId": "deletePet"}
        }
      }
    }"#;

    #[test]
    fn import_json_ssrf_and_mutating() {
        let imp = import_spec(SPEC.as_bytes(), None, SsrfPolicy::default()).unwrap();
        assert_eq!(imp.dialect, SpecDialect::V30);
        assert_eq!(imp.ops.len(), 3);
        let get = imp.ops.iter().find(|o| o.method == "GET").unwrap();
        assert!(!get.mutating);
        assert_eq!(get.tool_name, "listpets");
        let post = imp.ops.iter().find(|o| o.method == "POST").unwrap();
        assert!(post.mutating);
        assert!(imp
            .servers
            .iter()
            .any(|s| s.refused && s.url.contains("169.254")));
        assert!(first_usable_server(&imp.servers)
            .unwrap()
            .contains("8.8.8.8"));
        writes_gate(true, false).unwrap_err();
        writes_gate(true, true).unwrap();
        writes_gate(false, false).unwrap();
    }

    #[test]
    fn openapi_31_is_degrade() {
        let spec = "openapi: 3.1.0\ninfo: {title: t, version: \"1\"}\n";
        let imp = import_spec(spec.as_bytes(), None, SsrfPolicy::default()).unwrap();
        assert_eq!(imp.dialect, SpecDialect::V31Unsupported);
        assert!(imp.ops.is_empty());
    }

    #[test]
    fn yaml_3_0() {
        let spec = r#"
openapi: 3.0.0
info: {title: t, version: "1"}
servers: [{url: "https://8.8.8.8"}]
paths:
  /ping:
    get:
      operationId: ping
"#;
        let imp = import_spec(spec.as_bytes(), None, SsrfPolicy::default()).unwrap();
        assert_eq!(imp.ops.len(), 1);
        assert_eq!(imp.ops[0].tool_name, "ping");
    }

    #[test]
    fn build_url_rejects_dotdot() {
        assert!(build_url("https://ex.com/api", "/../secret", &[]).is_err());
        let u = build_url("https://ex.com/api", "/pets/{id}", &[("id", "3")]).unwrap();
        assert!(u.ends_with("/pets/3"));
    }
}
