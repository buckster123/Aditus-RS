//! Canonical origin URLs. Pure; no network.

use url::Url;

use crate::error::{AditusError, ErrorCode};
use crate::pack::is_pack_src;
use crate::types::ArtifactKind;

/// Lowercase host, strip default ports, strip trailing slash. Scheme is kept
/// (`http` vs `https`) so D26 `allow_http` can pin an http origin.
pub fn canonicalize_origin(raw: &str) -> Result<String, AditusError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AditusError::new(ErrorCode::InvalidOrigin, "empty origin"));
    }
    if is_pack_src(trimmed) && (trimmed.starts_with("npm:") || trimmed.starts_with("pypi:")) {
        return crate::pack::parse_spec(trimmed).map(|s| match s {
            crate::pack::PackSpec::Npm { name, version } => format!("npm:{name}@{version}"),
            crate::pack::PackSpec::Pypi { name, version } => format!("pypi:{name}=={version}"),
            crate::pack::PackSpec::Http { url, .. } => url,
        });
    }
    let url = Url::parse(trimmed)
        .map_err(|e| AditusError::new(ErrorCode::InvalidOrigin, format!("not a URL: {e}")))?;
    match url.scheme() {
        "http" | "https" | "file" => {}
        other => {
            return Err(AditusError::new(
                ErrorCode::InvalidOrigin,
                format!("unsupported scheme {other}"),
            ));
        }
    }
    if url.scheme() == "file" {
        return Ok(format!("file://{}", url.path()));
    }
    let host = url
        .host_str()
        .ok_or_else(|| AditusError::new(ErrorCode::InvalidOrigin, "missing host"))?
        .to_ascii_lowercase();
    let default_port = matches!(
        (url.scheme(), url.port()),
        ("http", Some(80)) | ("https", Some(443)) | (_, None)
    );
    let port = if default_port { None } else { url.port() };
    let mut path = url.path().to_string();
    if path != "/" && path.ends_with('/') {
        path.pop();
    }
    if path == "/" {
        path.clear();
    }
    let mut out = format!("{}://{}", url.scheme(), host);
    if let Some(p) = port {
        out.push(':');
        out.push_str(&p.to_string());
    }
    out.push_str(&path);
    if let Some(q) = url.query() {
        out.push('?');
        out.push_str(q);
    }
    Ok(out)
}

pub fn origin_is_file(raw: &str) -> bool {
    if is_pack_src(raw) {
        return false;
    }
    raw.starts_with("file:") || (!raw.contains("://") && !raw.starts_with("http"))
}

/// Cheap URL-shape guess for `kind=auto`. Worker still fail-closes on mismatch.
pub fn infer_kind(raw: &str) -> ArtifactKind {
    let l = raw.to_ascii_lowercase();
    if is_pack_src(raw) {
        ArtifactKind::StdioMcp
    } else if l.ends_with(".json")
        || l.ends_with(".yaml")
        || l.ends_with(".yml")
        || l.contains("openapi")
        || l.contains("swagger")
    {
        ArtifactKind::Openapi
    } else if origin_is_file(raw)
        || l.ends_with(".git")
        || l.ends_with(".zip")
        || l.ends_with("skill.md")
        || l.contains("github.com/")
        || l.contains("gitlab.com/")
    {
        ArtifactKind::Skill
    } else {
        ArtifactKind::HttpMcp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ArtifactKind;

    #[test]
    fn lowercases_host_strips_slash_and_default_port() {
        assert_eq!(
            canonicalize_origin("https://Example.COM:443/foo/").unwrap(),
            "https://example.com/foo"
        );
        assert_eq!(
            canonicalize_origin("http://example.com:80/").unwrap(),
            "http://example.com"
        );
        assert_eq!(
            canonicalize_origin("https://example.com:8443/x").unwrap(),
            "https://example.com:8443/x"
        );
    }

    #[test]
    fn file_scheme() {
        assert_eq!(
            canonicalize_origin("file:///tmp/skill.md").unwrap(),
            "file:///tmp/skill.md"
        );
        assert!(origin_is_file("file:///tmp/x"));
        assert!(origin_is_file("/tmp/x"));
        assert!(!origin_is_file("https://ex.com"));
        assert!(!origin_is_file("npm:@a/b@1.0.0"));
        assert!(!origin_is_file("pypi:foo==1.0.0"));
    }

    #[test]
    fn infer_kind_from_shape() {
        assert_eq!(
            infer_kind("https://ex.com/openapi.json"),
            ArtifactKind::Openapi
        );
        assert_eq!(
            infer_kind("https://github.com/a/b.git"),
            ArtifactKind::Skill
        );
        assert_eq!(infer_kind("https://mcp.example/sse"), ArtifactKind::HttpMcp);
        assert_eq!(infer_kind("npm:@x/y@1.0.0"), ArtifactKind::StdioMcp);
        assert_eq!(
            infer_kind("https://registry.npmjs.org/x/-/x-1.0.0.tgz"),
            ArtifactKind::StdioMcp
        );
    }

    #[test]
    fn rejects_empty_and_unknown_scheme() {
        assert_eq!(
            canonicalize_origin("").unwrap_err().code,
            ErrorCode::InvalidOrigin
        );
        assert_eq!(
            canonicalize_origin("ftp://x").unwrap_err().code,
            ErrorCode::InvalidOrigin
        );
    }
}
