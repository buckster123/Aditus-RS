//! Integrity-pinned stdio pack fetch (PV-4). HTTPS GET + digest; never exec npm/npx/uvx.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};

use base64::Engine;
use flate2::read::GzDecoder;
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::error::{AditusError, ErrorCode};
use crate::ingest::IngestCaps;
use crate::ssrf::{same_host, ssrf_check, SsrfPolicy};
use crate::stdio::refuse_supervisor;

const TIMEOUT_SECS: u64 = 30;
const NPM_REGISTRY: &str = "https://registry.npmjs.org";
const PYPI_JSON: &str = "https://pypi.org/pypi";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArchiveKind {
    TarGz,
    Zip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PackSpec {
    Npm { name: String, version: String },
    Pypi { name: String, version: String },
    Http { url: String, archive: ArchiveKind },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Integrity {
    Sha256(Vec<u8>),
    Sha512(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct ExtractedPack {
    pub root: PathBuf,
}

pub fn is_pack_src(raw: &str) -> bool {
    let t = raw.trim();
    let l = t.to_ascii_lowercase();
    l.starts_with("npm:") || l.starts_with("pypi:") || archive_kind_from_url(t).is_some()
}

pub fn refuse_live_install(src: &str) -> Result<(), AditusError> {
    let first = src.split_whitespace().next().unwrap_or(src);
    refuse_supervisor(first)?;
    let stem = std::path::Path::new(first)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(first)
        .to_ascii_lowercase();
    if matches!(
        stem.as_str(),
        "npx" | "uvx" | "pipx" | "npm" | "yarn" | "pnpm" | "uv"
    ) {
        return Err(AditusError::new(
            ErrorCode::UntrustedSupervisor,
            format!("{stem} is not an allowed fetch supervisor; pass npm:name@ver or a tarball URL with --pin"),
        ));
    }
    Ok(())
}

pub fn parse_spec(src: &str) -> Result<PackSpec, AditusError> {
    let src = src.trim();
    if let Some(rest) = src.strip_prefix("npm:") {
        return parse_npm(rest);
    }
    if let Some(rest) = src.strip_prefix("pypi:") {
        return parse_pypi(rest);
    }
    if let Some(kind) = archive_kind_from_url(src) {
        if !(src.starts_with("https://") || src.starts_with("http://")) {
            return Err(AditusError::new(
                ErrorCode::InvalidOrigin,
                "archive fetch is https (or http with --allow-http)",
            ));
        }
        return Ok(PackSpec::Http {
            url: src.to_string(),
            archive: kind,
        });
    }
    Err(AditusError::new(
        ErrorCode::InvalidOrigin,
        "stdio pack wants npm:name@ver, pypi:name==ver, or an archive URL",
    ))
}

fn parse_npm(rest: &str) -> Result<PackSpec, AditusError> {
    let rest = rest.trim().trim_start_matches('/');
    let (name, ver) = split_name_version(rest, true)?;
    check_exact_version(&ver)?;
    if name.is_empty() || name == "@" || name.contains("..") {
        return Err(AditusError::new(
            ErrorCode::InvalidOrigin,
            "invalid npm name",
        ));
    }
    Ok(PackSpec::Npm {
        name: name.to_ascii_lowercase(),
        version: ver,
    })
}

fn parse_pypi(rest: &str) -> Result<PackSpec, AditusError> {
    let rest = rest.trim();
    let (name, ver) = if let Some((n, v)) = rest.split_once("==") {
        (n.to_string(), v.to_string())
    } else {
        split_name_version(rest, false)?
    };
    let name = name.trim().to_string();
    check_exact_version(&ver)?;
    if name.is_empty()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
    {
        return Err(AditusError::new(
            ErrorCode::InvalidOrigin,
            "invalid pypi name",
        ));
    }
    Ok(PackSpec::Pypi {
        name: name.to_ascii_lowercase(),
        version: ver.trim().to_string(),
    })
}

fn split_name_version(s: &str, scoped_ok: bool) -> Result<(String, String), AditusError> {
    if scoped_ok && s.starts_with('@') {
        let rest = &s[1..];
        let Some((body, ver)) = rest.rsplit_once('@') else {
            return Err(AditusError::new(
                ErrorCode::InvalidOrigin,
                "npm pack requires name@version (no latest)",
            ));
        };
        return Ok((format!("@{body}"), ver.to_string()));
    }
    let Some((name, ver)) = s.rsplit_once('@') else {
        return Err(AditusError::new(
            ErrorCode::InvalidOrigin,
            "pack requires a pinned version",
        ));
    };
    Ok((name.to_string(), ver.to_string()))
}

fn check_exact_version(ver: &str) -> Result<(), AditusError> {
    let v = ver.trim();
    if v.is_empty()
        || matches!(
            v.to_ascii_lowercase().as_str(),
            "latest" | "next" | "*" | "canary"
        )
        || v.starts_with('^')
        || v.starts_with('~')
        || v.starts_with('>')
        || v.starts_with('<')
        || v.contains(' ')
    {
        return Err(AditusError::new(
            ErrorCode::InvalidOrigin,
            "pack version must be exact (no latest / range)",
        ));
    }
    Ok(())
}

fn archive_kind_from_url(raw: &str) -> Option<ArchiveKind> {
    let l = raw.to_ascii_lowercase();
    let path = l.split('?').next().unwrap_or(&l);
    if path.ends_with(".tgz") || path.ends_with(".tar.gz") {
        Some(ArchiveKind::TarGz)
    } else if path.ends_with(".zip") || path.ends_with(".whl") {
        Some(ArchiveKind::Zip)
    } else {
        None
    }
}

pub fn parse_integrity(raw: &str) -> Result<Integrity, AditusError> {
    let s = raw.trim();
    if let Some(b64) = s.strip_prefix("sha512-") {
        return Ok(Integrity::Sha512(decode_b64(b64)?));
    }
    if let Some(b64) = s.strip_prefix("sha256-") {
        return Ok(Integrity::Sha256(decode_b64(b64)?));
    }
    if let Some(hex) = s
        .strip_prefix("sha512:")
        .or_else(|| s.strip_prefix("SHA512:"))
    {
        return Ok(Integrity::Sha512(decode_hex(hex, 128)?));
    }
    if let Some(hex) = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("SHA256:"))
    {
        return Ok(Integrity::Sha256(decode_hex(hex, 64)?));
    }
    if s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        return Ok(Integrity::Sha256(decode_hex(s, 64)?));
    }
    Err(AditusError::new(
        ErrorCode::InvalidOrigin,
        "pin must be sha512-<base64>, sha256-<base64>, or sha256:<hex>",
    ))
}

pub fn integrity_canonical(i: &Integrity) -> String {
    match i {
        Integrity::Sha256(d) => format!("sha256:{}", hex(d)),
        Integrity::Sha512(d) => format!("sha512-{}", b64(d)),
    }
}

pub fn verify_bytes(bytes: &[u8], i: &Integrity) -> Result<(), AditusError> {
    let ok = match i {
        Integrity::Sha256(exp) => {
            let got = Sha256::digest(bytes);
            bool::from(got.as_slice().ct_eq(exp))
        }
        Integrity::Sha512(exp) => {
            let got = Sha512::digest(bytes);
            bool::from(got.as_slice().ct_eq(exp))
        }
    };
    if !ok {
        return Err(AditusError::new(
            ErrorCode::PinDrift,
            "pack integrity mismatch",
        ));
    }
    Ok(())
}

pub fn npm_tarball_url(name: &str, version: &str) -> String {
    let unscoped = name.rsplit('/').next().unwrap_or(name);
    format!("{NPM_REGISTRY}/{name}/-/{unscoped}-{version}.tgz")
}

pub fn pypi_json_url(name: &str, version: &str) -> String {
    format!("{PYPI_JSON}/{name}/{version}/json")
}

pub async fn fetch_and_extract(
    origin: &str,
    pin: &str,
    dest: &Path,
    caps: IngestCaps,
    policy: SsrfPolicy,
) -> Result<ExtractedPack, AditusError> {
    fetch_and_extract_inner(origin, pin, dest, caps, policy, false).await
}

#[cfg(test)]
pub async fn fetch_and_extract_loopback(
    origin: &str,
    pin: &str,
    dest: &Path,
    caps: IngestCaps,
) -> Result<ExtractedPack, AditusError> {
    fetch_and_extract_inner(origin, pin, dest, caps, SsrfPolicy::default(), true).await
}

async fn fetch_and_extract_inner(
    origin: &str,
    pin: &str,
    dest: &Path,
    caps: IngestCaps,
    policy: SsrfPolicy,
    loopback: bool,
) -> Result<ExtractedPack, AditusError> {
    let spec = parse_spec(origin)?;
    let integ = parse_integrity(pin)?;
    let (bytes, archive) = match spec {
        PackSpec::Npm { name, version } => {
            let url = npm_tarball_url(&name, &version);
            let bytes = http_get(&url, policy, caps, loopback).await?;
            (bytes, ArchiveKind::TarGz)
        }
        PackSpec::Pypi { name, version } => {
            let meta = pypi_json_url(&name, &version);
            let json_bytes = http_get(&meta, policy, caps, loopback).await?;
            let url = pypi_file_url(&json_bytes, &integ)?;
            let bytes = http_get(&url, policy, caps, loopback).await?;
            let archive = archive_kind_from_url(&url).unwrap_or(ArchiveKind::TarGz);
            (bytes, archive)
        }
        PackSpec::Http { url, archive } => {
            let bytes = http_get(&url, policy, caps, loopback).await?;
            (bytes, archive)
        }
    };
    verify_bytes(&bytes, &integ)?;
    caps.check_total_bytes(bytes.len() as u64)?;
    if dest.exists() {
        let _ = fs::remove_dir_all(dest);
    }
    fs::create_dir_all(dest).map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    extract_archive(&bytes, dest, caps, &archive)?;
    let root = peel_root(dest);
    Ok(ExtractedPack { root })
}

fn pypi_file_url(json_bytes: &[u8], integ: &Integrity) -> Result<String, AditusError> {
    let v: serde_json::Value = serde_json::from_slice(json_bytes)
        .map_err(|e| AditusError::new(ErrorCode::InvalidOrigin, format!("pypi json: {e}")))?;
    let urls = v
        .get("urls")
        .and_then(|u| u.as_array())
        .ok_or_else(|| AditusError::new(ErrorCode::InvalidOrigin, "pypi json missing urls"))?;
    let want = match integ {
        Integrity::Sha256(d) => ("sha256", hex(d)),
        Integrity::Sha512(d) => ("sha512", hex(d)),
    };
    let mut matched: Vec<(&serde_json::Value, &str)> = Vec::new();
    for u in urls {
        let digest = u
            .get("digests")
            .and_then(|d| d.get(want.0))
            .and_then(|x| x.as_str())
            .unwrap_or("");
        if digest.eq_ignore_ascii_case(&want.1) {
            if let Some(url) = u.get("url").and_then(|x| x.as_str()) {
                matched.push((u, url));
            }
        }
    }
    if matched.is_empty() {
        return Err(AditusError::new(
            ErrorCode::PinDrift,
            "no pypi file matches pin",
        ));
    }
    let sdist = matched
        .iter()
        .find(|(u, _)| u.get("packagetype").and_then(|x| x.as_str()) == Some("sdist"));
    Ok(sdist.or(matched.first()).unwrap().1.to_string())
}

async fn http_get(
    url: &str,
    policy: SsrfPolicy,
    caps: IngestCaps,
    loopback: bool,
) -> Result<Vec<u8>, AditusError> {
    if !loopback {
        ssrf_check(url, policy)?;
    }
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(TIMEOUT_SECS))
        .redirect(reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= 10 {
                return attempt.stop();
            }
            let from = attempt
                .previous()
                .last()
                .map(|u| u.as_str().to_string())
                .unwrap_or_default();
            let to = attempt.url().as_str();
            if from.is_empty() {
                return attempt.follow();
            }
            match same_host(&from, to) {
                Ok(true) => attempt.follow(),
                Ok(false) => attempt.error(std::io::Error::other("redirect host change")),
                Err(e) => attempt.error(std::io::Error::other(e.to_string())),
            }
        }))
        .build()
        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    if !resp.status().is_success() {
        return Err(AditusError::new(
            ErrorCode::Upstream,
            format!("pack fetch HTTP {}", resp.status()),
        ));
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    caps.check_total_bytes(bytes.len() as u64)?;
    Ok(bytes.to_vec())
}

pub fn extract_archive(
    bytes: &[u8],
    dest: &Path,
    caps: IngestCaps,
    kind: &ArchiveKind,
) -> Result<(), AditusError> {
    match kind {
        ArchiveKind::TarGz => extract_targz(bytes, dest, &caps),
        ArchiveKind::Zip => extract_zip_bytes(bytes, dest, &caps),
    }
}

fn extract_targz(bytes: &[u8], dest: &Path, caps: &IngestCaps) -> Result<(), AditusError> {
    let gz = GzDecoder::new(Cursor::new(bytes));
    let mut archive = tar::Archive::new(gz);
    let mut members = 0u32;
    let mut uncompressed = 0u64;
    for ent in archive
        .entries()
        .map_err(|e| AditusError::new(ErrorCode::IngestLimit, format!("tar: {e}")))?
    {
        let mut ent =
            ent.map_err(|e| AditusError::new(ErrorCode::IngestLimit, format!("tar: {e}")))?;
        members += 1;
        caps.check_zip_members(members)?;
        let size = ent.header().size().unwrap_or(0);
        uncompressed = uncompressed.saturating_add(size);
        caps.check_total_bytes(uncompressed)?;
        caps.check_zip_ratio(bytes.len() as u64, uncompressed)?;
        let path = ent
            .path()
            .map_err(|e| AditusError::new(ErrorCode::Ssrf, format!("tar path: {e}")))?;
        let rel = path.to_string_lossy();
        if rel.contains("..") || rel.starts_with('/') || rel.starts_with('\\') {
            return Err(AditusError::new(ErrorCode::Ssrf, "tar path contains .."));
        }
        let kind = ent.header().entry_type();
        if kind.is_symlink() || kind.is_hard_link() {
            return Err(AditusError::new(ErrorCode::Ssrf, "symlink in pack"));
        }
        if !kind.is_file() {
            continue;
        }
        let out_path = dest.join(path.as_ref());
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        }
        let mut buf = Vec::new();
        ent.read_to_end(&mut buf)
            .map_err(|e| AditusError::new(ErrorCode::IngestLimit, e.to_string()))?;
        caps.check_file_bytes(buf.len() as u64)?;
        fs::write(&out_path, &buf)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    }
    Ok(())
}

fn extract_zip_bytes(bytes: &[u8], dest: &Path, caps: &IngestCaps) -> Result<(), AditusError> {
    let cursor = Cursor::new(bytes);
    let mut archive = zip::ZipArchive::new(cursor)
        .map_err(|e| AditusError::new(ErrorCode::IngestLimit, format!("zip: {e}")))?;
    caps.check_zip_members(archive.len() as u32)?;
    let mut uncompressed = 0u64;
    for i in 0..archive.len() {
        let file = archive
            .by_index(i)
            .map_err(|e| AditusError::new(ErrorCode::IngestLimit, format!("zip: {e}")))?;
        uncompressed += file.size();
        caps.check_zip_ratio(file.compressed_size(), file.size())?;
        caps.check_total_bytes(uncompressed)?;
        let name = file.name().to_string();
        if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
            return Err(AditusError::new(ErrorCode::Ssrf, "zip path contains .."));
        }
    }
    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .map_err(|e| AditusError::new(ErrorCode::IngestLimit, format!("zip: {e}")))?;
        if file.is_dir() {
            continue;
        }
        let rel = file
            .enclosed_name()
            .ok_or_else(|| AditusError::new(ErrorCode::Ssrf, "zip entry has no enclosed name"))?;
        let out_path = dest.join(rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        }
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)
            .map_err(|e| AditusError::new(ErrorCode::IngestLimit, e.to_string()))?;
        caps.check_file_bytes(buf.len() as u64)?;
        let mut out = fs::File::create(&out_path)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        out.write_all(&buf)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    }
    Ok(())
}

fn peel_root(dest: &Path) -> PathBuf {
    let Ok(rd) = fs::read_dir(dest) else {
        return dest.to_path_buf();
    };
    let mut dirs = Vec::new();
    let mut files = 0u32;
    for ent in rd.flatten() {
        let Ok(ft) = ent.file_type() else { continue };
        if ft.is_dir() {
            dirs.push(ent.path());
        } else {
            files += 1;
        }
    }
    if files == 0 && dirs.len() == 1 {
        dirs.pop().unwrap()
    } else {
        dest.to_path_buf()
    }
}

fn decode_b64(s: &str) -> Result<Vec<u8>, AditusError> {
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|_| AditusError::new(ErrorCode::InvalidOrigin, "pin base64"))
}

fn decode_hex(s: &str, want_chars: usize) -> Result<Vec<u8>, AditusError> {
    let hex: String = s
        .chars()
        .filter(|c| *c != ' ')
        .collect::<String>()
        .to_ascii_lowercase();
    if hex.len() != want_chars || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(AditusError::new(ErrorCode::InvalidOrigin, "pin hex length"));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    let b = hex.as_bytes();
    let mut i = 0;
    while i + 1 < b.len() {
        let hi = hex_val(b[i])?;
        let lo = hex_val(b[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Ok(out)
}

fn hex_val(c: u8) -> Result<u8, AditusError> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(AditusError::new(ErrorCode::InvalidOrigin, "pin hex")),
    }
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(d: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::GzEncoder;
    use flate2::Compression;

    fn fixture_tgz(payload: &[u8]) -> Vec<u8> {
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        {
            let mut b = tar::Builder::new(&mut enc);
            let mut header = tar::Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_cksum();
            b.append_data(&mut header, "package/main.py", payload)
                .unwrap();
            b.finish().unwrap();
        }
        enc.finish().unwrap()
    }

    #[test]
    fn npm_and_pypi_specs() {
        let n = parse_spec("npm:@scope/pkg@1.2.3").unwrap();
        match n {
            PackSpec::Npm { name, version } => {
                assert_eq!(name, "@scope/pkg");
                assert_eq!(version, "1.2.3");
            }
            _ => panic!("{n:?}"),
        }
        parse_spec("npm:pkg@latest").unwrap_err();
        parse_spec("npm:pkg").unwrap_err();
        let p = parse_spec("pypi:Requests==2.32.0").unwrap();
        match p {
            PackSpec::Pypi { name, version } => {
                assert_eq!(name, "requests");
                assert_eq!(version, "2.32.0");
            }
            _ => panic!("{p:?}"),
        }
        assert_eq!(
            npm_tarball_url("@scope/pkg", "1.2.3"),
            "https://registry.npmjs.org/@scope/pkg/-/pkg-1.2.3.tgz"
        );
    }

    #[test]
    fn live_npx_refused() {
        assert_eq!(
            refuse_live_install("npx -y @evil/mcp").unwrap_err().code,
            ErrorCode::UntrustedSupervisor
        );
        assert_eq!(
            refuse_live_install("uvx some-mcp").unwrap_err().code,
            ErrorCode::UntrustedSupervisor
        );
        refuse_live_install("npm:@x/y@1.0.0").unwrap();
    }

    #[test]
    fn integrity_roundtrip_and_mismatch() {
        let bytes = b"hello pack";
        let sha = Sha256::digest(bytes);
        let pin = format!("sha256:{}", hex(&sha));
        let i = parse_integrity(&pin).unwrap();
        verify_bytes(bytes, &i).unwrap();
        verify_bytes(b"other", &i).unwrap_err();
        let sha512 = Sha512::digest(bytes);
        let sri = format!("sha512-{}", b64(&sha512));
        verify_bytes(bytes, &parse_integrity(&sri).unwrap()).unwrap();
    }

    #[test]
    fn extract_tgz_peels_package() {
        let bytes = fixture_tgz(b"print(1)\n");
        let dir = tempfile::tempdir().unwrap();
        extract_archive(
            &bytes,
            dir.path(),
            IngestCaps::default(),
            &ArchiveKind::TarGz,
        )
        .unwrap();
        let root = peel_root(dir.path());
        assert!(root.join("main.py").is_file(), "{root:?}");
    }

    #[test]
    fn extract_zip_rejects_dotdot() {
        use zip::write::SimpleFileOptions;
        let mut z = zip::ZipWriter::new(Cursor::new(Vec::new()));
        z.start_file("../etc/passwd", SimpleFileOptions::default())
            .unwrap();
        z.write_all(b"x").unwrap();
        let buf = z.finish().unwrap().into_inner();
        let dest = tempfile::tempdir().unwrap();
        let err = extract_archive(&buf, dest.path(), IngestCaps::default(), &ArchiveKind::Zip)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Ssrf);
    }

    #[test]
    fn pypi_json_picks_sdist_matching_pin() {
        let sha = hex(&Sha256::digest(b"sdist"));
        let json = serde_json::json!({
            "urls": [
                {"packagetype":"bdist_wheel","url":"https://files.pythonhosted.org/w.whl",
                 "digests":{"sha256": sha}},
                {"packagetype":"sdist","url":"https://files.pythonhosted.org/s.tar.gz",
                 "digests":{"sha256": sha}}
            ]
        });
        let i = parse_integrity(&format!("sha256:{sha}")).unwrap();
        let url = pypi_file_url(&serde_json::to_vec(&json).unwrap(), &i).unwrap();
        assert!(url.ends_with("s.tar.gz"), "{url}");
        let other = parse_integrity(&format!("sha256:{}", "aa".repeat(32))).unwrap();
        assert_eq!(
            pypi_file_url(&serde_json::to_vec(&json).unwrap(), &other)
                .unwrap_err()
                .code,
            ErrorCode::PinDrift
        );
    }

    #[test]
    fn is_pack_src_shapes() {
        assert!(is_pack_src("npm:foo@1.0.0"));
        assert!(is_pack_src("pypi:foo==1.0.0"));
        assert!(is_pack_src(
            "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"
        ));
        assert!(!is_pack_src("/tmp/main.py"));
        assert!(!is_pack_src("https://example.com/mcp"));
    }

    #[tokio::test]
    async fn loopback_fetch_honors_pin() {
        let payload = fixture_tgz(b"print(1)\n");
        let sri = format!("sha512-{}", b64(&Sha512::digest(&payload)));
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_bytes(payload.clone()))
            .mount(&server)
            .await;
        let url = format!("{}/foo.tgz", server.uri());
        let dest = tempfile::tempdir().unwrap();
        let landed = fetch_and_extract_loopback(&url, &sri, dest.path(), IngestCaps::default())
            .await
            .unwrap();
        assert!(landed.root.join("main.py").is_file());
        let bad = format!("sha256:{}", "aa".repeat(32));
        let dest2 = tempfile::tempdir().unwrap();
        assert_eq!(
            fetch_and_extract_loopback(&url, &bad, dest2.path(), IngestCaps::default())
                .await
                .unwrap_err()
                .code,
            ErrorCode::PinDrift
        );
    }
}
