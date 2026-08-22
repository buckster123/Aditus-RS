//! Local stdio MCP ingest: runtime allowlist, tree pin, Layer A walk.
//! Spawn lives in `stdio_client` (needs feature `jail`).

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{AditusError, ErrorCode};
use crate::ingest::IngestCaps;
use crate::pin::sha256_hex_bytes;
use crate::scan_a::{scan_skill, LayerAReport};

const FORBIDDEN_SUPERVISORS: &[&str] = &[
    "npx",
    "uvx",
    "pipx",
    "npm",
    "yarn",
    "pnpm",
    "bun",
    "deno",
    "sh",
    "bash",
    "zsh",
    "fish",
    "uv",
    "sudo",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdioRuntime {
    Node,
    Python,
    Binary,
}

impl StdioRuntime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Node => "node",
            Self::Python => "python",
            Self::Binary => "binary",
        }
    }

    pub fn program(self, entrypoint: &Path) -> PathBuf {
        match self {
            Self::Node => PathBuf::from("node"),
            Self::Python => PathBuf::from("python3"),
            Self::Binary => entrypoint.to_path_buf(),
        }
    }

    pub fn prefix(self) -> Option<PathBuf> {
        match self {
            Self::Node | Self::Python => Some(PathBuf::from("/usr")),
            Self::Binary => None,
        }
    }
}

impl std::str::FromStr for StdioRuntime {
    type Err = AditusError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        refuse_supervisor(s)?;
        match s {
            "node" | "nodejs" => Ok(Self::Node),
            "python" | "python3" => Ok(Self::Python),
            "binary" => Ok(Self::Binary),
            other => Err(AditusError::new(
                ErrorCode::InvalidOrigin,
                format!("unknown runtime {other}; want node|python|binary"),
            )),
        }
    }
}

pub fn refuse_supervisor(name: &str) -> Result<(), AditusError> {
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name)
        .to_ascii_lowercase();
    if FORBIDDEN_SUPERVISORS.iter().any(|b| *b == stem) {
        return Err(AditusError::new(
            ErrorCode::UntrustedSupervisor,
            format!("{stem} is not an allowed runtime supervisor"),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct StdioSpec {
    pub runtime: StdioRuntime,
    pub entrypoint: PathBuf,
    pub spawn_dir: PathBuf,
}

fn dir_entrypoint(src: &Path, rt: StdioRuntime) -> Option<PathBuf> {
    if rt == StdioRuntime::Node {
        if let Some(p) = package_json_bin(src) {
            return Some(p);
        }
    }
    let names: &[&str] = match rt {
        StdioRuntime::Node => &["server.js", "index.js", "dist/index.js", "src/index.js"],
        StdioRuntime::Python => &["main.py", "server.py", "src/server.py", "src/main.py"],
        StdioRuntime::Binary => &["server"],
    };
    for n in names {
        let p = src.join(n);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn package_json_bin(src: &Path) -> Option<PathBuf> {
    let v: serde_json::Value =
        serde_json::from_slice(&fs::read(src.join("package.json")).ok()?).ok()?;
    let rel = if let Some(s) = v.get("bin").and_then(|b| b.as_str()) {
        s.to_string()
    } else if let Some(s) = v
        .get("bin")
        .and_then(|b| b.as_object())
        .and_then(|m| m.values().next())
        .and_then(|x| x.as_str())
    {
        s.to_string()
    } else {
        v.get("main")?.as_str()?.to_string()
    };
    let p = src.join(rel);
    p.is_file().then_some(p)
}

pub fn infer_runtime(path: &Path) -> StdioRuntime {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "py" => StdioRuntime::Python,
        "js" | "mjs" | "cjs" => StdioRuntime::Node,
        _ => StdioRuntime::Binary,
    }
}

/// `src` is a confined filesystem path (file or directory).
pub fn resolve_spec(src: &Path, runtime: Option<StdioRuntime>) -> Result<StdioSpec, AditusError> {
    let src = src
        .canonicalize()
        .map_err(|e| AditusError::new(ErrorCode::NotFound, e.to_string()))?;
    refuse_supervisor(&src.display().to_string())?;
    let (spawn_dir, entrypoint) = if src.is_dir() {
        let rt = runtime.unwrap_or(StdioRuntime::Binary);
        let candidate = dir_entrypoint(&src, rt).ok_or_else(|| {
            AditusError::new(
                ErrorCode::NotFound,
                format!("no entrypoint in {}", src.display()),
            )
        })?;
        (src, candidate)
    } else {
        let dir = src
            .parent()
            .ok_or_else(|| AditusError::new(ErrorCode::InvalidOrigin, "entrypoint has no parent"))?
            .to_path_buf();
        (dir, src)
    };
    let runtime = runtime.unwrap_or_else(|| infer_runtime(&entrypoint));
    refuse_supervisor(&entrypoint.display().to_string())?;
    refuse_supervisor(runtime.as_str())?;
    Ok(StdioSpec {
        runtime,
        entrypoint,
        spawn_dir,
    })
}

pub fn tree_sha256(root: &Path, caps: IngestCaps) -> Result<String, AditusError> {
    let mut files = Vec::new();
    walk(root, root, caps, &mut files)?;
    files.sort();
    let mut acc = Vec::new();
    for rel in &files {
        let bytes = fs::read(root.join(rel))
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        acc.extend_from_slice(rel.as_bytes());
        acc.push(0);
        acc.extend_from_slice(sha256_hex_bytes(&bytes).as_bytes());
        acc.push(0);
    }
    Ok(sha256_hex_bytes(&acc))
}

pub fn scan_tree(root: &Path, caps: IngestCaps) -> Result<LayerAReport, AditusError> {
    let mut files = Vec::new();
    walk(root, root, caps, &mut files)?;
    let names: Vec<&str> = files.iter().map(|s| s.as_str()).collect();
    let mut body = String::new();
    for rel in &files {
        if let Ok(s) = fs::read_to_string(root.join(rel)) {
            body.push_str(&s);
            body.push('\n');
        }
    }
    Ok(scan_skill(&body, &names))
}

fn walk(
    root: &Path,
    dir: &Path,
    caps: IngestCaps,
    out: &mut Vec<String>,
) -> Result<(), AditusError> {
    caps.check_file_count(out.len() as u32)?;
    let rd = fs::read_dir(dir).map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    for ent in rd {
        let ent = ent.map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        let path = ent.path();
        let meta = ent
            .metadata()
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk(root, &path, caps, out)?;
            continue;
        }
        caps.check_file_bytes(meta.len())?;
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        out.push(rel);
        caps.check_file_count(out.len() as u32)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npx_uvx_pipx_refused() {
        for s in ["npx", "uvx", "pipx", "/usr/bin/npx"] {
            assert_eq!(
                refuse_supervisor(s).unwrap_err().code,
                ErrorCode::UntrustedSupervisor
            );
        }
        "npx".parse::<StdioRuntime>().unwrap_err();
    }

    #[test]
    fn resolve_python_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("main.py");
        std::fs::write(&p, "print(1)\n").unwrap();
        let spec = resolve_spec(&p, None).unwrap();
        assert_eq!(spec.runtime, StdioRuntime::Python);
        assert_eq!(spec.entrypoint, p.canonicalize().unwrap());
    }

    #[test]
    fn node_dir_uses_package_json_bin() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("dist")).unwrap();
        std::fs::write(dir.path().join("dist/index.js"), "1\n").unwrap();
        std::fs::write(
            dir.path().join("package.json"),
            r#"{"bin":{"srv":"dist/index.js"}}"#,
        )
        .unwrap();
        let spec = resolve_spec(dir.path(), Some(StdioRuntime::Node)).unwrap();
        assert!(spec.entrypoint.ends_with("index.js"));
    }
}
