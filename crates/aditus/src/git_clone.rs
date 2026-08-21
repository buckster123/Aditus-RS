//! gix shallow clone (depth 1). No `git` shell-out. Fail closed on size; delete tmp.

use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use crate::error::{AditusError, ErrorCode};
use crate::ingest::IngestCaps;
use crate::pin::sha256_hex_bytes;
use crate::scan_b::Spector;
use crate::skill::{ingest_dir, SkillBundle};
use crate::ssrf::{ssrf_check, SsrfPolicy};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClonePins {
    pub git_sha: String,
    pub tree_sha256: String,
}

/// Shallow-clone `url` into `dest`. On oversize, delete `dest` and return ingest_limit.
/// Pack may briefly exceed the cap (gix has no byte hook); we measure, fail closed, delete.
pub fn clone_shallow(url: &str, dest: &Path, caps: &IngestCaps) -> Result<ClonePins, AditusError> {
    let file_url = url.starts_with("file:") || !url.contains("://");
    if !file_url {
        ssrf_check(url, SsrfPolicy::default())?;
    }
    if dest.exists() {
        let _ = fs::remove_dir_all(dest);
    }
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        if let Some(free) = available_bytes(parent) {
            if free < caps.free_bytes_needed() {
                return Err(AditusError::new(
                    ErrorCode::IngestLimit,
                    format!(
                        "filesystem has {free} free bytes; need {}",
                        caps.free_bytes_needed()
                    ),
                ));
            }
        }
    }
    let outcome = (|| {
        let mut prepare = gix::prepare_clone(url, dest).map_err(gix_err)?;
        prepare = prepare.with_shallow(gix::remote::fetch::Shallow::DepthAtRemote(
            NonZeroU32::new(1).expect("depth 1"),
        ));
        if file_url {
            // git 2.38+ / gix default `protocol.file.allow=never` (CVE-2022-39253).
            // Local CLI ingest is the only file:// path; MCP already refuses file origins.
            prepare = prepare.with_in_memory_config_overrides(["protocol.file.allow=always"]);
        }
        let (mut checkout, _fetch) = prepare
            .fetch_then_checkout(gix::progress::Discard, &gix::interrupt::IS_INTERRUPTED)
            .map_err(gix_err)?;
        let (repo, _out) = checkout
            .main_worktree(gix::progress::Discard, &gix::interrupt::IS_INTERRUPTED)
            .map_err(gix_err)?;
        let git_sha = repo.head_id().map_err(gix_err)?.to_string();
        Ok::<_, AditusError>((repo, git_sha))
    })();
    match outcome {
        Ok((_repo, git_sha)) => {
            let size = dir_size(dest)?;
            if let Err(e) = caps.check_total_bytes(size) {
                let _ = fs::remove_dir_all(dest);
                return Err(e);
            }
            let tree = hash_worktree(dest)?;
            Ok(ClonePins {
                git_sha,
                tree_sha256: tree,
            })
        }
        Err(e) => {
            let _ = fs::remove_dir_all(dest);
            Err(e)
        }
    }
}

pub fn ingest_git(
    url: &str,
    dest: &Path,
    caps: IngestCaps,
    spector: &dyn Spector,
) -> Result<SkillBundle, AditusError> {
    let pins = clone_shallow(url, dest, &caps)?;
    let mut bundle = ingest_dir(dest, caps, spector)?;
    bundle.git_sha = Some(pins.git_sha);
    bundle.tree_sha256 = pins.tree_sha256;
    Ok(bundle)
}

fn gix_err(e: impl std::fmt::Display) -> AditusError {
    AditusError::new(ErrorCode::Upstream, format!("gix: {e}"))
}

fn dir_size(root: &Path) -> Result<u64, AditusError> {
    let mut n = 0u64;
    fn walk(p: &Path, n: &mut u64) -> Result<(), AditusError> {
        let rd =
            fs::read_dir(p).map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        for e in rd {
            let e = e.map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
            let path = e.path();
            if path.is_dir() {
                walk(&path, n)?;
            } else if let Ok(m) = fs::metadata(&path) {
                *n += m.len();
            }
        }
        Ok(())
    }
    walk(root, &mut n)?;
    Ok(n)
}

fn hash_worktree(root: &Path) -> Result<String, AditusError> {
    let mut files: Vec<PathBuf> = Vec::new();
    fn walk(root: &Path, dir: &Path, files: &mut Vec<PathBuf>) -> Result<(), AditusError> {
        for e in
            fs::read_dir(dir).map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?
        {
            let e = e.map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
            let p = e.path();
            if p.file_name().and_then(|n| n.to_str()) == Some(".git") {
                continue;
            }
            if p.is_dir() {
                walk(root, &p, files)?;
            } else {
                files.push(p.strip_prefix(root).unwrap_or(&p).to_path_buf());
            }
        }
        Ok(())
    }
    walk(root, root, &mut files)?;
    files.sort();
    let mut acc = Vec::new();
    for rel in files {
        let bytes = fs::read(root.join(&rel))
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        acc.extend_from_slice(rel.to_string_lossy().as_bytes());
        acc.push(0);
        acc.extend_from_slice(sha256_hex_bytes(&bytes).as_bytes());
        acc.push(0);
    }
    Ok(sha256_hex_bytes(&acc))
}

fn available_bytes(path: &Path) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mut buf: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(c.as_ptr(), &mut buf) };
        if rc == 0 {
            return Some(buf.f_bavail.saturating_mul(buf.f_frsize as _) as u64);
        }
        None
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_b::MissingSpector;

    fn git(args: &[&str], cwd: &Path) {
        let st = std::process::Command::new("git")
            .args(args)
            .current_dir(cwd)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@t")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@t")
            .status()
            .expect("git");
        assert!(st.success(), "git {args:?}");
    }

    #[test]
    fn clone_local_repo_depth_one() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        git(&["init", "-b", "main"], &src);
        fs::write(
            src.join("SKILL.md"),
            "---\nname: fromgit\ndescription: d\n---\nbody\n",
        )
        .unwrap();
        git(&["add", "."], &src);
        git(&["commit", "-m", "init"], &src);
        let dest = tmp.path().join("dest");
        let url = format!("file://{}", src.display());
        let pins = clone_shallow(&url, &dest, &IngestCaps::default()).unwrap();
        assert!(!pins.git_sha.is_empty());
        assert!(pins.git_sha.len() >= 40, "sha {}", pins.git_sha);
        let bundle = ingest_dir(&dest, IngestCaps::default(), &MissingSpector).unwrap();
        assert_eq!(bundle.doc.name, "fromgit");
        assert_eq!(bundle.combined.sidecar, "missing");
        let git_bundle = ingest_git(
            &url,
            &tmp.path().join("dest2"),
            IngestCaps::default(),
            &MissingSpector,
        )
        .unwrap();
        assert_eq!(git_bundle.doc.name, "fromgit");
        assert!(git_bundle.git_sha.is_some());
    }

    #[test]
    fn clone_oversize_deletes_tmp() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::create_dir_all(&src).unwrap();
        git(&["init", "-b", "main"], &src);
        fs::write(
            src.join("SKILL.md"),
            "---\nname: x\ndescription: d\n---\n\n",
        )
        .unwrap();
        fs::write(src.join("blob.bin"), vec![0u8; 64 * 1024]).unwrap();
        git(&["add", "."], &src);
        git(&["commit", "-m", "big"], &src);
        let dest = tmp.path().join("dest");
        let url = format!("file://{}", src.display());
        let mut caps = IngestCaps::default();
        caps.max_bytes = 1024;
        let err = clone_shallow(&url, &dest, &caps).unwrap_err();
        assert_eq!(err.code, ErrorCode::IngestLimit);
        assert!(!dest.exists(), "oversize clone must delete tmp");
    }

    #[test]
    fn https_loopback_refused() {
        let dest = tempfile::tempdir().unwrap();
        let err = clone_shallow(
            "https://127.0.0.1/skill.git",
            &dest.path().join("x"),
            &IngestCaps::default(),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::Ssrf);
    }
}
