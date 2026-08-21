//! Paths and env knobs. Nano-first: no network required to construct.

use std::path::{Path, PathBuf};

use crate::error::{AditusError, ErrorCode};
use crate::ssrf::SsrfPolicy;

#[derive(Debug, Clone)]
pub struct AditusPaths {
    pub home: PathBuf,
    pub db: PathBuf,
    pub store: PathBuf,
    pub ingest_root: PathBuf,
    pub secrets: PathBuf,
    pub token: PathBuf,
}

impl AditusPaths {
    pub fn from_env() -> Self {
        let home = env_path("ADITUS_HOME").unwrap_or_else(default_home);
        let db = env_path("ADITUS_DB").unwrap_or_else(|| home.join("aditus.db"));
        let store = env_path("ADITUS_STORE").unwrap_or_else(|| home.join("store"));
        let ingest_root = env_path("ADITUS_INGEST_ROOT")
            .unwrap_or_else(|| std::env::current_dir().unwrap_or(home.clone()));
        let secrets = store.join("secrets");
        let token = env_path("ADITUS_TOKEN_PATH").unwrap_or_else(|| {
            let etc = PathBuf::from("/etc/aditus/token");
            if etc.exists() {
                etc
            } else {
                home.join("token")
            }
        });
        Self {
            home,
            db,
            store,
            ingest_root,
            secrets,
            token,
        }
    }

    pub fn tmp_job(&self, job_id: &str) -> PathBuf {
        self.store.join("tmp").join(job_id)
    }
}

fn default_home() -> PathBuf {
    if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("aditus");
        }
    }
    dirs_home().join(".local/share/aditus")
}

fn dirs_home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

fn env_path(key: &str) -> Option<PathBuf> {
    std::env::var(key)
        .ok()
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

pub fn allow_private_env() -> bool {
    std::env::var("ADITUS_ALLOW_PRIVATE").ok().as_deref() == Some("1")
}

pub fn allow_spend() -> bool {
    std::env::var("ADITUS_ALLOW_SPEND").ok().as_deref() == Some("1")
}

pub fn enable_requires_layer_b() -> bool {
    std::env::var("ADITUS_ENABLE_REQUIRES_LAYER_B")
        .ok()
        .as_deref()
        == Some("1")
}

pub fn ssrf_policy(allow_http: bool, allow_private_flag: bool) -> SsrfPolicy {
    SsrfPolicy {
        allow_http,
        allow_private: allow_private_flag && allow_private_env(),
    }
}

pub fn available_bytes(path: &Path) -> Option<u64> {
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

/// CLI-only path ingest: must live under `ingest_root` (cwd or ADITUS_INGEST_ROOT).
pub fn confine_path(p: &Path, root: &Path) -> Result<PathBuf, AditusError> {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        root.join(p)
    };
    let canon = abs.canonicalize().unwrap_or(abs);
    let root_c = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    if !canon.starts_with(&root_c) {
        return Err(AditusError::new(
            ErrorCode::PathNotAllowed,
            format!("{} is outside ingest root", canon.display()),
        ));
    }
    Ok(canon)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confine_rejects_dotdot() {
        let tmp = tempfile::tempdir().unwrap();
        let inside = tmp.path().join("ok.md");
        std::fs::write(&inside, "x").unwrap();
        assert!(confine_path(&inside, tmp.path()).is_ok());
        let err = confine_path(Path::new("/etc/passwd"), tmp.path()).unwrap_err();
        assert_eq!(err.code, ErrorCode::PathNotAllowed);
    }
}
