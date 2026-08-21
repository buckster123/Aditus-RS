//! 0600 sidecar secret files. Values never enter SQLite (D19).

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{AditusError, ErrorCode};

pub fn secret_path(dir: &Path, entry_id: &str) -> PathBuf {
    dir.join(entry_id)
}

pub fn set_secret(dir: &Path, entry_id: &str, bytes: &[u8]) -> Result<PathBuf, AditusError> {
    fs::create_dir_all(dir).map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    let path = secret_path(dir, entry_id);
    fs::write(&path, bytes).map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    }
    Ok(path)
}

pub fn configured(dir: &Path, entry_id: &str) -> bool {
    let p = secret_path(dir, entry_id);
    fs::metadata(&p)
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

pub fn read_secret(dir: &Path, entry_id: &str) -> Result<String, AditusError> {
    let p = secret_path(dir, entry_id);
    let s = fs::read_to_string(&p)
        .map_err(|_| AditusError::new(ErrorCode::SecretMissing, "secret_missing"))?;
    let t = s.trim();
    if t.is_empty() {
        return Err(AditusError::new(ErrorCode::SecretMissing, "secret_missing"));
    }
    Ok(t.to_string())
}

/// Operator inspect only. MCP must not call this.
pub fn head_len(dir: &Path, entry_id: &str) -> Option<(usize, String)> {
    let s = read_secret(dir, entry_id).ok()?;
    let head: String = s.chars().take(2).collect();
    Some((s.len(), head))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_0600() {
        let dir = tempfile::tempdir().unwrap();
        set_secret(dir.path(), "abc", b"sekrit\n").unwrap();
        assert!(configured(dir.path(), "abc"));
        assert_eq!(read_secret(dir.path(), "abc").unwrap(), "sekrit");
        let (len, head) = head_len(dir.path(), "abc").unwrap();
        assert_eq!(len, 6);
        assert_eq!(head, "se");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(secret_path(dir.path(), "abc"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }
    }
}
