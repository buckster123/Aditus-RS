//! HTTP Bearer token file (D25). 0600, serve uid, never `/etc/aditus/env`.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

use subtle::ConstantTimeEq;

use crate::error::{AditusError, ErrorCode};

/// Mint a 32-byte hex token if `path` is missing. Returns `(token, minted)`.
/// On mint, caller must print the value **once** to stderr.
pub fn load_or_mint(path: &Path) -> Result<(String, bool), AditusError> {
    if path.is_file() {
        let s = fs::read_to_string(path)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("token read: {e}")))?;
        let t = s.trim().to_string();
        if t.is_empty() {
            return Err(AditusError::new(
                ErrorCode::SecretMissing,
                "token file empty; no listen",
            ));
        }
        return Ok((t, false));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("token dir: {e}")))?;
    }
    let token = hex32(&random_32()?);
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(path)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("token mint: {e}")))?;
        use std::io::Write;
        f.write_all(token.as_bytes())
            .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("token mint: {e}")))?;
        f.write_all(b"\n").ok();
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    }
    Ok((token, true))
}

pub fn token_eq(got: &str, expected: &str) -> bool {
    let a = got.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

fn random_32() -> Result<[u8; 32], AditusError> {
    let mut buf = [0u8; 32];
    let mut f = std::fs::File::open("/dev/urandom")
        .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("urandom: {e}")))?;
    f.read_exact(&mut buf)
        .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("urandom: {e}")))?;
    Ok(buf)
}

fn hex32(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mint_is_0600_and_eq() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("token");
        let (t, minted) = load_or_mint(&p).unwrap();
        assert!(minted);
        assert_eq!(t.len(), 64);
        let (t2, minted2) = load_or_mint(&p).unwrap();
        assert!(!minted2);
        assert_eq!(t, t2);
        assert!(token_eq(&t, &t2));
        assert!(!token_eq(&t, "nope"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn empty_file_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("token");
        fs::write(&p, "").unwrap();
        let err = load_or_mint(&p).unwrap_err();
        assert_eq!(err.code, ErrorCode::SecretMissing);
    }
}
