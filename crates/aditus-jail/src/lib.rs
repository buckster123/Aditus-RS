//! Aditus-RS jail. Landlock-first isolation for untrusted children.
//!
//! Prior art: ApexOS `apexos-confine` (Landlock syscall ABI). This crate does
//! **not** depend on the ApexOS workspace. `restrict` is one-way on the current
//! process — P-Stdio applies it after fork via `pre_exec`, never inside `aditus-mcp`.

mod landlock;

pub use landlock::{probe, restrict, FsRules, LandlockStatus};

use std::path::{Path, PathBuf};

/// Paths that must never appear on a Landlock allowlist, even if a caller
/// stuffed them into a profile. Landlock is an allowlist — granting a parent
/// (`/etc/aditus`, `/var/lib/aditus/secrets`) re-opens every secret.
pub fn is_forbidden_root(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let s = s.trim_end_matches('/');
    if s == "/etc"
        || s == "/proc"
        || s == "/root"
        || s == "/home"
        || s == "/var/lib/agentd"
        || s == "/etc/agentd"
        || s.starts_with("/etc/agentd/")
        || s == "/etc/aditus"
        || s == "/etc/aditus/token"
        || s == "/etc/aditus/env"
        || s == "/var/lib/aditus"
        || s == "/var/lib/aditus/secrets"
        || s == "/var/run/docker.sock"
        || s == "/run/docker.sock"
        || s.ends_with("/docker.sock")
        || s == "/var/lib/cerebro"
        || s == "/var/lib/cerebrocortex"
        || s.ends_with("/CerebroCortex/data")
        || s.ends_with(".api_key")
        || s.ends_with(".oai_api_key")
        || s.ends_with(".xai_api_key")
        || s.ends_with(".openrouter_api_key")
        || s == "/etc/shadow"
        || s == "/etc/gshadow"
    {
        return true;
    }
    false
}

const SYSTEM_RO: &[&str] = &[
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/lib32",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/alternatives",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/localtime",
    "/dev/null",
    "/dev/zero",
    "/dev/urandom",
];

#[derive(Debug, Clone)]
pub enum Profile {
    /// Untrusted stdio MCP. May read one entry secret file. Needs host net
    /// (P-Stdio); this crate only builds the FS ruleset.
    StdioMcp {
        scratch: PathBuf,
        spawn_dir: PathBuf,
        runtime_prefix: Option<PathBuf>,
        entry_secret: Option<PathBuf>,
    },
    /// Parked native skill scripts: scratch + interpreter, never secrets.
    SkillNative {
        scratch: PathBuf,
        interpreter_prefix: Option<PathBuf>,
    },
    /// Defense-in-depth FS rules next to wasmtime WASI (P-WASM).
    Wasm {
        skill_dir: PathBuf,
        scratch: PathBuf,
    },
}

impl Profile {
    pub fn requires_landlock(&self) -> bool {
        !matches!(self, Profile::Wasm { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JailError {
    ForbiddenRoot(PathBuf),
    LandlockDisabled,
    LandlockUnsupported,
    LandlockError(String),
}

impl JailError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::ForbiddenRoot(_) => "path_not_allowed",
            Self::LandlockDisabled | Self::LandlockUnsupported => "jail_unsupported",
            Self::LandlockError(_) => "jail_unsupported",
        }
    }
}

impl std::fmt::Display for JailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ForbiddenRoot(p) => write!(f, "forbidden jail root {}", p.display()),
            Self::LandlockDisabled => write!(f, "landlock disabled (ADITUS_LANDLOCK=0)"),
            Self::LandlockUnsupported => write!(f, "landlock unsupported"),
            Self::LandlockError(e) => write!(f, "landlock error: {e}"),
        }
    }
}

fn push_admissible(out: &mut Vec<PathBuf>, path: PathBuf) {
    if is_forbidden_root(&path) {
        return;
    }
    if !out.iter().any(|p| p == &path) {
        out.push(path);
    }
}

fn require_admissible(path: &Path) -> Result<(), JailError> {
    if is_forbidden_root(path) {
        Err(JailError::ForbiddenRoot(path.to_path_buf()))
    } else {
        Ok(())
    }
}

/// Build FS rules. Does not talk to the kernel.
pub fn rules_for(profile: &Profile) -> Result<FsRules, JailError> {
    let mut rw = Vec::new();
    let mut ro = Vec::new();
    match profile {
        Profile::StdioMcp {
            scratch,
            spawn_dir,
            runtime_prefix,
            entry_secret,
        } => {
            require_admissible(scratch)?;
            require_admissible(spawn_dir)?;
            push_admissible(&mut rw, scratch.clone());
            push_admissible(&mut rw, spawn_dir.clone());
            if let Some(p) = runtime_prefix {
                require_admissible(p)?;
                push_admissible(&mut ro, p.clone());
            }
            if let Some(p) = entry_secret {
                // One file under secrets/<id> is allowed; the parent is not.
                if is_forbidden_root(p) {
                    return Err(JailError::ForbiddenRoot(p.clone()));
                }
                push_admissible(&mut ro, p.clone());
            }
            for p in SYSTEM_RO {
                push_admissible(&mut ro, PathBuf::from(p));
            }
            push_admissible(&mut rw, PathBuf::from("/tmp"));
            push_admissible(&mut rw, PathBuf::from("/var/tmp"));
        }
        Profile::SkillNative {
            scratch,
            interpreter_prefix,
        } => {
            require_admissible(scratch)?;
            push_admissible(&mut rw, scratch.clone());
            if let Some(p) = interpreter_prefix {
                require_admissible(p)?;
                push_admissible(&mut ro, p.clone());
            }
            for p in SYSTEM_RO {
                push_admissible(&mut ro, PathBuf::from(p));
            }
            push_admissible(&mut rw, PathBuf::from("/tmp"));
        }
        Profile::Wasm { skill_dir, scratch } => {
            require_admissible(skill_dir)?;
            require_admissible(scratch)?;
            push_admissible(&mut ro, skill_dir.clone());
            push_admissible(&mut rw, scratch.clone());
        }
    }
    Ok(FsRules { rw, ro })
}

/// Probe + build rules. Does **not** call `restrict` (that would jail the
/// caller). P-Stdio forks, then restrict, then exec.
pub fn prepare(profile: &Profile) -> Result<(LandlockStatus, FsRules), JailError> {
    let rules = rules_for(profile)?;
    if !profile.requires_landlock() {
        return Ok((LandlockStatus::Unsupported, rules));
    }
    let status = probe();
    match &status {
        LandlockStatus::Available { .. } => Ok((status, rules)),
        LandlockStatus::Disabled => Err(JailError::LandlockDisabled),
        LandlockStatus::Unsupported => Err(JailError::LandlockUnsupported),
        LandlockStatus::Error(e) => Err(JailError::LandlockError(e.clone())),
        LandlockStatus::Restricted { .. } => Ok((status, rules)),
    }
}

pub fn bwrap_present() -> bool {
    std::process::Command::new("bwrap")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// `system-check` fields. Never applies a ruleset.
pub fn report() -> JailReport {
    let landlock = probe();
    JailReport {
        landlock: match &landlock {
            LandlockStatus::Available { .. } | LandlockStatus::Restricted { .. } => "available",
            LandlockStatus::Disabled => "disabled",
            LandlockStatus::Unsupported => "unsupported",
            LandlockStatus::Error(_) => "error",
        },
        landlock_abi: match landlock {
            LandlockStatus::Available { abi } | LandlockStatus::Restricted { abi } => Some(abi),
            _ => None,
        },
        bwrap: if bwrap_present() { "present" } else { "absent" },
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JailReport {
    pub landlock: &'static str,
    pub landlock_abi: Option<i32>,
    pub bwrap: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_covers_aditus_and_agentd_residuals() {
        assert!(is_forbidden_root(Path::new("/etc/aditus")));
        assert!(is_forbidden_root(Path::new("/etc/aditus/token")));
        assert!(is_forbidden_root(Path::new("/etc/aditus/env")));
        assert!(is_forbidden_root(Path::new("/var/lib/aditus")));
        assert!(is_forbidden_root(Path::new("/var/lib/aditus/secrets")));
        assert!(is_forbidden_root(Path::new("/var/run/docker.sock")));
        assert!(is_forbidden_root(Path::new("/run/docker.sock")));
        assert!(is_forbidden_root(Path::new("/var/lib/agentd")));
        assert!(is_forbidden_root(Path::new("/etc/agentd/env")));
        assert!(is_forbidden_root(Path::new("/var/lib/cerebro")));
        assert!(is_forbidden_root(Path::new("/etc")));
        assert!(is_forbidden_root(Path::new("/proc")));
        assert!(!is_forbidden_root(Path::new(
            "/var/lib/aditus/secrets/01HENTRY"
        )));
        assert!(!is_forbidden_root(Path::new(
            "/var/lib/aditus/store/tmp/job"
        )));
        assert!(!is_forbidden_root(Path::new("/usr")));
        assert!(!is_forbidden_root(Path::new("/tmp")));
    }

    #[test]
    fn stdio_rules_never_grant_token_or_secrets_parent() {
        let rules = rules_for(&Profile::StdioMcp {
            scratch: PathBuf::from("/tmp/aditus-scratch"),
            spawn_dir: PathBuf::from("/var/lib/aditus/store/tmp/job1"),
            runtime_prefix: Some(PathBuf::from("/usr")),
            entry_secret: Some(PathBuf::from("/var/lib/aditus/secrets/01HENTRY")),
        })
        .unwrap();
        for p in rules.rw.iter().chain(rules.ro.iter()) {
            assert!(
                !is_forbidden_root(p),
                "planner leaked forbidden root {}",
                p.display()
            );
        }
        assert!(rules
            .ro
            .iter()
            .any(|p| p == Path::new("/var/lib/aditus/secrets/01HENTRY")));
        assert!(!rules
            .ro
            .iter()
            .any(|p| p == Path::new("/var/lib/aditus/secrets")));
        assert!(!rules.ro.iter().any(|p| p == Path::new("/etc/aditus/token")));
        assert!(!rules.rw.iter().any(|p| p.ends_with("docker.sock")));
    }

    #[test]
    fn stuffed_secrets_parent_is_rejected() {
        let err = rules_for(&Profile::StdioMcp {
            scratch: PathBuf::from("/tmp/s"),
            spawn_dir: PathBuf::from("/tmp/s"),
            runtime_prefix: None,
            entry_secret: Some(PathBuf::from("/var/lib/aditus/secrets")),
        })
        .unwrap_err();
        assert!(matches!(err, JailError::ForbiddenRoot(_)));
    }

    #[test]
    fn stuffed_docker_sock_as_spawn_dir_is_rejected() {
        let err = rules_for(&Profile::StdioMcp {
            scratch: PathBuf::from("/tmp/s"),
            spawn_dir: PathBuf::from("/var/run/docker.sock"),
            runtime_prefix: None,
            entry_secret: None,
        })
        .unwrap_err();
        assert!(matches!(err, JailError::ForbiddenRoot(_)));
    }

    #[test]
    fn skill_native_never_grants_secrets() {
        let rules = rules_for(&Profile::SkillNative {
            scratch: PathBuf::from("/tmp/skill-scratch"),
            interpreter_prefix: Some(PathBuf::from("/usr")),
        })
        .unwrap();
        assert!(!rules
            .rw
            .iter()
            .chain(rules.ro.iter())
            .any(|p| p.starts_with("/var/lib/aditus/secrets")));
    }

    #[test]
    fn wasm_does_not_require_landlock() {
        let p = Profile::Wasm {
            skill_dir: PathBuf::from("/tmp/skill"),
            scratch: PathBuf::from("/tmp/wasm-scratch"),
        };
        assert!(!p.requires_landlock());
        let (status, rules) = prepare(&p).unwrap();
        assert!(matches!(
            status,
            LandlockStatus::Unsupported | LandlockStatus::Available { .. }
        ));
        assert!(rules.ro.iter().any(|x| x == Path::new("/tmp/skill")));
    }
}
