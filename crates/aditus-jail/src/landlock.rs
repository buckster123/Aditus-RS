//! Landlock LSM allowlist. Copied confinement *thinking* from ApexOS
//! `apexos-confine` (syscall ABI, skip-missing roots, no_new_privs). Policy
//! (forbidden roots, profiles) is Aditus-specific.

use std::io;
use std::path::{Path, PathBuf};

/// Outcome of a probe or restrict. Never panics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LandlockStatus {
    /// `restrict` applied to this process.
    Restricted {
        abi: i32,
    },
    /// `probe` succeeded; this process is not yet jailed.
    Available {
        abi: i32,
    },
    Disabled,
    Unsupported,
    Error(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsRules {
    pub rw: Vec<PathBuf>,
    pub ro: Vec<PathBuf>,
}

pub fn landlock_disabled() -> bool {
    match std::env::var("ADITUS_LANDLOCK") {
        Ok(v) => matches!(
            v.to_ascii_lowercase().as_str(),
            "0" | "false" | "off" | "no"
        ),
        Err(_) => false,
    }
}

/// Probe ABI without applying a ruleset. Safe to call from `system-check`.
pub fn probe() -> LandlockStatus {
    if landlock_disabled() {
        return LandlockStatus::Disabled;
    }
    #[cfg(not(target_os = "linux"))]
    {
        LandlockStatus::Unsupported
    }
    #[cfg(target_os = "linux")]
    {
        linux::probe()
    }
}

/// Apply `rules` to the **current** process. One-way. Tests run this in a
/// harness=false child; P-Stdio will apply after fork, not in agentd.
pub fn restrict(rules: &FsRules) -> LandlockStatus {
    if landlock_disabled() {
        return LandlockStatus::Disabled;
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = rules;
        LandlockStatus::Unsupported
    }
    #[cfg(target_os = "linux")]
    {
        linux::restrict(rules)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::fs::OpenOptions;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

    const ACCESS_FS_EXECUTE: u64 = 1 << 0;
    const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
    const ACCESS_FS_READ_FILE: u64 = 1 << 2;
    const ACCESS_FS_READ_DIR: u64 = 1 << 3;
    const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
    const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
    const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
    const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
    const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
    const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
    const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
    const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
    const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
    const ACCESS_FS_REFER: u64 = 1 << 13;
    const ACCESS_FS_TRUNCATE: u64 = 1 << 14;

    const ABI1_FS: u64 = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_READ_FILE
        | ACCESS_FS_READ_DIR
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;

    const RULE_PATH_BENEATH: i32 = 1;
    const CREATE_VERSION: u32 = 1;
    const PR_SET_NO_NEW_PRIVS: i32 = 38;

    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
    }

    #[repr(C)]
    struct PathBeneathAttr {
        allowed_access: u64,
        parent_fd: i32,
    }

    fn create_ruleset(attr: *const RulesetAttr, size: usize, flags: u32) -> io::Result<i32> {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                attr,
                size,
                flags as libc::c_ulong,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as i32)
        }
    }

    fn add_rule(fd: i32, attr: &PathBeneathAttr) -> io::Result<()> {
        let rc = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                fd,
                RULE_PATH_BENEATH,
                attr as *const PathBeneathAttr,
                0u32,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn restrict_self(fd: i32) -> io::Result<()> {
        let rc = unsafe { libc::syscall(libc::SYS_landlock_restrict_self, fd, 0u32) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn probe_abi() -> io::Result<i32> {
        create_ruleset(std::ptr::null(), 0, CREATE_VERSION)
    }

    fn handled_fs(abi: i32) -> u64 {
        let mut bits = ABI1_FS;
        if abi >= 2 {
            bits |= ACCESS_FS_REFER;
        }
        if abi >= 3 {
            bits |= ACCESS_FS_TRUNCATE;
        }
        bits
    }

    fn ro_access(handled: u64) -> u64 {
        handled & (ACCESS_FS_EXECUTE | ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR)
    }

    fn rw_access(handled: u64) -> u64 {
        handled & !ACCESS_FS_MAKE_CHAR & !ACCESS_FS_MAKE_BLOCK
    }

    fn add_path(ruleset: i32, path: &Path, access: u64) -> io::Result<()> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(path)?;
        let attr = PathBeneathAttr {
            allowed_access: access,
            parent_fd: file.as_raw_fd(),
        };
        add_rule(ruleset, &attr)
    }

    pub(super) fn probe() -> LandlockStatus {
        match probe_abi() {
            Ok(n) if n >= 1 => LandlockStatus::Available { abi: n },
            Ok(_) => LandlockStatus::Unsupported,
            Err(e) => {
                let raw = e.raw_os_error();
                if matches!(raw, Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)) {
                    LandlockStatus::Unsupported
                } else {
                    LandlockStatus::Error(format!("probe: {e}"))
                }
            }
        }
    }

    pub(super) fn restrict(rules: &FsRules) -> LandlockStatus {
        let abi = match probe_abi() {
            Ok(n) if n >= 1 => n,
            Ok(_) => return LandlockStatus::Unsupported,
            Err(e) => {
                let raw = e.raw_os_error();
                if matches!(raw, Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)) {
                    return LandlockStatus::Unsupported;
                }
                return LandlockStatus::Error(format!("probe: {e}"));
            }
        };

        let handled = handled_fs(abi);
        let attr = RulesetAttr {
            handled_access_fs: handled,
        };
        let ruleset = match create_ruleset(
            &attr as *const RulesetAttr,
            std::mem::size_of::<RulesetAttr>(),
            0,
        ) {
            Ok(fd) => fd,
            Err(e) => return LandlockStatus::Error(format!("create: {e}")),
        };

        let ro = ro_access(handled);
        let rw = rw_access(handled);
        for p in &rules.ro {
            let _ = add_path(ruleset, p, ro);
        }
        for p in &rules.rw {
            let _ = add_path(ruleset, p, rw);
        }

        let nnp = unsafe { libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if nnp != 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::close(ruleset) };
            return LandlockStatus::Error(format!("no_new_privs: {e}"));
        }

        let applied = restrict_self(ruleset);
        unsafe { libc::close(ruleset) };
        match applied {
            Ok(()) => LandlockStatus::Restricted { abi },
            Err(e) => LandlockStatus::Error(format!("restrict: {e}")),
        }
    }
}
