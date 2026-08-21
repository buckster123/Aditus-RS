//! D27 ingest caps. Fail closed. No clone/zip I/O here — just the counters.

use crate::error::{AditusError, ErrorCode};

pub const DEFAULT_MAX_BYTES: u64 = 33_554_432; // 32 MiB
pub const DEFAULT_MAX_ZIP_MEMBERS: u32 = 5_000;
pub const DEFAULT_MAX_FILES: u32 = 2_000;
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1_048_576; // 1 MiB
pub const SKILLSPECTOR_MAX_BYTES: u64 = 100 * 1024 * 1024;
pub const SKILLSPECTOR_MAX_ZIP_MEMBERS: u32 = 10_000;
pub const FREE_BYTES_SLACK: u64 = 8 * 1024 * 1024;
pub const MAX_ZIP_RATIO: u64 = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IngestCaps {
    pub max_bytes: u64,
    pub max_zip_members: u32,
    pub max_files: u32,
    pub max_file_bytes: u64,
}

impl Default for IngestCaps {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_zip_members: DEFAULT_MAX_ZIP_MEMBERS,
            max_files: DEFAULT_MAX_FILES,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }
}

impl IngestCaps {
    /// Env overrides, never above SkillSpector's ingest caps.
    pub fn from_env() -> Self {
        let mut c = Self::default();
        c.max_bytes = env_u64("ADITUS_INGEST_MAX_BYTES", c.max_bytes).min(SKILLSPECTOR_MAX_BYTES);
        c.max_zip_members = env_u32("ADITUS_INGEST_MAX_ZIP_MEMBERS", c.max_zip_members)
            .min(SKILLSPECTOR_MAX_ZIP_MEMBERS);
        c.max_files = env_u32("ADITUS_INGEST_MAX_FILES", c.max_files);
        c.max_file_bytes = env_u64("ADITUS_MAX_FILE_BYTES", c.max_file_bytes);
        c
    }

    pub fn check_total_bytes(&self, n: u64) -> Result<(), AditusError> {
        if n > self.max_bytes {
            return Err(AditusError::new(
                ErrorCode::IngestLimit,
                format!("ingest {n} bytes exceeds cap {}", self.max_bytes),
            ));
        }
        Ok(())
    }

    pub fn check_zip_members(&self, n: u32) -> Result<(), AditusError> {
        if n > self.max_zip_members {
            return Err(AditusError::new(
                ErrorCode::IngestLimit,
                format!("zip members {n} exceed cap {}", self.max_zip_members),
            ));
        }
        Ok(())
    }

    pub fn check_file_count(&self, n: u32) -> Result<(), AditusError> {
        if n > self.max_files {
            return Err(AditusError::new(
                ErrorCode::IngestLimit,
                format!("file count {n} exceeds cap {}", self.max_files),
            ));
        }
        Ok(())
    }

    pub fn check_file_bytes(&self, n: u64) -> Result<(), AditusError> {
        if n > self.max_file_bytes {
            return Err(AditusError::new(
                ErrorCode::IngestLimit,
                format!(
                    "file {n} bytes exceeds per-file cap {}",
                    self.max_file_bytes
                ),
            ));
        }
        Ok(())
    }

    pub fn check_zip_ratio(&self, compressed: u64, uncompressed: u64) -> Result<(), AditusError> {
        if compressed == 0 {
            return Ok(());
        }
        if uncompressed / compressed.max(1) > MAX_ZIP_RATIO {
            return Err(AditusError::new(
                ErrorCode::IngestLimit,
                "zip compression ratio exceeds 100 (zip bomb)",
            ));
        }
        Ok(())
    }

    pub fn free_bytes_needed(&self) -> u64 {
        self.max_bytes.saturating_add(FREE_BYTES_SLACK)
    }
}

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

fn env_u32(key: &str, default: u32) -> u32 {
    std::env::var(key)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_caps_tighter_than_skillspector() {
        let c = IngestCaps::default();
        assert!(c.max_bytes < SKILLSPECTOR_MAX_BYTES);
        assert!(c.max_zip_members < SKILLSPECTOR_MAX_ZIP_MEMBERS);
        c.check_total_bytes(c.max_bytes).unwrap();
        assert_eq!(
            c.check_total_bytes(c.max_bytes + 1).unwrap_err().code,
            ErrorCode::IngestLimit
        );
        assert_eq!(
            c.check_zip_members(c.max_zip_members + 1).unwrap_err().code,
            ErrorCode::IngestLimit
        );
        assert_eq!(
            c.check_file_count(c.max_files + 1).unwrap_err().code,
            ErrorCode::IngestLimit
        );
        c.check_zip_ratio(100, 1000).unwrap();
        assert_eq!(
            c.check_zip_ratio(100, 20_000).unwrap_err().code,
            ErrorCode::IngestLimit
        );
    }
}
