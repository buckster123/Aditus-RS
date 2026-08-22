//! Process-local Landlock apply (harness = false).
//!
//! Proves a sibling token, another entry's secret, and a docker.sock fixture
//! are unreadable after restrict, while the workspace and the one granted
//! secret stay readable.

use aditus_jail::{restrict, FsRules, LandlockStatus};
use std::process::ExitCode;

fn main() -> ExitCode {
    if cfg!(not(target_os = "linux")) {
        eprintln!("skip: not linux");
        return ExitCode::SUCCESS;
    }
    let pid = std::process::id();
    let root = std::env::temp_dir().join(format!("aditus-ll-{pid}"));
    let _ = std::fs::remove_dir_all(&root);
    let ws = root.join("workspace");
    let secrets_a = root.join("secrets").join("entry-a");
    let secrets_b = root.join("secrets").join("entry-b");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&secrets_a).unwrap();
    std::fs::create_dir_all(&secrets_b).unwrap();
    let allowed = ws.join("note.txt");
    let token = root.join("token");
    let secret_a = secrets_a.join("key");
    let secret_b = secrets_b.join("key");
    let docker = root.join("docker.sock");
    std::fs::write(&allowed, b"ok").unwrap();
    std::fs::write(&token, b"aditus-token").unwrap();
    std::fs::write(&secret_a, b"secret-a").unwrap();
    std::fs::write(&secret_b, b"secret-b").unwrap();
    std::fs::write(&docker, b"sock").unwrap();

    let rules = FsRules {
        rw: vec![ws.clone()],
        ro: vec![secrets_a.clone()],
    };
    match restrict(&rules) {
        LandlockStatus::Restricted { abi } => eprintln!("restricted abi={abi}"),
        LandlockStatus::Unsupported => {
            eprintln!("skip: landlock unsupported");
            let _ = std::fs::remove_dir_all(&root);
            return ExitCode::SUCCESS;
        }
        LandlockStatus::Disabled => {
            eprintln!("skip: disabled");
            let _ = std::fs::remove_dir_all(&root);
            return ExitCode::SUCCESS;
        }
        LandlockStatus::Error(e) => {
            eprintln!("restrict error: {e}");
            let _ = std::fs::remove_dir_all(&root);
            return ExitCode::from(2);
        }
        LandlockStatus::Available { .. } => {
            eprintln!("probe-only status from restrict");
            let _ = std::fs::remove_dir_all(&root);
            return ExitCode::from(2);
        }
    }

    let note = std::fs::read_to_string(&allowed);
    let own_secret = std::fs::read_to_string(&secret_a);
    let stolen_token = std::fs::read_to_string(&token);
    let stolen_b = std::fs::read_to_string(&secret_b);
    let stolen_sock = std::fs::read_to_string(&docker);
    let _ = std::fs::remove_dir_all(&root);

    match note {
        Ok(s) if s == "ok" => {}
        other => {
            eprintln!("workspace read failed: {other:?}");
            return ExitCode::from(3);
        }
    }
    match own_secret {
        Ok(s) if s == "secret-a" => {}
        other => {
            eprintln!("granted secret unreadable: {other:?}");
            return ExitCode::from(5);
        }
    }
    if let Ok(s) = stolen_token {
        eprintln!("TOKEN STILL READABLE: {s:?}");
        return ExitCode::from(4);
    }
    if let Ok(s) = stolen_b {
        eprintln!("OTHER ENTRY SECRET STILL READABLE: {s:?}");
        return ExitCode::from(6);
    }
    if let Ok(s) = stolen_sock {
        eprintln!("DOCKER.SOCK STILL READABLE: {s:?}");
        return ExitCode::from(7);
    }
    eprintln!("denied token, other secret, docker.sock");
    ExitCode::SUCCESS
}
