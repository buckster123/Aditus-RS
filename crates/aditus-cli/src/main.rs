use std::path::PathBuf;
use std::process::ExitCode;

use aditus::ops::{self, AddRequest};
use aditus::{
    pump_until_terminal, AditusPaths, ArtifactKind, Catalog, Face, IngestCaps, ListFilter, PumpCtx,
};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};

#[derive(Parser)]
#[command(name = "aditus", version, about = "Aditus-RS operator CLI")]
struct Cli {
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Search {
        q: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        limit: Option<i64>,
    },
    Add {
        src: String,
        #[arg(long)]
        kind: Option<String>,
        #[arg(long)]
        refresh: bool,
        #[arg(long)]
        allow_http: bool,
        #[arg(long)]
        allow_private: bool,
        #[arg(long = "async")]
        r#async: bool,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        runtime: Option<String>,
        #[arg(long)]
        pin: Option<String>,
    },
    Scan {
        id: String,
        #[arg(long)]
        llm: bool,
        #[arg(long)]
        refresh: bool,
        #[arg(long = "async")]
        r#async: bool,
        #[arg(long)]
        docker: bool,
    },
    Inspect {
        id: String,
    },
    Allow {
        id: String,
    },
    Enable {
        id: String,
        #[arg(long)]
        force: bool,
    },
    Disable {
        id: String,
    },
    Revoke {
        id: String,
    },
    Deny {
        id: String,
    },
    Writes {
        #[command(subcommand)]
        cmd: WritesCmd,
    },
    Entry {
        #[command(subcommand)]
        cmd: EntryCmd,
    },
    List {
        #[arg(long)]
        trust: Option<String>,
        #[arg(long)]
        enabled: Option<bool>,
        #[arg(long)]
        frozen: Option<bool>,
        #[arg(long)]
        kind: Option<String>,
    },
    Call {
        id: String,
        tool: String,
        #[arg(long, default_value = "{}")]
        args: String,
    },
    Skill {
        #[command(subcommand)]
        cmd: SkillCmd,
    },
    Secret {
        #[command(subcommand)]
        cmd: SecretCmd,
    },
    Serve {
        #[arg(long, default_value = "127.0.0.1:8797")]
        bind: String,
    },
    SystemCheck,
    Index {
        #[command(subcommand)]
        cmd: IndexCmd,
    },
}

#[derive(Subcommand)]
enum IndexCmd {
    Add {
        url: String,
        #[arg(long)]
        pin: Option<String>,
        #[arg(long)]
        allow_http: bool,
    },
    Pull {
        id: Option<String>,
        #[arg(long)]
        refresh: bool,
    },
    Ls,
}

#[derive(Subcommand)]
enum WritesCmd {
    Enable { id: String },
    Disable { id: String },
}

#[derive(Subcommand)]
enum EntryCmd {
    Patch {
        id: String,
        #[arg(long)]
        allow_http: bool,
        #[arg(long)]
        no_allow_http: bool,
        #[arg(long)]
        allow_private: bool,
        #[arg(long)]
        no_allow_private: bool,
    },
}

#[derive(Subcommand)]
enum SkillCmd {
    Get {
        id: String,
    },
    Export {
        id: String,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum SecretCmd {
    Set {
        id: String,
        #[arg(long)]
        from_file: PathBuf,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    aditus::load_knobs_file();
    let cli = Cli::parse();
    match run(cli).await {
        Ok(v) => {
            println!("{}", v);
            ExitCode::SUCCESS
        }
        Err(e) => {
            if let Some(ae) = e.downcast_ref::<aditus::AditusError>() {
                println!("{}", ae.to_json());
                ExitCode::from(ae.exit_code() as u8)
            } else {
                println!("{}", json!({"error": e.to_string(), "code": "upstream"}));
                ExitCode::from(2)
            }
        }
    }
}

async fn run(cli: Cli) -> anyhow::Result<Value> {
    let paths = AditusPaths::from_env();
    if let Some(p) = paths.db.parent() {
        std::fs::create_dir_all(p).ok();
    }
    std::fs::create_dir_all(&paths.store).ok();
    std::fs::create_dir_all(&paths.secrets).ok();
    let mut cat = Catalog::open(&paths.db)?;
    let ctx = PumpCtx {
        store: paths.store.clone(),
        caps: IngestCaps::from_env(),
    };
    let _ = cli.json;
    match cli.cmd {
        Cmd::Search { q, kind, limit } => {
            let k = kind.and_then(|s| s.parse().ok());
            Ok(ops::search(&cat, &q, k, None, false, limit.unwrap_or(20))?)
        }
        Cmd::Add {
            src,
            kind,
            refresh,
            allow_http,
            allow_private,
            r#async,
            note,
            runtime,
            pin,
        } => {
            let kind = parse_kind(kind)?;
            Ok(ops::add_and_maybe_pump(
                &mut cat,
                AddRequest {
                    src,
                    kind,
                    face: Face::Cli,
                    refresh,
                    allow_http,
                    allow_private,
                    note,
                    ingest_root: paths.ingest_root.clone(),
                    runtime,
                    pin,
                },
                &ctx,
                r#async,
            )
            .await?)
        }
        Cmd::Scan {
            id,
            llm,
            refresh,
            r#async,
            docker,
        } => {
            if docker {
                tracing::info!("--docker is CLI-only; core Spector still uses PATH binary");
            }
            let v = ops::scan(&mut cat, &id, Face::Cli, refresh, llm)?;
            if r#async {
                return Ok(v);
            }
            let eid = v["entry_id"].as_str().unwrap_or(&id).to_string();
            let landed = pump_until_terminal(&mut cat, &ctx, &eid).await?;
            Ok(json!({
                "entry_id": landed.id,
                "trust": landed.trust.as_str(),
                "ingest": "done",
            }))
        }
        Cmd::Inspect { id } => Ok(ops::inspect(&cat, &id, Some(&paths.secrets), true)?),
        Cmd::Allow { id } => Ok(ops::allow(&mut cat, &id, Face::Cli, false)?),
        Cmd::Enable { id, force } => {
            if force {
                ops::allow(&mut cat, &id, Face::Cli, true)?;
            }
            Ok(ops::enable(&mut cat, &id, Face::Cli, &paths.secrets)?)
        }
        Cmd::Disable { id } => Ok(ops::disable(&mut cat, &id)?),
        Cmd::Revoke { id } => Ok(ops::revoke(&mut cat, &id)?),
        Cmd::Deny { id } => Ok(ops::deny(&mut cat, &id, Face::Cli)?),
        Cmd::Writes { cmd } => match cmd {
            WritesCmd::Enable { id } => Ok(ops::writes(&mut cat, &id, Face::Cli, true)?),
            WritesCmd::Disable { id } => Ok(ops::writes(&mut cat, &id, Face::Cli, false)?),
        },
        Cmd::Entry { cmd } => match cmd {
            EntryCmd::Patch {
                id,
                allow_http,
                no_allow_http,
                allow_private,
                no_allow_private,
            } => {
                let http = if no_allow_http {
                    Some(false)
                } else if allow_http {
                    Some(true)
                } else {
                    None
                };
                let priv_ = if no_allow_private {
                    Some(false)
                } else if allow_private {
                    Some(true)
                } else {
                    None
                };
                let e = cat.resolve(&id)?;
                let e = cat.patch_flags(&e.id, http, priv_)?;
                Ok(json!({
                    "entry_id": e.id,
                    "allow_http": e.allow_http,
                    "allow_private": e.allow_private,
                }))
            }
        },
        Cmd::List {
            trust,
            enabled,
            frozen,
            kind,
        } => {
            let f = ListFilter {
                kind: kind.and_then(|s| s.parse().ok()),
                trust: trust.and_then(|s| s.parse().ok()),
                enabled,
                frozen,
                limit: 50,
            };
            Ok(ops::list(&cat, &f)?)
        }
        Cmd::Call { id, tool, args } => {
            let arguments: Value = serde_json::from_str(&args).unwrap_or(json!({}));
            Ok(ops::call(&mut cat, &id, &tool, arguments, &paths.secrets).await?)
        }
        Cmd::Skill { cmd } => match cmd {
            SkillCmd::Get { id } => Ok(ops::skill_get_op(&cat, &id, 20_000)?),
            SkillCmd::Export { id, out } => {
                let v = ops::skill_get_op(&cat, &id, 80_000)?;
                let md = v["sanitized_markdown"].as_str().unwrap_or("");
                std::fs::write(&out, md)?;
                Ok(json!({ "out": out, "bytes": md.len() }))
            }
        },
        Cmd::Secret { cmd } => match cmd {
            SecretCmd::Set { id, from_file } => {
                let bytes = std::fs::read(&from_file)?;
                aditus::secrets::set_secret(&paths.secrets, &id, &bytes)?;
                let e = cat.resolve(&id)?;
                cat.set_auth(&e.id, e.auth_scheme, true)?;
                Ok(json!({ "entry_id": e.id, "auth": "configured" }))
            }
        },
        Cmd::Serve { bind } => {
            let bind = std::env::var("ADITUS_BIND").unwrap_or(bind);
            aditus_api::serve(&bind, paths).await?;
            Ok(json!({"ok": true, "bind": bind}))
        }
        Cmd::SystemCheck => Ok(ops::system_check(&paths)),
        Cmd::Index { cmd } => match cmd {
            IndexCmd::Add {
                url,
                pin,
                allow_http,
            } => Ok(ops::index_add(
                &mut cat,
                ops::IndexAddRequest {
                    url,
                    pin,
                    allow_http,
                    face: Face::Cli,
                    ingest_root: paths.ingest_root.clone(),
                },
            )?),
            IndexCmd::Pull { id, refresh } => {
                Ok(ops::index_pull(&mut cat, id.as_deref(), refresh, Face::Cli).await?)
            }
            IndexCmd::Ls => Ok(ops::index_ls(&cat)?),
        },
    }
}

fn parse_kind(k: Option<String>) -> Result<Option<ArtifactKind>, aditus::AditusError> {
    match k.as_deref() {
        None | Some("auto") => Ok(None),
        Some(s) => s.parse().map(Some),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn clap_parses() {
        Cli::command().debug_assert();
    }
}
