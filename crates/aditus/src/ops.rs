//! Face-agnostic operations. MCP and CLI are thin adapters over these.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::catalog::{AddOpts, Catalog, ListFilter};
use crate::config::{allow_spend, confine_path, enable_requires_layer_b, ssrf_policy, AditusPaths};
use crate::error::{AditusError, ErrorCode};
use crate::jobs::{pump_until_terminal, PumpCtx};
use crate::openapi::{build_url, writes_gate};
use crate::origin::{infer_kind, origin_is_file};
use crate::proxy::{call_preflight, strip_secret_args};
use crate::secrets;
use crate::skill::skill_get;
use crate::ssrf::ssrf_check;
use crate::state::Event;
use crate::types::{ArtifactKind, AuthScheme, Face, ScanMode, TrustState};

pub fn search(
    cat: &Catalog,
    q: &str,
    kind: Option<ArtifactKind>,
    trust: Option<TrustState>,
    enabled_only: bool,
    limit: i64,
) -> Result<Value, AditusError> {
    let lim = limit.clamp(1, 50);
    let hits = cat.search_fts(q, lim).unwrap_or_default();
    let mut out = Vec::new();
    for e in hits {
        if let Some(k) = kind {
            if e.kind != k {
                continue;
            }
        }
        if let Some(t) = trust {
            if e.trust != t {
                continue;
            }
        }
        if enabled_only && !e.enabled {
            continue;
        }
        let scan = cat.latest_scan(&e.id).ok().flatten();
        out.push(json!({
            "entry_id": e.id,
            "slug": e.slug,
            "kind": e.kind.as_str(),
            "trust": e.trust.as_str(),
            "enabled": e.enabled,
            "frozen": e.frozen,
            "title": e.title,
            "snippet": e.description_sanitized,
            "scan_mode": scan.as_ref().map(|s| s.scan_mode.as_str()),
            "recommendation": scan.as_ref().map(|s| s.recommendation.as_str()),
        }));
    }
    Ok(json!({ "hits": out }))
}

pub fn inspect(
    cat: &Catalog,
    id: &str,
    secrets_dir: Option<&Path>,
    operator: bool,
) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    let scan = cat.latest_scan(&e.id)?;
    let pins = cat.get_pins(&e.id)?;
    let tools: Vec<Value> = cat
        .list_tools_sanitized(&e.id)?
        .into_iter()
        .filter_map(|s| serde_json::from_str(&s).ok())
        .collect();
    let auth = if e.auth_scheme == AuthScheme::None {
        "none"
    } else if e.auth_configured {
        "configured"
    } else {
        "missing"
    };
    let mut card = json!({
        "entry_id": e.id,
        "slug": e.slug,
        "kind": e.kind.as_str(),
        "title": e.title,
        "origin_url": e.origin_url,
        "trust": e.trust.as_str(),
        "enabled": e.enabled,
        "frozen": e.frozen,
        "writes_enabled": e.writes_enabled,
        "allow_http": e.allow_http,
        "allow_private": e.allow_private,
        "auth": auth,
        "auth_scheme": e.auth_scheme.as_str(),
        "tools": tools,
        "write_grant": if e.kind == ArtifactKind::HttpMcp { "enable" } else { "writes_enabled" },
        "pins": pins.as_ref().map(|p| json!({
            "tools_list_hash": p.tools_list_hash,
            "spec_sha256": p.spec_sha256,
            "git_sha": p.git_sha,
            "tree_sha256": p.tree_sha256,
            "server_url": p.server_url,
            "negotiated_mcp": p.negotiated_mcp,
            "pinned_at": p.pinned_at,
        })),
        "scan": scan.as_ref().map(|s| json!({
            "scan_mode": s.scan_mode.as_str(),
            "sidecar": s.sidecar,
            "llm_used": s.llm_used,
            "safe_to_install": s.safe_to_install,
            "recommendation": s.recommendation.as_str(),
            "report": serde_json::from_str::<Value>(&s.report_json).unwrap_or(json!({})),
        })),
    });
    if operator {
        if let Some(dir) = secrets_dir {
            if let Some((len, head)) = secrets::head_len(dir, &e.id) {
                card["auth_len"] = json!(len);
                card["auth_head"] = json!(head);
            }
        }
    }
    Ok(card)
}

pub fn list(cat: &Catalog, f: &ListFilter) -> Result<Value, AditusError> {
    let rows = cat.list(f)?;
    Ok(json!({
        "entries": rows.iter().map(|e| json!({
            "entry_id": e.id,
            "slug": e.slug,
            "kind": e.kind.as_str(),
            "title": e.title,
            "trust": e.trust.as_str(),
            "enabled": e.enabled,
            "frozen": e.frozen,
        })).collect::<Vec<_>>()
    }))
}

pub struct AddRequest {
    pub src: String,
    pub kind: Option<ArtifactKind>,
    pub face: Face,
    pub refresh: bool,
    pub allow_http: bool,
    pub allow_private: bool,
    pub note: Option<String>,
    pub ingest_root: PathBuf,
}

pub fn add(cat: &mut Catalog, req: AddRequest) -> Result<Value, AditusError> {
    let mut origin = req.src.clone();
    if req.face == Face::Mcp && origin_is_file(&origin) {
        return Err(AditusError::new(
            ErrorCode::PathNotAllowed,
            "file:// / local path add is CLI-only",
        ));
    }
    if req.face == Face::Api
        && origin_is_file(&origin)
        && std::env::var("ADITUS_API_ALLOW_PATHS").ok().as_deref() != Some("1")
    {
        return Err(AditusError::new(
            ErrorCode::PathNotAllowed,
            "API path add requires ADITUS_API_ALLOW_PATHS=1",
        ));
    }
    if matches!(req.face, Face::Cli | Face::Api)
        && origin_is_file(&origin)
        && !origin.starts_with("file:")
    {
        let p = confine_path(Path::new(&origin), &req.ingest_root)?;
        origin = format!("file://{}", p.display());
    }
    let kind = req.kind.unwrap_or_else(|| infer_kind(&origin));
    let policy = if req.face == Face::Cli {
        ssrf_policy(req.allow_http, req.allow_private)
    } else {
        ssrf_policy(false, false)
    };
    let mut ssrf_ok = origin_is_file(&origin);
    if !ssrf_ok {
        ssrf_check(&origin, policy)?;
        ssrf_ok = true;
    }
    let title = origin.rsplit('/').next().unwrap_or("entry").to_string();
    let added = cat.add(AddOpts {
        kind,
        origin,
        title,
        face: req.face,
        ssrf_ok,
        refresh: req.refresh,
        allow_http: req.face == Face::Cli && req.allow_http,
        allow_private: req.face == Face::Cli && req.allow_private,
        note: req.note,
    })?;
    Ok(json!({
        "entry_id": added.entry.id,
        "slug": added.entry.slug,
        "trust": added.entry.trust.as_str(),
        "kind": added.entry.kind.as_str(),
        "ingest": added.ingest,
        "idempotent": added.idempotent,
    }))
}

pub fn scan(
    cat: &mut Catalog,
    id: &str,
    face: Face,
    refresh: bool,
    llm: bool,
) -> Result<Value, AditusError> {
    if llm && face != Face::Cli && !allow_spend() {
        return Err(AditusError::new(
            ErrorCode::CliOnly,
            "llm scan spend-gated; operator can run: aditus scan <id> --llm",
        ));
    }
    let e = cat.resolve(id)?;
    let entry = cat.apply(&e.id, Event::Scan { face, refresh })?;
    Ok(json!({
        "entry_id": entry.id,
        "trust": entry.trust.as_str(),
        "ingest": "queued",
    }))
}

pub fn enable(
    cat: &mut Catalog,
    id: &str,
    face: Face,
    secrets_dir: &Path,
) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    if e.kind == ArtifactKind::Openapi {
        let pins = cat.get_pins(&e.id)?;
        if pins
            .as_ref()
            .and_then(|p| p.server_url.as_deref())
            .is_none()
        {
            return Err(AditusError::new(
                ErrorCode::ServerUnspecified,
                "openapi server_url empty",
            ));
        }
    }
    let secret_ok = secrets::configured(secrets_dir, &e.id);
    let entry = cat.apply(
        &e.id,
        Event::Enable {
            face,
            secret_required: e.auth_scheme.requires_secret(),
            secret_ok,
            clean_rescan: false,
        },
    )?;
    Ok(json!({
        "entry_id": entry.id,
        "trust": entry.trust.as_str(),
        "enabled": entry.enabled,
        "frozen": entry.frozen,
    }))
}

pub fn disable(cat: &mut Catalog, id: &str) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    let entry = cat.apply(&e.id, Event::Disable)?;
    Ok(json!({ "entry_id": entry.id, "enabled": entry.enabled, "trust": entry.trust.as_str() }))
}

pub fn revoke(cat: &mut Catalog, id: &str) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    let entry = cat.apply(&e.id, Event::Revoke)?;
    Ok(json!({ "entry_id": entry.id, "trust": entry.trust.as_str() }))
}

pub fn deny(cat: &mut Catalog, id: &str, face: Face) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    let entry = cat.apply(&e.id, Event::Deny { face })?;
    Ok(json!({ "entry_id": entry.id, "trust": entry.trust.as_str() }))
}

pub fn allow(cat: &mut Catalog, id: &str, face: Face, force: bool) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    let scan = cat.latest_scan(&e.id)?;
    let sidecar_present = scan
        .as_ref()
        .map(|s| s.sidecar == "present")
        .unwrap_or(false);
    let latest_high = scan
        .as_ref()
        .map(|s| s.recommendation == crate::types::Recommendation::DoNotInstall)
        .unwrap_or(false);
    let entry = cat.apply(
        &e.id,
        Event::Allow {
            face,
            force,
            require_layer_b: enable_requires_layer_b(),
            sidecar_present,
            latest_high,
        },
    )?;
    Ok(json!({
        "entry_id": entry.id,
        "trust": entry.trust.as_str(),
        "enabled": entry.enabled,
    }))
}

pub fn writes(cat: &mut Catalog, id: &str, face: Face, on: bool) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    let ev = if on {
        Event::WritesEnable { face }
    } else {
        Event::WritesDisable { face }
    };
    let entry = cat.apply(&e.id, ev)?;
    Ok(json!({
        "entry_id": entry.id,
        "writes_enabled": entry.writes_enabled,
    }))
}

pub fn skill_get_op(cat: &Catalog, id: &str, max_chars: usize) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    if e.kind != ArtifactKind::Skill {
        return Err(AditusError::new(
            ErrorCode::KindIsSkill,
            "not a skill entry",
        ));
    }
    if e.trust != TrustState::Allowed || !e.enabled || e.frozen {
        return Err(AditusError::new(
            ErrorCode::NotEnabled,
            "skill_get requires allowed+enabled+!frozen",
        ));
    }
    let pins = cat.get_pins(&e.id)?;
    let pin = pins
        .as_ref()
        .and_then(|p| p.tree_sha256.clone())
        .unwrap_or_default();
    let scan = cat.latest_scan(&e.id)?;
    let mode = scan
        .as_ref()
        .map(|s| s.scan_mode)
        .unwrap_or(ScanMode::RustStatic);
    // Body lives in description + we don't keep the full markdown in SQLite.
    // Serve sanitized description as the v1 payload; full object-store body is S5 store_object.
    let fake = crate::skill::SkillDoc {
        name: e.title.clone(),
        description: e.description_sanitized.clone(),
        body: e.description_sanitized.clone(),
        sanitized_markdown: e.description_sanitized.clone(),
        report: crate::scan_a::LayerAReport::empty(),
        components: Vec::new(),
        content_sha256: pin.clone(),
    };
    let g = skill_get(&fake, &pin, mode, max_chars);
    Ok(serde_json::to_value(&g).unwrap_or_else(|_| json!({})))
}

pub async fn call(
    cat: &mut Catalog,
    id: &str,
    tool_name: &str,
    arguments: Value,
    secrets_dir: &Path,
) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    call_preflight(&e)?;
    let (args, dropped) = strip_secret_args(&arguments);
    if !dropped.is_empty() {
        let _ = cat.write_audit(
            Face::System,
            "call_stripped_keys",
            Some(&e.id),
            true,
            None,
            Some(&dropped.join(",")),
        );
    }
    match e.kind {
        ArtifactKind::Skill => unreachable!("preflight"),
        ArtifactKind::HttpMcp => {
            let pin = cat.get_pins(&e.id)?.and_then(|p| p.tools_list_hash);
            let policy = ssrf_policy(e.allow_http, e.allow_private);
            let mut client =
                crate::http_mcp::HttpMcpClient::connect(&e.origin_url, policy, pin).await?;
            match client.tools_list().await {
                Ok(_) => {}
                Err(err) if err.code == ErrorCode::PinDrift => {
                    let _ = cat.apply(&e.id, Event::PinDrift);
                    return Err(err);
                }
                Err(err) => return Err(err),
            }
            let result = client.tools_call(tool_name, args).await?;
            Ok(json!({ "result": result }))
        }
        ArtifactKind::Openapi => {
            let op = cat.get_op(&e.id, tool_name)?.ok_or_else(|| {
                AditusError::new(ErrorCode::ToolUnknown, format!("unknown op {tool_name}"))
            })?;
            writes_gate(op.mutating, e.writes_enabled)?;
            let pins = cat.get_pins(&e.id)?;
            let server = pins
                .as_ref()
                .and_then(|p| p.server_url.clone())
                .ok_or_else(|| {
                    AditusError::new(ErrorCode::ServerUnspecified, "no pinned OpenAPI server")
                })?;
            let url = build_url(&server, &op.path, &[])?;
            let policy = ssrf_policy(e.allow_http, e.allow_private);
            ssrf_check(&url, policy)?;
            let mut req = reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?
                .request(
                    reqwest::Method::from_bytes(op.method.as_bytes())
                        .unwrap_or(reqwest::Method::GET),
                    &url,
                );
            if e.auth_configured {
                if let Ok(sec) = secrets::read_secret(secrets_dir, &e.id) {
                    req = req.bearer_auth(sec);
                }
            }
            if op.mutating {
                req = req.json(&args);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            Ok(json!({ "status": status, "body": body }))
        }
    }
}

pub async fn add_and_maybe_pump(
    cat: &mut Catalog,
    req: AddRequest,
    ctx: &PumpCtx,
    r#async: bool,
) -> Result<Value, AditusError> {
    let added = add(cat, req)?;
    if r#async {
        return Ok(added);
    }
    let id = added["entry_id"].as_str().unwrap_or("").to_string();
    let landed = pump_until_terminal(cat, ctx, &id).await?;
    Ok(json!({
        "entry_id": landed.id,
        "slug": landed.slug,
        "trust": landed.trust.as_str(),
        "kind": landed.kind.as_str(),
        "ingest": "done",
        "idempotent": added["idempotent"],
    }))
}

pub fn system_check(paths: &AditusPaths) -> Value {
    let db_writable = paths
        .db
        .parent()
        .map(|p| {
            let _ = std::fs::create_dir_all(p);
            tempfile_writable(p)
        })
        .unwrap_or(false);
    let store_free = crate::config::available_bytes(&paths.store);
    let cli = skillspector_cli();
    let docker = skillspector_docker();
    let token = token_stat(&paths.token);
    json!({
        "db": { "path": paths.db, "writable": db_writable },
        "store": { "path": paths.store, "free_bytes": store_free },
        "skillspector_cli": cli,
        "skillspector_docker": docker,
        "python": python_probe(),
        "http_token": token,
        "embeddings": "not compiled",
        "sidecar": if cli.starts_with("present") { "present" } else { "missing" },
        "degrades": if !cli.starts_with("present") {
            vec!["SkillSpector not installed"]
        } else { vec![] },
    })
}

fn tempfile_writable(dir: &Path) -> bool {
    let p = dir.join(".aditus-write-test");
    let ok = std::fs::write(&p, b"x").is_ok();
    let _ = std::fs::remove_file(&p);
    ok
}

fn skillspector_cli() -> String {
    let bin = std::env::var("ADITUS_SKILLSPECTOR_BIN").unwrap_or_else(|_| "skillspector".into());
    match std::process::Command::new(&bin).arg("--version").output() {
        Ok(o) if o.status.success() => {
            let v = String::from_utf8_lossy(&o.stdout);
            format!("present ({})", v.trim())
        }
        Ok(o) => format!("error: exit {}", o.status),
        Err(_) => "not installed".into(),
    }
}

fn skillspector_docker() -> &'static str {
    match std::process::Command::new("docker")
        .args(["image", "inspect", "skillspector"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
    {
        Ok(s) if s.success() => "present",
        _ => "absent",
    }
}

fn python_probe() -> String {
    match std::process::Command::new("python3")
        .arg("--version")
        .output()
    {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        _ => "not probed".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ingest::IngestCaps;
    use crate::jobs::PumpCtx;

    #[tokio::test]
    async fn mcp_add_returns_queued_file_refused() {
        let mut cat = Catalog::open_memory().unwrap();
        let err = add(
            &mut cat,
            AddRequest {
                src: "file:///tmp/x".into(),
                kind: Some(ArtifactKind::Skill),
                face: Face::Mcp,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
                ingest_root: PathBuf::from("/tmp"),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::PathNotAllowed);
    }

    #[tokio::test]
    async fn cli_add_pumps_skill_to_caution() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("SKILL.md"),
            "---\nname: w\ndescription: d\n---\nbody\n",
        )
        .unwrap();
        let mut cat = Catalog::open_memory().unwrap();
        let ctx = PumpCtx {
            store: dir.path().join("store"),
            caps: IngestCaps::default(),
        };
        let v = add_and_maybe_pump(
            &mut cat,
            AddRequest {
                src: dir.path().display().to_string(),
                kind: Some(ArtifactKind::Skill),
                face: Face::Cli,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
                ingest_root: dir.path().to_path_buf(),
            },
            &ctx,
            false,
        )
        .await
        .unwrap();
        assert_eq!(v["trust"], "caution");
        assert_eq!(v["ingest"], "done");
    }

    #[test]
    fn system_check_never_fakes_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let paths = AditusPaths {
            home: dir.path().to_path_buf(),
            db: dir.path().join("aditus.db"),
            store: dir.path().join("store"),
            ingest_root: dir.path().to_path_buf(),
            secrets: dir.path().join("store/secrets"),
            token: dir.path().join("token"),
        };
        let v = system_check(&paths);
        assert_eq!(v["http_token"], "missing");
        assert_eq!(v["embeddings"], "not compiled");
        let side = v["sidecar"].as_str().unwrap();
        assert!(side == "missing" || side == "present", "{v}");
        if side == "missing" {
            assert!(v["degrades"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d == "SkillSpector not installed"));
        }
        assert_ne!(v["skillspector_cli"], "SAFE");
    }

    #[test]
    fn allow_is_cli_only_via_ops() {
        let mut cat = Catalog::open_memory().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("SKILL.md"),
            "---\nname: a\ndescription: d\n---\nx\n",
        )
        .unwrap();
        let added = add(
            &mut cat,
            AddRequest {
                src: format!("file://{}", dir.path().display()),
                kind: Some(ArtifactKind::Skill),
                face: Face::Cli,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
                ingest_root: dir.path().to_path_buf(),
            },
        )
        .unwrap();
        let id = added["entry_id"].as_str().unwrap();
        let err = allow(&mut cat, id, Face::Mcp, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::CliOnly);
    }
}

fn token_stat(path: &Path) -> String {
    match std::fs::metadata(path) {
        Err(_) => "missing".into(),
        Ok(m) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = m.permissions().mode() & 0o777;
                if mode != 0o600 {
                    return "misconfigured (readable by this uid)".into();
                }
            }
            if m.len() == 0 {
                "missing".into()
            } else {
                "configured".into()
            }
        }
    }
}
