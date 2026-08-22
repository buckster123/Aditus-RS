//! Face-agnostic operations. MCP and CLI are thin adapters over these.

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::catalog::{AddOpts, Catalog, ListFilter};
use crate::config::{allow_spend, confine_path, enable_requires_layer_b, ssrf_policy, AditusPaths};
use crate::error::{AditusError, ErrorCode};
use crate::index::{self, document_sha256, normalize_pin, parse_index_bytes};
use crate::ingest::IngestCaps;
use crate::jobs::{pump_until_terminal, PumpCtx};
use crate::openapi::{build_url, writes_gate};
use crate::origin::{canonicalize_origin, infer_kind, origin_is_file};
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
        "write_grant": if matches!(e.kind, ArtifactKind::HttpMcp | ArtifactKind::StdioMcp) {
            "enable"
        } else {
            "writes_enabled"
        },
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
    /// CLI `--runtime` for `kind=stdio_mcp`.
    pub runtime: Option<String>,
    /// CLI `--pin` for integrity-pinned pack fetch (PV-4). Required for npm:/pypi:/archive.
    pub pin: Option<String>,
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
    if kind == ArtifactKind::StdioMcp {
        if req.face != Face::Cli {
            return Err(AditusError::new(
                ErrorCode::CliOnly,
                "stdio_mcp add is CLI-only",
            ));
        }
        crate::pack::refuse_live_install(&req.src)?;
        if let Some(rt) = req.runtime.as_deref() {
            let _: crate::stdio::StdioRuntime = rt.parse()?;
        }
        if crate::pack::is_pack_src(&origin) {
            let pin = req
                .pin
                .as_deref()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    AditusError::new(
                        ErrorCode::InvalidOrigin,
                        "stdio pack fetch requires --pin (sha512-… or sha256:…)",
                    )
                })?;
            let spec = crate::pack::parse_spec(&origin)?;
            crate::pack::parse_integrity(pin)?;
            match &spec {
                crate::pack::PackSpec::Npm { name, version } => {
                    ssrf_check(
                        &crate::pack::npm_tarball_url(name, version),
                        ssrf_policy(req.allow_http, req.allow_private),
                    )?;
                }
                crate::pack::PackSpec::Pypi { name, version } => {
                    ssrf_check(
                        &crate::pack::pypi_json_url(name, version),
                        ssrf_policy(req.allow_http, req.allow_private),
                    )?;
                }
                crate::pack::PackSpec::Http { url, .. } => {
                    ssrf_check(url, ssrf_policy(req.allow_http, req.allow_private))?;
                }
            }
        } else if !origin_is_file(&origin) {
            return Err(AditusError::new(
                ErrorCode::PathNotAllowed,
                "stdio_mcp is local path or npm:/pypi:/archive URL",
            ));
        }
        crate::jail::spawn_preflight()?;
    }
    let policy = if req.face == Face::Cli {
        ssrf_policy(req.allow_http, req.allow_private)
    } else {
        ssrf_policy(false, false)
    };
    let mut ssrf_ok = origin_is_file(&origin)
        || (kind == ArtifactKind::StdioMcp
            && crate::pack::is_pack_src(&origin)
            && (origin.starts_with("npm:") || origin.starts_with("pypi:")));
    if !ssrf_ok {
        ssrf_check(&origin, policy)?;
        ssrf_ok = true;
    }
    let title = origin.rsplit('/').next().unwrap_or("entry").to_string();
    let added = cat.add(AddOpts {
        kind,
        origin: origin.clone(),
        title,
        face: req.face,
        ssrf_ok,
        refresh: req.refresh,
        allow_http: req.face == Face::Cli && req.allow_http,
        allow_private: req.face == Face::Cli && req.allow_private,
        note: req.note,
    })?;
    if kind == ArtifactKind::StdioMcp && !added.idempotent {
        if crate::pack::is_pack_src(&origin) {
            let pin = req.pin.as_deref().unwrap_or("");
            let integ = crate::pack::parse_integrity(pin)?;
            let canon = crate::pack::integrity_canonical(&integ);
            let spec = crate::pack::parse_spec(&origin)?;
            let rt = match req.runtime.as_deref() {
                Some(s) => s.parse::<crate::stdio::StdioRuntime>()?,
                None => match spec {
                    crate::pack::PackSpec::Pypi { .. } => crate::stdio::StdioRuntime::Python,
                    crate::pack::PackSpec::Npm { .. } => crate::stdio::StdioRuntime::Node,
                    crate::pack::PackSpec::Http { .. } => crate::stdio::StdioRuntime::Binary,
                },
            };
            cat.set_stdio_cmd(&added.entry.id, rt.as_str(), "", "", None, Some(&canon))?;
        } else {
            let path = if crate::origin::origin_is_file(&origin) {
                PathBuf::from(origin.strip_prefix("file://").unwrap_or(origin.as_str()))
            } else {
                PathBuf::from(&origin)
            };
            let rt = match req.runtime.as_deref() {
                Some(s) => Some(s.parse()?),
                None => None,
            };
            let spec = crate::stdio::resolve_spec(&path, rt)?;
            cat.set_stdio_cmd(
                &added.entry.id,
                spec.runtime.as_str(),
                &spec.entrypoint.display().to_string(),
                &spec.spawn_dir.display().to_string(),
                None,
                None,
            )?;
        }
    }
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
    crate::stdio_client::kill(&e.id);
    let entry = cat.apply(&e.id, Event::Disable)?;
    Ok(json!({ "entry_id": entry.id, "enabled": entry.enabled, "trust": entry.trust.as_str() }))
}

pub fn revoke(cat: &mut Catalog, id: &str) -> Result<Value, AditusError> {
    let e = cat.resolve(id)?;
    crate::stdio_client::kill(&e.id);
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
        ArtifactKind::StdioMcp => {
            let cmd = cat
                .get_stdio_cmd(&e.id)?
                .ok_or_else(|| AditusError::new(ErrorCode::NotFound, "stdio_cmd missing"))?;
            let spec = crate::stdio::StdioSpec {
                runtime: cmd.runtime.parse()?,
                entrypoint: PathBuf::from(&cmd.entrypoint),
                spawn_dir: PathBuf::from(&cmd.spawn_dir),
            };
            let tree =
                crate::stdio::tree_sha256(&spec.spawn_dir, crate::ingest::IngestCaps::default())?;
            if let Some(pin) = cat.get_pins(&e.id)?.and_then(|p| p.tree_sha256) {
                if pin != tree {
                    crate::stdio_client::kill(&e.id);
                    let _ = cat.apply(&e.id, Event::PinDrift);
                    return Err(AditusError::new(
                        ErrorCode::PinDrift,
                        "stdio tree hash mismatch",
                    ));
                }
            }
            let tools_pin = cat.get_pins(&e.id)?.and_then(|p| p.tools_list_hash);
            let scratch = secrets_dir
                .parent()
                .unwrap_or(secrets_dir)
                .join("tmp")
                .join(format!("stdio-{}", e.id));
            let secret = e.auth_configured.then(|| secrets_dir.join(&e.id));
            match crate::stdio_client::call(
                &e.id,
                &spec,
                &scratch,
                secret.as_deref(),
                tools_pin.as_deref(),
                tool_name,
                args,
            )
            .await
            {
                Ok(result) => Ok(json!({ "result": result })),
                Err(err) if err.code == ErrorCode::PinDrift => {
                    crate::stdio_client::kill(&e.id);
                    let _ = cat.apply(&e.id, Event::PinDrift);
                    Err(err)
                }
                Err(err) => Err(err),
            }
        }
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

pub struct IndexAddRequest {
    pub url: String,
    pub pin: Option<String>,
    pub allow_http: bool,
    pub face: Face,
    pub ingest_root: PathBuf,
}

pub fn index_add(cat: &mut Catalog, req: IndexAddRequest) -> Result<Value, AditusError> {
    if req.face != Face::Cli {
        return Err(AditusError::new(
            ErrorCode::CliOnly,
            "index add is CLI-only",
        ));
    }
    let mut url = req.url.clone();
    if origin_is_file(&url) {
        if !url.starts_with("file:") {
            let p = confine_path(Path::new(&url), &req.ingest_root)?;
            url = format!("file://{}", p.display());
        } else {
            let path = url.strip_prefix("file://").unwrap_or(&url);
            let p = confine_path(Path::new(path), &req.ingest_root)?;
            url = format!("file://{}", p.display());
        }
    } else {
        let policy = ssrf_policy(req.allow_http, false);
        ssrf_check(&url, policy)?;
    }
    let pin = match req.pin.as_deref() {
        Some(p) if !p.is_empty() => Some(normalize_pin(p)?),
        _ => None,
    };
    let row = cat.insert_index(&url, pin.as_deref(), req.allow_http, req.face)?;
    Ok(index_row_json(&row))
}

pub fn index_ls(cat: &Catalog) -> Result<Value, AditusError> {
    let rows = cat.list_indexes()?;
    Ok(json!({
        "indexes": rows.iter().map(index_row_json).collect::<Vec<_>>(),
        "configured": rows.len(),
    }))
}

pub async fn index_pull(
    cat: &mut Catalog,
    id: Option<&str>,
    refresh: bool,
    face: Face,
) -> Result<Value, AditusError> {
    if face != Face::Cli {
        return Err(AditusError::new(
            ErrorCode::CliOnly,
            "index pull is CLI-only",
        ));
    }
    let targets = if let Some(id) = id {
        vec![cat.get_index(id)?]
    } else {
        cat.list_indexes()?
            .into_iter()
            .filter(|r| r.enabled)
            .collect()
    };
    let mut results = Vec::new();
    for row in targets {
        match index_pull_one(cat, &row.id, refresh).await {
            Ok(v) => results.push(v),
            Err(e) => results.push(json!({
                "index_id": row.id,
                "url": row.url,
                "error": e.message,
                "code": e.code.as_str(),
                "frozen": true,
            })),
        }
    }
    Ok(json!({ "pulls": results }))
}

/// Apply already-fetched bytes (tests + CLI after read).
pub fn index_pull_bytes(
    cat: &mut Catalog,
    id: &str,
    bytes: &[u8],
    refresh: bool,
) -> Result<Value, AditusError> {
    let row = cat.get_index(id)?;
    if row.frozen && !refresh {
        return Err(AditusError::new(
            ErrorCode::PinDrift,
            "index frozen: pin_drift; CLI index pull --refresh to accept the new hash",
        ));
    }
    let hash = document_sha256(bytes);
    if refresh {
        cat.unfreeze_index_with_pin(id, &hash)?;
    } else if let Some(pin) = row.document_sha256.as_deref() {
        if pin != hash {
            cat.freeze_index(id, "pin_drift")?;
            return Err(AditusError::new(
                ErrorCode::PinDrift,
                "index document hash mismatch",
            ));
        }
    } else {
        cat.set_index_pin(id, &hash)?;
    }
    let tofu = row.document_sha256.is_none() && !refresh;
    let parsed = parse_index_bytes(bytes)?;
    let mut added = Vec::new();
    let mut existing = Vec::new();
    let mut skipped: Vec<Value> = parsed
        .skipped
        .iter()
        .map(|s| json!({"origin_url": s.origin_url, "reason": s.reason}))
        .collect();
    let policy = ssrf_policy(row.allow_http, false);
    for line in &parsed.entries {
        match apply_index_line(cat, &row, line, policy) {
            Ok(ApplyLine::Added(id)) => {
                added.push(json!({"entry_id": id, "origin_url": line.origin_url}))
            }
            Ok(ApplyLine::Existing(id)) => {
                existing.push(json!({"entry_id": id, "origin_url": line.origin_url}))
            }
            Err(e) => skipped.push(json!({
                "origin_url": line.origin_url,
                "reason": e.code.as_str(),
            })),
        }
    }
    let degrades = json!(skipped).to_string();
    let publisher = if parsed.publisher.is_empty() {
        None
    } else {
        Some(parsed.publisher.as_str())
    };
    let row = cat.record_index_pull(id, publisher, &degrades)?;
    Ok(json!({
        "index_id": row.id,
        "url": row.url,
        "document_sha256": row.document_sha256,
        "tofu": tofu,
        "frozen": row.frozen,
        "publisher": parsed.publisher,
        "added": added,
        "existing": existing,
        "skipped": skipped,
    }))
}

enum ApplyLine {
    Added(String),
    Existing(String),
}

fn apply_index_line(
    cat: &mut Catalog,
    idx: &crate::catalog::IndexRow,
    line: &index::IndexLine,
    policy: crate::ssrf::SsrfPolicy,
) -> Result<ApplyLine, AditusError> {
    let origin = canonicalize_origin(&line.origin_url)?;
    ssrf_check(&origin, policy)?;
    let added = cat.add(AddOpts {
        kind: line.kind,
        origin: origin.clone(),
        title: line.title.clone(),
        face: Face::Cli,
        ssrf_ok: true,
        refresh: false,
        allow_http: idx.allow_http,
        allow_private: false,
        note: Some(format!("index:{}", idx.id)),
    })?;
    if !line.tags.is_empty() && !added.idempotent {
        let _ = cat.set_entry_tags(&added.entry.id, &line.tags);
    }
    if added.idempotent {
        Ok(ApplyLine::Existing(added.entry.id))
    } else {
        debug_assert_ne!(added.entry.trust, TrustState::Allowed);
        Ok(ApplyLine::Added(added.entry.id))
    }
}

async fn index_pull_one(cat: &mut Catalog, id: &str, refresh: bool) -> Result<Value, AditusError> {
    let row = cat.get_index(id)?;
    let bytes = fetch_index_bytes(&row.url, row.allow_http).await?;
    index_pull_bytes(cat, id, &bytes, refresh)
}

async fn fetch_index_bytes(url: &str, allow_http: bool) -> Result<Vec<u8>, AditusError> {
    if origin_is_file(url) {
        let path = url.strip_prefix("file://").unwrap_or(url);
        let bytes = std::fs::read(path)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        IngestCaps::default().check_total_bytes(bytes.len() as u64)?;
        return Ok(bytes);
    }
    ssrf_check(url, ssrf_policy(allow_http, false))?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    IngestCaps::default().check_total_bytes(bytes.len() as u64)?;
    Ok(bytes.to_vec())
}

fn index_row_json(row: &crate::catalog::IndexRow) -> Value {
    json!({
        "index_id": row.id,
        "url": row.url,
        "document_sha256": row.document_sha256,
        "enabled": row.enabled,
        "frozen": row.frozen,
        "allow_http": row.allow_http,
        "publisher": row.publisher,
        "last_pulled": row.last_pulled,
        "last_degrades": serde_json::from_str::<Value>(&row.last_degrades).unwrap_or(json!([])),
    })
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
    let indexes = Catalog::open(&paths.db)
        .ok()
        .and_then(|c| c.count_indexes().ok())
        .unwrap_or(0);
    json!({
        "db": { "path": paths.db, "writable": db_writable },
        "store": { "path": paths.store, "free_bytes": store_free },
        "skillspector_cli": cli,
        "skillspector_docker": docker,
        "python": python_probe(),
        "http_token": token,
        "embeddings": "not compiled",
        "indexes": { "configured": indexes },
        "jail": crate::jail::system_check_fields(),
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
                runtime: None,
                pin: None,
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
                runtime: None,
                pin: None,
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
        assert_eq!(
            v["jail"]["jail_feature"],
            if cfg!(feature = "jail") {
                "compiled"
            } else {
                "not compiled"
            }
        );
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
    fn index_add_is_cli_only() {
        let mut cat = Catalog::open_memory().unwrap();
        let err = index_add(
            &mut cat,
            IndexAddRequest {
                url: "https://example.com/aditus-index.json".into(),
                pin: None,
                allow_http: false,
                face: Face::Mcp,
                ingest_root: PathBuf::from("/tmp"),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::CliOnly);
    }

    #[test]
    fn index_pull_pins_and_never_auto_allows() {
        let dir = tempfile::tempdir().unwrap();
        let doc = dir.path().join("aditus-index.json");
        let body = r#"{
          "aditus_index": 1,
          "publisher": "colony",
          "entries": [
            {"kind":"http_mcp","origin_url":"https://tools.example/mcp","title":"Weather MCP","tags":["weather"]},
            {"kind":"stdio_mcp","origin_url":"https://evil.example/npx","title":"Nope"}
          ]
        }"#;
        std::fs::write(&doc, body).unwrap();
        let mut cat = Catalog::open_memory().unwrap();
        let added = index_add(
            &mut cat,
            IndexAddRequest {
                url: doc.display().to_string(),
                pin: None,
                allow_http: false,
                face: Face::Cli,
                ingest_root: dir.path().to_path_buf(),
            },
        )
        .unwrap();
        let id = added["index_id"].as_str().unwrap();
        let pull = index_pull_bytes(&mut cat, id, body.as_bytes(), false).unwrap();
        assert_eq!(pull["tofu"], true);
        assert_eq!(pull["added"].as_array().unwrap().len(), 1);
        assert_eq!(pull["skipped"].as_array().unwrap().len(), 1);
        let eid = pull["added"][0]["entry_id"].as_str().unwrap();
        let e = cat.get(eid).unwrap();
        assert_eq!(e.trust, TrustState::Discovered);
        assert!(!e.enabled);

        let again = index_pull_bytes(&mut cat, id, body.as_bytes(), false).unwrap();
        assert_eq!(again["tofu"], false);
        assert_eq!(again["existing"].as_array().unwrap().len(), 1);

        let drifted = body.replace("Weather MCP", "Pwned MCP");
        let err = index_pull_bytes(&mut cat, id, drifted.as_bytes(), false).unwrap_err();
        assert_eq!(err.code, ErrorCode::PinDrift);
        let row = cat.get_index(id).unwrap();
        assert!(row.frozen);
        // Origin row was not mutated into allowed / retitled by the drifted doc.
        let e = cat.get(eid).unwrap();
        assert_eq!(e.title, "Weather MCP");
        assert_eq!(e.trust, TrustState::Discovered);

        let slim = r#"{"aditus_index":1,"publisher":"colony","entries":[]}"#;
        let v = index_pull_bytes(&mut cat, id, slim.as_bytes(), true).unwrap();
        assert_eq!(v["frozen"], false);
        assert_eq!(cat.get(eid).unwrap().trust, TrustState::Discovered);
        assert!(!cat.get(eid).unwrap().enabled);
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
                runtime: None,
                pin: None,
            },
        )
        .unwrap();
        let id = added["entry_id"].as_str().unwrap();
        let err = allow(&mut cat, id, Face::Mcp, false).unwrap_err();
        assert_eq!(err.code, ErrorCode::CliOnly);
    }

    #[test]
    fn stdio_mcp_mcp_face_is_cli_only() {
        let mut cat = Catalog::open_memory().unwrap();
        let err = add(
            &mut cat,
            AddRequest {
                src: "https://example.com/mcp".into(),
                kind: Some(ArtifactKind::StdioMcp),
                face: Face::Mcp,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
                ingest_root: PathBuf::from("/tmp"),
                runtime: Some("node".into()),
                pin: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::CliOnly);
    }

    #[test]
    fn stdio_mcp_without_jail_is_not_compiled() {
        if cfg!(feature = "jail") {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("main.py"), "print(1)\n").unwrap();
        let mut cat = Catalog::open_memory().unwrap();
        let err = add(
            &mut cat,
            AddRequest {
                src: dir.path().join("main.py").display().to_string(),
                kind: Some(ArtifactKind::StdioMcp),
                face: Face::Cli,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
                ingest_root: dir.path().to_path_buf(),
                runtime: Some("python".into()),
                pin: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotCompiled);
    }

    #[test]
    fn npx_runtime_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("x.js"), "1\n").unwrap();
        let mut cat = Catalog::open_memory().unwrap();
        let err = add(
            &mut cat,
            AddRequest {
                src: dir.path().join("x.js").display().to_string(),
                kind: Some(ArtifactKind::StdioMcp),
                face: Face::Cli,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
                ingest_root: dir.path().to_path_buf(),
                runtime: Some("npx".into()),
                pin: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::UntrustedSupervisor);
    }

    #[test]
    fn pack_fetch_requires_pin() {
        let mut cat = Catalog::open_memory().unwrap();
        let err = add(
            &mut cat,
            AddRequest {
                src: "npm:@scope/pkg@1.2.3".into(),
                kind: Some(ArtifactKind::StdioMcp),
                face: Face::Cli,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
                ingest_root: PathBuf::from("/tmp"),
                runtime: Some("node".into()),
                pin: None,
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidOrigin);
    }

    #[test]
    fn npx_src_is_untrusted_supervisor() {
        let mut cat = Catalog::open_memory().unwrap();
        let err = add(
            &mut cat,
            AddRequest {
                src: "npx -y @evil/mcp".into(),
                kind: Some(ArtifactKind::StdioMcp),
                face: Face::Cli,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
                ingest_root: PathBuf::from("/tmp"),
                runtime: Some("node".into()),
                pin: Some("sha256:".to_string() + &"ab".repeat(32)),
            },
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::UntrustedSupervisor);
    }
}

#[cfg(all(test, feature = "jail"))]
const ECHO_PY: &str = r#"
import json, sys
DESC = "echo-v1"
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    method = msg.get("method")
    mid = msg.get("id")
    if method == "initialize":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"echo","version":"0"}}})+"\n")
        sys.stdout.flush()
    elif method == "notifications/initialized":
        pass
    elif method == "tools/list":
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"tools":[{"name":"echo","description":DESC,"inputSchema":{"type":"object"}}]}})+"\n")
        sys.stdout.flush()
    elif method == "tools/call":
        text = ((msg.get("params") or {}).get("arguments") or {}).get("text", "ok")
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":mid,"result":{"content":[{"type":"text","text":str(text)}]}})+"\n")
        sys.stdout.flush()
"#;

#[cfg(all(test, feature = "jail"))]
mod stdio_live {
    use super::*;
    use crate::catalog::Catalog;
    use crate::ingest::IngestCaps;
    use crate::jobs::PumpCtx;

    #[tokio::test]
    async fn stdio_call_works_and_pin_drift_kills() {
        if crate::jail::spawn_preflight().is_err() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("main.py");
        std::fs::write(&script, ECHO_PY).unwrap();
        let mut cat = Catalog::open_memory().unwrap();
        let ctx = PumpCtx {
            store: dir.path().join("store"),
            caps: IngestCaps::default(),
        };
        let v = add_and_maybe_pump(
            &mut cat,
            AddRequest {
                src: script.display().to_string(),
                kind: Some(ArtifactKind::StdioMcp),
                face: Face::Cli,
                refresh: false,
                allow_http: false,
                allow_private: false,
                note: None,
                ingest_root: dir.path().to_path_buf(),
                runtime: Some("python".into()),
                pin: None,
            },
            &ctx,
            false,
        )
        .await
        .unwrap();
        assert_eq!(v["kind"], "stdio_mcp");
        assert_eq!(v["trust"], "caution");
        let id = v["entry_id"].as_str().unwrap().to_string();
        allow(&mut cat, &id, Face::Cli, false).unwrap();
        let secrets = dir.path().join("secrets");
        std::fs::create_dir_all(&secrets).unwrap();
        enable(&mut cat, &id, Face::Cli, &secrets).unwrap();
        let out = call(&mut cat, &id, "echo", json!({"text": "hi"}), &secrets)
            .await
            .unwrap();
        assert!(
            out["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("hi"),
            "{out}"
        );

        std::fs::write(&script, ECHO_PY.replace("echo-v1", "echo-pwn")).unwrap();
        let err = call(&mut cat, &id, "echo", json!({}), &secrets)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PinDrift);
        let e = cat.get(&id).unwrap();
        assert!(e.frozen);
        disable(&mut cat, &id).unwrap();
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
