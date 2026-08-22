//! REST + lean HTMX catalog. D25: no token, no listen; Bearer even on loopback.

use std::sync::Arc;
use std::time::Duration;

use aditus::ops::{self, AddRequest};
use aditus::{
    load_or_mint, pump_once, token_eq, AditusError, AditusPaths, ArtifactKind, Catalog, ErrorCode,
    Face, IngestCaps, ListFilter, PumpCtx,
};
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

mod html;

#[derive(Clone)]
pub struct App {
    pub cat: Arc<Mutex<Catalog>>,
    pub paths: AditusPaths,
    pub token: String,
    pub ctx: PumpCtx,
}

pub fn router(app: App) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/", get(index))
        .route("/hx/rows", get(hx_rows))
        .route("/hx/entries/{id}", get(hx_inspect))
        .route("/hx/entries/{id}/scan", post(hx_scan))
        .route("/hx/entries/{id}/allow", post(hx_allow))
        .route("/hx/entries/{id}/enable", post(hx_enable))
        .route("/hx/entries/{id}/revoke", post(hx_revoke))
        .route("/v1/entries", get(list_entries).post(add_entry))
        .route("/v1/entries/{id}", get(get_entry))
        .route("/v1/entries/{id}/scan", post(scan_entry))
        .route("/v1/entries/{id}/allow", post(allow_entry))
        .route("/v1/entries/{id}/enable", post(enable_entry))
        .route("/v1/entries/{id}/disable", post(disable_entry))
        .route("/v1/entries/{id}/revoke", post(revoke_entry))
        .route("/v1/entries/{id}/deny", post(deny_entry))
        .route("/v1/entries/{id}/call", post(call_entry))
        .route("/v1/entries/{id}/skill", get(skill_entry))
        .route("/v1/audit", get(audit))
        .route("/system-check", get(system_check))
        .layer(middleware::from_fn_with_state(app.clone(), auth))
        .with_state(app)
}

/// Bind only after a token file exists (mint if missing).
pub async fn serve(bind: &str, paths: AditusPaths) -> Result<(), AditusError> {
    let (token, minted) = load_or_mint(&paths.token)?;
    if minted {
        eprintln!("minted HTTP token (save it; shown once): {token}");
        eprintln!(
            "token file {} (0600). system-check will report configured.",
            paths.token.display()
        );
    }
    if let Some(p) = paths.db.parent() {
        let _ = std::fs::create_dir_all(p);
    }
    let _ = std::fs::create_dir_all(&paths.store);
    let cat = Catalog::open(&paths.db)?;
    let cat = Arc::new(Mutex::new(cat));
    let ctx = PumpCtx {
        store: paths.store.clone(),
        caps: IngestCaps::from_env(),
    };
    let pump_cat = Arc::clone(&cat);
    let pump_ctx = ctx.clone();
    tokio::spawn(async move {
        loop {
            {
                let mut g = pump_cat.lock().await;
                if let Err(e) = pump_once(&mut g, &pump_ctx).await {
                    tracing::warn!("pump: {e}");
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });
    let app = App {
        cat,
        paths,
        token,
        ctx,
    };
    let listener = TcpListener::bind(bind)
        .await
        .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("bind {bind}: {e}")))?;
    tracing::info!("aditus serve on {bind}");
    axum::serve(listener, router(app))
        .await
        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))
}

async fn auth(State(app): State<App>, req: Request<axum::body::Body>, next: Next) -> Response {
    let path = req.uri().path().to_string();
    if path == "/health" || path == "/" {
        return next.run(req).await;
    }
    if let Some(q) = req.uri().query() {
        let ql = q.to_ascii_lowercase();
        if ql.contains("token=") || ql.contains("access_token=") {
            return err_status(
                StatusCode::BAD_REQUEST,
                ErrorCode::CliOnly,
                "token in query string forbidden",
            );
        }
    }
    match bearer(req.headers()) {
        Some(got) if token_eq(&got, &app.token) => next.run(req).await,
        _ => err_status(
            StatusCode::UNAUTHORIZED,
            ErrorCode::Denied,
            "bearer required even on loopback",
        ),
    }
}

fn bearer(h: &HeaderMap) -> Option<String> {
    let v = h.get(header::AUTHORIZATION)?.to_str().ok()?;
    let t = v
        .strip_prefix("Bearer ")
        .or_else(|| v.strip_prefix("bearer "))?;
    Some(t.trim().to_string())
}

fn err_status(st: StatusCode, code: ErrorCode, msg: &str) -> Response {
    (st, Json(json!({"error": msg, "code": code.as_str()}))).into_response()
}

fn err_json(e: AditusError) -> Response {
    let st = match e.code {
        ErrorCode::NotFound => StatusCode::NOT_FOUND,
        ErrorCode::InvalidOrigin
        | ErrorCode::Ssrf
        | ErrorCode::PathNotAllowed
        | ErrorCode::IngestLimit => StatusCode::BAD_REQUEST,
        ErrorCode::Denied
        | ErrorCode::Revoked
        | ErrorCode::CliOnly
        | ErrorCode::SecretMissing
        | ErrorCode::TrustNotAllowable
        | ErrorCode::NotEnabled
        | ErrorCode::Frozen
        | ErrorCode::WritesDisabled
        | ErrorCode::KindIsSkill => StatusCode::FORBIDDEN,
        ErrorCode::AlreadyEnabled
        | ErrorCode::PinDrift
        | ErrorCode::IdempotentRefreshBlocked
        | ErrorCode::IncompleteScan
        | ErrorCode::ServerUnspecified
        | ErrorCode::ToolUnknown => StatusCode::CONFLICT,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    (st, Json(e.to_json())).into_response()
}

async fn health(State(app): State<App>) -> Json<Value> {
    let sidecar = ops::system_check(&app.paths)["sidecar"].clone();
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "sidecar": sidecar,
        "db": app.paths.db,
    }))
}

async fn index() -> Html<String> {
    Html(html::chrome())
}

async fn hx_rows(State(app): State<App>) -> Response {
    let g = app.cat.lock().await;
    match g.list(&ListFilter {
        limit: 50,
        ..Default::default()
    }) {
        Ok(rows) => Html(html::rows(&rows)).into_response(),
        Err(e) => err_json(e),
    }
}

async fn hx_inspect(State(app): State<App>, Path(id): Path<String>) -> Response {
    let g = app.cat.lock().await;
    match ops::inspect(&g, &id, None, false) {
        Ok(v) => Html(html::inspect_pre(&v)).into_response(),
        Err(e) => err_json(e),
    }
}

async fn hx_scan(State(app): State<App>, Path(id): Path<String>) -> Response {
    json_scan(app, id, false).await
}
async fn hx_allow(State(app): State<App>, Path(id): Path<String>) -> Response {
    json_allow(app, id).await
}
async fn hx_enable(State(app): State<App>, Path(id): Path<String>) -> Response {
    json_enable(app, id).await
}
async fn hx_revoke(State(app): State<App>, Path(id): Path<String>) -> Response {
    let mut g = app.cat.lock().await;
    match ops::revoke(&mut g, &id) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

async fn list_entries(State(app): State<App>) -> Response {
    let g = app.cat.lock().await;
    match ops::list(
        &g,
        &ListFilter {
            limit: 50,
            ..Default::default()
        },
    ) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

async fn get_entry(State(app): State<App>, Path(id): Path<String>) -> Response {
    let g = app.cat.lock().await;
    match ops::inspect(&g, &id, None, false) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

#[derive(Deserialize)]
struct AddBody {
    url: String,
    kind: Option<String>,
    note: Option<String>,
    refresh: Option<bool>,
}

async fn add_entry(State(app): State<App>, Json(body): Json<AddBody>) -> Response {
    let kind = match body.kind.as_deref() {
        None | Some("auto") => None,
        Some(s) => match s.parse::<ArtifactKind>() {
            Ok(k) => Some(k),
            Err(e) => return err_json(e),
        },
    };
    let mut g = app.cat.lock().await;
    match ops::add(
        &mut g,
        AddRequest {
            src: body.url,
            kind,
            face: Face::Api,
            refresh: body.refresh.unwrap_or(false),
            allow_http: false,
            allow_private: false,
            note: body.note,
            ingest_root: app.paths.ingest_root.clone(),
            runtime: None,
            pin: None,
        },
    ) {
        Ok(v) => (StatusCode::ACCEPTED, Json(v)).into_response(),
        Err(e) => err_json(e),
    }
}

#[derive(Deserialize, Default)]
struct ScanBody {
    llm: Option<bool>,
}

async fn scan_entry(
    State(app): State<App>,
    Path(id): Path<String>,
    body: Option<Json<ScanBody>>,
) -> Response {
    let llm = body.and_then(|b| b.llm).unwrap_or(false);
    json_scan(app, id, llm).await
}

async fn json_scan(app: App, id: String, llm: bool) -> Response {
    let mut g = app.cat.lock().await;
    match ops::scan(&mut g, &id, Face::Api, false, llm) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

async fn allow_entry(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let _ = headers.get("X-Aditus-Force"); // never honored
    json_allow(app, id).await
}

async fn json_allow(app: App, id: String) -> Response {
    let mut g = app.cat.lock().await;
    match ops::allow(&mut g, &id, Face::Api, false) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

async fn enable_entry(
    State(app): State<App>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let _ = headers.get("X-Aditus-Force");
    json_enable(app, id).await
}

async fn json_enable(app: App, id: String) -> Response {
    let mut g = app.cat.lock().await;
    match ops::enable(&mut g, &id, Face::Api, &app.paths.secrets) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

async fn disable_entry(State(app): State<App>, Path(id): Path<String>) -> Response {
    let mut g = app.cat.lock().await;
    match ops::disable(&mut g, &id) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

async fn revoke_entry(State(app): State<App>, Path(id): Path<String>) -> Response {
    let mut g = app.cat.lock().await;
    match ops::revoke(&mut g, &id) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

async fn deny_entry(State(app): State<App>, Path(id): Path<String>) -> Response {
    let mut g = app.cat.lock().await;
    match ops::deny(&mut g, &id, Face::Api) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

#[derive(Deserialize)]
struct CallBody {
    tool_name: String,
    arguments: Option<Value>,
}

async fn call_entry(
    State(app): State<App>,
    Path(id): Path<String>,
    Json(body): Json<CallBody>,
) -> Response {
    let mut g = app.cat.lock().await;
    match ops::call(
        &mut g,
        &id,
        &body.tool_name,
        body.arguments.unwrap_or(json!({})),
        &app.paths.secrets,
    )
    .await
    {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

async fn skill_entry(State(app): State<App>, Path(id): Path<String>) -> Response {
    let g = app.cat.lock().await;
    match ops::skill_get_op(&g, &id, 20_000) {
        Ok(v) => Json(v).into_response(),
        Err(e) => err_json(e),
    }
}

async fn audit(State(app): State<App>) -> Response {
    let g = app.cat.lock().await;
    match g.list_audit(50) {
        Ok(rows) => Json(json!({
            "events": rows.iter().map(|r| json!({
                "ts": r.ts,
                "actor": r.actor,
                "action": r.action,
                "entry_id": r.entry_id,
                "ok": r.ok,
                "code": r.code,
                "detail": r.detail,
            })).collect::<Vec<_>>()
        }))
        .into_response(),
        Err(e) => err_json(e),
    }
}

async fn system_check(State(app): State<App>) -> Json<Value> {
    Json(ops::system_check(&app.paths))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_app(dir: &std::path::Path) -> (Router, String) {
        let token_path = dir.join("token");
        let (token, _) = load_or_mint(&token_path).unwrap();
        let db = dir.join("aditus.db");
        let cat = Catalog::open(&db).unwrap();
        let paths = AditusPaths {
            home: dir.to_path_buf(),
            db,
            store: dir.join("store"),
            ingest_root: dir.to_path_buf(),
            secrets: dir.join("store/secrets"),
            token: token_path,
        };
        let app = App {
            cat: Arc::new(Mutex::new(cat)),
            paths,
            token: token.clone(),
            ctx: PumpCtx {
                store: dir.join("store"),
                caps: IngestCaps::default(),
            },
        };
        (router(app), token)
    }

    async fn body_json(resp: Response) -> Value {
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap_or(json!({"raw": String::from_utf8_lossy(&bytes)}))
    }

    #[tokio::test]
    async fn health_is_open_catalog_is_not() {
        let dir = tempfile::tempdir().unwrap();
        let (app, token) = test_app(dir.path());
        let r = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v = body_json(r).await;
        assert_eq!(v["ok"], true);
        assert!(v.get("token").is_none());

        let r = app
            .clone()
            .oneshot(Request::get("/v1/entries").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let r = app
            .clone()
            .oneshot(
                Request::get("/v1/entries")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn query_string_token_forbidden() {
        let dir = tempfile::tempdir().unwrap();
        let (app, token) = test_app(dir.path());
        let r = app
            .oneshot(
                Request::get(format!("/v1/entries?token={token}"))
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn allow_requires_bearer_force_header_ignored() {
        let dir = tempfile::tempdir().unwrap();
        let (app, token) = test_app(dir.path());
        let r = app
            .clone()
            .oneshot(
                Request::post("/v1/entries/nope/allow")
                    .header("X-Aditus-Force", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);

        let r = app
            .oneshot(
                Request::post("/v1/entries/nope/allow")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("X-Aditus-Force", "1")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn add_file_path_refused_on_api() {
        let dir = tempfile::tempdir().unwrap();
        let (app, token) = test_app(dir.path());
        let r = app
            .oneshot(
                Request::post("/v1/entries")
                    .header("Authorization", format!("Bearer {token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"url":"file:///tmp/x","kind":"skill"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_REQUEST);
        let v = body_json(r).await;
        assert_eq!(v["code"], "path_not_allowed");
    }

    #[tokio::test]
    async fn parameterized_routes_resolve() {
        let dir = tempfile::tempdir().unwrap();
        let (app, token) = test_app(dir.path());
        let r = app
            .oneshot(
                Request::get("/v1/entries/does-not-exist")
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::NOT_FOUND,
            "axum 0.8 {{id}} must route"
        );
    }

    #[tokio::test]
    async fn index_has_no_token_value() {
        let dir = tempfile::tempdir().unwrap();
        let (app, token) = test_app(dir.path());
        let r = app
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        let html = String::from_utf8_lossy(&bytes);
        assert!(!html.contains(&token));
        assert!(html.contains("Bearer"));
    }

    #[test]
    fn no_token_no_mint_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("missing-dir-as-file/token");
        // parent we make a FILE so create_dir_all on parent of token fails? skip
        std::fs::write(dir.path().join("token"), "").unwrap();
        let err = load_or_mint(&dir.path().join("token")).unwrap_err();
        assert_eq!(err.code, ErrorCode::SecretMissing);
        let _ = p;
    }
}
