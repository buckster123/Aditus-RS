use std::str::FromStr;
use std::sync::Arc;

use aditus::ops::{self, AddRequest};
use aditus::{AditusError, AditusPaths, Catalog, Face, ListFilter};
use aditus::{ArtifactKind, TrustState};
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::tools;

pub fn handle_initialize(req: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": "aditus-mcp",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    })
}

pub fn tools_list(req: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": { "tools": tools::all_tool_schemas() }
    })
}

pub fn method_not_found(req: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": req["id"],
        "error": { "code": -32601, "message": "method not found" }
    })
}

pub fn parse_error() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": Value::Null,
        "error": { "code": -32700, "message": "Parse error" }
    })
}

fn tool_ok(id: &Value, v: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": { "content": [{ "type": "text", "text": v.to_string() }] }
    })
}

fn tool_err(id: &Value, e: &AditusError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{ "type": "text", "text": e.to_json().to_string() }],
            "isError": true
        }
    })
}

pub async fn dispatch_tool(msg: Value, cat: Arc<Mutex<Catalog>>, paths: AditusPaths) -> Value {
    let id = msg["id"].clone();
    let name = msg["params"]["name"].as_str().unwrap_or("");
    let args = msg["params"]["arguments"].clone();
    match route(name, &args, cat, &paths).await {
        Ok(v) => tool_ok(&id, v),
        Err(e) => tool_err(&id, &e),
    }
}

async fn route(
    name: &str,
    args: &Value,
    cat: Arc<Mutex<Catalog>>,
    paths: &AditusPaths,
) -> Result<Value, AditusError> {
    match name {
        "aditus_search" => {
            let q = args["q"].as_str().unwrap_or("");
            let kind = args["kind"].as_str().and_then(|s| s.parse().ok());
            let trust = args["trust"].as_str().and_then(|s| s.parse().ok());
            let enabled_only = args["enabled_only"].as_bool().unwrap_or(false);
            let limit = args["limit"].as_i64().unwrap_or(20);
            let g = cat.lock().await;
            ops::search(&g, q, kind, trust, enabled_only, limit)
        }
        "aditus_inspect" => {
            let id = args["entry_id"]
                .as_str()
                .or_else(|| args["slug"].as_str())
                .ok_or_else(|| AditusError::new(aditus::ErrorCode::NotFound, "entry_id or slug"))?;
            let g = cat.lock().await;
            ops::inspect(&g, id, None, false)
        }
        "aditus_list" => {
            let f = ListFilter {
                kind: args["kind"].as_str().and_then(|s| s.parse().ok()),
                trust: args["trust"]
                    .as_str()
                    .and_then(|s| TrustState::from_str(s).ok()),
                enabled: args["enabled"].as_bool(),
                frozen: args["frozen"].as_bool(),
                limit: args["limit"].as_i64().unwrap_or(50),
            };
            let g = cat.lock().await;
            ops::list(&g, &f)
        }
        "aditus_add" => {
            let url = args["url"]
                .as_str()
                .ok_or_else(|| AditusError::new(aditus::ErrorCode::InvalidOrigin, "url required"))?
                .to_string();
            let kind =
                match args["kind"].as_str() {
                    Some("auto") | None => None,
                    Some(s) => Some(s.parse::<ArtifactKind>().map_err(|_| {
                        AditusError::new(aditus::ErrorCode::InvalidOrigin, "bad kind")
                    })?),
                };
            let mut g = cat.lock().await;
            ops::add(
                &mut g,
                AddRequest {
                    src: url,
                    kind,
                    face: Face::Mcp,
                    refresh: args["refresh"].as_bool().unwrap_or(false),
                    allow_http: false,
                    allow_private: false,
                    note: args["note"].as_str().map(str::to_string),
                    ingest_root: paths.ingest_root.clone(),
                    runtime: None,
                    pin: None,
                },
            )
        }
        "aditus_scan" => {
            let id = args["entry_id"]
                .as_str()
                .ok_or_else(|| AditusError::new(aditus::ErrorCode::NotFound, "entry_id"))?;
            let llm = args["llm"].as_bool().unwrap_or(false);
            let mut g = cat.lock().await;
            ops::scan(&mut g, id, Face::Mcp, false, llm)
        }
        "aditus_enable" => {
            let id = args["entry_id"]
                .as_str()
                .ok_or_else(|| AditusError::new(aditus::ErrorCode::NotFound, "entry_id"))?;
            let mut g = cat.lock().await;
            ops::enable(&mut g, id, Face::Mcp, &paths.secrets)
        }
        "aditus_disable" => {
            let id = args["entry_id"]
                .as_str()
                .ok_or_else(|| AditusError::new(aditus::ErrorCode::NotFound, "entry_id"))?;
            let mut g = cat.lock().await;
            ops::disable(&mut g, id)
        }
        "aditus_revoke" => {
            let id = args["entry_id"]
                .as_str()
                .ok_or_else(|| AditusError::new(aditus::ErrorCode::NotFound, "entry_id"))?;
            let mut g = cat.lock().await;
            ops::revoke(&mut g, id)
        }
        "aditus_skill_get" => {
            let id = args["entry_id"]
                .as_str()
                .ok_or_else(|| AditusError::new(aditus::ErrorCode::NotFound, "entry_id"))?;
            let max = args["max_chars"].as_u64().unwrap_or(20_000) as usize;
            let g = cat.lock().await;
            ops::skill_get_op(&g, id, max)
        }
        "aditus_call" => {
            let id = args["entry_id"]
                .as_str()
                .ok_or_else(|| AditusError::new(aditus::ErrorCode::NotFound, "entry_id"))?
                .to_string();
            let tool = args["tool_name"]
                .as_str()
                .ok_or_else(|| AditusError::new(aditus::ErrorCode::ToolUnknown, "tool_name"))?
                .to_string();
            let arguments = args["arguments"].clone();
            let mut g = cat.lock().await;
            ops::call(&mut g, &id, &tool, arguments, &paths.secrets).await
        }
        "aditus_allow"
        | "aditus_force_allow"
        | "aditus_writes_enable"
        | "aditus_index_add"
        | "aditus_index_pull" => Err(AditusError::new(
            aditus::ErrorCode::CliOnly,
            "allow/writes/index are CLI-only",
        )),
        other => Err(AditusError::new(
            aditus::ErrorCode::NotFound,
            format!("unknown tool {other}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_is_2024_11_05() {
        let r = handle_initialize(&json!({"id": 1}));
        assert_eq!(r["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(r["result"]["serverInfo"]["name"], "aditus-mcp");
    }

    #[test]
    fn tool_failure_is_iserror_not_jsonrpc_error() {
        let e = AditusError::new(aditus::ErrorCode::PinDrift, "pins drifted");
        let v = tool_err(&json!(7), &e);
        assert!(v.get("error").is_none());
        assert_eq!(v["result"]["isError"], true);
        let text = v["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("pin_drift"));
    }

    #[test]
    fn tools_list_has_ten() {
        let r = tools_list(&json!({"id": 1}));
        assert_eq!(r["result"]["tools"].as_array().unwrap().len(), 10);
    }
}
