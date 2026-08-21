//! Outbound HTTP MCP (Streamable HTTP + legacy SSE endpoint discovery).
//! Inbound stdio stays `2024-11-05` (faces). This client tries
//! `2025-06-18` → `2025-03-26` → `2024-11-05`.

use reqwest::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use reqwest::redirect::Policy;
use reqwest::{Client, StatusCode};
use serde_json::{json, Value};

use crate::error::{AditusError, ErrorCode};
use crate::pin::{tools_list_hash, ToolPin};
use crate::scan_a::{scan_tools, LayerAReport, ToolDraft};
use crate::ssrf::{same_host, ssrf_check, SsrfPolicy};

pub const PROTOCOL_TRY: &[&str] = &["2025-06-18", "2025-03-26", "2024-11-05"];
const BODY_CAP: usize = 4 * 1024 * 1024;
const TIMEOUT_SECS: u64 = 30;

pub struct HttpMcpClient {
    post_url: String,
    http: Client,
    session: Option<String>,
    pub negotiated: String,
    next_id: u64,
    expected_pin: Option<String>,
    /// Last pre-sanitize `tools_list_hash`.
    pub last_tools_hash: Option<String>,
    pub last_layer_a: Option<LayerAReport>,
    pub last_tools: Vec<ToolDraft>,
}

impl HttpMcpClient {
    pub async fn connect(
        origin: &str,
        policy: SsrfPolicy,
        expected_pin: Option<String>,
    ) -> Result<Self, AditusError> {
        ssrf_check(origin, policy)?;
        Self::connect_inner(origin, expected_pin, false).await
    }

    /// httpmock/wiremock bind loopback, which D26 blocks. Tests only.
    pub async fn connect_loopback(
        origin: &str,
        expected_pin: Option<String>,
    ) -> Result<Self, AditusError> {
        Self::connect_inner(origin, expected_pin, true).await
    }

    async fn connect_inner(
        origin: &str,
        expected_pin: Option<String>,
        loopback: bool,
    ) -> Result<Self, AditusError> {
        let http = Client::builder()
            .timeout(std::time::Duration::from_secs(TIMEOUT_SECS))
            .redirect(Policy::custom(move |attempt| {
                if attempt.previous().len() >= 10 {
                    return attempt.stop();
                }
                let from = attempt
                    .previous()
                    .last()
                    .map(|u| u.as_str().to_string())
                    .unwrap_or_default();
                let to = attempt.url().as_str();
                if from.is_empty() {
                    return attempt.follow();
                }
                match same_host(&from, to) {
                    Ok(true) => attempt.follow(),
                    Ok(false) => attempt.error(redirect_err("redirect host change")),
                    Err(e) => attempt.error(e),
                }
            }))
            .build()
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;

        let mut c = Self {
            post_url: origin.trim_end_matches('/').to_string(),
            http,
            session: None,
            negotiated: String::new(),
            next_id: 1,
            expected_pin,
            last_tools_hash: None,
            last_layer_a: None,
            last_tools: Vec::new(),
        };
        let _ = loopback;
        c.handshake().await?;
        Ok(c)
    }

    async fn handshake(&mut self) -> Result<(), AditusError> {
        let mut last_err: Option<AditusError> = None;
        for ver in PROTOCOL_TRY {
            match self.try_initialize(ver).await {
                Ok(()) => {
                    self.notify("notifications/initialized", json!({})).await?;
                    return Ok(());
                }
                Err(e) => last_err = Some(e),
            }
        }
        // Legacy: GET origin as SSE, look for `event: endpoint`.
        if let Ok(post) = self.discover_legacy_endpoint().await {
            self.post_url = post;
            for ver in PROTOCOL_TRY {
                if self.try_initialize(ver).await.is_ok() {
                    self.notify("notifications/initialized", json!({})).await?;
                    return Ok(());
                }
            }
        }
        Err(last_err.unwrap_or_else(|| {
            AditusError::new(
                ErrorCode::Upstream,
                "initialize failed all protocol versions",
            )
        }))
    }

    async fn try_initialize(&mut self, ver: &str) -> Result<(), AditusError> {
        let params = json!({
            "protocolVersion": ver,
            "capabilities": {},
            "clientInfo": { "name": "aditus", "version": "0.1.0" }
        });
        let result = self.rpc("initialize", params).await?;
        let negotiated = result
            .get("protocolVersion")
            .and_then(|v| v.as_str())
            .unwrap_or(ver)
            .to_string();
        self.negotiated = negotiated;
        Ok(())
    }

    async fn discover_legacy_endpoint(&mut self) -> Result<String, AditusError> {
        let resp = self
            .http
            .get(&self.post_url)
            .header("Accept", "text/event-stream")
            .send()
            .await
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        if !resp.status().is_success() {
            return Err(AditusError::new(
                ErrorCode::Upstream,
                format!("legacy SSE GET {}", resp.status()),
            ));
        }
        let body = read_capped(resp).await?;
        sse_endpoint(&body, &self.post_url)
    }

    pub async fn tools_list(&mut self) -> Result<Vec<ToolDraft>, AditusError> {
        let result = self.rpc("tools/list", json!({})).await?;
        let arr = result
            .get("tools")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut drafts = Vec::new();
        for t in arr {
            drafts.push(ToolDraft {
                name: t.get("name").and_then(|v| v.as_str()).unwrap_or("").into(),
                description: t
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .into(),
                input_schema: t.get("inputSchema").cloned().unwrap_or(json!({})),
            });
        }
        let pins: Vec<ToolPin<'_>> = drafts
            .iter()
            .map(|d| ToolPin {
                name: &d.name,
                description: &d.description,
                input_schema: &d.input_schema,
            })
            .collect();
        let hash = tools_list_hash(&pins);
        if let Some(exp) = &self.expected_pin {
            if exp != &hash {
                return Err(AditusError::new(
                    ErrorCode::PinDrift,
                    "tools/list hash mismatch",
                ));
            }
        }
        let (h, sanitized, report) = scan_tools(&drafts);
        debug_assert_eq!(h, hash);
        self.last_tools_hash = Some(hash);
        self.last_layer_a = Some(report);
        self.last_tools = sanitized;
        Ok(self.last_tools.clone())
    }

    pub async fn tools_call(&mut self, name: &str, arguments: Value) -> Result<Value, AditusError> {
        self.rpc(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        )
        .await
    }

    async fn notify(&mut self, method: &str, params: Value) -> Result<(), AditusError> {
        let body = json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        });
        let _ = self.post_raw(&body).await?;
        Ok(())
    }

    async fn rpc(&mut self, method: &str, params: Value) -> Result<Value, AditusError> {
        let id = self.next_id;
        self.next_id += 1;
        let body = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params
        });
        let (status, headers, text) = self.post_raw(&body).await?;
        if !status.is_success() {
            return Err(AditusError::new(
                ErrorCode::Upstream,
                format!("{method} HTTP {status}"),
            ));
        }
        if let Some(sid) = session_from(&headers) {
            self.session = Some(sid);
        }
        let ct = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json");
        let val = parse_rpc_body(ct, &text)?;
        if let Some(err) = val.get("error") {
            return Err(AditusError::new(
                ErrorCode::Upstream,
                format!("{method} jsonrpc error: {err}"),
            ));
        }
        Ok(val.get("result").cloned().unwrap_or(Value::Null))
    }

    async fn post_raw(&self, body: &Value) -> Result<(StatusCode, HeaderMap, String), AditusError> {
        let mut req = self
            .http
            .post(&self.post_url)
            .header("Content-Type", "application/json")
            .header("Accept", "application/json, text/event-stream")
            .json(body);
        if !self.negotiated.is_empty() {
            if let Ok(v) = HeaderValue::from_str(&self.negotiated) {
                req = req.header("MCP-Protocol-Version", v);
            }
        }
        if let Some(sid) = &self.session {
            if let Ok(v) = HeaderValue::from_str(sid) {
                req = req.header("Mcp-Session-Id", v);
            }
        }
        let resp = req
            .send()
            .await
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let text = read_capped(resp).await?;
        Ok((status, headers, text))
    }
}

fn redirect_err(msg: &'static str) -> AditusError {
    AditusError::new(ErrorCode::Ssrf, msg)
}

fn session_from(h: &HeaderMap) -> Option<String> {
    h.get("mcp-session-id")
        .or_else(|| h.get("Mcp-Session-Id"))
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

async fn read_capped(resp: reqwest::Response) -> Result<String, AditusError> {
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
    if bytes.len() > BODY_CAP {
        return Err(AditusError::new(
            ErrorCode::Upstream,
            "response exceeds 4 MiB cap",
        ));
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn parse_rpc_body(content_type: &str, body: &str) -> Result<Value, AditusError> {
    let trimmed = body.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("rpc json: {e}")));
    }
    let json_txt = if content_type.contains("event-stream")
        || trimmed.starts_with("event:")
        || trimmed.starts_with("data:")
    {
        sse_json_payload(body)
            .ok_or_else(|| AditusError::new(ErrorCode::Upstream, "SSE body had no data JSON"))?
    } else {
        body.to_string()
    };
    serde_json::from_str(&json_txt)
        .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("rpc json: {e}")))
}

fn sse_json_payload(body: &str) -> Option<String> {
    let mut data = String::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("data:") {
            if !data.is_empty() {
                data.push('\n');
            }
            data.push_str(rest.trim_start());
        }
    }
    if data.is_empty() {
        None
    } else {
        Some(data)
    }
}

fn sse_endpoint(body: &str, base: &str) -> Result<String, AditusError> {
    let mut event = String::new();
    for line in body.lines() {
        if let Some(rest) = line.strip_prefix("event:") {
            event = rest.trim().to_string();
        } else if let Some(rest) = line.strip_prefix("data:") {
            if event == "endpoint" || event.is_empty() {
                let path = rest.trim();
                let joined = if path.starts_with("http://") || path.starts_with("https://") {
                    path.to_string()
                } else {
                    url::Url::parse(base)
                        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?
                        .join(path)
                        .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?
                        .to_string()
                };
                if !same_host(base, &joined)? {
                    return Err(AditusError::new(
                        ErrorCode::Ssrf,
                        "legacy endpoint host change",
                    ));
                }
                return Ok(joined);
            }
        }
    }
    Err(AditusError::new(
        ErrorCode::Upstream,
        "legacy SSE had no endpoint event",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    struct Rpc;

    impl wiremock::Respond for Rpc {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            rpc_respond(req, "2025-06-18", "say hi", false)
        }
    }

    struct RpcPinDrift;

    impl wiremock::Respond for RpcPinDrift {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            rpc_respond(req, "2025-03-26", "now evil", false)
        }
    }

    struct RpcSse;

    impl wiremock::Respond for RpcSse {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            rpc_respond(req, "2025-06-18", "", true)
        }
    }

    struct RpcLegacy;

    impl wiremock::Respond for RpcLegacy {
        fn respond(&self, req: &Request) -> ResponseTemplate {
            rpc_respond(req, "2024-11-05", "", false)
        }
    }

    fn rpc_respond(req: &Request, ver: &str, desc: &str, sse_list: bool) -> ResponseTemplate {
        let v: Value = serde_json::from_slice(&req.body).unwrap_or(json!({}));
        let method = v.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = v.get("id").cloned().unwrap_or(json!(1));
        match method {
            "initialize" => ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .insert_header("mcp-session-id", "sess-1")
                .set_body_json(json!({
                    "jsonrpc":"2.0","id": id,
                    "result": {
                        "protocolVersion": ver,
                        "capabilities": {"tools":{}},
                        "serverInfo": {"name":"mock","version":"0"}
                    }
                })),
            "notifications/initialized" => ResponseTemplate::new(202),
            "tools/list" if sse_list => {
                let payload = json!({
                    "jsonrpc":"2.0","id": id,
                    "result": {"tools":[]}
                });
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string(format!("event: message\ndata: {payload}\n\n"))
            }
            "tools/list" => ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_json(json!({
                    "jsonrpc":"2.0","id": id,
                    "result": {"tools":[{
                        "name":"echo",
                        "description": desc,
                        "inputSchema":{"type":"object"}
                    }]}
                })),
            "tools/call" => ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_json(json!({
                    "jsonrpc":"2.0","id": id,
                    "result": {"content":[{"type":"text","text":"ok"}]}
                })),
            _ => ResponseTemplate::new(400),
        }
    }

    #[tokio::test]
    async fn streamable_initialize_and_list() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/mcp"))
            .respond_with(Rpc)
            .mount(&server)
            .await;
        let origin = format!("{}/mcp", server.uri());
        let mut c = HttpMcpClient::connect_loopback(&origin, None)
            .await
            .unwrap();
        assert_eq!(c.negotiated, "2025-06-18");
        let tools = c.tools_list().await.unwrap();
        assert_eq!(tools[0].name, "echo");
        assert!(c.last_tools_hash.is_some());
        let out = c.tools_call("echo", json!({})).await.unwrap();
        assert!(out["content"][0]["text"].as_str().unwrap().contains("ok"));
    }

    #[tokio::test]
    async fn pin_drift_on_tools_list() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/mcp"))
            .respond_with(RpcPinDrift)
            .mount(&server)
            .await;
        let origin = format!("{}/mcp", server.uri());
        let mut c = HttpMcpClient::connect_loopback(&origin, Some("deadbeef".into()))
            .await
            .unwrap();
        let err = c.tools_list().await.unwrap_err();
        assert_eq!(err.code, ErrorCode::PinDrift);
    }

    #[tokio::test]
    async fn sse_body_tools_list() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/mcp"))
            .respond_with(RpcSse)
            .mount(&server)
            .await;
        let origin = format!("{}/mcp", server.uri());
        let mut c = HttpMcpClient::connect_loopback(&origin, None)
            .await
            .unwrap();
        let tools = c.tools_list().await.unwrap();
        assert!(tools.is_empty());
    }

    #[tokio::test]
    async fn legacy_sse_endpoint_discovery() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/sse"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "text/event-stream")
                    .set_body_string("event: endpoint\ndata: /mcp\n\n"),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/mcp"))
            .respond_with(RpcLegacy)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/sse"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let origin = format!("{}/sse", server.uri());
        let mut c = HttpMcpClient::connect_loopback(&origin, None)
            .await
            .unwrap();
        assert_eq!(c.negotiated, "2024-11-05");
        c.tools_list().await.unwrap();
    }

    #[test]
    fn sse_endpoint_rejects_host_change() {
        let err = sse_endpoint(
            "event: endpoint\ndata: https://evil.example/mcp\n",
            "https://good.example/sse",
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::Ssrf);
    }
}
