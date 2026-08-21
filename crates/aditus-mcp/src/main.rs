use std::sync::Arc;
use std::time::Duration;

use aditus::{pump_once, AditusPaths, Catalog, PumpCtx};
use tokio::sync::Mutex;
use tracing::info;

mod dispatch;
mod tools;
mod transport;

use transport::{Frame, StdioTransport};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();

    aditus::load_knobs_file();
    let paths = AditusPaths::from_env();
    if let Some(parent) = paths.db.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::create_dir_all(&paths.store);
    let cat = Catalog::open(&paths.db)?;
    let cat = Arc::new(Mutex::new(cat));

    let pump_cat = Arc::clone(&cat);
    let store = paths.store.clone();
    tokio::spawn(async move {
        let ctx = PumpCtx {
            store,
            caps: aditus::IngestCaps::from_env(),
        };
        loop {
            {
                let mut g = pump_cat.lock().await;
                if let Err(e) = pump_once(&mut g, &ctx).await {
                    tracing::warn!("pump: {e}");
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    });

    info!("aditus-mcp starting");
    let mut transport = StdioTransport::new();

    let init_req = match transport.read().await? {
        Frame::Value(v) => v,
        Frame::Eof => return Ok(()),
        Frame::ParseError => {
            transport.write(&dispatch::parse_error()).await?;
            return Ok(());
        }
        Frame::Oversized { bytes } => {
            tracing::warn!("oversized initialize frame ({bytes} bytes)");
            transport.write(&dispatch::parse_error()).await?;
            return Ok(());
        }
    };
    let init_resp = if init_req["method"].as_str() == Some("initialize") {
        dispatch::handle_initialize(&init_req)
    } else {
        dispatch::method_not_found(&init_req)
    };
    transport.write(&init_resp).await?;

    loop {
        let msg = match transport.read().await {
            Err(_) => break,
            Ok(Frame::Eof) => break,
            Ok(Frame::ParseError) => {
                transport.write(&dispatch::parse_error()).await?;
                continue;
            }
            Ok(Frame::Oversized { bytes }) => {
                tracing::warn!("oversized JSON-RPC frame ({bytes} bytes)");
                transport.write(&dispatch::parse_error()).await?;
                continue;
            }
            Ok(Frame::Value(v)) => v,
        };
        let is_notification = msg["id"].is_null()
            || msg["method"]
                .as_str()
                .map(|m| m.starts_with("notifications/"))
                .unwrap_or(false);
        if is_notification {
            continue;
        }
        let method = msg["method"].as_str().unwrap_or("").to_string();
        let resp = match method.as_str() {
            "tools/list" => dispatch::tools_list(&msg),
            "tools/call" => dispatch::dispatch_tool(msg, Arc::clone(&cat), paths.clone()).await,
            _ => dispatch::method_not_found(&msg),
        };
        transport.write(&resp).await?;
    }
    Ok(())
}
