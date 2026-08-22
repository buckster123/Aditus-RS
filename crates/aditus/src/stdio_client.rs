//! Jailed stdio MCP child. Feature `jail` required. One child per enabled entry.

use std::path::Path;

use serde_json::Value;

use crate::error::{AditusError, ErrorCode};
use crate::scan_a::ToolDraft;
use crate::stdio::StdioSpec;

#[cfg(not(feature = "jail"))]
mod stub {
    use super::*;

    pub fn kill(_id: &str) {}

    pub async fn handshake_once(
        _spec: &StdioSpec,
        _scratch: &Path,
        _secret: Option<&Path>,
        _expected_pin: Option<&str>,
    ) -> Result<(String, Vec<ToolDraft>), AditusError> {
        Err(AditusError::new(
            ErrorCode::NotCompiled,
            "jail feature not compiled",
        ))
    }

    pub async fn call(
        _id: &str,
        _spec: &StdioSpec,
        _scratch: &Path,
        _secret: Option<&Path>,
        _expected_pin: Option<&str>,
        _tool: &str,
        _args: Value,
    ) -> Result<Value, AditusError> {
        Err(AditusError::new(
            ErrorCode::NotCompiled,
            "jail feature not compiled",
        ))
    }
}

#[cfg(not(feature = "jail"))]
pub use stub::*;

#[cfg(feature = "jail")]
mod live {
    use super::*;
    use std::collections::HashMap;
    use std::sync::OnceLock;
    use std::time::Duration;

    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::process::{Child, ChildStdin, ChildStdout};
    use tokio::sync::Mutex;

    use crate::jail;
    use crate::pin::{tools_list_hash, ToolPin};
    use crate::stdio::StdioRuntime;

    const TIMEOUT: Duration = Duration::from_secs(30);

    static POOL: OnceLock<Mutex<HashMap<String, Session>>> = OnceLock::new();

    fn pool() -> &'static Mutex<HashMap<String, Session>> {
        POOL.get_or_init(|| Mutex::new(HashMap::new()))
    }

    struct Session {
        child: Child,
        stdin: ChildStdin,
        stdout: BufReader<ChildStdout>,
        next_id: u64,
    }

    impl Drop for Session {
        fn drop(&mut self) {
            let _ = self.child.start_kill();
        }
    }

    pub fn kill(id: &str) {
        sigterm_pid_file(id);
        let id = id.to_string();
        if let Ok(h) = tokio::runtime::Handle::try_current() {
            h.spawn(async move {
                pool().lock().await.remove(&id);
            });
        }
    }

    pub async fn handshake_once(
        spec: &StdioSpec,
        scratch: &Path,
        secret: Option<&Path>,
        expected_pin: Option<&str>,
    ) -> Result<(String, Vec<ToolDraft>), AditusError> {
        jail::spawn_preflight()?;
        let mut s = spawn(spec, scratch, secret).await?;
        s.initialize().await?;
        let tools = s.tools_list(expected_pin).await?;
        let hash = tools_hash(&tools);
        Ok((hash, tools))
    }

    pub async fn call(
        id: &str,
        spec: &StdioSpec,
        scratch: &Path,
        secret: Option<&Path>,
        expected_pin: Option<&str>,
        tool: &str,
        args: Value,
    ) -> Result<Value, AditusError> {
        jail::spawn_preflight()?;
        let mut g = pool().lock().await;
        if !g.contains_key(id) {
            let mut s = spawn(spec, scratch, secret).await?;
            s.initialize().await?;
            let _ = s.tools_list(expected_pin).await?;
            if let Some(pid) = s.child.id() {
                write_pid(id, pid);
            }
            g.insert(id.to_string(), s);
        }
        let list_err = {
            let sess = g.get_mut(id).expect("session");
            sess.tools_list(expected_pin).await.err()
        };
        if let Some(e) = list_err {
            g.remove(id);
            forget_pid(id);
            return Err(e);
        }
        let call_res = {
            let sess = g.get_mut(id).expect("session");
            sess.tools_call(tool, args).await
        };
        match call_res {
            Ok(v) => Ok(v),
            Err(e) => {
                g.remove(id);
                forget_pid(id);
                Err(e)
            }
        }
    }

    fn pid_dir() -> std::path::PathBuf {
        let mut dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                #[cfg(unix)]
                {
                    std::path::PathBuf::from(format!("/tmp/aditus-{}", unsafe { libc::getuid() }))
                }
                #[cfg(not(unix))]
                {
                    std::env::temp_dir()
                }
            });
        dir.push("aditus-stdio");
        dir
    }

    fn write_pid(id: &str, pid: u32) {
        let dir = pid_dir();
        let _ = std::fs::create_dir_all(&dir);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        }
        let _ = std::fs::write(dir.join(format!("{id}.pid")), pid.to_string());
    }

    fn forget_pid(id: &str) {
        let _ = std::fs::remove_file(pid_dir().join(format!("{id}.pid")));
    }

    fn sigterm_pid_file(id: &str) {
        let p = pid_dir().join(format!("{id}.pid"));
        if let Ok(s) = std::fs::read_to_string(&p) {
            if let Ok(pid) = s.trim().parse::<i32>() {
                if pid > 1 {
                    #[cfg(unix)]
                    unsafe {
                        libc::kill(pid, libc::SIGTERM);
                    }
                }
            }
        }
        forget_pid(id);
    }

    fn tools_hash(tools: &[ToolDraft]) -> String {
        let pins: Vec<ToolPin<'_>> = tools
            .iter()
            .map(|d| ToolPin {
                name: &d.name,
                description: &d.description,
                input_schema: &d.input_schema,
            })
            .collect();
        tools_list_hash(&pins)
    }

    async fn spawn(
        spec: &StdioSpec,
        scratch: &Path,
        secret: Option<&Path>,
    ) -> Result<Session, AditusError> {
        jail::spawn_preflight()?;
        std::fs::create_dir_all(scratch)
            .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
        let program = spec.runtime.program(&spec.entrypoint);
        crate::stdio::refuse_supervisor(&program.display().to_string())?;
        let mut cmd = tokio::process::Command::new(&program);
        if spec.runtime != StdioRuntime::Binary {
            cmd.arg(&spec.entrypoint);
        }
        cmd.current_dir(&spec.spawn_dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/local/bin")
            .env("HOME", scratch)
            .env("LANG", "C")
            .env("LC_ALL", "C");

        #[cfg(unix)]
        apply_jail_pre_exec(&mut cmd, spec, scratch, secret)?;
        #[cfg(not(unix))]
        {
            let _ = (spec, scratch, secret);
            return Err(AditusError::new(
                ErrorCode::JailUnsupported,
                "stdio jail requires unix",
            ));
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("spawn: {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| AditusError::new(ErrorCode::Upstream, "child stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| AditusError::new(ErrorCode::Upstream, "child stdout"))?;
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(async move {
                let mut r = BufReader::new(stderr);
                let mut line = String::new();
                loop {
                    line.clear();
                    match r.read_line(&mut line).await {
                        Ok(0) | Err(_) => break,
                        Ok(_) => tracing::debug!(target: "stdio_mcp", "{}", line.trim_end()),
                    }
                }
            });
        }
        Ok(Session {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
        })
    }

    #[cfg(unix)]
    fn apply_jail_pre_exec(
        cmd: &mut tokio::process::Command,
        spec: &StdioSpec,
        scratch: &Path,
        secret: Option<&Path>,
    ) -> Result<(), AditusError> {
        let profile = aditus_jail::Profile::StdioMcp {
            scratch: scratch.to_path_buf(),
            spawn_dir: spec.spawn_dir.clone(),
            runtime_prefix: spec.runtime.prefix(),
            entry_secret: secret.map(Path::to_path_buf),
        };
        let (_st, rules) = aditus_jail::prepare(&profile).map_err(|e| {
            AditusError::new(
                match e {
                    aditus_jail::JailError::ForbiddenRoot(_) => ErrorCode::PathNotAllowed,
                    _ => ErrorCode::JailUnsupported,
                },
                e.to_string(),
            )
        })?;
        unsafe {
            cmd.pre_exec(move || match aditus_jail::restrict(&rules) {
                aditus_jail::LandlockStatus::Restricted { .. } => Ok(()),
                aditus_jail::LandlockStatus::Unsupported => {
                    Err(std::io::Error::other("jail_unsupported"))
                }
                aditus_jail::LandlockStatus::Disabled => {
                    Err(std::io::Error::other("landlock disabled"))
                }
                aditus_jail::LandlockStatus::Error(e) => Err(std::io::Error::other(e)),
                aditus_jail::LandlockStatus::Available { .. } => {
                    Err(std::io::Error::other("landlock not applied"))
                }
            });
        }
        Ok(())
    }

    impl Session {
        async fn initialize(&mut self) -> Result<(), AditusError> {
            let _ = self
                .rpc(
                    "initialize",
                    json!({
                        "protocolVersion": "2024-11-05",
                        "capabilities": {},
                        "clientInfo": { "name": "aditus", "version": "0.1.0" }
                    }),
                )
                .await?;
            self.notify("notifications/initialized", json!({})).await
        }

        async fn tools_list(
            &mut self,
            expected_pin: Option<&str>,
        ) -> Result<Vec<ToolDraft>, AditusError> {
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
            let hash = tools_hash(&drafts);
            if let Some(exp) = expected_pin {
                if exp != hash {
                    return Err(AditusError::new(
                        ErrorCode::PinDrift,
                        "tools/list hash mismatch",
                    ));
                }
            }
            let _ = crate::scan_a::scan_tools(&drafts);
            Ok(drafts)
        }

        async fn tools_call(&mut self, name: &str, arguments: Value) -> Result<Value, AditusError> {
            self.rpc(
                "tools/call",
                json!({ "name": name, "arguments": arguments }),
            )
            .await
        }

        async fn notify(&mut self, method: &str, params: Value) -> Result<(), AditusError> {
            let body = json!({ "jsonrpc": "2.0", "method": method, "params": params });
            self.write(&body).await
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
            self.write(&body).await?;
            let val = self.read_line().await?;
            if let Some(err) = val.get("error") {
                return Err(AditusError::new(
                    ErrorCode::Upstream,
                    format!("{method} jsonrpc error: {err}"),
                ));
            }
            Ok(val.get("result").cloned().unwrap_or(Value::Null))
        }

        async fn write(&mut self, v: &Value) -> Result<(), AditusError> {
            let mut s = serde_json::to_string(v).unwrap_or_else(|_| "{}".into());
            s.push('\n');
            tokio::time::timeout(TIMEOUT, self.stdin.write_all(s.as_bytes()))
                .await
                .map_err(|_| AditusError::new(ErrorCode::Upstream, "stdio write timeout"))?
                .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
            self.stdin
                .flush()
                .await
                .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))
        }

        async fn read_line(&mut self) -> Result<Value, AditusError> {
            let mut line = String::new();
            let n = tokio::time::timeout(TIMEOUT, self.stdout.read_line(&mut line))
                .await
                .map_err(|_| AditusError::new(ErrorCode::Upstream, "stdio read timeout"))?
                .map_err(|e| AditusError::new(ErrorCode::Upstream, e.to_string()))?;
            if n == 0 {
                return Err(AditusError::new(ErrorCode::Upstream, "stdio eof"));
            }
            serde_json::from_str(line.trim())
                .map_err(|e| AditusError::new(ErrorCode::Upstream, format!("stdio json: {e}")))
        }
    }
}

#[cfg(feature = "jail")]
pub use live::*;
