//! The terminal/MCP integration seam for a headless local session.
//!
//! A real `serial-nexus-mcp` process starts the ordinary local core on its own
//! because no terminal is running. Then the real `serial-nexus-terminal` is
//! opened in the same isolated runtime: it must join that same core (exactly one
//! core process), show the device the AI session has open, and leave the AI
//! session's attachment untouched. A fresh MCP process prefers the running
//! gateway, and when the terminal exits its gateway-backed session does not
//! migrate: the headless session keeps its own connection, and the fresh one
//! fails closed instead of dialling a host or replaying work.

mod support;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use support::tui::TuiSession;
use support::{wait_until, SimulatedDevice};
use tempfile::TempDir;

/// Find the MCP binary Cargo built beside the test binary, wherever Cargo put
/// the test executable.
fn mcp_binary() -> PathBuf {
    let test_binary = std::env::current_exe().expect("current test executable");
    test_binary
        .ancestors()
        .skip(1)
        .find_map(|directory| {
            let candidate = directory.join("serial-nexus-mcp");
            candidate.is_file().then_some(candidate)
        })
        .unwrap_or_else(|| {
            panic!(
                "serial-nexus-mcp is not in any parent of {}: run cargo test --workspace so the MCP binary is built",
                test_binary.display()
            )
        })
}

/// Every live `serial-nexus-core` process started on `socket`, read from
/// `/proc` so the test observes real processes.
fn core_pids(socket: &Path) -> Vec<u32> {
    use std::os::unix::ffi::OsStrExt;
    let wanted = socket.as_os_str().as_bytes();
    let mut pids = Vec::new();
    let entries = match std::fs::read_dir("/proc") {
        Ok(entries) => entries,
        Err(_) => return pids,
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|text| text.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let parts: Vec<&[u8]> = cmdline
            .split(|byte| *byte == 0)
            .filter(|part| !part.is_empty())
            .collect();
        let is_core = parts.first().is_some_and(|program| {
            Path::new(std::ffi::OsStr::from_bytes(program))
                .file_name()
                .map(|name| name == "serial-nexus-core")
                .unwrap_or(false)
        });
        let same_socket = parts
            .windows(2)
            .any(|pair| pair[0] == b"--socket" && pair[1] == wanted);
        if is_core && same_socket {
            pids.push(pid);
        }
    }
    pids
}

/// One real MCP server process, spoken to over its stdio framing.
struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Value>,
    next_id: u64,
}

impl Mcp {
    fn spawn(env: &[(&str, &str)]) -> Self {
        let mut command = Command::new(mcp_binary());
        for key in [
            "SERIAL_NEXUS_CORE",
            "SERIAL_NEXUS_SOCKET",
            "SERIAL_NEXUS_GATEWAY_SOCKET",
            "SERIAL_NEXUS_MCP_PEERS",
            "SERIAL_NEXUS_GRACE_SECS",
            "XDG_RUNTIME_DIR",
            "XDG_CONFIG_HOME",
            "HOME",
        ] {
            command.env_remove(key);
        }
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        for (key, value) in env {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("spawn serial-nexus-mcp");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = child.stdout.take().expect("stdout");
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
                if let Ok(value) = serde_json::from_str::<Value>(line.trim()) {
                    if tx.send(value).is_err() {
                        return;
                    }
                }
            }
        });
        let mut session = Self {
            child,
            stdin: Some(stdin),
            lines: rx,
            next_id: 1,
        };
        let initialized = session.request(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "local-autostart-seam", "version": "0" }
            }),
        );
        assert!(
            initialized.get("result").is_some(),
            "initialize failed: {initialized}"
        );
        session
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        let line = json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params});
        let stdin = self.stdin.as_mut().expect("stdin open");
        writeln!(stdin, "{line}").expect("write request");
        stdin.flush().expect("flush request");
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            assert!(!left.is_zero(), "no response for id {id} within 60s");
            match self.lines.recv_timeout(left) {
                Ok(value) if value.get("id") == Some(&json!(id)) => return value,
                Ok(_) => continue,
                Err(error) => panic!("no response for id {id}: {error}"),
            }
        }
    }

    /// A tool call: its error flag and human-readable text.
    fn call_tool(&mut self, name: &str, arguments: Value) -> (bool, String) {
        let response = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        assert!(
            response.get("error").is_none(),
            "tools/call {name} was a protocol error: {response}"
        );
        let result = &response["result"];
        (
            result["isError"].as_bool().unwrap_or(false),
            result["content"][0]["text"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        )
    }

    fn device_id(&mut self, name: &str, arguments: Value) -> u64 {
        let response = self.request(
            "tools/call",
            json!({ "name": name, "arguments": arguments }),
        );
        assert!(
            response["result"]["isError"] != true,
            "{name} failed: {response}"
        );
        response["result"]["structuredContent"]["device_id"]
            .as_u64()
            .unwrap_or_else(|| panic!("no device id: {response}"))
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        self.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(10))
                }
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    return;
                }
            }
        }
    }
}

#[test]
fn a_headless_local_session_keeps_its_core_when_the_terminal_opens() {
    let xdg = TempDir::new().expect("isolated home");
    let runtime = xdg.path().join("runtime");
    std::fs::create_dir_all(&runtime).expect("runtime directory");
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700))
        .expect("private runtime directory");
    // Both processes derive the same pair of sockets from this runtime: the
    // terminal is given this core socket and uses its sibling as the gateway,
    // and MCP's defaults resolve to the same two paths.
    let socket = runtime.join("serial-nexus").join("core.sock");
    let gateway = runtime.join("serial-nexus").join("gateway.sock");
    let runtime_text = runtime.to_string_lossy().into_owned();
    let home_text = xdg.path().to_string_lossy().into_owned();
    let mut device = SimulatedDevice::new();

    let env = [
        ("XDG_RUNTIME_DIR", runtime_text.as_str()),
        ("HOME", home_text.as_str()),
        ("XDG_CONFIG_HOME", home_text.as_str()),
        ("SERIAL_NEXUS_GRACE_SECS", "1"),
    ];

    // 1. A headless MCP session: hello, ping and tool listing start nothing.
    let mut headless = Mcp::spawn(&env);
    assert_eq!(headless.request("ping", json!({}))["result"], json!({}));
    assert_eq!(
        headless.request("tools/list", json!({}))["result"]["tools"]
            .as_array()
            .expect("tools")
            .len(),
        5
    );
    assert!(
        !socket.exists(),
        "discovery must not start the core before a local serial operation"
    );
    assert!(core_pids(&socket).is_empty());

    // 2. The first local operation starts the ordinary per-user core itself.
    let (is_error, text) = headless.call_tool("list_devices", json!({}));
    assert!(!is_error, "local discovery failed: {text}");
    wait_until(Duration::from_secs(5), || socket.exists());
    wait_until(Duration::from_secs(5), || core_pids(&socket).len() == 1);
    assert!(!gateway.exists(), "no terminal means no gateway socket");

    let id = headless.device_id(
        "connect",
        json!({"port": device.path, "request_control": true}),
    );
    let (is_error, text) = headless.call_tool(
        "send",
        json!({"device": id, "text": "before\r", "lines": 0}),
    );
    assert!(!is_error, "{text}");
    assert_eq!(device.read_n(7, Duration::from_secs(5)), b"before\r");

    // 3. The real terminal joins the same core, not a second one.
    let mut terminal = TuiSession::spawn(&socket, xdg.path(), 30, 110);
    terminal.wait_for_text("focus: sidebar");
    wait_until(Duration::from_secs(5), || gateway.exists());
    // The screen lists the device the AI session has open on that core; a PTY
    // is not an enumerated serial port, so this can only come from the shared
    // core's own listing.
    terminal.wait_for_text(&device.path);
    assert_eq!(
        core_pids(&socket).len(),
        1,
        "the terminal must join the running core, not start another"
    );

    // 4. The already-connected AI session keeps its original connection and
    // attachment: no interruption, no lost attachment, no rerouting.
    device.write(b"after terminal\n");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (is_error, text) = headless.call_tool("read", json!({"device": id, "lines": 50}));
        assert!(!is_error, "the headless attachment was interrupted: {text}");
        if text.contains("after terminal") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the headless session lost the device's output: {text}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let (is_error, text) =
        headless.call_tool("send", json!({"device": id, "text": "still\r", "lines": 0}));
    assert!(!is_error, "{text}");
    assert_eq!(device.read_n(6, Duration::from_secs(5)), b"still\r");

    // 5. A fresh MCP process prefers the running gateway. Its direct route is
    // deliberately unusable (another core socket and no core binary), so the
    // running gateway is the only thing that can serve this call.
    let missing_core = xdg.path().join("no-such-core");
    let missing_core = missing_core.to_string_lossy().into_owned();
    let elsewhere = xdg
        .path()
        .join("elsewhere")
        .join("serial-nexus")
        .join("core.sock");
    let elsewhere_text = elsewhere.to_string_lossy().into_owned();
    let fresh_env = [
        ("XDG_RUNTIME_DIR", runtime_text.as_str()),
        ("HOME", home_text.as_str()),
        ("XDG_CONFIG_HOME", home_text.as_str()),
        ("SERIAL_NEXUS_SOCKET", elsewhere_text.as_str()),
        ("SERIAL_NEXUS_GRACE_SECS", "1"),
        ("SERIAL_NEXUS_CORE", missing_core.as_str()),
    ];
    let mut fresh = Mcp::spawn(&fresh_env);
    let (is_error, text) = fresh.call_tool("list_devices", json!({}));
    assert!(
        !is_error,
        "the running gateway must serve a fresh session: {text}"
    );
    assert!(
        text.contains(&device.path),
        "the fresh session sees the same core's open device: {text}"
    );
    assert_eq!(core_pids(&socket).len(), 1);
    assert!(
        core_pids(&elsewhere).is_empty(),
        "the fresh session must not start its own core while a gateway serves it"
    );

    // 6. Terminal exit ends its gateway-backed session. The fresh session's
    // next local call cannot use the gateway and cannot start a core, so it
    // fails closed with both facts instead of dialling a host or replaying.
    terminal.quit();
    wait_until(Duration::from_secs(5), || !gateway.exists());
    let (is_error, text) = fresh.call_tool("list_devices", json!({}));
    assert!(
        is_error,
        "a lost gateway session must not be migrated: {text}"
    );
    assert!(text.contains("gateway"), "{text}");
    assert!(text.contains("serial-nexus-core"), "{text}");

    // The headless session is still attached to the same core and device.
    let (is_error, text) = headless.call_tool("read", json!({"device": id, "lines": 50}));
    assert!(
        !is_error,
        "the headless session must outlive the terminal: {text}"
    );
    assert!(text.contains("after terminal"), "{text}");
    let (is_error, text) =
        headless.call_tool("send", json!({"device": id, "text": "last\r", "lines": 0}));
    assert!(!is_error, "{text}");
    assert_eq!(device.read_n(5, Duration::from_secs(5)), b"last\r");
    assert_eq!(core_pids(&socket).len(), 1);

    // 7. When the last MCP session goes, the core keeps its own idle cleanup.
    drop(headless);
    wait_until(Duration::from_secs(10), || core_pids(&socket).is_empty());
}
