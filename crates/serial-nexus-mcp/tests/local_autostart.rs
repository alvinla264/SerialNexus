//! Local MCP access when the foreground terminal is not running.
//!
//! The real `serial-nexus-mcp` binary is spoken to over its stdio framing, and
//! the core it reaches is the real `serial-nexus-core` binary as a separate
//! process, started through the normal client launcher on an isolated runtime
//! directory. Nothing here mocks the core, the socket or the gateway.
//!
//! Covered: hello/ping/tool listing and rejected arguments start nothing; the
//! first valid local serial operation starts the real core and serves a
//! simulated device (PTY pair); two simultaneous first calls converge on one
//! usable core; a missing gateway is distinguished from one that answered and
//! failed (stale socket, upstream, handshake, invalid path, permissions), and a
//! genuinely lost connection leaves no stale device id and replays nothing.

mod support;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::json;
use serial_nexus_client::{GatewayConfig, GatewayServer};
use support::{core_binary, core_pids, wait_until, McpSession, SimulatedDevice};

/// One test's isolated runtime: the derived core and gateway sockets plus the
/// core binary the MCP process is told to start.
struct Runtime {
    directory: tempfile::TempDir,
    socket: PathBuf,
    gateway: PathBuf,
    core: PathBuf,
}

impl Runtime {
    fn new() -> Self {
        let directory = tempfile::TempDir::new().expect("runtime directory");
        let socket = directory.path().join("serial-nexus").join("core.sock");
        let gateway = directory.path().join("serial-nexus").join("gateway.sock");
        // The private per-user runtime directory the socket and gateway live in.
        std::fs::create_dir_all(socket.parent().expect("socket directory"))
            .expect("runtime directory");
        std::fs::set_permissions(
            socket.parent().expect("socket directory"),
            std::fs::Permissions::from_mode(0o700),
        )
        .expect("private runtime directory");
        Self {
            directory,
            socket,
            gateway,
            core: core_binary(),
        }
    }

    fn text(path: &Path) -> String {
        path.to_string_lossy().into_owned()
    }

    /// The child's environment: no inherited SerialNexus, runtime or home
    /// variables, then exactly this runtime's settings (and `extra`).
    fn env(&self, extra: &[(&str, &str)]) -> Vec<(String, String)> {
        let mut pairs = vec![
            ("SERIAL_NEXUS_CORE".to_string(), Self::text(&self.core)),
            (
                "XDG_RUNTIME_DIR".to_string(),
                Self::text(self.directory.path()),
            ),
            // A core this session starts exits promptly once the session drops
            // it, so a test leaves no core running behind it.
            ("SERIAL_NEXUS_GRACE_SECS".to_string(), "1".to_string()),
        ];
        for (key, value) in extra {
            pairs.retain(|(known, _)| known != key);
            pairs.push((key.to_string(), value.to_string()));
        }
        pairs
    }

    fn session(&self) -> McpSession {
        self.session_with(&[])
    }

    fn session_with(&self, extra: &[(&str, &str)]) -> McpSession {
        let pairs = self.env(extra);
        let refs: Vec<(&str, &str)> = pairs
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        McpSession::spawn_scrubbed(&refs)
    }
}

/// Wait until the MCP session has noticed that its core connection is gone.
///
/// The kernel closes the dead peer's socket during teardown and the session's
/// reader learns about it asynchronously, so the first call after a kill can
/// itself fail with that transport error ("connection reset", "broken pipe")
/// instead of the routing error. That failure is correct: nothing is retried.
/// An attachment call never selects a route, so polling one both waits for the
/// session to know and proves that waiting starts nothing.
fn wait_for_lost_connection(session: &mut McpSession, handle: u64) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let reply = session.call_tool("read", json!({"device": handle, "lines": 1}));
        assert!(
            reply.is_error,
            "a read on a lost connection succeeded: {}",
            reply.text
        );
        if reply.text.contains("no live connection") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the session never noticed the lost connection: {}",
            reply.text
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Poll `read` until the history contains `needle`.
fn read_until(session: &mut McpSession, device_id: u64, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let reply = session.call_tool("read", json!({"device": device_id, "lines": 50}));
        if !reply.is_error && reply.text.contains(needle) {
            return reply.text;
        }
        assert!(
            Instant::now() < deadline,
            "history never contained {needle:?}: {}",
            reply.text
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn hello_ping_tool_listing_and_rejected_arguments_start_nothing() {
    let runtime = Runtime::new();
    // Spawning a session performs `initialize` and sends the initialized
    // notification before this helper returns.
    let mut session = runtime.session();

    assert_eq!(session.request("ping", json!({}))["result"], json!({}));
    let tools = session.tools();
    assert_eq!(tools.len(), 5);
    let mut names: Vec<&str> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["connect", "disconnect", "list_devices", "read", "send"]
    );

    // A malformed tool call is refused before any device or core action.
    let rejected = session.request(
        "tools/call",
        json!({"name": "connect", "arguments": {"port": "/dev/null", "baud_rate": 9600}}),
    );
    assert_eq!(rejected["error"]["code"], -32602, "{rejected}");

    assert!(
        !runtime.socket.exists(),
        "discovery must not create the core socket"
    );
    assert!(
        core_pids(&runtime.socket).is_empty(),
        "discovery must not start serial-nexus-core"
    );
}

#[test]
fn help_and_version_start_nothing() {
    let runtime = Runtime::new();
    for flag in ["--help", "--version"] {
        let output = Command::new(env!("CARGO_BIN_EXE_serial-nexus-mcp"))
            .arg(flag)
            .env_remove("SERIAL_NEXUS_CORE")
            .env_remove("SERIAL_NEXUS_SOCKET")
            .env_remove("SERIAL_NEXUS_GATEWAY_SOCKET")
            .env(
                "XDG_RUNTIME_DIR",
                runtime.directory.path().to_string_lossy().into_owned(),
            )
            .output()
            .expect("run serial-nexus-mcp");
        assert!(output.status.success(), "{flag} exited {}", output.status);
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("serial-nexus-mcp"), "{flag}: {text}");
    }
    assert!(
        !runtime.socket.exists(),
        "help and version must not start the core"
    );
    assert!(
        core_pids(&runtime.socket).is_empty(),
        "help and version must not start serial-nexus-core"
    );
}

#[test]
fn rejected_arguments_do_not_start_the_core() {
    let runtime = Runtime::new();
    let mut session = runtime.session();
    // Every one of these is refused on its arguments alone; none may connect
    // or start a core first.
    for (name, arguments) in [
        (
            "read",
            json!({"device": "/dev/serial-nexus-nonexistent", "lines": 0}),
        ),
        (
            "read",
            json!({"device": "/dev/serial-nexus-nonexistent", "lines": 1.5}),
        ),
        (
            "send",
            json!({"device": "/dev/serial-nexus-nonexistent", "text": "a", "lines": -1}),
        ),
        (
            "send",
            json!({"device": "/dev/serial-nexus-nonexistent", "text": "a", "timeout_ms": "soon"}),
        ),
        ("disconnect", json!({})),
        ("connect", json!({"port": "/dev/x", "baud_rate": 9600})),
        ("connect", json!({"port": "/dev/x", "baud": 0})),
        ("connect", json!({"port": "/dev/x", "baud": 10_000_001})),
    ] {
        let response = session.request("tools/call", json!({"name": name, "arguments": arguments}));
        assert_eq!(
            response["error"]["code"], -32602,
            "{name} {arguments}: {response}"
        );
    }
    assert!(
        !runtime.socket.exists(),
        "a rejected call must not start the core"
    );
    assert!(core_pids(&runtime.socket).is_empty());
}

#[test]
fn a_failed_direct_launch_is_actionable_and_starts_nothing() {
    let runtime = Runtime::new();
    // A core binary path that does not exist: the direct route cannot start
    // anything, and the failure must say what was tried.
    let missing = runtime.directory.path().join("no-such-core");
    let missing_text = Runtime::text(&missing);
    let mut session = runtime.session_with(&[("SERIAL_NEXUS_CORE", missing_text.as_str())]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(listed.is_error, "{}", listed.text);
    assert!(
        listed.text.contains("no terminal gateway is listening"),
        "the failure must name the absent gateway: {}",
        listed.text
    );
    assert!(
        listed.text.contains("serial-nexus-core")
            && listed.text.contains("could not run")
            && listed.text.contains(&missing_text),
        "the failure must name the core it could not run: {}",
        listed.text
    );
    assert!(
        !runtime.socket.exists(),
        "a failed launch must not leave a core socket"
    );
    assert!(core_pids(&runtime.socket).is_empty());

    // A core binary that exists but cannot run is reported with its path.
    let blocked = runtime.directory.path().join("blocked-core");
    std::fs::write(&blocked, b"#!/bin/sh\nexit 0\n").expect("write a fake core");
    std::fs::set_permissions(&blocked, std::fs::Permissions::from_mode(0o600))
        .expect("make it non-executable");
    let blocked_text = Runtime::text(&blocked);
    let mut session = runtime.session_with(&[("SERIAL_NEXUS_CORE", blocked_text.as_str())]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(listed.is_error, "{}", listed.text);
    assert!(
        listed.text.contains("did not start") && listed.text.contains(&blocked_text),
        "the failure must name the core that did not start: {}",
        listed.text
    );
    assert!(core_pids(&runtime.socket).is_empty());
}

#[test]
fn a_core_socket_pointed_at_the_gateway_socket_fails_closed() {
    let runtime = Runtime::new();
    // Both overrides name one path holding a stale gateway socket. Starting the
    // core there would make the core unlink and replace that socket, so the
    // direct route must refuse instead.
    let shared = runtime.directory.path().join("shared.sock");
    let listener =
        std::os::unix::net::UnixListener::bind(&shared).expect("bind a stale shared socket");
    drop(listener);
    assert!(shared.exists(), "the stale shared socket exists");
    use std::os::unix::fs::MetadataExt;
    let inode_before = std::fs::metadata(&shared).expect("shared socket").ino();
    let shared_text = Runtime::text(&shared);

    let mut session = runtime.session_with(&[
        ("SERIAL_NEXUS_SOCKET", shared_text.as_str()),
        ("SERIAL_NEXUS_GATEWAY_SOCKET", shared_text.as_str()),
    ]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "a core socket on the gateway path must fail closed: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(
        listed.text.contains("SERIAL_NEXUS_SOCKET"),
        "{}",
        listed.text
    );
    assert!(
        listed.text.contains("same path"),
        "the guard, not an incidental error, must refuse: {}",
        listed.text
    );
    assert!(
        core_pids(&shared).is_empty(),
        "MCP must not start a core on the gateway socket"
    );
    // The core unlinks and rebinds its socket path, so the stale socket must
    // still be exactly where it was.
    assert_eq!(
        std::fs::metadata(&shared).expect("shared socket").ino(),
        inode_before,
        "the gateway socket was replaced"
    );

    // A final-component symlink to the core socket names that socket too, so
    // starting the core through it is refused.
    let core_target = runtime.directory.path().join("linked-core.sock");
    let target_listener =
        std::os::unix::net::UnixListener::bind(&core_target).expect("bind a stale core socket");
    drop(target_listener);
    let inode_before = std::fs::metadata(&core_target)
        .expect("core target socket")
        .ino();
    let gateway_link = runtime.directory.path().join("gateway-link.sock");
    std::os::unix::fs::symlink(&core_target, &gateway_link).expect("gateway symlink");
    let core_text = Runtime::text(&core_target);
    let link_text = Runtime::text(&gateway_link);
    let mut session = runtime.session_with(&[
        ("SERIAL_NEXUS_SOCKET", core_text.as_str()),
        ("SERIAL_NEXUS_GATEWAY_SOCKET", link_text.as_str()),
    ]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "a gateway symlink to the core socket must fail closed: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(listed.text.contains("same path"), "{}", listed.text);
    assert!(
        core_pids(&core_target).is_empty(),
        "MCP must not start a core through a gateway symlink"
    );
    assert_eq!(
        std::fs::metadata(&core_target)
            .expect("core target socket")
            .ino(),
        inode_before,
        "the socket behind the gateway symlink was replaced"
    );

    // A path alias for the same location is refused too.
    let alias = Runtime::text(
        &runtime
            .directory
            .path()
            .join("missing")
            .join("..")
            .join("shared.sock"),
    );
    let mut session = runtime.session_with(&[
        ("SERIAL_NEXUS_SOCKET", alias.as_str()),
        ("SERIAL_NEXUS_GATEWAY_SOCKET", shared_text.as_str()),
    ]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "an aliased gateway path must fail closed: {}",
        listed.text
    );
    assert!(listed.text.contains("same path"), "{}", listed.text);
    assert!(
        core_pids(&shared).is_empty(),
        "MCP must not start a core on an aliased gateway path"
    );
}

#[test]
fn first_local_call_starts_the_real_core_and_serves_the_device() {
    let runtime = Runtime::new();
    let mut session = runtime.session();
    assert!(!runtime.socket.exists());
    assert!(core_pids(&runtime.socket).is_empty());

    let listed = session.call_tool("list_devices", json!({}));
    assert!(!listed.is_error, "local discovery failed: {}", listed.text);
    assert!(
        runtime.socket.exists(),
        "the first local call must start the ordinary core on the normal socket"
    );
    assert_eq!(
        core_pids(&runtime.socket).len(),
        1,
        "exactly one core must serve the socket"
    );

    let mut device = SimulatedDevice::new();
    let opened = session.call_tool(
        "connect",
        json!({"port": device.path, "request_control": true}),
    );
    assert!(!opened.is_error, "{}", opened.text);
    assert_eq!(opened.json()["role"], "controller");
    assert_eq!(opened.json()["write_control"], true);
    let device_id = opened.device_id();

    let sent = session.call_tool(
        "send",
        json!({"device": device_id, "text": "ver\r", "lines": 0}),
    );
    assert!(!sent.is_error, "{}", sent.text);
    assert_eq!(device.read_n(4, Duration::from_secs(2)), b"ver\r");

    device.write(b"boot ok\n");
    let history = read_until(&mut session, device_id, "[device] boot ok");
    assert!(history.contains("boot ok"), "{history}");
}

#[test]
fn simultaneous_first_calls_converge_on_one_core() {
    let runtime = Runtime::new();
    let mut first = runtime.session();
    let mut second = runtime.session();

    // Both sessions make their first local call before either waits for an
    // answer, so both race to start a core.
    let first_id = first.start_request(
        "tools/call",
        json!({"name": "list_devices", "arguments": {}}),
    );
    let second_id = second.start_request(
        "tools/call",
        json!({"name": "list_devices", "arguments": {}}),
    );
    for (session, id) in [(&mut first, &first_id), (&mut second, &second_id)] {
        let response = session.response_for(id);
        assert_eq!(response["result"]["isError"], false, "{response}");
    }
    wait_until(Duration::from_secs(5), || {
        core_pids(&runtime.socket).len() == 1
    });

    // Both sessions are attached to the same core: one open device is the same
    // device id for both, and only the first holds write control.
    let device = SimulatedDevice::new();
    let controller = first.call_tool(
        "connect",
        json!({"port": device.path, "request_control": true}),
    );
    assert!(!controller.is_error, "{}", controller.text);
    let reader = second.call_tool("connect", json!({"port": device.path}));
    assert!(!reader.is_error, "{}", reader.text);
    assert_eq!(
        controller.device_id(),
        reader.device_id(),
        "two cores would hand out separate device ids"
    );
    assert_eq!(reader.json()["role"], "reader");
    assert_eq!(core_pids(&runtime.socket).len(), 1);
}

#[test]
fn a_stale_gateway_socket_is_treated_as_absent() {
    let runtime = Runtime::new();
    // A gateway that exited leaves its socket file behind and nothing accepts
    // connections there: that is a missing gateway, not a failing one.
    let listener = std::os::unix::net::UnixListener::bind(&runtime.gateway).expect("bind gateway");
    drop(listener);
    assert!(runtime.gateway.exists());

    let mut session = runtime.session();
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        !listed.is_error,
        "a stale gateway socket must not block the local core: {}",
        listed.text
    );
    assert_eq!(core_pids(&runtime.socket).len(), 1);
    assert!(
        runtime.gateway.exists(),
        "the stale gateway socket must be left alone"
    );
}

#[test]
fn a_gateway_whose_upstream_is_missing_fails_closed() {
    let runtime = Runtime::new();
    // A real gateway that is listening, but whose core socket has no core
    // behind it: it accepts the connection and cannot provide a local session.
    let _gateway = GatewayServer::start(GatewayConfig {
        socket: runtime.gateway.clone(),
        core_socket: runtime.socket.clone(),
    })
    .expect("start a gateway without a core");

    let mut session = runtime.session();
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "a gateway that answered must not become a direct core call: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(
        !runtime.socket.exists(),
        "MCP must not start a core beside a gateway that answered"
    );
    assert!(core_pids(&runtime.socket).is_empty());
}

#[test]
fn a_gateway_that_never_answers_the_handshake_fails_closed() {
    let runtime = Runtime::new();
    let listener =
        std::os::unix::net::UnixListener::bind(&runtime.gateway).expect("bind silent gateway");
    // Accept and hold the connection without speaking or closing it: only the
    // client's own handshake deadline can end the call. The channel lets the
    // thread go after the assertion, and its own timeout keeps a failed test
    // from leaving the peer open indefinitely.
    let (release, released) = std::sync::mpsc::channel();
    let quiet = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let _ = released.recv_timeout(Duration::from_secs(60));
        drop(stream);
    });

    let mut session = runtime.session();
    let started = Instant::now();
    let listed = session.call_tool("list_devices", json!({}));
    let elapsed = started.elapsed();
    assert!(
        listed.is_error,
        "a silent gateway must fail, not fall back: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(
        elapsed < Duration::from_secs(5),
        "the gateway handshake must give up on its own (took {elapsed:?}); the peer never answered or closed"
    );
    assert!(
        !runtime.socket.exists(),
        "MCP must not start a core after a gateway handshake failure"
    );
    release.send(()).expect("release the silent gateway");
    quiet.join().expect("silent gateway");
}

#[test]
fn an_invalid_gateway_path_is_not_treated_as_an_absent_gateway() {
    let runtime = Runtime::new();
    // The gateway path's parent is a regular file, so the dial fails with
    // ENOTDIR: an invalid path, never proof that the gateway is absent.
    let blocker = runtime.directory.path().join("not-a-directory");
    std::fs::write(&blocker, b"").expect("write blocker");
    let gateway = Runtime::text(&blocker.join("gateway.sock"));

    let mut session = runtime.session_with(&[("SERIAL_NEXUS_GATEWAY_SOCKET", gateway.as_str())]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "an invalid gateway path must not lead to the direct core: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(
        !runtime.socket.exists(),
        "MCP must not start a core after an invalid gateway path"
    );
}

#[test]
fn a_regular_file_at_the_gateway_path_is_not_an_absent_gateway() {
    let runtime = Runtime::new();
    // Something that is not a socket sits where the gateway socket belongs:
    // a refused dial there is a wrong configuration, not a missing gateway.
    std::fs::write(&runtime.gateway, b"not a socket").expect("write a regular file");

    let mut session = runtime.session();
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "a non-socket gateway path must not lead to the direct core: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(
        !runtime.socket.exists(),
        "MCP must not start a core for a non-socket gateway path"
    );
    assert_eq!(
        std::fs::read(&runtime.gateway).expect("read the file back"),
        b"not a socket",
        "MCP must not touch whatever sits at the gateway path"
    );
}

#[test]
fn a_missing_gateway_directory_is_an_absent_gateway() {
    let runtime = Runtime::new();
    // The terminal never created its runtime directory yet: an ordinary
    // missing directory is a missing gateway, so the direct route is taken.
    let gateway = Runtime::text(
        &runtime
            .directory
            .path()
            .join("never-created")
            .join("gateway.sock"),
    );
    let mut session = runtime.session_with(&[("SERIAL_NEXUS_GATEWAY_SOCKET", gateway.as_str())]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        !listed.is_error,
        "a missing gateway directory must not block the local core: {}",
        listed.text
    );
    assert_eq!(core_pids(&runtime.socket).len(), 1);
}

#[test]
fn a_symlinked_gateway_directory_is_followed() {
    let runtime = Runtime::new();
    // A gateway path under a symlink to an existing directory: the dial and
    // the absence check follow it, so a socket missing inside is absent.
    let real = runtime.directory.path().join("real-gateway");
    std::fs::create_dir(&real).expect("real gateway directory");
    let link = runtime.directory.path().join("linked-gateway");
    std::os::unix::fs::symlink(&real, &link).expect("gateway directory symlink");
    let gateway = Runtime::text(&link.join("gateway.sock"));
    let mut session = runtime.session_with(&[("SERIAL_NEXUS_GATEWAY_SOCKET", gateway.as_str())]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        !listed.is_error,
        "a symlinked gateway directory must stay compatible: {}",
        listed.text
    );
    assert_eq!(core_pids(&runtime.socket).len(), 1);
}

#[test]
fn a_dangling_gateway_directory_symlink_fails_closed() {
    let runtime = Runtime::new();
    // The gateway path runs through a symlink that does not resolve: an invalid
    // configuration, not a missing gateway, so no core may start.
    let dangling = runtime.directory.path().join("dangling-gateway");
    let target = runtime.directory.path().join("never-created");
    std::os::unix::fs::symlink(&target, &dangling).expect("dangling gateway directory symlink");
    let gateway = Runtime::text(&dangling.join("gateway.sock"));

    let mut session = runtime.session_with(&[("SERIAL_NEXUS_GATEWAY_SOCKET", gateway.as_str())]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "a dangling gateway directory symlink must fail closed: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(
        listed.text.contains("does not resolve"),
        "the failure must name the broken symlink: {}",
        listed.text
    );
    assert!(
        !runtime.socket.exists(),
        "MCP must not start a core for an invalid gateway path"
    );
    assert!(core_pids(&runtime.socket).is_empty());
    assert!(
        std::fs::symlink_metadata(&dangling).is_ok(),
        "MCP must not touch the configured gateway path"
    );
    assert!(
        !target.exists(),
        "MCP must not create the missing symlink target"
    );
}

#[test]
fn an_unreadable_gateway_directory_fails_closed() {
    if nix::unistd::geteuid().is_root() {
        // Root can traverse a 000 directory, so there is no permission error.
        return;
    }
    let runtime = Runtime::new();
    // The configured path exists under a directory this user cannot traverse:
    // a permission error never proves the gateway is absent.
    let private = runtime.directory.path().join("private");
    std::fs::create_dir(&private).expect("private directory");
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000))
        .expect("make the directory unreadable");
    let gateway = Runtime::text(&private.join("gateway.sock"));

    let mut session = runtime.session_with(&[("SERIAL_NEXUS_GATEWAY_SOCKET", gateway.as_str())]);
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "a permission error must not become a direct core call: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(
        !runtime.socket.exists(),
        "MCP must not start a core after a permission error"
    );
    assert!(core_pids(&runtime.socket).is_empty());
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
        .expect("restore for cleanup");
}

#[test]
fn a_dangling_gateway_symlink_is_not_an_absent_gateway() {
    let runtime = Runtime::new();
    // The configured path is a symlink to a socket that is not there: the dial
    // reports NotFound, but a gateway is configured at that path, so this is an
    // invalid configuration rather than a missing gateway.
    std::os::unix::fs::symlink(runtime.directory.path().join("gone.sock"), &runtime.gateway)
        .expect("dangling gateway symlink");

    let mut session = runtime.session();
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "a dangling gateway symlink must not lead to the direct core: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(
        !runtime.socket.exists(),
        "MCP must not start a core for a dangling gateway symlink"
    );
    assert!(
        std::fs::symlink_metadata(&runtime.gateway).is_ok(),
        "MCP must not touch the configured gateway path"
    );
}

#[test]
fn a_gateway_socket_this_user_cannot_connect_to_is_not_absent() {
    if nix::unistd::geteuid().is_root() {
        // Root bypasses the socket's write permission, so this test could not
        // distinguish the two cases.
        return;
    }
    let runtime = Runtime::new();
    let _gateway = GatewayServer::start(GatewayConfig {
        socket: runtime.gateway.clone(),
        core_socket: runtime.socket.clone(),
    })
    .expect("start a gateway");
    std::fs::set_permissions(&runtime.gateway, std::fs::Permissions::from_mode(0o000))
        .expect("make the gateway socket unreachable");

    let mut session = runtime.session();
    let listed = session.call_tool("list_devices", json!({}));
    assert!(
        listed.is_error,
        "a permission failure must not become a direct core call: {}",
        listed.text
    );
    assert!(listed.text.contains("gateway"), "{}", listed.text);
    assert!(
        !runtime.socket.exists(),
        "MCP must not start a core after a permission failure"
    );
}

#[test]
fn an_old_handle_never_reaches_a_different_device_after_a_restart() {
    let runtime = Runtime::new();
    let mut session = runtime.session();
    let first = SimulatedDevice::new();
    let connected = session.call_tool(
        "connect",
        json!({"port": first.path, "request_control": true}),
    );
    assert!(!connected.is_error, "{}", connected.text);
    let old_handle = connected.device_id();

    // The core dies; its replacement hands out device ids from the beginning
    // again, so the second device gets the same core-side id as the first.
    let pids = core_pids(&runtime.socket);
    assert_eq!(pids.len(), 1, "one core serves the session");
    // SAFETY: kill is called with a live pid this test just found and a
    // constant signal; an already-exited process simply reports ESRCH.
    let killed = unsafe { libc::kill(pids[0] as i32, libc::SIGKILL) };
    assert_eq!(
        killed,
        0,
        "kill the core: {}",
        std::io::Error::last_os_error()
    );
    wait_until(Duration::from_secs(5), || {
        core_pids(&runtime.socket).is_empty()
    });
    // The session learns about the dead peer asynchronously; an attachment call
    // meanwhile fails with that transport error and never selects a route. The
    // stale handle must not reopen anything either.
    wait_for_lost_connection(&mut session, old_handle);
    assert!(
        core_pids(&runtime.socket).is_empty(),
        "waiting for the loss must not start a core"
    );

    let mut second = SimulatedDevice::new();
    let connected = session.call_tool(
        "connect",
        json!({"port": second.path, "request_control": true}),
    );
    assert!(!connected.is_error, "{}", connected.text);
    let new_handle = connected.device_id();
    assert_ne!(
        new_handle, old_handle,
        "a handle from a lost connection must not be issued again"
    );
    // A JavaScript MCP host carries the handle as a JSON number, i.e. an
    // IEEE-754 double. It must round-trip exactly.
    assert!(
        (new_handle as f64) as u64 == new_handle,
        "handle {new_handle} cannot be carried exactly as a JSON number"
    );
    let from_javascript = (new_handle as f64) as u64;
    // The replacement core really did reuse the old number: an independent
    // client sees the second device's core-side id.
    let observer = serial_nexus_client::Client::connect_to_socket(
        &runtime.socket,
        serial_nexus_client::ClientInfo::ai("observer"),
    )
    .expect("observer connects to the replacement core");
    let core_id = observer
        .list_devices()
        .expect("observe the replacement core")
        .devices
        .into_iter()
        .find(|device| device.path == second.path)
        .and_then(|device| device.device_id)
        .expect("the second device is open");
    assert_eq!(
        core_id, old_handle,
        "this test only means something when the replacement core reuses the id"
    );
    drop(observer);

    // The old handle must not address the device the replacement core put on
    // that number.
    let sent = session.call_tool(
        "send",
        json!({"device": old_handle, "text": "WRONG-DEVICE", "lines": 0}),
    );
    assert!(
        sent.is_error,
        "an old handle was accepted on a later connection: {}",
        sent.text
    );
    assert!(
        sent.text.to_lowercase().contains("connect first"),
        "{}",
        sent.text
    );
    assert!(
        second.read_for(Duration::from_millis(300)).is_empty(),
        "an old handle wrote to a different device"
    );
    let stale = session.call_tool("read", json!({"device": old_handle, "lines": 5}));
    assert!(
        stale.is_error,
        "an old handle read a different device: {}",
        stale.text
    );
    let stale = session.call_tool("disconnect", json!({"device": old_handle}));
    assert!(
        stale.is_error,
        "an old handle disconnected a different device: {}",
        stale.text
    );
    // The handle the new connection issued works.
    let sent = session.call_tool(
        "send",
        json!({"device": from_javascript, "text": "RIGHT", "lines": 0}),
    );
    assert!(!sent.is_error, "{}", sent.text);
    assert_eq!(second.read_n(5, Duration::from_secs(2)), b"RIGHT");

    // A successful disconnect answers with the handle it was given.
    let closed = session.call_tool("disconnect", json!({"device": from_javascript}));
    assert!(!closed.is_error, "{}", closed.text);
    assert_eq!(
        closed.json()["device_id"],
        json!(from_javascript),
        "disconnect must echo the handle, not the core's device id"
    );
}

#[test]
fn a_lost_connection_leaves_no_stale_device_id_and_replays_nothing() {
    let runtime = Runtime::new();
    let mut session = runtime.session();
    let mut device = SimulatedDevice::new();
    let opened = session.call_tool(
        "connect",
        json!({"port": device.path, "request_control": true}),
    );
    assert!(!opened.is_error, "{}", opened.text);
    let device_id = opened.device_id();
    let mut second = SimulatedDevice::new();
    let second_opened = session.call_tool(
        "connect",
        json!({"port": second.path, "request_control": true}),
    );
    assert!(!second_opened.is_error, "{}", second_opened.text);

    // The core process dies: the established connection is genuinely lost.
    let pids = core_pids(&runtime.socket);
    assert_eq!(pids.len(), 1, "one core serves the session");
    // SAFETY: kill is called with a live pid this test just found and a
    // constant signal; an already-exited process simply reports ESRCH.
    let killed = unsafe { libc::kill(pids[0] as i32, libc::SIGKILL) };
    assert_eq!(
        killed,
        0,
        "kill the core: {}",
        std::io::Error::last_os_error()
    );
    wait_until(Duration::from_secs(5), || {
        core_pids(&runtime.socket).is_empty()
    });
    // The session learns about the dead peer asynchronously; wait until it has,
    // so these assertions are about routing rather than that race.
    wait_for_lost_connection(&mut session, device_id);

    // The old id is not an attachment id of whatever connection comes next.
    let stale = session.call_tool("read", json!({"device": device_id, "lines": 5}));
    assert!(
        stale.is_error,
        "a stale device id was accepted: {}",
        stale.text
    );
    assert!(
        stale.text.to_lowercase().contains("connect"),
        "the error must say to connect again: {}",
        stale.text
    );

    // Nor is the path silently reopened: this session has no attachment now.
    let by_path = session.call_tool("read", json!({"device": device.path, "lines": 5}));
    assert!(
        by_path.is_error,
        "a lost connection's device must not be reopened silently: {}",
        by_path.text
    );
    assert!(
        by_path.text.to_lowercase().contains("connect first"),
        "the error must say to connect again: {}",
        by_path.text
    );

    // The stale operations did not select a route either: no core was started.
    assert!(
        core_pids(&runtime.socket).is_empty(),
        "an operation on a lost connection must not start a core"
    );

    // Nothing was written to either device while recovering, and no
    // attachment was replayed.
    assert!(
        device.read_for(Duration::from_millis(200)).is_empty(),
        "a lost connection must not replay a write"
    );
    assert!(
        second.read_for(Duration::from_millis(50)).is_empty(),
        "nothing was replayed to the other device"
    );

    // An explicit new connection selects a route again and works. The PTY
    // fixture keeps the exclusive-open flag the dead core set; a real serial
    // device does not, so clear it before reopening the same path.
    device.clear_exclusive();
    second.clear_exclusive();
    let listed = session.call_tool("list_devices", json!({}));
    assert!(!listed.is_error, "{}", listed.text);
    let again = session.call_tool(
        "connect",
        json!({"port": device.path, "request_control": true}),
    );
    assert!(!again.is_error, "{}", again.text);
    let sent = session.call_tool(
        "send",
        json!({"device": again.device_id(), "text": "after\r", "lines": 0}),
    );
    assert!(!sent.is_error, "{}", sent.text);
    assert_eq!(device.read_n(6, Duration::from_secs(2)), b"after\r");
}
