//! The five MCP tools and their translation onto the shared core client.
//!
//! Tools are thin: every device rule (one AI writer, baud conflicts, history,
//! partial lines, waited writes, idle expiry) is enforced by `serial-nexus-core`.
//! This module only formats arguments, reports outcomes, and remembers which
//! devices this MCP session connected to so later calls can take a path or an
//! id.
//!
//! A tool call without `ip` and `port` uses the local core: the foreground
//! terminal's gateway when it is listening, else the ordinary per-user core
//! (started through the normal client launcher if needed). With both, it uses
//! the pairing file's credential for that endpoint and reaches a device shared
//! by another host. The credential never travels through tool arguments and is
//! never part of a result.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

use serde_json::{json, Value};
use serial_nexus_client::{
    paths, Client, ClientConfig, ClientError, ClientInfo, ErrorCode, GatewayConnectError,
    HistoryLine, RemoteEndpoint, Role, Source, WaitSpec,
};
use serial_nexus_protocol::GatewayTarget;

/// Client name this server introduces itself with.
pub const CLIENT_NAME: &str = "serial-nexus-mcp";

/// A failed tool call, split by whether the caller's arguments were wrong.
#[derive(Debug)]
pub enum Failure {
    /// Invalid tool arguments: a JSON-RPC `-32602` error.
    Params(String),
    /// The call ran and failed: a tool result with `isError: true`.
    Tool(String),
}

impl Failure {
    pub fn message(&self) -> &str {
        match self {
            Self::Params(message) | Self::Tool(message) => message,
        }
    }
}

/// A successful or failed tool outcome, ready to become an MCP result.
#[derive(Debug)]
pub struct ToolOutcome {
    pub text: String,
    pub structured: Value,
    pub is_error: bool,
}

impl ToolOutcome {
    fn ok(text: String, structured: Value) -> Self {
        Self {
            text,
            structured,
            is_error: false,
        }
    }

    /// A failed call: the message is what the host and its human read.
    pub fn failed(message: String) -> Self {
        Self {
            text: format!("error: {message}"),
            structured: json!({ "error": message }),
            is_error: true,
        }
    }
}

/// Which core a tool call talks to: the local one, or one paired endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Target {
    Local,
    Remote(RemoteEndpoint),
}

impl Target {
    fn endpoint(&self) -> Option<RemoteEndpoint> {
        match self {
            Self::Local => None,
            Self::Remote(endpoint) => Some(*endpoint),
        }
    }

    /// Suffix for a sentence about what happened: empty locally.
    fn suffix(&self) -> String {
        match self {
            Self::Local => String::new(),
            Self::Remote(endpoint) => format!(" on remote {endpoint}"),
        }
    }

    /// Add the endpoint to a structured result only when it is remote, so
    /// local results keep their existing shape.
    fn attach(&self, value: Value) -> Value {
        match self {
            Self::Local => value,
            Self::Remote(endpoint) => {
                let mut object = value.as_object().cloned().unwrap_or_default();
                object.insert("remote_endpoint".into(), json!(endpoint));
                Value::Object(object)
            }
        }
    }

    fn failure(&self, error: &ClientError, device: Option<&str>) -> Failure {
        Failure::Tool(match self {
            Self::Local => describe_error(error, device),
            Self::Remote(endpoint) => describe_remote_error(endpoint, error, device),
        })
    }
}

/// One device this MCP session has attached on the target's current connection.
struct Attachment {
    /// The core's own device id for this attachment.
    device_id: u64,
    port: String,
    baud: u32,
}

/// One attachment, keyed by the MCP-visible handle the host was given.
type ConnectionKey = (Target, u64);

/// Handles for attachments made after a reconnection start here: above any
/// plausible core device id, so they can never collide with one, and well below
/// 2^53, so a JavaScript MCP host can carry them as exact JSON numbers.
const FIRST_ALIAS_HANDLE: u64 = 1 << 40;

/// The largest handle a JavaScript host can carry exactly as a JSON number.
const MAX_SAFE_HANDLE: u64 = 1 << 53;

/// One MCP server run: lazy terminal-gateway connections (one per endpoint)
/// plus the devices this session has connected to, kept apart per endpoint so two
/// hosts sharing the same device path never share ids, control or history.
pub struct Session {
    local: Mutex<Option<Client>>,
    remote: Mutex<BTreeMap<RemoteEndpoint, Client>>,
    /// Attachments keyed by the MCP-visible handle the host was given.
    attachments: Mutex<BTreeMap<ConnectionKey, Attachment>>,
    /// How many connections this session has made for each target.
    generations: Mutex<BTreeMap<Target, u64>>,
    /// Next handle for attachments made after a reconnection.
    next_alias: AtomicU64,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self {
            local: Mutex::new(None),
            remote: Mutex::new(BTreeMap::new()),
            attachments: Mutex::new(BTreeMap::new()),
            generations: Mutex::new(BTreeMap::new()),
            next_alias: AtomicU64::new(FIRST_ALIAS_HANDLE),
        }
    }

    /// How many connections this session has made for `target`.
    fn generation(&self, target: Target) -> u64 {
        self.generations
            .lock()
            .expect("generations lock")
            .get(&target)
            .copied()
            .unwrap_or(0)
    }

    /// Record that this session has a new connection for `target`.
    fn advance_generation(&self, target: Target) {
        *self
            .generations
            .lock()
            .expect("generations lock")
            .entry(target)
            .or_insert(0) += 1;
    }

    /// Turn a core error into a tool failure, dropping an attachment the core
    /// says is gone so a later reconnect's handle is not shadowed.
    fn failure(
        &self,
        target: Target,
        error: &ClientError,
        device: Option<&str>,
        handle: Option<u64>,
    ) -> Failure {
        if error.is_device_gone() {
            if let Some(handle) = handle {
                self.forget(target, handle);
            }
        }
        target.failure(error, device)
    }

    fn forget(&self, target: Target, handle: u64) {
        self.attachments
            .lock()
            .expect("attachments lock")
            .remove(&(target, handle));
    }

    /// Drop every attachment for one target, after its connection was lost: a
    /// fresh connection's attachments and handles are unrelated to the old ones.
    fn forget_target(&self, target: Target) {
        self.attachments
            .lock()
            .expect("attachments lock")
            .retain(|(known, _), _| *known != target);
    }

    /// Remember an attachment and return the MCP handle the host is given.
    ///
    /// The first connection of a session for a target uses the core's own
    /// device id, so `connect` and `list_devices` agree and reconnecting to the
    /// same device keeps its number. After a lost connection the session uses
    /// its own handle numbers instead: a restarted core hands out device ids
    /// from the beginning again, and a number the host saw before must never
    /// denote a different device later.
    fn remember(&self, target: Target, device_id: u64, port: String, baud: u32) -> u64 {
        let mut attachments = self.attachments.lock().expect("attachments lock");
        let known = attachments
            .iter()
            .find(|((known, _), attachment)| *known == target && attachment.port == port)
            .map(|((_, handle), _)| *handle);
        let handle = match known {
            Some(handle) => handle,
            None if self.generation(target) <= 1 => device_id,
            None => {
                let handle = self.next_alias.fetch_add(1, Ordering::Relaxed);
                debug_assert!(handle < MAX_SAFE_HANDLE);
                handle
            }
        };
        attachments.insert(
            (target, handle),
            Attachment {
                device_id,
                port,
                baud,
            },
        );
        handle
    }

    /// The port remembered for a handle on the target's current connection.
    fn connection(&self, target: Target, handle: u64) -> Option<String> {
        self.attachments
            .lock()
            .expect("attachments lock")
            .get(&(target, handle))
            .map(|attachment| attachment.port.clone())
    }

    fn connection_baud(&self, target: Target, handle: u64) -> Option<u32> {
        self.attachments
            .lock()
            .expect("attachments lock")
            .get(&(target, handle))
            .map(|attachment| attachment.baud)
    }

    /// The core device id behind one MCP handle, if this session issued it on
    /// the target's current connection.
    fn resolve_handle(&self, target: Target, handle: u64) -> Option<u64> {
        self.attachments
            .lock()
            .expect("attachments lock")
            .get(&(target, handle))
            .map(|attachment| attachment.device_id)
    }

    /// The MCP handle for a core device id this session attached on the
    /// target's current connection.
    fn handle_for_device(&self, target: Target, device_id: u64) -> Option<u64> {
        self.attachments
            .lock()
            .expect("attachments lock")
            .iter()
            .find(|((known, _), attachment)| *known == target && attachment.device_id == device_id)
            .map(|((_, handle), _)| *handle)
    }

    /// Resolve a `device` argument to the core's device id and this session's
    /// handle: a handle this session issued on the current connection, or the
    /// path of a device `client` has open. Paths are canonicalized the way the
    /// core canonicalizes them, so a symlink such as a `/dev/serial/by-id/...`
    /// alias still finds the device it opened. It never selects a route:
    /// `client` is this session's live connection, and a number this session
    /// did not issue is refused rather than handed to the core, so a handle from
    /// a lost connection can never denote another device.
    fn resolve_device(
        &self,
        target: Target,
        client: &Client,
        device: &str,
    ) -> Result<(u64, u64), Failure> {
        if let Ok(handle) = device.parse::<u64>() {
            let device_id = self.resolve_handle(target, handle).ok_or_else(|| {
                Failure::Tool(format!(
                    "device {handle} is not an attachment of this MCP session{}; a lost connection's device ids are never reused, so call connect first",
                    target.suffix()
                ))
            })?;
            return Ok((device_id, handle));
        }
        // A remote path names a device on the host; resolving it here would
        // compare against this machine's filesystem and could pick the wrong
        // device. Only a local path is canonicalized.
        let canonical = match target {
            Target::Local => std::fs::canonicalize(device)
                .ok()
                .map(|path| path.to_string_lossy().into_owned()),
            Target::Remote(_) => None,
        };
        let matches = |path: &str| path == device || canonical.as_deref() == Some(path);
        let known = {
            let attachments = self.attachments.lock().expect("attachments lock");
            attachments
                .iter()
                .find(|((known, _), attachment)| *known == target && matches(&attachment.port))
                .map(|((_, handle), attachment)| (attachment.device_id, *handle))
        };
        if let Some(known) = known {
            return Ok(known);
        }
        let devices = client
            .list_devices()
            .map_err(|error| target.failure(&error, None))?;
        if devices
            .devices
            .iter()
            .any(|summary| summary.open && matches(&summary.path))
        {
            return Err(Failure::Tool(format!(
                "the open serial device at {device}{} is not attached to this MCP session; call connect first",
                target.suffix()
            )));
        }
        Err(Failure::Tool(format!(
            "no open serial device at {device}{}; call connect first",
            target.suffix()
        )))
    }

    /// The local core connection.
    ///
    /// The running terminal's gateway is preferred: it owns the same core and
    /// is the supported route. Only when no gateway is listening is the core
    /// reached directly, exactly as the terminal does, starting it through the
    /// normal client launcher when it is not running. A gateway that answers
    /// and then fails never becomes a direct connection, and an established
    /// connection is never rerouted: later calls keep using it, so a terminal
    /// opened afterwards joins the same core without interrupting this session.
    fn local_client(&self) -> Result<Client, Failure> {
        let mut guard = self.local.lock().expect("client lock");
        if let Some(client) = guard.as_ref() {
            if client.is_connected() {
                return Ok(client.clone());
            }
        }
        // A lost connection's attachments belong to that connection only; a new
        // connection must not resolve them or replay its work.
        if guard.take().is_some() {
            self.forget_target(Target::Local);
        }
        let gateway = paths::default_gateway_socket_path();
        let client = match Client::try_connect_to_gateway(
            gateway.clone(),
            GatewayTarget::Local,
            ClientInfo::ai(CLIENT_NAME),
        ) {
            Ok(client) => client,
            Err(GatewayConnectError::NotListening { .. }) => {
                let core_socket = paths::default_socket_path();
                // Starting a core on the gateway socket would make the core
                // unlink and replace that socket. Never take over a gateway
                // socket, even when the two overrides point at one location.
                if same_socket_location(&gateway, &core_socket) {
                    return Err(Failure::Tool(format!(
                        "the gateway socket and the local core socket are the same path ({}), so starting the core would take over the gateway socket; set SERIAL_NEXUS_SOCKET to the core's own socket (normally core.sock), or start serial-nexus-terminal and use its gateway",
                        gateway.display()
                    )));
                }
                Client::connect(ClientConfig::new(ClientInfo::ai(CLIENT_NAME)))
                    .map_err(|error| Failure::Tool(describe_local_core_error(&gateway, &error)))?
            }
            Err(GatewayConnectError::Failed(error)) => {
                return Err(Failure::Tool(format!(
                    "could not establish local MCP access through the terminal gateway; confirm serial-nexus-terminal and its core connection are healthy, then retry: {error}"
                )))
            }
        };
        self.advance_generation(Target::Local);
        *guard = Some(client.clone());
        Ok(client)
    }

    /// The remote connection for one endpoint, pairing again from the private
    /// file when the previous connection closed. A failure here never becomes a
    /// local call.
    fn remote_client(&self, endpoint: RemoteEndpoint) -> Result<Client, Failure> {
        let mut guard = self.remote.lock().expect("remote lock");
        if let Some(client) = guard.get(&endpoint) {
            if client.is_connected() {
                return Ok(client.clone());
            }
        }
        guard.remove(&endpoint);
        // The lost connection's attachments belong to it alone.
        self.forget_target(Target::Remote(endpoint));
        let pairing_file = serial_nexus_client::Peers::default_path().map_err(|error| {
            Failure::Tool(format!(
                "cannot locate the MCP pairing file for remote {endpoint}: {error}"
            ))
        })?;
        let pairing_file = resolve_pairing_path(pairing_file).map_err(|error| {
            Failure::Tool(format!(
                "cannot resolve the MCP pairing file for remote {endpoint}: {error}"
            ))
        })?;
        let client = Client::connect_to_gateway_with_pairing(
            paths::default_gateway_socket_path(),
            GatewayTarget::Remote {
                address: endpoint.address,
                port: endpoint.port,
                scope_id: endpoint.scope_id,
            },
            Some(pairing_file),
            ClientInfo::ai(CLIENT_NAME),
        )
        .map_err(|error| {
            Failure::Tool(format!(
                "could not establish remote MCP access to {endpoint} through the terminal gateway; confirm serial-nexus-terminal is running, the pairing is current, and the host is sharing: {error}"
            ))
        })?;
        self.advance_generation(Target::Remote(endpoint));
        guard.insert(endpoint, client.clone());
        Ok(client)
    }

    fn link(&self, target: Target) -> Result<Client, Failure> {
        match target {
            Target::Local => self.local_client(),
            Target::Remote(endpoint) => self.remote_client(endpoint),
        }
    }

    /// The live connection this session already has for `target`, if any.
    fn live(&self, target: Target) -> Option<Client> {
        let client = match target {
            Target::Local => self.local.lock().expect("client lock").clone(),
            Target::Remote(endpoint) => self
                .remote
                .lock()
                .expect("remote lock")
                .get(&endpoint)
                .cloned(),
        };
        client.filter(|client| client.is_connected())
    }

    /// The live connection, core device id and MCP handle for one attachment
    /// operation (`read`, `send`, `disconnect`).
    ///
    /// These never select a route: after a lost connection the session has no
    /// attachment, so an old handle is never reused, a device is never reopened
    /// silently, and no core is started or dialled. An explicit `connect` is
    /// what establishes a new connection and a new attachment.
    fn attach(&self, target: Target, device: &str) -> Result<(Client, u64, u64), Failure> {
        let client = self.live(target).ok_or_else(|| {
            Failure::Tool(match target {
                Target::Local => format!(
                    "this MCP session has no live connection to the local core, so it cannot act on {device}; a lost connection is never reopened silently, so call connect first"
                ),
                Target::Remote(endpoint) => format!(
                    "this MCP session has no live connection to remote {endpoint}, so it cannot act on {device}; call connect again"
                ),
            })
        })?;
        let (device_id, handle) = self.resolve_device(target, &client, device)?;
        Ok((client, device_id, handle))
    }

    /// Run one tool.
    pub fn call(&self, name: &str, arguments: &Value) -> Result<ToolOutcome, Failure> {
        let arguments = match arguments {
            Value::Null => &json!({}),
            Value::Object(_) => arguments,
            _ => return Err(Failure::Params("arguments must be an object".into())),
        };
        let outcome = match name {
            "list_devices" => {
                reject_unknown_arguments(arguments, &["ip", "port"])?;
                let target = endpoint_argument(arguments)?.map_or(Target::Local, Target::Remote);
                self.list_devices(target)
            }
            "connect" => {
                reject_unknown_arguments(
                    arguments,
                    &["port", "path", "baud", "request_control", "ip"],
                )?;
                self.connect(arguments)
            }
            "disconnect" => {
                reject_unknown_arguments(arguments, &["device", "ip", "port"])?;
                let target = endpoint_argument(arguments)?.map_or(Target::Local, Target::Remote);
                self.disconnect(target, arguments)
            }
            "read" => {
                reject_unknown_arguments(arguments, &["device", "lines", "ip", "port"])?;
                let target = endpoint_argument(arguments)?.map_or(Target::Local, Target::Remote);
                self.read(target, arguments)
            }
            "send" => {
                reject_unknown_arguments(
                    arguments,
                    &["device", "text", "lines", "timeout_ms", "ip", "port"],
                )?;
                let target = endpoint_argument(arguments)?.map_or(Target::Local, Target::Remote);
                self.send(target, arguments)
            }
            other => {
                return Err(Failure::Params(format!(
                "unknown tool {other:?}; available: list_devices, connect, disconnect, read, send"
            )))
            }
        };
        // A failed call is still a tool result; only bad arguments are a
        // JSON-RPC error.
        outcome.or_else(|failure| match failure {
            Failure::Params(message) => Err(Failure::Params(message)),
            Failure::Tool(message) => Ok(ToolOutcome::failed(message)),
        })
    }

    fn list_devices(&self, target: Target) -> Result<ToolOutcome, Failure> {
        let client = self.link(target)?;
        let mut devices = client
            .list_devices()
            .map_err(|error| target.failure(&error, None))?;
        // Report the handle the host was given for a device this session
        // attached, so a listing and `connect` name it the same way. A listing
        // is not an attachment: an id for a device another client opened is the
        // core's own and is informational.
        for device in &mut devices.devices {
            if let Some(device_id) = device.device_id {
                if let Some(handle) = self.handle_for_device(target, device_id) {
                    device.device_id = Some(handle);
                }
            }
        }
        let mut text = String::new();
        if devices.devices.is_empty() {
            match target.endpoint() {
                Some(endpoint) => text.push_str(&format!(
                    "no serial devices are shared on remote {endpoint}; the host owner has not checked any for sharing"
                )),
                None => text.push_str(
                    "no serial devices found; plug one in and call list_devices again",
                ),
            }
        } else {
            match target.endpoint() {
                Some(endpoint) => {
                    text.push_str(&format!("devices on remote {endpoint} (path, state):"))
                }
                None => text.push_str("devices (path, state):"),
            }
            for device in &devices.devices {
                text.push('\n');
                text.push_str("- ");
                text.push_str(&device.path);
                if let Some(description) = &device.description {
                    text.push_str(" [");
                    text.push_str(description);
                    text.push(']');
                }
                if device.open {
                    text.push_str(&format!(
                        ": open at {} baud (device {}), {} {}",
                        device.baud.unwrap_or(0),
                        device.device_id.unwrap_or(0),
                        device.client_count,
                        plural(device.client_count, "client", "clients"),
                    ));
                    if let Some(holder) = &device.control_holder {
                        text.push_str(", write control: ");
                        text.push_str(&holder.label());
                    } else {
                        text.push_str(", no AI holds write control");
                    }
                } else {
                    text.push_str(": closed");
                }
            }
        }
        Ok(ToolOutcome::ok(
            text,
            target.attach(json!({ "devices": devices.devices })),
        ))
    }

    fn connect(&self, arguments: &Value) -> Result<ToolOutcome, Failure> {
        // Every connection-independent argument is checked before this call can
        // connect or start a core.
        let (target, port) = connect_target(arguments)?;
        let baud = match optional_u64(arguments, "baud")? {
            Some(value) => Some(baud_rate(value)?),
            None => None,
        };
        let request_control = optional_bool(arguments, "request_control")?.unwrap_or(false);
        let client = self.link(target)?;
        let opened = client
            .open(port, baud, request_control)
            .map_err(|error| target.failure(&error, None))?;
        let handle = self.remember(target, opened.device_id, opened.port.clone(), opened.baud);

        let holder = opened.control.holder.clone();
        let write_control = opened.role == Role::Controller;
        let mut text = format!(
            "connected to {} (device {}) at {} baud{}",
            opened.port,
            handle,
            opened.baud,
            target.suffix()
        );
        match opened.role {
            Role::Controller => text.push_str("; write control: granted"),
            Role::Human => text.push_str("; write control: human client"),
            Role::Reader => {
                text.push_str(", read-only");
                match (&holder, request_control) {
                    (Some(holder), _) => {
                        text.push_str(&format!(
                            ": another AI client holds write control ({})",
                            holder.label()
                        ));
                        if let Some(left) = opened.control.expires_in_ms {
                            text.push_str(&format!(", expiring in {}", human_duration(left)));
                        }
                        text.push_str(
                            ". Call connect again with request_control: true to claim it when it is free.",
                        );
                    }
                    (None, true) => text.push_str(
                        ": write control was not granted, and no other AI holds it (only AI clients hold control).",
                    ),
                    (None, false) => text.push_str(
                        ": write control was not requested; call connect again with request_control: true to write.",
                    ),
                }
            }
        }
        Ok(ToolOutcome::ok(
            text,
            target.attach(json!({
                "device_id": handle,
                "port": opened.port,
                "baud": opened.baud,
                "role": role_name(opened.role),
                "write_control": write_control,
                "requested_control": request_control,
                "holder": holder,
                "expires_in_ms": opened.control.expires_in_ms,
            })),
        ))
    }

    fn disconnect(&self, target: Target, arguments: &Value) -> Result<ToolOutcome, Failure> {
        let device = required_device(arguments)?;
        let (client, device_id, handle) = self.attach(target, &device)?;
        let status = client.status(device_id).ok();
        let port = status
            .as_ref()
            .map(|status| status.path.clone())
            .or_else(|| self.connection(target, handle))
            .unwrap_or_else(|| device.clone());
        client.close(device_id).map_err(|error| {
            target.failure(&error, Some(&device_label(&device, Some(port.clone()))))
        })?;
        self.forget(target, handle);
        let disconnect_state = client
            .list_devices()
            .ok()
            .and_then(|result| disconnect_state(&result, &port));
        let (device_closed, text) = match disconnect_state {
            Some((false, _)) => (
                Some(true),
                format!(
                    "disconnected from {port} (device {handle}){}; the device is now closed",
                    target.suffix()
                ),
            ),
            Some((true, remaining)) => (
                Some(false),
                format!(
                    "disconnected from {port} (device {handle}){}; left the device open for {}",
                    target.suffix(),
                    plural(remaining, "other client", "other clients")
                ),
            ),
            None => (
                None,
                format!(
                    "disconnected from {port} (device {handle}){}; could not confirm whether the device remains open",
                    target.suffix()
                ),
            ),
        };
        Ok(ToolOutcome::ok(
            text,
            target.attach(json!({
                "device_id": handle,
                "port": port,
                "device_closed": device_closed,
            })),
        ))
    }

    fn read(&self, target: Target, arguments: &Value) -> Result<ToolOutcome, Failure> {
        let device = required_device(arguments)?;
        // Every connection-independent argument is checked before this call
        // can connect or start a core.
        let lines = match optional_u64(arguments, "lines")? {
            Some(0) => {
                return Err(Failure::Params(
                    "lines must be at least 1; omit it for the core default".into(),
                ))
            }
            Some(lines) => Some(
                usize::try_from(lines)
                    .map_err(|_| Failure::Params(format!("lines {lines} is too large")))?,
            ),
            None => None,
        };
        let (client, device_id, handle) = self.attach(target, &device)?;
        let read = client.read(device_id, lines).map_err(|error| {
            self.failure(
                target,
                &error,
                Some(&device_label(&device, self.connection(target, handle))),
                Some(handle),
            )
        })?;
        let port = self
            .connection(target, handle)
            .unwrap_or_else(|| format!("device {handle}"));
        let mut counts = (0usize, 0usize, 0usize);
        for line in &read.lines {
            match line.source {
                Source::Device => counts.0 += 1,
                Source::Ai => counts.1 += 1,
                Source::Human => counts.2 += 1,
            }
        }
        let baud = self
            .connection_baud(target, handle)
            .map(|baud| format!(" at {baud} baud"))
            .unwrap_or_default();
        let mut text = format!(
            "{port} (device {handle}{baud}){}: {} (device {}, ai {}, human {}); dropped older lines: {}; truncated: {}",
            target.suffix(),
            plural(read.lines.len(), "line", "lines"),
            counts.0,
            counts.1,
            counts.2,
            read.dropped_lines,
            if read.truncated {
                "yes (the oldest lines were trimmed by the core; ask for fewer lines)"
            } else {
                "no"
            }
        );
        text.push('\n');
        text.push_str(&format_lines(&read.lines));
        Ok(ToolOutcome::ok(
            text,
            target.attach(json!({
                "device_id": handle,
                "port": port,
                "lines": read.lines,
                "dropped_lines": read.dropped_lines,
                "truncated": read.truncated,
            })),
        ))
    }

    fn send(&self, target: Target, arguments: &Value) -> Result<ToolOutcome, Failure> {
        let device = required_device(arguments)?;
        let text = required_string(arguments, "text")?;
        // Every connection-independent argument is checked before this call
        // can connect or start a core.
        let requested_lines = optional_u64(arguments, "lines")?.unwrap_or(1);
        let requested_timeout_argument = optional_u64(arguments, "timeout_ms")?;
        let (client, device_id, handle) = self.attach(target, &device)?;
        let limits = client.hello().limits;
        // The core caps its wait target silently; do it here so the reply can
        // say what it actually waited for.
        let lines = requested_lines.min(limits.read_max_lines as u64);
        let capped = lines != requested_lines;
        let requested_timeout =
            requested_timeout_argument.unwrap_or(limits.write_default_timeout_ms);
        let timeout = requested_timeout.min(limits.write_max_timeout_ms);
        let bounded = timeout != requested_timeout;
        let wait = if lines == 0 {
            None
        } else {
            Some(WaitSpec {
                lines: usize::try_from(lines)
                    .map_err(|_| Failure::Params(format!("lines {lines} is too large")))?,
                timeout_ms: Some(timeout),
            })
        };
        // On timeout the core includes the device's current partial tail,
        // which may have started before this send. Snapshot it so the reply
        // can say so instead of presenting an old prompt as a response.
        let prior_partial = if wait.is_some() {
            client.read(device_id, Some(1)).ok().and_then(|history| {
                history
                    .lines
                    .last()
                    .filter(|line| line.partial && line.source == Source::Device)
                    .map(|line| line.text.clone())
            })
        } else {
            None
        };
        let started = Instant::now();
        let written = client
            .write_bytes(device_id, text.as_bytes(), wait.clone())
            .map_err(|error| {
                self.failure(
                    target,
                    &error,
                    Some(&device_label(&device, self.connection(target, handle))),
                    Some(handle),
                )
            })?;
        let elapsed = started.elapsed().as_millis() as u64;
        let port = self
            .connection(target, handle)
            .unwrap_or_else(|| format!("device {handle}"));
        let mut message = format!(
            "sent {} to {port} (device {handle}){}",
            plural(written.bytes_written, "byte", "bytes"),
            target.suffix()
        );
        match &wait {
            None => message.push_str("; no response requested (lines: 0)"),
            Some(wait) => {
                let arrived = written.lines.len();
                if written.timed_out {
                    message.push_str(&format!(
                        "; timed out after {} waiting for {} ({} arrived)",
                        human_duration(timeout),
                        device_lines(wait.lines as u64),
                        arrived
                    ));
                } else {
                    message.push_str(&format!(
                        "; received {} of {} after the send (elapsed {})",
                        arrived,
                        device_lines(wait.lines as u64),
                        human_duration(elapsed)
                    ));
                }
                if capped {
                    message.push_str(&format!(
                        "; lines capped to the core maximum of {} (requested {requested_lines})",
                        limits.read_max_lines
                    ));
                }
                if bounded {
                    message.push_str(&format!(
                        "; timeout bounded to the core maximum of {}",
                        human_duration(limits.write_max_timeout_ms)
                    ));
                }
                if written.truncated {
                    message.push_str("; response truncated, only the newest lines were kept");
                }
                if written.timed_out
                    && written.lines.iter().any(|line| {
                        line.partial && prior_partial.as_deref() != Some(line.text.as_str())
                    })
                {
                    message.push_str("; a partial tail may have started before this send");
                }
                if !written.lines.is_empty() {
                    message.push('\n');
                    message.push_str(&format_send_lines(
                        &written.lines,
                        prior_partial.as_deref(),
                        written.timed_out,
                    ));
                } else if written.timed_out {
                    message.push_str("\n  (no device output arrived before the timeout)");
                }
            }
        }
        Ok(ToolOutcome::ok(
            message,
            target.attach(json!({
                "device_id": handle,
                "port": port,
                "bytes_written": written.bytes_written,
                "lines": send_lines(&written.lines, prior_partial.as_deref(), written.timed_out),
                "timed_out": written.timed_out,
                "truncated": written.truncated,
                "waited_for_lines": lines,
                "requested_lines": requested_lines,
                "lines_capped": capped,
                "timeout_ms": timeout,
                "bounded_timeout": bounded,
                "elapsed_ms": elapsed,
            })),
        ))
    }
}

/// Parse the optional `ip` + `port` pair. Both or neither: a lone one is a
/// mistake, never a guess at what the caller meant.
fn endpoint_argument(arguments: &Value) -> Result<Option<RemoteEndpoint>, Failure> {
    match (arguments.get("ip"), arguments.get("port")) {
        (None, None) => Ok(None),
        (Some(_), None) | (None, Some(_)) => Err(Failure::Params(
            "give both ip and port to reach a device shared by another host, or neither for the local core"
                .into(),
        )),
        (Some(ip), Some(port)) => Ok(Some(parse_endpoint(ip, port)?)),
    }
}

fn parse_endpoint(ip: &Value, port: &Value) -> Result<RemoteEndpoint, Failure> {
    let text = ip
        .as_str()
        .ok_or_else(|| Failure::Params("ip must be an IPv4 or IPv6 address string".into()))?;
    let (address, scope_id) = RemoteEndpoint::parse_address(text).map_err(|error| {
        Failure::Params(format!("{text:?} is not an IPv4 or IPv6 address: {error}"))
    })?;
    let number = as_integral(port)
        .ok_or_else(|| Failure::Params("port must be a TCP port number".into()))?;
    let port = u16::try_from(number)
        .map_err(|_| Failure::Params(format!("port {number} is not between 1 and 65535")))?;
    let endpoint = RemoteEndpoint::with_scope(address, port, scope_id).canonical();
    endpoint.validate().map_err(Failure::Params)?;
    Ok(endpoint)
}

/// Resolve `connect`'s target and device path. Locally `port` (or `path`) is
/// the device path; with `ip`, `port` is the TCP port and `path` is the device.
fn connect_target(arguments: &Value) -> Result<(Target, String), Failure> {
    let Some(ip) = arguments.get("ip") else {
        if arguments.get("port").is_some() && arguments.get("path").is_some() {
            return Err(Failure::Params(
                "give either port or path for the device, not both".into(),
            ));
        }
        let port = match arguments.get("path") {
            Some(_) => required_string(arguments, "path")?,
            None => required_string(arguments, "port")?,
        };
        return Ok((Target::Local, port));
    };
    let port = arguments.get("port").ok_or_else(|| {
        Failure::Params(
            "give both ip and port to reach a device shared by another host, or neither for the local core; the TCP port goes in port and the device path in path"
                .into(),
        )
    })?;
    let endpoint = parse_endpoint(ip, port)?;
    let path = required_string(arguments, "path").map_err(|_| {
        Failure::Params(
            "when ip is given, path is the shared device path (for example /dev/ttyUSB0) and port is the host's TCP port"
                .into(),
        )
    })?;
    Ok((Target::Remote(endpoint), path))
}

/// The MCP `tools/list` answer.
pub fn definitions() -> Value {
    json!([
        {
            "name": "list_devices",
            "description": "List every serial device the core can see, including open ones with their active baud rate, client count and the AI client that holds write control. Use the paths it reports with connect. With ip and port, list the devices shared by that host instead of the local ones.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "ip": {
                        "type": "string",
                        "description": "IPv4 or IPv6 address of a host sharing devices (link-local IPv6 may include a numeric interface scope, e.g. fe80::20%3). Give it together with port; omit both for the local core."
                    },
                    "port": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 65535,
                        "description": "The sharing listener's TCP port on that host."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "connect",
            "description": "Connect this session to a serial device, or join one already open, and optionally ask for AI write control. Without baud, an open device keeps its active rate and a closed device opens at 115200. An explicit different baud is rejected. When another AI holds write control, the connection is read-only and this call names the holder; call connect again with request_control true to claim control once it is free. One session can connect to several devices. With ip and port, reach a device shared by another host: port is then the host's TCP port and path is the device path.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "port": {
                        "type": ["string", "integer"],
                        "description": "Local device path, e.g. /dev/ttyUSB0 or /dev/serial/by-id/...; with ip, the host's TCP port instead."
                    },
                    "path": {
                        "type": "string",
                        "description": "Device path on the shared host; required with ip."
                    },
                    "baud": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "Baud rate. Omit to join at the active rate, or open a new device at 115200."
                    },
                    "request_control": {
                        "type": "boolean",
                        "default": false,
                        "description": "Ask for AI write control (required before send)."
                    },
                    "ip": {
                        "type": "string",
                        "description": "IPv4 or IPv6 address of a host sharing devices (link-local IPv6 may include a numeric interface scope, e.g. fe80::20%3). Give it together with port and path; omit it for the local core."
                    }
                },
                "additionalProperties": false
            }
        },
        {
            "name": "disconnect",
            "description": "Disconnect this session from a device. The last client leaving closes the device and releases its baud rate and write control. With ip and port, act on that host's shared device.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device": { "type": ["string", "integer"], "description": "Device id from connect, or its path." },
                    "ip": { "type": "string", "description": "Address of the sharing host; give it together with port." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "The sharing listener's TCP port." }
                },
                "required": ["device"],
                "additionalProperties": false
            }
        },
        {
            "name": "read",
            "description": "Read recent buffered history of a device: device output, AI writes and human writes, newest last, each labelled by source. Partial lines (no newline yet) are marked. Reports dropped older lines and truncation. With ip and port, read from that host's shared device.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device": { "type": ["string", "integer"], "description": "Device id from connect, or its path." },
                    "lines": {
                        "type": "integer",
                        "minimum": 1,
                        "description": "How many of the most recent lines to return (default 50, core maximum 2000)."
                    },
                    "ip": { "type": "string", "description": "Address of the sharing host; give it together with port." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "The sharing listener's TCP port." }
                },
                "required": ["device"],
                "additionalProperties": false
            }
        },
        {
            "name": "send",
            "description": "Send exact text to a device (no newline is added) and wait for device-output lines received after the send. Requires AI write control; fails clearly with ControlHeld otherwise. On timeout it returns what arrived, including a marked partial line. lines: 0 sends without waiting. No continuous stream: each call returns one bounded batch. With ip and port, send to that host's shared device.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "device": { "type": ["string", "integer"], "description": "Device id from connect, or its path." },
                    "text": {
                        "type": "string",
                        "description": "Exact bytes to send, as text (JSON escapes such as \\r and \\n are sent as those bytes)."
                    },
                    "lines": {
                        "type": "integer",
                        "minimum": 0,
                        "default": 1,
                        "description": "Device-output lines to wait for after the send. 0 returns as soon as the text is queued."
                    },
                    "timeout_ms": {
                        "type": "integer",
                        "minimum": 0,
                        "description": "How long to wait for those lines (default 1000 ms, core maximum 30000 ms)."
                    },
                    "ip": { "type": "string", "description": "Address of the sharing host; give it together with port." },
                    "port": { "type": "integer", "minimum": 1, "maximum": 65535, "description": "The sharing listener's TCP port." }
                },
                "required": ["device", "text"],
                "additionalProperties": false
            }
        }
    ])
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Controller => "controller",
        Role::Reader => "reader",
        Role::Human => "human",
    }
}

fn source_name(source: Source) -> &'static str {
    match source {
        Source::Device => "device",
        Source::Ai => "ai",
        Source::Human => "human",
    }
}

/// Send results add `predates_send`, so a host can tell an old prompt from
/// output that arrived after its write.
fn send_lines(lines: &[HistoryLine], prior_partial: Option<&str>, timed_out: bool) -> Vec<Value> {
    lines
        .iter()
        .map(|line| {
            json!({
                "source": source_name(line.source),
                "text": line.text,
                "partial": line.partial,
                "predates_send": predates_send(line, prior_partial, timed_out),
            })
        })
        .collect()
}

fn predates_send(line: &HistoryLine, prior_partial: Option<&str>, timed_out: bool) -> bool {
    timed_out
        && line.partial
        && line.source == Source::Device
        && prior_partial == Some(line.text.as_str())
}

/// Like [`format_lines`], but marks a partial tail the device already had
/// before this send.
fn format_send_lines(
    lines: &[HistoryLine],
    prior_partial: Option<&str>,
    timed_out: bool,
) -> String {
    let mut text = String::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            text.push('\n');
        }
        text.push_str("  [");
        text.push_str(source_name(line.source));
        text.push(']');
        if predates_send(line, prior_partial, timed_out) {
            text.push_str(" (partial, present before this send)");
        } else if line.partial {
            text.push_str(" (partial)");
        }
        text.push(' ');
        text.push_str(&line.text);
    }
    text
}

fn format_lines(lines: &[HistoryLine]) -> String {
    if lines.is_empty() {
        return "  (no lines)".to_string();
    }
    let mut text = String::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            text.push('\n');
        }
        text.push_str("  [");
        text.push_str(source_name(line.source));
        text.push(']');
        if line.partial {
            text.push_str(" (partial)");
        }
        text.push(' ');
        text.push_str(&line.text);
    }
    text
}

fn device_lines(count: u64) -> String {
    match count {
        1 => "1 device line".to_string(),
        count => format!("{count} device lines"),
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn device_label(argument: &str, known: Option<String>) -> String {
    match known {
        Some(port) if port != argument => format!("{port} (device {argument})"),
        _ => argument.to_string(),
    }
}

/// Human duration for messages: `950 ms`, `3.2 s`, `4m 58s`.
fn human_duration(millis: u64) -> String {
    if millis < 1_000 {
        format!("{millis} ms")
    } else if millis < 60_000 {
        format!("{:.1} s", millis as f64 / 1_000.0)
    } else {
        format!("{}m {:02}s", millis / 60_000, (millis % 60_000) / 1_000)
    }
}

fn disconnect_state(
    devices: &serial_nexus_protocol::DevicesResult,
    path: &str,
) -> Option<(bool, usize)> {
    devices
        .devices
        .iter()
        .find(|device| device.path == path)
        .map(|device| (device.open, device.client_count))
}

fn resolve_pairing_path(path: PathBuf) -> Result<PathBuf, std::io::Error> {
    resolve_pairing_path_from(path, std::env::current_dir)
}

fn resolve_pairing_path_from(
    path: PathBuf,
    current_dir: impl FnOnce() -> Result<PathBuf, std::io::Error>,
) -> Result<PathBuf, std::io::Error> {
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(current_dir()?.join(path))
    }
}

/// Whether two configured socket paths name the same location.
///
/// The socket file itself need not exist, so each path is compared by its
/// resolved parent directory plus its file name. That catches `.`/`..` aliases
/// and a symlinked directory as well as the identical string.
fn same_socket_location(left: &Path, right: &Path) -> bool {
    socket_identity(left) == socket_identity(right)
}

fn socket_identity(path: &Path) -> PathBuf {
    // A path that resolves names its target: a symlink at the final component
    // names the socket it points at, not its own link name.
    if let Ok(target) = std::fs::canonicalize(path) {
        return target;
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|directory| directory.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let (parent, name) = match absolute.file_name() {
        Some(name) => (
            absolute.parent().unwrap_or(Path::new("/")).to_path_buf(),
            Some(name.to_owned()),
        ),
        None => (absolute.clone(), None),
    };
    let parent = std::fs::canonicalize(&parent).unwrap_or_else(|_| normalize_lexically(&parent));
    match name {
        Some(name) => parent.join(name),
        None => parent,
    }
}

/// Resolve `.` and `..` without touching the filesystem, for a parent
/// directory that does not exist yet.
fn normalize_lexically(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::CurDir => {}
            other => normalized.push(other),
        }
    }
    normalized
}

/// A local call that found no terminal gateway: the direct core route failed.
/// Say what was tried and what to do, without any pairing value or device data.
fn describe_local_core_error(gateway: &Path, error: &ClientError) -> String {
    let core_socket = paths::default_socket_path();
    let lead = format!(
        "no terminal gateway is listening at {}, and the local core at {} could not be used",
        gateway.display(),
        core_socket.display()
    );
    match error {
        ClientError::CoreNotFound => format!(
            "{lead}: serial-nexus-core was not found beside this client, on PATH, or at SERIAL_NEXUS_CORE. Install the core that matches this serial-nexus-mcp or set SERIAL_NEXUS_CORE, or start serial-nexus-terminal to use its gateway, then retry"
        ),
        ClientError::CoreStart(reason) => format!(
            "{lead}: serial-nexus-core did not start ({reason}). Check that it can run as this user and that the core socket directory is private and writable, or start serial-nexus-terminal to use its gateway, then retry"
        ),
        ClientError::UnsupportedProtocol { core, client } => format!(
            "{lead}: the core speaks protocol {core} and this serial-nexus-mcp speaks {client}. Install matching versions, or start serial-nexus-terminal to use its gateway, then retry"
        ),
        ClientError::LocalPeerRejected { actual, expected } => format!(
            "{lead}: the socket is owned by uid {actual}, not this user's uid {expected}. Check SERIAL_NEXUS_SOCKET and the socket directory's owner, then retry"
        ),
        ClientError::LocalPeerVerification(reason) => format!(
            "{lead}: the socket's peer could not be verified ({reason}). Check SERIAL_NEXUS_SOCKET and the socket directory, then retry"
        ),
        ClientError::Timeout(reason) => format!(
            "{lead}: the core did not answer in time ({reason}). Wait for it to finish starting or start serial-nexus-terminal to use its gateway, then retry"
        ),
        ClientError::Server(body) => describe_server_error(body, None, false),
        other => format!("{lead}: {other}"),
    }
}

/// Whether an I/O error means the peer connection is gone, rather than a
/// problem with one request.
fn is_connection_gone(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::UnexpectedEof
    )
}

/// Turn a core error into a message an AI host (and its human) can act on.
fn describe_error(error: &ClientError, device: Option<&str>) -> String {
    if let ClientError::Server(body) = error {
        return describe_server_error(body, device, false);
    }
    match error {
        ClientError::CoreNotFound => {
            "serial-nexus-core was not found; check the installation and terminal configuration"
                .to_string()
        }
        ClientError::CoreStart(reason) => format!("serial-nexus-core could not be started: {reason}"),
        // A lost connection is reported the same way whether it went through
        // the terminal gateway or ran directly to the core: nothing is retried,
        // and the next call reconnects.
        ClientError::Disconnected(reason) => format!(
            "the connection to the local core was lost ({reason}); nothing was retried, so call connect again (or list_devices) to reconnect"
        ),
        ClientError::Io(error) if is_connection_gone(error) => format!(
            "the connection to the local core was lost ({error}); nothing was retried, so call connect again (or list_devices) to reconnect"
        ),
        ClientError::WriteUncertain(reason) => format!(
            "serial write outcome uncertain ({reason}); the bytes may have reached the device and were not sent again"
        ),
        ClientError::Timeout(reason) => format!("serial-nexus-core did not answer in time: {reason}"),
        ClientError::UnsupportedProtocol { core, client } => format!(
            "serial-nexus-core speaks protocol {core}, this serial-nexus-mcp speaks {client}; upgrade one of them"
        ),
        other => format!("serial-nexus-core error: {other}"),
    }
}

/// A remote failure: never the local core's wording, because a network failure
/// must not look like a local restart, and never the credential.
fn describe_remote_error(
    endpoint: &RemoteEndpoint,
    error: &ClientError,
    device: Option<&str>,
) -> String {
    let lead = format!("remote {endpoint}: ");
    match error {
        ClientError::EndpointMismatch(reason) => {
            format!("{lead}endpoint mismatch: {reason}")
        }
        ClientError::HostRejected(reason) => format!(
            "{lead}the host did not prove the pinned certificate ({reason}); it may be a different host, or the sharing session restarted with a fresh certificate. Nothing was written and the credential was not sent. Pair again from the host terminal and update the pairing file."
        ),
        ClientError::Authentication(reason) => format!(
            "{lead}pairing was refused or did not finish ({reason}); the sharing session may have restarted and rotated its credentials. Ask the host owner for fresh pairing details and update the pairing file."
        ),
        ClientError::Tls(reason) => {
            format!("{lead}the TLS connection failed ({reason}); nothing was written")
        }
        ClientError::Io(reason) => format!(
            "{lead}cannot reach the host ({reason}); check the address and port, and that the owner's terminal is still sharing"
        ),
        ClientError::UnsupportedProtocol { core, client } => format!(
            "{lead}the host speaks protocol {core}, this serial-nexus-mcp speaks {client}; upgrade one of them"
        ),
        ClientError::WriteUncertain(reason) => format!(
            "{lead}write outcome uncertain ({reason}); the text may have reached the device and was not sent again"
        ),
        ClientError::Disconnected(reason) => format!(
            "{lead}lost the connection ({reason}); the owner terminal may have stopped sharing or closed. Nothing was retried and no local device was used"
        ),
        ClientError::Timeout(reason) => {
            format!("{lead}the host did not answer in time ({reason})")
        }
        ClientError::Server(body) => {
            format!("{lead}{}", describe_server_error(body, device, true))
        }
        other => format!("{lead}{other}"),
    }
}

fn describe_server_error(
    body: &serial_nexus_client::ErrorBody,
    device: Option<&str>,
    remote: bool,
) -> String {
    let target = device.unwrap_or("that device");
    match body.code {
        ErrorCode::BaudConflict => format!(
            "{}; omit baud to join at the active rate",
            body.message
        ),
        ErrorCode::ControlHeld => format!(
            "{}; this session is read-only for {target}, so call connect again with request_control: true once control is free",
            body.message
        ),
        ErrorCode::NotAttached => format!(
            "this session is not connected to {target}; call connect first"
        ),
        ErrorCode::NotFound => format!(
            "{}; call list_devices to see what is available, then connect",
            body.message
        ),
        ErrorCode::DeviceClosed | ErrorCode::DeviceFailed => format!(
            "{}; the device is gone, so call connect again after it is back",
            body.message
        ),
        // A local permission failure is the operating system's file mode, not
        // sharing advice; only a remote PermissionDenied can be the allowlist.
        ErrorCode::PermissionDenied if remote => format!(
            "{} (PermissionDenied); the host owner has not shared this device, or unchecked it",
            body.message
        ),
        ErrorCode::PermissionDenied => format!("{} (PermissionDenied)", body.message),
        ErrorCode::BadRequest => format!("{} ({:?})", body.message, body.code),
        ErrorCode::Timeout => format!("serial-nexus-core timed out: {}", body.message),
        _ => body.message.clone(),
    }
}

/// A baud rate the core can open: it refuses zero and anything above ten
/// million, so refuse those before a call can connect or start a core.
fn baud_rate(value: u64) -> Result<u32, Failure> {
    const MAX_BAUD: u64 = 10_000_000;
    if value == 0 || value > MAX_BAUD {
        return Err(Failure::Params(format!(
            "baud {value} is out of range; use a rate between 1 and {MAX_BAUD}, or omit it to join at the active rate"
        )));
    }
    u32::try_from(value).map_err(|_| Failure::Params(format!("baud {value} is out of range")))
}

/// The `device` argument: an id (number or digits) or a path.
fn required_device(arguments: &Value) -> Result<String, Failure> {
    match arguments.get("device") {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(value @ Value::Number(_)) => as_integral(value)
            .map(|value| value.to_string())
            .ok_or_else(|| {
                Failure::Params("device id must be a whole number, or a path string".into())
            }),
        Some(_) => Err(Failure::Params(
            "device must be a device id (number) or a path (string)".into(),
        )),
        None => Err(Failure::Params("device is required".into())),
    }
}

fn required_string(arguments: &Value, name: &str) -> Result<String, Failure> {
    match arguments.get(name) {
        Some(Value::String(value)) => Ok(value.clone()),
        Some(_) => Err(Failure::Params(format!("{name} must be a string"))),
        None => Err(Failure::Params(format!("{name} is required"))),
    }
}

fn optional_bool(arguments: &Value, name: &str) -> Result<Option<bool>, Failure> {
    match arguments.get(name) {
        None => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(Failure::Params(format!("{name} must be true or false"))),
    }
}

fn optional_u64(arguments: &Value, name: &str) -> Result<Option<u64>, Failure> {
    match arguments.get(name) {
        None => Ok(None),
        Some(value) => as_integral(value)
            .map(Some)
            .ok_or_else(|| Failure::Params(format!("{name} must be a non-negative integer"))),
    }
}

/// A JSON Schema `integer`: `1` and `1.0` both count, `1.5` does not.
fn as_integral(value: &Value) -> Option<u64> {
    let number = value.as_number()?;
    if let Some(value) = number.as_u64() {
        return Some(value);
    }
    let float = number.as_f64()?;
    if float.is_finite() && float >= 0.0 && float.fract() == 0.0 && float <= u64::MAX as f64 {
        Some(float as u64)
    } else {
        None
    }
}

/// Refuse misspelled or extra arguments instead of silently ignoring them:
/// a typo must not open a device at the wrong rate.
fn reject_unknown_arguments(arguments: &Value, allowed: &[&str]) -> Result<(), Failure> {
    let object = arguments.as_object().cloned().unwrap_or_default();
    let unknown: Vec<&String> = object
        .keys()
        .filter(|key| !allowed.contains(&key.as_str()))
        .collect();
    if unknown.is_empty() {
        return Ok(());
    }
    let unknown = unknown
        .iter()
        .map(|key| format!("{key:?}"))
        .collect::<Vec<_>>()
        .join(", ");
    let allowed = if allowed.is_empty() {
        "this tool takes no arguments".to_string()
    } else {
        format!("allowed arguments: {}", allowed.join(", "))
    };
    Err(Failure::Params(format!(
        "unknown argument(s) {unknown}; {allowed}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_definitions_are_unique_and_well_formed() {
        let tools = definitions();
        let tools = tools.as_array().expect("array");
        let mut names = Vec::new();
        for tool in tools {
            names.push(tool["name"].as_str().expect("name"));
            assert!(tool["description"]
                .as_str()
                .is_some_and(|text| !text.is_empty()));
            assert_eq!(tool["inputSchema"]["type"], "object");
        }
        names.sort();
        assert_eq!(
            names,
            ["connect", "disconnect", "list_devices", "read", "send"]
        );
    }

    #[test]
    fn no_tool_takes_a_credential_argument() {
        for tool in definitions().as_array().expect("array") {
            let properties = tool["inputSchema"]["properties"]
                .as_object()
                .cloned()
                .unwrap_or_default();
            for name in properties.keys() {
                let name = name.to_lowercase();
                assert!(
                    !name.contains("credential")
                        && !name.contains("secret")
                        && !name.contains("token")
                        && !name.contains("password"),
                    "{} must not take a credential argument",
                    tool["name"]
                );
            }
        }
    }

    #[test]
    fn ip_and_port_are_parsed_together() {
        assert_eq!(endpoint_argument(&json!({})).unwrap(), None);
        assert!(endpoint_argument(&json!({ "ip": "127.0.0.1" })).is_err());
        assert!(endpoint_argument(&json!({ "port": 7000 })).is_err());
        let parsed = endpoint_argument(&json!({ "ip": "::1", "port": 7000 }))
            .unwrap()
            .unwrap();
        assert_eq!(parsed.to_string(), "[::1]:7000");
        // The two spellings of one IPv4 endpoint are one session.
        let mapped = endpoint_argument(&json!({ "ip": "::ffff:127.0.0.1", "port": 7000 }))
            .unwrap()
            .unwrap();
        let plain = endpoint_argument(&json!({ "ip": "127.0.0.1", "port": 7000 }))
            .unwrap()
            .unwrap();
        assert_eq!(mapped, plain);
        assert_eq!(mapped.to_string(), "127.0.0.1:7000");
        assert!(endpoint_argument(&json!({ "ip": "127.0.0.1", "port": 0 })).is_err());
        assert!(endpoint_argument(&json!({ "ip": "0.0.0.0", "port": 7000 })).is_err());
        assert!(endpoint_argument(&json!({ "ip": "host.example", "port": 7000 })).is_err());
        assert!(endpoint_argument(&json!({ "ip": "127.0.0.1", "port": 1.5 })).is_err());
    }

    #[test]
    fn connect_separates_the_tcp_port_from_the_device_path() {
        let (target, path) = connect_target(&json!({ "port": "/dev/ttyUSB0" })).unwrap();
        assert_eq!(target, Target::Local);
        assert_eq!(path, "/dev/ttyUSB0");
        let (target, path) = connect_target(&json!({ "path": "/dev/ttyUSB0" })).unwrap();
        assert_eq!(target, Target::Local);
        assert_eq!(path, "/dev/ttyUSB0");
        assert!(connect_target(&json!({})).is_err());
        assert!(connect_target(&json!({ "port": "/dev/a", "path": "/dev/a" })).is_err());

        let (target, path) =
            connect_target(&json!({ "ip": "127.0.0.1", "port": 7443, "path": "/dev/ttyUSB0" }))
                .unwrap();
        assert_eq!(
            target,
            Target::Remote(RemoteEndpoint::new("127.0.0.1".parse().unwrap(), 7443))
        );
        assert_eq!(path, "/dev/ttyUSB0");
        assert!(connect_target(&json!({ "ip": "127.0.0.1", "port": 7443 })).is_err());
    }

    #[test]
    fn socket_identity_catches_aliases_and_symlinked_directories() {
        let directory = tempfile::TempDir::new().expect("tempdir");
        let real = directory.path().join("real");
        std::fs::create_dir(&real).expect("real directory");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("directory symlink");
        let socket = real.join("gateway.sock");

        assert!(same_socket_location(&socket, &socket.clone()));
        assert!(same_socket_location(&socket, &link.join("gateway.sock")));
        assert!(same_socket_location(
            &socket,
            &real.join(".").join("gateway.sock")
        ));
        assert!(same_socket_location(
            &real.join("missing").join("..").join("gateway.sock"),
            &socket
        ));
        assert!(!same_socket_location(&socket, &real.join("core.sock")));
        assert!(!same_socket_location(&socket, directory.path()));

        // A symlink at the final component names the file it points at.
        let target = real.join("target.sock");
        std::fs::write(&target, b"").expect("target file");
        let final_link = real.join("gateway-link.sock");
        std::os::unix::fs::symlink(&target, &final_link).expect("final component symlink");
        assert!(same_socket_location(&final_link, &target));
    }

    #[test]
    fn a_lost_local_connection_says_to_connect_again_and_names_no_route() {
        // The same wording for a gateway-backed or a direct connection: a
        // direct session must not be told to check the terminal, and the next
        // call reconnects.
        for error in [
            ClientError::Disconnected("read error: Connection reset by peer".into()),
            ClientError::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe)),
            ClientError::Io(std::io::Error::from(std::io::ErrorKind::ConnectionReset)),
        ] {
            let message = describe_error(&error, None);
            assert!(
                message.contains("connection to the local core was lost"),
                "{message}"
            );
            assert!(message.contains("nothing was retried"), "{message}");
            assert!(message.contains("connect again"), "{message}");
            assert!(!message.contains("terminal gateway"), "{message}");
        }

        // An ordinary I/O problem is still reported as a core error.
        let other = describe_error(
            &ClientError::Io(std::io::Error::from(std::io::ErrorKind::Other)),
            None,
        );
        assert!(other.starts_with("serial-nexus-core error"), "{other}");

        // A write whose answer was lost keeps its uncertainty, so it is never
        // presented as safe to retry.
        let uncertain = describe_error(&ClientError::WriteUncertain("lost".into()), None);
        assert!(uncertain.contains("not sent again"), "{uncertain}");
    }

    #[test]
    fn only_a_device_tail_can_predate_the_send() {
        let device_line = HistoryLine {
            source: Source::Device,
            text: "AT".into(),
            partial: true,
        };
        let ai_line = HistoryLine {
            source: Source::Ai,
            text: "AT".into(),
            partial: true,
        };
        assert!(predates_send(&device_line, Some("AT"), true));
        assert!(!predates_send(&device_line, Some("AT"), false));
        assert!(!predates_send(&ai_line, Some("AT"), true));
        assert!(!predates_send(&device_line, Some("other"), true));
    }

    #[test]
    fn reconnecting_the_same_port_keeps_one_handle_and_follows_the_new_id() {
        let session = Session::new();
        let first = session.remember(Target::Local, 1, "/dev/ttyUSB0".into(), 115_200);
        let second = session.remember(Target::Local, 2, "/dev/ttyUSB0".into(), 9_600);
        assert_eq!(
            first, second,
            "a reopened device must keep the handle the host was given"
        );
        assert_eq!(
            session.connection(Target::Local, first).as_deref(),
            Some("/dev/ttyUSB0")
        );
        assert_eq!(
            session.resolve_handle(Target::Local, first),
            Some(2),
            "the handle now denotes the core's new device id"
        );
        assert_eq!(session.connection_baud(Target::Local, first), Some(9_600));
    }

    #[test]
    fn the_same_device_id_at_two_endpoints_is_two_connections() {
        let session = Session::new();
        let a = Target::Remote(RemoteEndpoint::new("192.0.2.10".parse().unwrap(), 7000));
        let b = Target::Remote(RemoteEndpoint::new("192.0.2.11".parse().unwrap(), 7000));
        session.remember(Target::Local, 1, "/dev/ttyUSB0".into(), 115_200);
        session.remember(a, 1, "/dev/ttyUSB0".into(), 9_600);
        session.remember(b, 1, "/dev/ttyUSB0".into(), 57_600);
        assert_eq!(session.connection_baud(Target::Local, 1), Some(115_200));
        assert_eq!(session.connection_baud(a, 1), Some(9_600));
        assert_eq!(session.connection_baud(b, 1), Some(57_600));
        session.forget(a, 1);
        assert_eq!(session.connection(b, 1).as_deref(), Some("/dev/ttyUSB0"));
        assert_eq!(
            session.connection(Target::Local, 1).as_deref(),
            Some("/dev/ttyUSB0")
        );
    }

    #[test]
    fn disconnect_state_uses_the_device_list_after_close() {
        let result = serial_nexus_protocol::DevicesResult {
            devices: vec![serial_nexus_protocol::DeviceSummary {
                path: "/dev/ttyUSB0".into(),
                description: None,
                identity: None,
                open: true,
                device_id: Some(7),
                baud: Some(9_600),
                client_count: 2,
                control_holder: None,
            }],
        };
        assert_eq!(disconnect_state(&result, "/dev/ttyUSB0"), Some((true, 2)));
        assert_eq!(disconnect_state(&result, "/dev/other"), None);

        let closed = serial_nexus_protocol::DevicesResult {
            devices: vec![serial_nexus_protocol::DeviceSummary {
                path: "/dev/ttyUSB0".into(),
                description: None,
                identity: None,
                open: false,
                device_id: None,
                baud: None,
                client_count: 0,
                control_holder: None,
            }],
        };
        assert_eq!(disconnect_state(&closed, "/dev/ttyUSB0"), Some((false, 0)));
    }

    #[test]
    fn relative_pairing_paths_resolve_in_the_mcp_process_directory() {
        let cwd = PathBuf::from("/var/tmp/mcp-host");
        assert_eq!(
            resolve_pairing_path_from(PathBuf::from("peers.json"), || Ok(cwd.clone())).unwrap(),
            cwd.join("peers.json")
        );
        assert_eq!(
            resolve_pairing_path_from(PathBuf::from("/etc/serial-nexus/peers.json"), || {
                panic!("absolute paths do not need the current directory")
            })
            .unwrap(),
            PathBuf::from("/etc/serial-nexus/peers.json")
        );
    }

    #[test]
    fn local_uncertain_write_error_says_not_to_replay() {
        let message = describe_error(
            &ClientError::WriteUncertain("gateway disconnected after submission".into()),
            Some("/dev/ttyUSB0"),
        );
        assert!(message.contains("outcome uncertain"));
        assert!(message.contains("may have reached the device"));
        assert!(message.contains("were not sent again"));
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(human_duration(950), "950 ms");
        assert_eq!(human_duration(3_200), "3.2 s");
        assert_eq!(human_duration(298_000), "4m 58s");
    }

    #[test]
    fn permission_advice_belongs_only_to_remote_errors() {
        let body = serial_nexus_client::ErrorBody::new(
            ErrorCode::PermissionDenied,
            "Permission denied (os error 13)",
        );
        let local = describe_server_error(&body, None, false);
        assert_eq!(local, "Permission denied (os error 13) (PermissionDenied)");
        let remote = describe_server_error(&body, None, true);
        assert!(remote.contains("the host owner has not shared this device"));
    }

    #[test]
    fn structured_remote_endpoint_preserves_nonzero_scope() {
        let endpoint = RemoteEndpoint::with_scope("fe80::20".parse().unwrap(), 7331, 3);
        let value = Target::Remote(endpoint).attach(json!({"ok": true}));
        assert_eq!(value["remote_endpoint"]["scope_id"], 3);
        assert_eq!(value["remote_endpoint"]["address"], "fe80::20");
        assert_eq!(value["remote_endpoint"]["port"], 7331);
    }

    #[test]
    fn remote_endpoint_parser_preserves_link_local_scope() {
        let endpoint = parse_endpoint(&json!("fe80::1%3"), &json!(7331)).unwrap();
        assert_eq!(endpoint.scope_id, 3);
        assert_eq!(endpoint.socket_addr().to_string(), "[fe80::1%3]:7331");
    }

    #[test]
    fn arguments_are_validated() {
        assert!(matches!(
            required_string(&json!({}), "port"),
            Err(Failure::Params(message)) if message.contains("port")
        ));
        assert!(matches!(
            optional_u64(&json!({"lines": -1}), "lines"),
            Err(Failure::Params(_))
        ));
        assert_eq!(
            optional_bool(&json!({"request_control": true}), "request_control").unwrap(),
            Some(true)
        );
    }
}
