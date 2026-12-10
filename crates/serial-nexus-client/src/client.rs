use std::collections::{BTreeMap, HashMap};
use std::io::{BufReader, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crossbeam_channel::{bounded, unbounded, Receiver, Sender, TrySendError};
use serial_nexus_protocol::{
    encode_bytes, paths, ClientInfo, DeviceRef, DeviceStatus, DevicesResult, Event, GatewayConnect,
    GatewayHandshake, GatewayTarget, HelloParams, HelloResult, Limits, OpenParams, OpenResult,
    ReadParams, ReadResult, Request, RequestMessage, ResponseData, ServerMessage, ShareBind,
    ShareCommitParams, ShareDevicesParams, ShareRebindParams, ShareSessionInfo, ShareStartParams,
    SharingSnapshot, WaitSpec, WriteParams, WriteResult, GATEWAY_PROTOCOL_VERSION,
    MAX_GATEWAY_MESSAGE_BYTES, MAX_MESSAGE_BYTES, PROTOCOL_VERSION,
};

use crate::autostart::{find_core_binary, spawn_core};
use crate::gateway::GATEWAY_HANDSHAKE_TIMEOUT;
use crate::ClientError;

const DEFAULT_LIMITS: Limits = Limits {
    read_default_lines: 50,
    read_max_lines: 2000,
    write_default_timeout_ms: 1000,
    write_max_timeout_ms: 30_000,
    control_idle_ms: 300_000,
    history_max_lines: 2000,
};

/// Why a caller could not use the running terminal gateway.
///
/// The split is deliberate. Only [`Self::NotListening`] proves that no gateway
/// is present, so only that case may use another local route (MCP's direct
/// core connection). A dial that failed for another reason, or a connection
/// that was accepted and then failed peer verification, the handshake, the
/// protocol or its upstream, is [`Self::Failed`] and must not be retried
/// elsewhere.
#[derive(Debug, thiserror::Error)]
pub enum GatewayConnectError {
    /// Nothing is listening on the gateway socket: the path holds no socket
    /// or holds a stale one that no process accepts connections on. The
    /// socket file is left alone.
    #[error("no terminal gateway is listening at {}: {error}", socket.display())]
    NotListening {
        socket: PathBuf,
        error: std::io::Error,
    },
    /// The gateway socket could not be reached for a reason that does not
    /// prove absence (permissions, a non-socket path), or it accepted the
    /// connection and the connection could not be used.
    #[error("the terminal gateway could not be used: {0}")]
    Failed(#[from] ClientError),
}

impl GatewayConnectError {
    fn dial_failed(socket: PathBuf, error: std::io::Error) -> Self {
        match error.kind() {
            // No socket file at the path. That proves absence only when a
            // component is simply missing; a symlink component that does not
            // resolve is an invalid configuration, not a missing gateway.
            std::io::ErrorKind::NotFound => match absence(&socket) {
                Ok(Absence::Missing) => Self::NotListening { socket, error },
                Ok(Absence::BrokenSymlink(component)) => {
                    Self::Failed(ClientError::Io(broken_gateway_symlink(&socket, &component)))
                }
                Ok(Absence::Exists) => {
                    Self::Failed(ClientError::Io(socket_exists_without_gateway(&socket)))
                }
                Err(probe) => Self::Failed(ClientError::Io(probe)),
            },
            // A refused connection means nothing accepts on the path. That is
            // absence only when the path really is a socket file a gateway
            // left behind; anything else at that path is an invalid
            // configuration, not a missing gateway.
            std::io::ErrorKind::ConnectionRefused => match std::fs::metadata(&socket) {
                Ok(metadata) if metadata.file_type().is_socket() => {
                    Self::NotListening { socket, error }
                }
                Ok(_) => Self::Failed(ClientError::Io(invalid_gateway_path(&socket))),
                Err(probe) if probe.kind() == std::io::ErrorKind::NotFound => {
                    // It may have vanished between the dial and this check
                    // (nothing accepts there), or a symlink component may not
                    // resolve. A metadata error establishes neither.
                    match absence(&socket) {
                        Ok(Absence::BrokenSymlink(component)) => Self::Failed(ClientError::Io(
                            broken_gateway_symlink(&socket, &component),
                        )),
                        Ok(Absence::Missing | Absence::Exists) => {
                            Self::NotListening { socket, error }
                        }
                        Err(probe) => Self::Failed(ClientError::Io(probe)),
                    }
                }
                Err(probe) => Self::Failed(ClientError::Io(probe)),
            },
            // A permission, invalid-path or other dial failure does not
            // establish that the gateway is absent.
            _ => Self::Failed(ClientError::Io(error)),
        }
    }

    /// The error a caller that does not distinguish absence should report.
    pub fn into_client_error(self) -> ClientError {
        match self {
            Self::NotListening { error, .. } => ClientError::Io(error),
            Self::Failed(error) => error,
        }
    }
}

/// What a gateway path that does not hold a reachable socket looks like.
///
/// Only [`Absence::Missing`] proves that no gateway is configured there: an
/// ordinary missing directory (a runtime directory the terminal never
/// created) is absent, and a symlink to an existing directory is followed
/// normally. A symlink that does not resolve is an invalid configuration, and
/// a metadata or permission error does not establish absence either.
#[derive(Debug, PartialEq, Eq)]
enum Absence {
    /// A component is missing, so nothing at or beyond it exists.
    Missing,
    /// An existing component is a symlink that does not resolve.
    BrokenSymlink(PathBuf),
    /// Everything exists after all (a race with the dial).
    Exists,
}

/// Walk `path` from the root without following symlinks, so a dangling one is
/// found wherever it is. The first missing component proves absence; a symlink
/// whose target is missing, or a metadata error, does not.
fn absence(path: &Path) -> std::io::Result<Absence> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        let metadata = match std::fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Absence::Missing)
            }
            Err(error) => return Err(error),
        };
        if metadata.file_type().is_symlink() {
            match std::fs::metadata(&current) {
                // A symlink to an existing directory or file: follow it, as
                // the dial does.
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Ok(Absence::BrokenSymlink(current))
                }
                // A loop or a permission error does not prove absence.
                Err(error) => return Err(error),
            }
        }
    }
    Ok(Absence::Exists)
}

fn invalid_gateway_path(socket: &Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
            "{} exists but is not a socket (it may be a dangling symlink or another file); check SERIAL_NEXUS_GATEWAY_SOCKET",
            socket.display()
        ),
    )
}

fn broken_gateway_symlink(socket: &Path, component: &Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
            "the gateway path {} cannot be used: {} is a symlink that does not resolve; check SERIAL_NEXUS_GATEWAY_SOCKET",
            socket.display(),
            component.display()
        ),
    )
}

fn socket_exists_without_gateway(socket: &Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidInput,
        format!(
            "{} exists but no gateway accepted the connection; check SERIAL_NEXUS_GATEWAY_SOCKET",
            socket.display()
        ),
    )
}

fn ensure_local_peer_uid(actual: u32, expected: u32) -> Result<(), ClientError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ClientError::LocalPeerRejected { actual, expected })
    }
}

/// How to reach, identify with, and (if needed) start the core.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// Unix socket of the core.
    pub socket: PathBuf,
    /// Explicit `serial-nexus-core` executable; `None` uses the standard search
    /// (see [`find_core_binary`](crate::find_core_binary)).
    pub core_binary: Option<PathBuf>,
    /// Start the core when nothing answers on the socket.
    pub auto_start: bool,
    /// How long to wait for a freshly started core to accept connections.
    pub start_timeout: Duration,
    /// Who this client is.
    pub client: ClientInfo,
    /// Timeout for ordinary requests. Writes add their own wait time on top.
    pub request_timeout: Duration,
}

impl ClientConfig {
    /// Defaults for a client of `kind`: standard socket, auto-start on, 5s
    /// start timeout, 10s requests.
    pub fn new(client: ClientInfo) -> Self {
        Self {
            socket: paths::default_socket_path(),
            core_binary: None,
            auto_start: true,
            start_timeout: Duration::from_secs(5),
            client,
            request_timeout: Duration::from_secs(10),
        }
    }
}

/// A connected, thread-safe core client.
///
/// Cloning is cheap and shares the connection; all clones see the same request
/// ids and event subscribers. Dropping the last clone closes the connection,
/// which lets the core release control and (after its grace period) exit.
#[derive(Clone)]
pub struct Client {
    inner: Arc<Inner>,
}

type PendingMap = Arc<Mutex<HashMap<u64, Pending>>>;

struct Pending {
    sender: Sender<Result<ResponseData, ClientError>>,
    is_write: bool,
}

struct Inner {
    writer: Mutex<UnixStream>,
    pending: PendingMap,
    subscribers: Arc<Mutex<Vec<Sender<Event>>>>,
    next_id: AtomicU64,
    connected: Arc<AtomicBool>,
    hello: Mutex<HelloResult>,
    socket: PathBuf,
    request_timeout: Duration,
}

impl Client {
    /// Connect, starting the core first if needed.
    pub fn connect(config: ClientConfig) -> Result<Self, ClientError> {
        let stream = match UnixStream::connect(&config.socket) {
            Ok(stream) => stream,
            Err(first_error) => {
                if !config.auto_start {
                    return Err(first_error.into());
                }
                let binary = find_core_binary(config.core_binary.as_deref())
                    .ok_or(ClientError::CoreNotFound)?;
                spawn_core(&binary, &config.socket, config.start_timeout)?;
                UnixStream::connect(&config.socket).map_err(|second_error| {
                    ClientError::CoreStart(format!(
                        "started {} but could not connect to {}: {second_error} (first attempt: {first_error})",
                        binary.display(),
                        config.socket.display()
                    ))
                })?
            }
        };
        Self::from_stream(stream, config)
    }

    /// Connect through the running local terminal gateway without starting
    /// the core or making a remote connection outside that gateway.
    pub fn connect_to_gateway(
        socket: impl Into<PathBuf>,
        target: GatewayTarget,
        client: ClientInfo,
    ) -> Result<Self, ClientError> {
        Self::connect_to_gateway_with_pairing(socket, target, None, client)
    }

    /// Gateway connection with an optional owner-only pairing-file path. The
    /// path crosses the local IPC; pairing credentials are read only by the
    /// gateway and never sent by the MCP process.
    pub fn connect_to_gateway_with_pairing(
        socket: impl Into<PathBuf>,
        target: GatewayTarget,
        pairing_file: Option<PathBuf>,
        client: ClientInfo,
    ) -> Result<Self, ClientError> {
        Self::try_connect_to_gateway_with_pairing(socket, target, pairing_file, client)
            .map_err(GatewayConnectError::into_client_error)
    }

    /// Like [`Self::connect_to_gateway`], but says whether the gateway was
    /// absent or refused the connection.
    ///
    /// Only [`GatewayConnectError::NotListening`] proves no gateway is
    /// present; a caller with another local route may use it then and only
    /// then. Every other failure (permissions, an invalid path, peer
    /// verification, the handshake, the protocol, or the gateway's own
    /// upstream) must fail closed instead.
    pub fn try_connect_to_gateway(
        socket: impl Into<PathBuf>,
        target: GatewayTarget,
        client: ClientInfo,
    ) -> Result<Self, GatewayConnectError> {
        Self::try_connect_to_gateway_with_pairing(socket, target, None, client)
    }

    /// [`Self::try_connect_to_gateway`] with an optional pairing-file path.
    pub fn try_connect_to_gateway_with_pairing(
        socket: impl Into<PathBuf>,
        target: GatewayTarget,
        pairing_file: Option<PathBuf>,
        client: ClientInfo,
    ) -> Result<Self, GatewayConnectError> {
        let socket = socket.into();
        let stream = match UnixStream::connect(&socket) {
            Ok(stream) => stream,
            Err(error) => return Err(GatewayConnectError::dial_failed(socket, error)),
        };
        Self::gateway_session(stream, socket, target, pairing_file, client)
            .map_err(GatewayConnectError::Failed)
    }

    /// The gateway conversation after a successful dial: peer verification,
    /// the gateway preface and handshake, and the first hello.
    fn gateway_session(
        mut stream: UnixStream,
        socket: PathBuf,
        target: GatewayTarget,
        pairing_file: Option<PathBuf>,
        client: ClientInfo,
    ) -> Result<Self, ClientError> {
        let peer =
            nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials)
                .map_err(|error| ClientError::LocalPeerVerification(error.to_string()))?;
        ensure_local_peer_uid(peer.uid(), paths::effective_uid())?;
        let line = serial_nexus_protocol::encode_line(&GatewayConnect {
            protocol: GATEWAY_PROTOCOL_VERSION,
            target,
            pairing_file,
        })?;
        if line.len() > MAX_GATEWAY_MESSAGE_BYTES {
            return Err(ClientError::Protocol(
                serial_nexus_protocol::ProtocolError::TooLarge {
                    size: line.len(),
                    max: MAX_GATEWAY_MESSAGE_BYTES,
                },
            ));
        }
        stream.write_all(&line)?;
        stream.set_read_timeout(Some(GATEWAY_HANDSHAKE_TIMEOUT))?;
        let mut handshake_reader = BufReader::new(stream.try_clone()?);
        let handshake_line =
            serial_nexus_protocol::read_line(&mut handshake_reader, MAX_GATEWAY_MESSAGE_BYTES)?
                .ok_or_else(|| {
                    ClientError::GatewayHandshake(
                        "gateway closed before acknowledging the protocol".into(),
                    )
                })?;
        let handshake: GatewayHandshake = serial_nexus_protocol::decode_line(&handshake_line)
            .map_err(|error| {
                ClientError::GatewayHandshake(format!("invalid gateway acknowledgement: {error}"))
            })?;
        if handshake.protocol != GATEWAY_PROTOCOL_VERSION {
            return Err(ClientError::GatewayHandshake(format!(
                "gateway speaks protocol {}, this client speaks {}",
                handshake.protocol, GATEWAY_PROTOCOL_VERSION
            )));
        }
        if let Some(error) = handshake.error {
            return Err(ClientError::GatewayHandshake(error));
        }
        stream.set_read_timeout(None)?;
        let mut config = ClientConfig::new(client);
        config.socket = socket;
        config.auto_start = false;
        Self::from_stream(stream, config)
    }

    /// Connect to an already-running core without auto-start. Intended for
    /// tests, embedding, and wrappers that manage the core themselves.
    pub fn connect_to_socket(
        socket: impl Into<PathBuf>,
        client: ClientInfo,
    ) -> Result<Self, ClientError> {
        let socket = socket.into();
        let stream = UnixStream::connect(&socket)?;
        let mut config = ClientConfig::new(client);
        config.socket = socket;
        config.auto_start = false;
        Self::from_stream(stream, config)
    }

    fn from_stream(stream: UnixStream, config: ClientConfig) -> Result<Self, ClientError> {
        let peer =
            nix::sys::socket::getsockopt(&stream, nix::sys::socket::sockopt::PeerCredentials)
                .map_err(|error| ClientError::LocalPeerVerification(error.to_string()))?;
        ensure_local_peer_uid(peer.uid(), paths::effective_uid())?;
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let subscribers: Arc<Mutex<Vec<Sender<Event>>>> = Arc::new(Mutex::new(Vec::new()));
        let connected = Arc::new(AtomicBool::new(true));

        // The reader owns one half; the writer stays here.
        let read_half = stream.try_clone()?;
        {
            let pending = Arc::clone(&pending);
            let subscribers = Arc::clone(&subscribers);
            let connected = Arc::clone(&connected);
            std::thread::Builder::new()
                .name("serial-nexus-client-reader".into())
                .spawn(move || read_loop(read_half, pending, subscribers, connected))
                .map_err(|error| {
                    ClientError::Disconnected(format!("could not start reader: {error}"))
                })?;
        }

        let client = Self {
            inner: Arc::new(Inner {
                writer: Mutex::new(stream),
                pending,
                subscribers,
                next_id: AtomicU64::new(1),
                connected,
                hello: Mutex::new(HelloResult {
                    client_id: 0,
                    protocol: PROTOCOL_VERSION,
                    core_version: String::new(),
                    socket: config.socket.display().to_string(),
                    limits: DEFAULT_LIMITS,
                    compact_sharing: false,
                }),
                socket: config.socket.clone(),
                request_timeout: config.request_timeout,
            }),
        };

        let hello = client.request(
            Request::Hello(HelloParams {
                client: config.client,
                protocol: PROTOCOL_VERSION,
            }),
            config.request_timeout,
        )?;
        let hello = match hello {
            ResponseData::Hello(hello) => hello,
            other => {
                return Err(ClientError::UnexpectedResponse(format!(
                    "hello answered with {other:?}"
                )))
            }
        };
        if hello.protocol != PROTOCOL_VERSION {
            return Err(ClientError::UnsupportedProtocol {
                core: hello.protocol,
                client: PROTOCOL_VERSION,
            });
        }
        *client.inner.hello.lock().expect("hello lock") = hello;
        Ok(client)
    }

    /// Close the transport immediately. Pending requests fail; this is used
    /// when a caller needs to drop a connection whose request is blocked.
    #[doc(hidden)]
    pub fn shutdown_transport(&self) {
        self.inner.connected.store(false, Ordering::SeqCst);
        if let Ok(writer) = self.inner.writer.lock() {
            let _ = writer.shutdown(std::net::Shutdown::Both);
        }
    }

    /// The core's hello answer: id, version and bounded limits.
    pub fn hello(&self) -> HelloResult {
        self.inner.hello.lock().expect("hello lock").clone()
    }

    /// Socket this client is connected to.
    pub fn socket(&self) -> &Path {
        &self.inner.socket
    }

    /// False once the connection has closed.
    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::SeqCst)
    }

    /// All serial devices the core can see, including open ones.
    pub fn list_devices(&self) -> Result<DevicesResult, ClientError> {
        match self.request(Request::ListDevices, self.timeout())? {
            ResponseData::Devices(devices) => Ok(devices),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Open a device, join an open one, and/or request AI write control.
    ///
    /// `baud` is required for a closed device and optional (active rate) when
    /// joining. A differing rate on an open device is rejected with
    /// [`ErrorCode::BaudConflict`](serial_nexus_protocol::ErrorCode::BaudConflict).
    pub fn open(
        &self,
        port: impl Into<String>,
        baud: Option<u32>,
        request_control: bool,
    ) -> Result<OpenResult, ClientError> {
        match self.request(
            Request::Open(OpenParams {
                port: port.into(),
                baud,
                request_control,
            }),
            self.timeout(),
        )? {
            ResponseData::Opened(opened) => Ok(opened),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Detach from a device. The last client detaching closes the device.
    pub fn close(&self, device_id: u64) -> Result<(), ClientError> {
        match self.request(Request::Close(DeviceRef { device_id }), self.timeout())? {
            ResponseData::Closed => Ok(()),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Recent device history: up to `lines` lines (core default when `None`).
    pub fn read(&self, device_id: u64, lines: Option<usize>) -> Result<ReadResult, ClientError> {
        match self.request(
            Request::Read(ReadParams { device_id, lines }),
            self.timeout(),
        )? {
            ResponseData::Read(read) => Ok(read),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Send bytes exactly as given (no line ending is added), optionally
    /// waiting for device response lines received after the write.
    pub fn write_bytes(
        &self,
        device_id: u64,
        data: &[u8],
        wait: Option<WaitSpec>,
    ) -> Result<WriteResult, ClientError> {
        let limits = self.limits();
        let wait_ms = wait
            .as_ref()
            .and_then(|wait| wait.timeout_ms)
            .unwrap_or(limits.write_default_timeout_ms)
            .min(limits.write_max_timeout_ms);
        let timeout = self.timeout() + Duration::from_millis(wait_ms);
        match self.request(
            Request::Write(WriteParams {
                device_id,
                data_b64: encode_bytes(data),
                wait,
            }),
            timeout,
        )? {
            ResponseData::Written(written) => Ok(written),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// State of one device (control holder, clients, history size).
    pub fn status(&self, device_id: u64) -> Result<DeviceStatus, ClientError> {
        match self.request(Request::Status(DeviceRef { device_id }), self.timeout())? {
            ResponseData::Status(status) => Ok(status),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Start sharing checked devices on one concrete bind address.
    ///
    /// Local owner only: the core refuses this from any other connection or
    /// client kind. The answer carries the pairing secrets exactly once.
    pub fn start_sharing(
        &self,
        bind: ShareBind,
        devices: Vec<String>,
    ) -> Result<ShareSessionInfo, ClientError> {
        self.start_sharing_expected(bind, devices, BTreeMap::new())
    }

    /// Start sharing and require each path's current node to match the device
    /// identity the owner selected. A replacement is refused, not shared.
    pub fn start_sharing_expected(
        &self,
        bind: ShareBind,
        devices: Vec<String>,
        expected: BTreeMap<String, String>,
    ) -> Result<ShareSessionInfo, ClientError> {
        match self.request(
            Request::ShareStart(ShareStartParams {
                bind,
                devices,
                expected,
            }),
            self.timeout(),
        )? {
            ResponseData::ShareStarted(info) => Ok(info),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Rotate the compact sharing key, both long credentials and the TLS
    /// material, disconnect every remote client and return the new pairing
    /// information. The listener, session id, bind and allowlist stay the same.
    pub fn rotate_share_keys(&self) -> Result<ShareSessionInfo, ClientError> {
        match self.request(Request::ShareRotateKeys, self.timeout())? {
            ResponseData::ShareStarted(info) => Ok(info),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Stop sharing, disconnect every remote client and revoke its credentials.
    pub fn stop_sharing(&self) -> Result<(), ClientError> {
        match self.request(Request::ShareStop, self.timeout())? {
            ResponseData::ShareStopped(_) => Ok(()),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Check more detected devices in the owner's session.
    pub fn check_shared_devices(
        &self,
        devices: Vec<String>,
    ) -> Result<SharingSnapshot, ClientError> {
        self.check_shared_devices_expected(devices, BTreeMap::new())
    }

    /// Check devices and require each current node to match the identity the
    /// owner selected.
    pub fn check_shared_devices_expected(
        &self,
        devices: Vec<String>,
        expected: BTreeMap<String, String>,
    ) -> Result<SharingSnapshot, ClientError> {
        match self.request(
            Request::ShareCheck(ShareDevicesParams { devices, expected }),
            self.timeout(),
        )? {
            ResponseData::Sharing(snapshot) => Ok(snapshot),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Replace the whole allowlist atomically, requiring each selected
    /// device's identity. A rejected batch changes nothing.
    pub fn replace_shared_devices_expected(
        &self,
        devices: Vec<String>,
        expected: BTreeMap<String, String>,
    ) -> Result<SharingSnapshot, ClientError> {
        match self.request(
            Request::ShareReplace(ShareDevicesParams { devices, expected }),
            self.timeout(),
        )? {
            ResponseData::Sharing(snapshot) => Ok(snapshot),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Validate a full checklist without applying it. Pair with
    /// [`Self::commit_shared_devices`] after the preferences are safely published.
    pub fn prepare_shared_devices_expected(
        &self,
        devices: Vec<String>,
        expected: BTreeMap<String, String>,
    ) -> Result<String, ClientError> {
        match self.request(
            Request::SharePrepare(ShareDevicesParams { devices, expected }),
            self.timeout(),
        )? {
            ResponseData::SharePrepared(prepared) => Ok(prepared.token),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Apply the checklist previously validated by
    /// [`Self::prepare_shared_devices_expected`].
    pub fn commit_shared_devices(&self, token: String) -> Result<SharingSnapshot, ClientError> {
        match self.request(
            Request::ShareCommit(ShareCommitParams { token }),
            self.timeout(),
        )? {
            ResponseData::Sharing(snapshot) => Ok(snapshot),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Prepare and bind a new active endpoint while leaving the old listener,
    /// credentials, checklist, and remote clients intact. The owner persists
    /// preferences before committing or cancels this prepared candidate.
    pub fn prepare_share_rebind_expected(
        &self,
        bind: ShareBind,
        devices: Vec<String>,
        expected: BTreeMap<String, String>,
    ) -> Result<serial_nexus_protocol::SharePrepared, ClientError> {
        match self.request(
            Request::ShareRebindPrepare(ShareRebindParams {
                bind,
                devices,
                expected,
            }),
            self.timeout(),
        )? {
            ResponseData::SharePrepared(prepared) if prepared.bound.is_some() => Ok(prepared),
            ResponseData::SharePrepared(_) => Err(ClientError::UnexpectedResponse(
                "the core omitted the prepared endpoint address".into(),
            )),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Commit an already-bound replacement, closing old remotes and returning
    /// the new session's fresh owner-only pairing keys.
    pub fn commit_share_rebind(&self, token: String) -> Result<ShareSessionInfo, ClientError> {
        match self.request(
            Request::ShareRebindCommit(ShareCommitParams { token }),
            self.timeout(),
        )? {
            ResponseData::ShareStarted(info) => Ok(info),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Release the prepared replacement listener without changing the active
    /// sharing session.
    pub fn cancel_share_rebind(&self, token: String) -> Result<(), ClientError> {
        match self.request(
            Request::ShareRebindCancel(ShareCommitParams { token }),
            self.timeout(),
        )? {
            ResponseData::Pong => Ok(()),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Uncheck devices: remote access is revoked immediately.
    pub fn uncheck_shared_devices(
        &self,
        devices: Vec<String>,
    ) -> Result<SharingSnapshot, ClientError> {
        match self.request(
            Request::ShareUncheck(ShareDevicesParams {
                devices,
                expected: BTreeMap::new(),
            }),
            self.timeout(),
        )? {
            ResponseData::Sharing(snapshot) => Ok(snapshot),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// The session's state without secrets; `active == false` when off.
    pub fn sharing_status(&self) -> Result<SharingSnapshot, ClientError> {
        match self.request(Request::ShareStatus, self.timeout())? {
            ResponseData::Sharing(snapshot) => Ok(snapshot),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Live notifications: device bytes, writes, control changes, closures.
    /// Each subscriber gets every event from now on; dropping the receiver
    /// unsubscribes it.
    pub fn subscribe(&self) -> Receiver<Event> {
        let (tx, rx) = unbounded();
        self.inner
            .subscribers
            .lock()
            .expect("subscribers lock")
            .push(tx);
        rx
    }

    /// Subscribe with bounded memory. Events are dropped for this receiver
    /// when its queue is full; the core connection itself is not blocked.
    pub fn subscribe_bounded(&self, capacity: usize) -> Receiver<Event> {
        let (tx, rx) = bounded(capacity.max(1));
        self.inner
            .subscribers
            .lock()
            .expect("subscribers lock")
            .push(tx);
        rx
    }

    fn limits(&self) -> Limits {
        self.inner.hello.lock().expect("hello lock").limits.clone()
    }

    fn timeout(&self) -> Duration {
        let limits = self.limits();
        self.inner
            .request_timeout
            .max(Duration::from_millis(limits.write_max_timeout_ms))
    }

    fn request(&self, request: Request, timeout: Duration) -> Result<ResponseData, ClientError> {
        if !self.is_connected() {
            return Err(ClientError::Disconnected("not connected".into()));
        }
        // A legacy core speaks the same local protocol but its owner reply has
        // no compact key. Reject before any mutation (including rebind Prepare)
        // rather than starting a listener whose reply would kill our reader.
        if matches!(
            &request,
            Request::ShareStart(_)
                | Request::ShareRotateKeys
                | Request::ShareRebindPrepare(_)
                | Request::ShareRebindCommit(_)
        ) && !self.inner.hello.lock().expect("hello lock").compact_sharing
        {
            return Err(serial_nexus_protocol::ErrorBody::new(
                serial_nexus_protocol::ErrorCode::Unsupported,
                "the local core does not support compact sharing; restart the core with the matching version before starting or changing sharing",
            )
            .into());
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::SeqCst);
        let is_write = matches!(&request, Request::Write(_));
        let line = serial_nexus_protocol::encode_line(&RequestMessage { id, request })?;
        let (tx, rx) = bounded(1);
        self.inner.pending.lock().expect("pending lock").insert(
            id,
            Pending {
                sender: tx,
                is_write,
            },
        );
        {
            let mut writer = self.inner.writer.lock().expect("writer lock");
            if let Err(error) = writer.write_all(&line).and_then(|_| writer.flush()) {
                self.inner.pending.lock().expect("pending lock").remove(&id);
                self.inner.connected.store(false, Ordering::SeqCst);
                return Err(if is_write {
                    ClientError::WriteUncertain(format!(
                        "write transport failed after submission; bytes may have reached the device: {error}"
                    ))
                } else {
                    error.into()
                });
            }
        }
        match rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                self.inner.pending.lock().expect("pending lock").remove(&id);
                let reason = format!("no answer within {timeout:?} (request id {id})");
                Err(if is_write {
                    ClientError::WriteUncertain(format!(
                        "{reason}; bytes may have reached the device"
                    ))
                } else {
                    ClientError::Timeout(reason)
                })
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => Err(if is_write {
                ClientError::WriteUncertain(
                    "connection closed before the write answer; bytes may have reached the device"
                        .into(),
                )
            } else {
                ClientError::Disconnected("connection closed".into())
            }),
        }
    }
}

impl std::fmt::Debug for Client {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Client")
            .field("socket", &self.inner.socket)
            .field(
                "client_id",
                &self
                    .inner
                    .hello
                    .lock()
                    .map(|hello| hello.client_id)
                    .unwrap_or(0),
            )
            .field("connected", &self.is_connected())
            .finish()
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.connected.store(false, Ordering::SeqCst);
        if let Ok(writer) = self.writer.lock() {
            let _ = writer.shutdown(std::net::Shutdown::Both);
        }
    }
}

fn read_loop(
    stream: UnixStream,
    pending: PendingMap,
    subscribers: Arc<Mutex<Vec<Sender<Event>>>>,
    connected: Arc<AtomicBool>,
) {
    let mut reader = BufReader::new(stream);
    loop {
        let line = match serial_nexus_protocol::read_line(&mut reader, MAX_MESSAGE_BYTES) {
            Ok(Some(line)) => line,
            Ok(None) => {
                fail(
                    &pending,
                    &subscribers,
                    &connected,
                    "core closed the connection",
                );
                return;
            }
            Err(error) => {
                fail(
                    &pending,
                    &subscribers,
                    &connected,
                    &format!("read error: {error}"),
                );
                return;
            }
        };
        let message: ServerMessage = match serial_nexus_protocol::decode_line(&line) {
            Ok(message) => message,
            Err(error) => {
                fail(
                    &pending,
                    &subscribers,
                    &connected,
                    &format!("bad message: {error}"),
                );
                return;
            }
        };
        match message {
            ServerMessage::Response { id, result } => {
                if let Some(pending) = pending.lock().expect("pending lock").remove(&id) {
                    let _ = pending.sender.send(Ok(result));
                }
            }
            ServerMessage::Error { id, error } => {
                if let Some(pending) = pending.lock().expect("pending lock").remove(&id) {
                    let _ = pending.sender.send(Err(ClientError::from(error)));
                }
            }
            ServerMessage::Event { event } => broadcast_event(&subscribers, event),
        }
    }
}

fn fail(
    pending: &PendingMap,
    subscribers: &Arc<Mutex<Vec<Sender<Event>>>>,
    connected: &Arc<AtomicBool>,
    reason: &str,
) {
    connected.store(false, Ordering::SeqCst);
    for (_, request) in pending.lock().expect("pending lock").drain() {
        let error = if request.is_write {
            ClientError::WriteUncertain(format!(
                "gateway disconnected before the write answer; bytes may have reached the device: {reason}"
            ))
        } else {
            ClientError::Disconnected(reason.to_string())
        };
        let _ = request.sender.send(Err(error));
    }
    let event = Event::TransportClosed {
        reason: reason.to_string(),
    };
    broadcast_event(subscribers, event);
}

fn broadcast_event(subscribers: &Arc<Mutex<Vec<Sender<Event>>>>, event: Event) {
    subscribers
        .lock()
        .expect("subscribers lock")
        .retain(|tx| match tx.try_send(event.clone()) {
            Ok(()) | Err(TrySendError::Full(_)) => true,
            Err(TrySendError::Disconnected(_)) => false,
        });
}

#[cfg(test)]
mod local_socket_peer_tests {
    use super::{ensure_local_peer_uid, ClientError};

    #[test]
    fn local_socket_peer_must_have_the_current_uid() {
        assert!(matches!(
            ensure_local_peer_uid(2000, 1000),
            Err(ClientError::LocalPeerRejected {
                actual: 2000,
                expected: 1000
            })
        ));
        assert!(ensure_local_peer_uid(1000, 1000).is_ok());
    }
}

#[cfg(test)]
mod gateway_absence_tests {
    use super::{absence, ClientError, GatewayConnectError};
    use std::path::PathBuf;

    fn dial(path: PathBuf, kind: std::io::ErrorKind) -> GatewayConnectError {
        GatewayConnectError::dial_failed(path, std::io::Error::from(kind))
    }

    #[test]
    fn only_a_missing_or_stale_socket_proves_no_gateway_is_listening() {
        let directory = tempfile::TempDir::new().expect("tempdir");

        // No socket file at all.
        let missing = directory.path().join("gateway.sock");
        assert!(matches!(
            dial(missing, std::io::ErrorKind::NotFound),
            GatewayConnectError::NotListening { .. }
        ));

        // A missing directory is the ordinary "the terminal never created its
        // runtime directory" case: absent.
        let never_created = directory
            .path()
            .join("runtime")
            .join("serial-nexus")
            .join("gateway.sock");
        assert!(matches!(
            dial(never_created, std::io::ErrorKind::NotFound),
            GatewayConnectError::NotListening { .. }
        ));

        // A symlink to an existing directory is followed normally, so a socket
        // missing inside it is still absent.
        let real = directory.path().join("real");
        std::fs::create_dir(&real).expect("real directory");
        let link = directory.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("directory symlink");
        assert!(matches!(
            dial(link.join("gateway.sock"), std::io::ErrorKind::NotFound),
            GatewayConnectError::NotListening { .. }
        ));

        // A symlink that does not resolve is an invalid configuration wherever
        // it is in the path, not proof that no gateway is configured.
        let dangling_dir = directory.path().join("dangling-dir");
        std::os::unix::fs::symlink(directory.path().join("nowhere"), &dangling_dir)
            .expect("dangling directory symlink");
        let through_dangling = dangling_dir.join("gateway.sock");
        match dial(through_dangling.clone(), std::io::ErrorKind::NotFound) {
            GatewayConnectError::Failed(ClientError::Io(error)) => {
                let text = error.to_string();
                assert!(text.contains("does not resolve"), "{text}");
                assert!(text.contains("dangling-dir"), "names the component: {text}");
            }
            other => panic!("a dangling intermediate symlink must fail closed: {other:?}"),
        }
        assert!(matches!(
            dial(through_dangling, std::io::ErrorKind::ConnectionRefused),
            GatewayConnectError::Failed(ClientError::Io(_))
        ));

        // A symlink loop does not prove absence either.
        let looped = directory.path().join("loop");
        std::os::unix::fs::symlink(&looped, &looped).expect("symlink loop");
        assert!(matches!(
            dial(looped.join("gateway.sock"), std::io::ErrorKind::NotFound),
            GatewayConnectError::Failed(ClientError::Io(_))
        ));

        // A gateway that exited leaves a socket file nobody accepts on.
        let stale = directory.path().join("stale.sock");
        let listener = std::os::unix::net::UnixListener::bind(&stale).expect("bind stale socket");
        drop(listener);
        assert!(matches!(
            dial(stale, std::io::ErrorKind::ConnectionRefused),
            GatewayConnectError::NotListening { .. }
        ));

        // A regular file where the socket should be is a wrong configuration,
        // never proof that the gateway is absent.
        let wrong = directory.path().join("not-a-socket");
        std::fs::write(&wrong, b"").expect("write a regular file");
        assert!(matches!(
            dial(wrong, std::io::ErrorKind::ConnectionRefused),
            GatewayConnectError::Failed(ClientError::Io(_))
        ));

        // A dangling symlink at the final component is an invalid
        // configuration, not a missing gateway: the dial reports NotFound, but
        // something is configured there.
        let dangling = directory.path().join("dangling.sock");
        std::os::unix::fs::symlink(directory.path().join("gone.sock"), &dangling)
            .expect("dangling symlink");
        assert!(matches!(
            dial(dangling.clone(), std::io::ErrorKind::NotFound),
            GatewayConnectError::Failed(ClientError::Io(_))
        ));
        assert!(matches!(
            dial(dangling, std::io::ErrorKind::ConnectionRefused),
            GatewayConnectError::Failed(ClientError::Io(_))
        ));

        // Permission and other dial failures never mean absence either.
        assert!(matches!(
            dial(
                directory.path().join("unreachable.sock"),
                std::io::ErrorKind::PermissionDenied
            ),
            GatewayConnectError::Failed(ClientError::Io(_))
        ));
        assert!(matches!(
            dial(
                PathBuf::from("/nonexistent-parent/gateway.sock"),
                std::io::ErrorKind::NotADirectory
            ),
            GatewayConnectError::Failed(ClientError::Io(_))
        ));
    }

    #[test]
    fn a_metadata_error_is_reported_instead_of_proving_absence() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            // Root can traverse a 000 directory, so there is no metadata error
            // to observe.
            return;
        }
        let directory = tempfile::TempDir::new().expect("tempdir");
        let private = directory.path().join("private");
        std::fs::create_dir(&private).expect("private directory");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o000))
            .expect("make the directory unreadable");
        let socket = private.join("gateway.sock");

        let error = absence(&socket).expect_err("metadata must not be read");
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

        // And the dial failure is reported, never treated as an absent gateway.
        assert!(matches!(
            dial(socket, error.kind()),
            GatewayConnectError::Failed(ClientError::Io(_))
        ));
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700))
            .expect("restore for cleanup");
    }
}
