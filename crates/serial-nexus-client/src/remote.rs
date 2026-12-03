//! Remote (LAN) client for a shared session.
//!
//! A paired client trusts exactly the session's certificate authority and pins
//! the host certificate's SHA-256 fingerprint from the pairing information, so
//! it never accepts a different certificate silently. The pairing credential
//! selects the role on the core side; this client cannot ask for another.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, unbounded, Receiver, Sender, TrySendError};
use ring::rand::SecureRandom;
use rustls::pki_types::{CertificateDer, ServerName};
use serial_nexus_protocol::share::tlsio;
use serial_nexus_protocol::{
    classify_remote_frame, compact_client_tag, compact_transcript, decode_bytes, encode_bytes,
    encode_frame, has_top_level_cx, tags_equal, CompactConfirm, CompactEnrolled, CompactErrorCode,
    CompactFrame, CompactHello, CompactKey, CompactPurpose, CompactRole, DeviceRef, DeviceStatus,
    DevicesResult, Event, FrameDecoder, OpenParams, OpenResult, PairedHost, PairingRole,
    PairingSecret, ProtocolError, ReadParams, ReadResult, RemoteAuth, RemoteAuthResult, Request,
    RequestMessage, ResponseData, ServerMessage, WaitSpec, WriteParams, WriteResult,
    SHARE_PROTOCOL_VERSION,
};

use crate::ClientError;

/// The exact address and port to dial, chosen by the caller (the MCP host's
/// pairing file, or the terminal's sharing UI), not by the pairing data.
///
/// The pairing still has the last word: a server that does not present the
/// paired certificate is refused, and dialling anything other than the paired
/// address is an error rather than a quiet retry somewhere else.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct RemoteEndpoint {
    pub address: IpAddr,
    pub port: u16,
    /// Interface index for scoped IPv6 link-local endpoints.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub scope_id: u32,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

impl RemoteEndpoint {
    /// Parse an IPv4/IPv6 address with an optional numeric IPv6 interface
    /// scope, returning the IP and scope separately for socket construction.
    pub fn parse_address(text: &str) -> Result<(IpAddr, u32), String> {
        serial_nexus_protocol::parse_scoped_ip(text)
    }

    pub fn new(address: IpAddr, port: u16) -> Self {
        Self {
            address,
            port,
            scope_id: 0,
        }
    }

    pub fn with_scope(address: IpAddr, port: u16, scope_id: u32) -> Self {
        Self {
            address,
            port,
            scope_id,
        }
    }

    pub fn from_socket_addr(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(address) => Self::new(IpAddr::V4(*address.ip()), address.port()),
            SocketAddr::V6(address) => Self::with_scope(
                IpAddr::V6(*address.ip()),
                address.port(),
                address.scope_id(),
            ),
        }
    }

    /// IPv4-mapped IPv6 is the same endpoint as its IPv4 form, exactly as the
    /// core treats wildcard checks.
    pub fn canonical_ip(address: IpAddr) -> IpAddr {
        match address {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => address,
            },
            other => other,
        }
    }

    /// The same endpoint with IPv4-mapped IPv6 folded to IPv4, so equality and
    /// ordering treat both spellings as one endpoint.
    pub fn canonical(&self) -> Self {
        Self::with_scope(Self::canonical_ip(self.address), self.port, self.scope_id)
    }

    /// Whether two endpoints name the same host address and port, ignoring
    /// their client-local interface scopes.
    pub fn same_host(&self, other: &Self) -> bool {
        Self::canonical_ip(self.address) == Self::canonical_ip(other.address)
            && self.port == other.port
    }

    /// Refuse addresses no client can mean: port 0, wildcards, multicast and
    /// broadcast.
    pub fn validate(&self) -> Result<(), String> {
        if self.port == 0 {
            return Err("the port must be between 1 and 65535".to_string());
        }
        let address = Self::canonical_ip(self.address);
        serial_nexus_protocol::validate_scope(address, self.scope_id)?;
        if address.is_unspecified() {
            return Err(format!(
                "{address} is a wildcard address; give the host's concrete address"
            ));
        }
        if address.is_multicast() {
            return Err(format!("{address} is a multicast address"));
        }
        if let IpAddr::V4(v4) = address {
            if v4.is_broadcast() {
                return Err(format!("{address} is a broadcast address"));
            }
        }
        Ok(())
    }

    pub fn socket_addr(&self) -> SocketAddr {
        serial_nexus_protocol::scoped_socket_addr(self.address, self.port, self.scope_id)
    }
}

impl fmt::Display for RemoteEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.socket_addr())
    }
}

struct Pending {
    tx: Sender<Result<ResponseData, ClientError>>,
    /// Writes may already have reached the device even when the answer never
    /// arrives, so failures must report uncertainty instead of a plain close.
    is_write: bool,
}

type PendingMap = Arc<Mutex<HashMap<u64, Pending>>>;
type EventSubscribers = Arc<Mutex<Vec<EventSubscriber>>>;

struct EventSubscriber {
    sender: Sender<Event>,
    critical_overflow: Option<Arc<AtomicBool>>,
}

struct Inner {
    outgoing: Sender<Vec<u8>>,
    pending: PendingMap,
    subscribers: EventSubscribers,
    connected: Arc<AtomicBool>,
    /// A handle for closing the socket when the last clone is dropped, so the
    /// reader thread ends promptly.
    tcp: TcpStream,
    auth: RemoteAuthResult,
    pairing_fingerprint: [u8; 32],
    next_id: AtomicU64,
    request_timeout: Duration,
}

/// A connected remote client. Cloning shares the connection.
#[derive(Clone)]
pub struct RemoteClient {
    inner: Arc<Inner>,
}

impl RemoteClient {
    /// Connect to the endpoint named by the pairing information.
    pub fn connect(
        paired: &PairedHost,
        secret: &PairingSecret,
        client_name: Option<String>,
        timeout: Duration,
    ) -> Result<Self, ClientError> {
        Self::connect_to(
            RemoteEndpoint::from_socket_addr(paired.address),
            paired,
            secret,
            client_name,
            timeout,
        )
    }

    /// Connect to an explicitly specified IPv4/IPv6 address and port, verifying
    /// that it is exactly the paired endpoint and that the host proves the
    /// pinned certificate. A mismatch is an error; there is no fallback to the
    /// local core.
    pub fn connect_to(
        endpoint: RemoteEndpoint,
        paired: &PairedHost,
        secret: &PairingSecret,
        client_name: Option<String>,
        timeout: Duration,
    ) -> Result<Self, ClientError> {
        endpoint.validate().map_err(ClientError::EndpointMismatch)?;
        let paired_endpoint = RemoteEndpoint::from_socket_addr(paired.address);
        if !endpoint.same_host(&paired_endpoint) {
            return Err(ClientError::EndpointMismatch(format!(
                "{endpoint} is not the paired endpoint {paired_endpoint}"
            )));
        }
        let address = endpoint.canonical().socket_addr();
        let ca_der = decode_bytes(&paired.ca_cert_der_b64)
            .map_err(|error| ClientError::Tls(format!("bad pairing CA: {error}")))?;
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_der))
            .map_err(|error| ClientError::Tls(format!("bad pairing CA: {error}")))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| ClientError::Tls(error.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();

        let server_name = match paired.host_name.parse::<IpAddr>() {
            Ok(address) => ServerName::IpAddress(address.into()),
            Err(_) => ServerName::try_from(paired.host_name.clone())
                .map_err(|_| ClientError::HostRejected("invalid pairing host name".into()))?,
        };

        let mut tcp = TcpStream::connect_timeout(&address, timeout)?;
        tcp.set_nodelay(true)?;
        tcp.set_read_timeout(Some(Duration::from_millis(50)))?;
        tcp.set_write_timeout(Some(Duration::from_millis(50)))?;
        let mut connection = rustls::Connection::Client(
            rustls::ClientConnection::new(config.into(), server_name)
                .map_err(|error| ClientError::Tls(error.to_string()))?,
        );

        let deadline = Instant::now() + timeout;
        let mut decoder = FrameDecoder::new();
        tlsio::handshake(&mut connection, &mut tcp, deadline, &mut decoder)
            .map_err(|error| ClientError::Tls(format!("TLS handshake failed: {error}")))?;

        // Host authentication: the pairing pinned this exact leaf certificate.
        let presented = connection
            .peer_certificates()
            .and_then(|certs| certs.first())
            .map(|cert| cert.as_ref().to_vec())
            .ok_or_else(|| ClientError::HostRejected("the host presented no certificate".into()))?;
        let fingerprint = hex(&sha256(&presented));
        if fingerprint != paired.host_cert_fingerprint_sha256 {
            return Err(ClientError::HostRejected(
                "the host certificate does not match the pairing fingerprint".into(),
            ));
        }

        let auth = RemoteAuth {
            credential: secret.credential.clone(),
            protocol: SHARE_PROTOCOL_VERSION,
            client: client_name.map(|name| serial_nexus_protocol::ClientInfo {
                kind: match secret.role {
                    PairingRole::Human => serial_nexus_protocol::ClientKind::Human,
                    PairingRole::Ai => serial_nexus_protocol::ClientKind::Ai,
                },
                name: Some(name),
            }),
        };
        let frame = encode_frame(&auth)?;
        tlsio::write_frame(&mut connection, &mut tcp, &frame, deadline)?;

        let body = loop {
            if let Some(body) = decoder.next_frame()? {
                break body;
            }
            if Instant::now() >= deadline {
                return Err(ClientError::Authentication(
                    "the host did not answer authentication in time".into(),
                ));
            }
            match tlsio::pump(&mut connection, &mut tcp, &mut decoder) {
                Ok(tlsio::TlsRead::Closed) => {
                    return Err(ClientError::Authentication(
                        "the host closed the connection during authentication".into(),
                    ))
                }
                Ok(_) => {}
                Err(error) => {
                    return Err(ClientError::Authentication(format!(
                        "authentication failed: {error}"
                    )))
                }
            }
        };
        if has_top_level_cx(&body) {
            return Err(ClientError::Protocol(ProtocolError::CompactAfterAuth));
        }
        let auth: RemoteAuthResult =
            serde_json::from_slice(&body).map_err(|error| ClientError::Protocol(error.into()))?;
        if auth.protocol != SHARE_PROTOCOL_VERSION {
            return Err(ClientError::UnsupportedProtocol {
                core: auth.protocol,
                client: SHARE_PROTOCOL_VERSION,
            });
        }
        // The host derives the role from the credential it matched. A different
        // role means this credential is not the one the pairing said it is, so
        // the connection is not the one that was authorized.
        if auth.role != secret.role {
            return Err(ClientError::Authentication(format!(
                "the host authenticated this connection as {:?}, but the pairing credential is for {:?}",
                auth.role, secret.role
            )));
        }

        let pairing_fingerprint = pairing_fingerprint(endpoint, paired, secret);
        finish_connection(connection, tcp, decoder, auth, pairing_fingerprint, timeout)
    }

    /// Connect with a compact key: TLS 1.3 only, exporter-bound mutual proof,
    /// no certificate trust anchor (the host proof is the authentication).
    pub fn connect_compact(
        endpoint: RemoteEndpoint,
        key: &CompactKey,
        timeout: Duration,
    ) -> Result<Self, ClientError> {
        let (connection, tcp, decoder, auth) = compact_handshake(
            endpoint,
            key,
            CompactRole::Human,
            CompactPurpose::Session,
            timeout,
        )?;
        let auth: RemoteAuthResult = serde_json::from_slice(&auth)
            .map_err(|_| ClientError::Protocol(ProtocolError::InvalidCompactPayload))?;
        if auth.protocol != SHARE_PROTOCOL_VERSION {
            return Err(ClientError::UnsupportedProtocol {
                core: auth.protocol,
                client: SHARE_PROTOCOL_VERSION,
            });
        }
        if auth.role != PairingRole::Human {
            return Err(ClientError::Authentication(
                "the host did not authenticate this compact key as human".into(),
            ));
        }
        let fingerprint = compact_fingerprint(endpoint, key);
        finish_connection(connection, tcp, decoder, auth, fingerprint, timeout)
    }

    pub fn auth(&self) -> &RemoteAuthResult {
        &self.inner.auth
    }

    /// Limits the paired host reported for this connection.
    pub fn limits(&self) -> &serial_nexus_protocol::Limits {
        &self.inner.auth.limits
    }

    pub fn role(&self) -> PairingRole {
        self.inner.auth.role
    }

    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::SeqCst)
    }

    /// Whether this live connection was established with this exact endpoint
    /// and pairing. Only a one-way digest is retained, not the credential.
    pub fn matches_pairing(
        &self,
        endpoint: RemoteEndpoint,
        paired: &PairedHost,
        secret: &PairingSecret,
    ) -> bool {
        self.inner.pairing_fingerprint == pairing_fingerprint(endpoint, paired, secret)
    }

    /// Whether this live compact connection used this exact endpoint and key.
    pub fn matches_compact_pairing(&self, endpoint: RemoteEndpoint, key: &CompactKey) -> bool {
        self.inner.pairing_fingerprint == compact_fingerprint(endpoint, key)
    }

    pub fn list_devices(&self) -> Result<DevicesResult, ClientError> {
        match self.request(Request::ListDevices, self.inner.request_timeout)? {
            ResponseData::Devices(devices) => Ok(devices),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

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
            self.inner.request_timeout,
        )? {
            ResponseData::Opened(opened) => Ok(opened),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Close the transport immediately; used when a request is blocked.
    #[doc(hidden)]
    pub fn shutdown_transport(&self) {
        self.inner
            .connected
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let _ = self.inner.tcp.shutdown(std::net::Shutdown::Both);
    }

    pub fn close(&self, device_id: u64) -> Result<(), ClientError> {
        match self.request(
            Request::Close(DeviceRef { device_id }),
            self.inner.request_timeout,
        )? {
            ResponseData::Closed => Ok(()),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    pub fn read(&self, device_id: u64, lines: Option<usize>) -> Result<ReadResult, ClientError> {
        match self.request(
            Request::Read(ReadParams { device_id, lines }),
            self.inner.request_timeout,
        )? {
            ResponseData::Read(read) => Ok(read),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    pub fn write_bytes(
        &self,
        device_id: u64,
        data: &[u8],
        wait: Option<WaitSpec>,
    ) -> Result<WriteResult, ClientError> {
        let wait_ms = wait
            .as_ref()
            .and_then(|spec| spec.timeout_ms)
            .unwrap_or(self.inner.auth.limits.write_default_timeout_ms)
            .min(self.inner.auth.limits.write_max_timeout_ms);
        let timeout = self.inner.request_timeout + Duration::from_millis(wait_ms);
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

    pub fn status(&self, device_id: u64) -> Result<DeviceStatus, ClientError> {
        match self.request(
            Request::Status(DeviceRef { device_id }),
            self.inner.request_timeout,
        )? {
            ResponseData::Status(status) => Ok(status),
            other => Err(ClientError::UnexpectedResponse(format!("{other:?}"))),
        }
    }

    /// Number of requests awaiting an answer. Exposed for tests that assert
    /// rejected requests do not leak bookkeeping.
    #[doc(hidden)]
    pub fn pending_request_count(&self) -> usize {
        self.inner.pending.lock().expect("pending lock").len()
    }

    pub fn subscribe(&self) -> Receiver<Event> {
        let (tx, rx) = unbounded();
        self.inner
            .subscribers
            .lock()
            .expect("subscribers lock")
            .push(EventSubscriber {
                sender: tx,
                critical_overflow: None,
            });
        rx
    }

    /// Subscribe with a bounded queue. A peer that floods events fills the
    /// queue; further events are dropped for this subscriber instead of growing
    /// memory without limit or blocking the reader thread.
    pub fn subscribe_bounded(&self, capacity: usize) -> Receiver<Event> {
        self.subscribe_bounded_with_overflow(capacity).0
    }

    /// Like `subscribe_bounded`, and signals when a lifecycle event such as
    /// `DeviceClosed` could not be queued and must be reconciled by the caller.
    pub fn subscribe_bounded_with_overflow(
        &self,
        capacity: usize,
    ) -> (Receiver<Event>, Arc<AtomicBool>) {
        let (tx, rx) = bounded(capacity.max(1));
        let critical_overflow = Arc::new(AtomicBool::new(false));
        self.inner
            .subscribers
            .lock()
            .expect("subscribers lock")
            .push(EventSubscriber {
                sender: tx,
                critical_overflow: Some(Arc::clone(&critical_overflow)),
            });
        (rx, critical_overflow)
    }

    fn request(&self, request: Request, timeout: Duration) -> Result<ResponseData, ClientError> {
        if !self.is_connected() {
            return Err(ClientError::Disconnected("not connected".into()));
        }
        let id = self.inner.next_id.fetch_add(1, Ordering::SeqCst);
        let is_write = matches!(request, Request::Write(_));
        // Encode first: a rejected request must not leave a pending entry.
        let frame = encode_frame(&RequestMessage { id, request })?;
        let (tx, rx) = bounded(1);
        self.inner
            .pending
            .lock()
            .expect("pending lock")
            .insert(id, Pending { tx, is_write });
        if self.inner.outgoing.send(frame).is_err() {
            let pending = self.inner.pending.lock().expect("pending lock").remove(&id);
            if pending.is_some_and(|pending| pending.is_write) {
                return Err(ClientError::WriteUncertain(
                    "the connection ended before the write was acknowledged; the bytes may already have reached the device and were not replayed".into(),
                ));
            }
            return Err(ClientError::Disconnected("connection thread ended".into()));
        }
        match rx.recv_timeout(timeout) {
            Ok(result) => result,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                // Use the request kind captured before dispatch. The dispatcher
                // may have removed the pending entry just before sending the
                // answer; consulting only the removed entry would misclassify
                // this write as an ordinary timeout.
                let _ = self.inner.pending.lock().expect("pending lock").remove(&id);
                if is_write {
                    Err(ClientError::WriteUncertain(format!(
                        "no answer within {timeout:?} (request id {id}); the bytes may already have reached the device and were not replayed"
                    )))
                } else {
                    Err(ClientError::Timeout(format!(
                        "no answer within {timeout:?} (request id {id})"
                    )))
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                if is_write {
                    Err(ClientError::WriteUncertain(format!(
                        "no answer (request id {id}); the bytes may already have reached the device and were not replayed"
                    )))
                } else {
                    Err(ClientError::Disconnected("remote connection closed".into()))
                }
            }
        }
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.connected.store(false, Ordering::SeqCst);
        let _ = self.tcp.shutdown(std::net::Shutdown::Both);
    }
}

impl std::fmt::Debug for RemoteClient {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RemoteClient")
            .field("role", &self.role())
            .field("connected", &self.is_connected())
            .finish()
    }
}

fn connection_loop(
    mut connection: rustls::Connection,
    mut tcp: TcpStream,
    outgoing: Receiver<Vec<u8>>,
    mut decoder: FrameDecoder,
    pending: PendingMap,
    subscribers: EventSubscribers,
    connected: Arc<AtomicBool>,
) {
    loop {
        while let Ok(frame) = outgoing.try_recv() {
            let deadline = Instant::now() + Duration::from_secs(30);
            if tlsio::write_frame(&mut connection, &mut tcp, &frame, deadline).is_err() {
                let _ = tcp.shutdown(std::net::Shutdown::Both);
                fail(&pending, &subscribers, &connected, "write failed");
                return;
            }
        }
        loop {
            match decoder.next_frame() {
                Ok(Some(body)) => match decode_server_message(&body) {
                    Ok(message) => dispatch(message, &pending, &subscribers),
                    Err(error) => {
                        let _ = tcp.shutdown(std::net::Shutdown::Both);
                        fail(&pending, &subscribers, &connected, &error.to_string());
                        return;
                    }
                },
                Ok(None) => break,
                Err(error) => {
                    let _ = tcp.shutdown(std::net::Shutdown::Both);
                    fail(&pending, &subscribers, &connected, &error.to_string());
                    return;
                }
            }
        }
        match tlsio::pump(&mut connection, &mut tcp, &mut decoder) {
            Ok(tlsio::TlsRead::Closed) => {
                let _ = tcp.shutdown(std::net::Shutdown::Both);
                fail(
                    &pending,
                    &subscribers,
                    &connected,
                    "host closed the connection",
                );
                return;
            }
            Ok(_) => {}
            Err(error) => {
                let _ = tcp.shutdown(std::net::Shutdown::Both);
                fail(&pending, &subscribers, &connected, &error.to_string());
                return;
            }
        }
    }
}

fn decode_server_message(body: &[u8]) -> Result<ServerMessage, ClientError> {
    if has_top_level_cx(body) {
        return Err(ClientError::Protocol(ProtocolError::CompactAfterAuth));
    }
    serde_json::from_slice(body).map_err(|error| ClientError::Protocol(error.into()))
}

fn dispatch(message: ServerMessage, pending: &PendingMap, subscribers: &EventSubscribers) {
    match message {
        ServerMessage::Response { id, result } => {
            if let Some(pending) = pending.lock().expect("pending lock").remove(&id) {
                let _ = pending.tx.send(Ok(result));
            }
        }
        ServerMessage::Error { id, error } => {
            if let Some(pending) = pending.lock().expect("pending lock").remove(&id) {
                let _ = pending.tx.send(Err(ClientError::from(error)));
            }
        }
        ServerMessage::Event { event } => send_event_to_subscribers(subscribers, event),
    }
}

fn fail(
    pending: &PendingMap,
    subscribers: &EventSubscribers,
    connected: &AtomicBool,
    reason: &str,
) {
    connected.store(false, Ordering::SeqCst);
    for (_, pending) in pending.lock().expect("pending lock").drain() {
        let error = if pending.is_write {
            ClientError::WriteUncertain(format!(
                "{reason}; the bytes may already have reached the device and were not replayed"
            ))
        } else {
            ClientError::Disconnected(reason.to_string())
        };
        let _ = pending.tx.send(Err(error));
    }
    let event = Event::TransportClosed {
        reason: reason.to_string(),
    };
    send_event_to_subscribers(subscribers, event);
}

fn send_event_to_subscribers(subscribers: &EventSubscribers, event: Event) {
    subscribers
        .lock()
        .expect("subscribers lock")
        .retain(
            |subscriber| match subscriber.sender.try_send(event.clone()) {
                Ok(()) => true,
                Err(TrySendError::Full(_)) => {
                    if matches!(event, Event::DeviceClosed { .. }) {
                        if let Some(overflow) = &subscriber.critical_overflow {
                            overflow.store(true, Ordering::SeqCst);
                        }
                    }
                    true
                }
                Err(TrySendError::Disconnected(_)) => false,
            },
        );
}

/// The private accept-any-certificate verifier. It is reachable only from the
/// compact entry points; `connect_to` keeps the CA + pin path unchanged.
#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn compact_fingerprint(endpoint: RemoteEndpoint, key: &CompactKey) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(b"SerialNexus compact fingerprint v1");
    context.update(endpoint.to_string().as_bytes());
    // The key itself is never retained; only this one-way digest.
    context.update(key.as_bytes());
    let digest = context.finish();
    let mut output = [0u8; 32];
    output.copy_from_slice(digest.as_ref());
    output
}

fn finish_connection(
    connection: rustls::Connection,
    tcp: TcpStream,
    decoder: FrameDecoder,
    auth: RemoteAuthResult,
    pairing_fingerprint: [u8; 32],
    timeout: Duration,
) -> Result<RemoteClient, ClientError> {
    let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
    let subscribers: EventSubscribers = Arc::new(Mutex::new(Vec::new()));
    let connected = Arc::new(AtomicBool::new(true));
    let (outgoing, outgoing_rx) = unbounded::<Vec<u8>>();
    let drop_handle = tcp.try_clone()?;
    {
        let pending = Arc::clone(&pending);
        let subscribers = Arc::clone(&subscribers);
        let connected = Arc::clone(&connected);
        std::thread::Builder::new()
            .name("serial-nexus-remote-reader".into())
            .spawn(move || {
                connection_loop(
                    connection,
                    tcp,
                    outgoing_rx,
                    decoder,
                    pending,
                    subscribers,
                    connected,
                )
            })
            .map_err(|error| ClientError::Disconnected(error.to_string()))?;
    }
    Ok(RemoteClient {
        inner: Arc::new(Inner {
            outgoing,
            pending,
            subscribers,
            connected,
            tcp: drop_handle,
            auth,
            pairing_fingerprint,
            next_id: AtomicU64::new(1),
            request_timeout: timeout,
        }),
    })
}

/// Read one compact frame within the one absolute deadline, mapping a host
/// error frame to a final client error (no retry, no fallback).
fn read_compact_frame(
    connection: &mut rustls::Connection,
    tcp: &mut TcpStream,
    decoder: &mut FrameDecoder,
    deadline: Instant,
) -> Result<CompactFrame, ClientError> {
    // Malformed/oversized compact envelopes grant no diagnostic beyond EOF.
    // In particular an unauthenticated error must not become a distinct
    // user-visible outcome unless it passes the complete compact schema.
    let plain_close = || {
        ClientError::Authentication(
            "the host closed the connection during the compact exchange".into(),
        )
    };
    let body = loop {
        if Instant::now() >= deadline {
            return Err(ClientError::Authentication(
                "the host did not answer the compact exchange in time".into(),
            ));
        }
        if let Some(body) = decoder.next_frame().map_err(|_| plain_close())? {
            break body;
        }
        match tlsio::pump(connection, tcp, decoder) {
            Ok(tlsio::TlsRead::Closed) => return Err(plain_close()),
            Ok(_) => {}
            Err(error) => {
                return Err(ClientError::Authentication(format!(
                    "compact exchange failed: {error}"
                )))
            }
        }
    };
    let Some(frame) = classify_remote_frame(&body).map_err(|_| plain_close())? else {
        return Err(ClientError::Authentication(
            "the host did not answer with a compact frame".into(),
        ));
    };
    if let CompactFrame::Error(error) = &frame {
        return Err(match error.code {
            CompactErrorCode::Paused => ClientError::Authentication(format!(
                "compact pairing is paused; try again in {} s",
                error.retry_after_seconds.unwrap_or(60)
            )),
            CompactErrorCode::Refused => ClientError::Authentication(
                "the host refused the compact key; check the key and address".into(),
            ),
            CompactErrorCode::Unsupported => {
                ClientError::Authentication("the host does not support compact pairing".into())
            }
        });
    }
    Ok(frame)
}

fn write_compact(
    connection: &mut rustls::Connection,
    tcp: &mut TcpStream,
    message: &impl serde::Serialize,
    deadline: Instant,
) -> Result<(), ClientError> {
    let frame = encode_frame(message)?;
    tlsio::write_frame(connection, tcp, &frame, deadline)
        .map_err(|error| ClientError::Authentication(format!("compact write failed: {error}")))
}

/// The one compact client TLS configuration: TLS 1.3 only, the private
/// accept-any-certificate verifier, and resumption disabled so every compact
/// connection runs a full handshake and a fresh exporter-bound proof.
fn compact_client_config() -> Result<Arc<rustls::ClientConfig>, ClientError> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| ClientError::Tls(error.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(config))
}

/// The compact handshake. Returns the still-open connection, its TCP stream,
/// its decoder and the authenticated payload octets. The payload is parsed by
/// the caller for its capability: a session result carries the client id, an
/// enrollment result carries the paired host and Long AI credential instead.
fn compact_handshake(
    endpoint: RemoteEndpoint,
    key: &CompactKey,
    role: CompactRole,
    purpose: CompactPurpose,
    timeout: Duration,
) -> Result<(rustls::Connection, TcpStream, FrameDecoder, Vec<u8>), ClientError> {
    endpoint.validate().map_err(ClientError::EndpointMismatch)?;
    // The design fixes one absolute five-second exchange deadline; a caller
    // may ask for less, never more.
    let timeout = timeout.min(Duration::from_secs(5));
    let address = endpoint.canonical().socket_addr();
    let config = compact_client_config()?;
    let server_name = ServerName::IpAddress(RemoteEndpoint::canonical_ip(endpoint.address).into());
    let mut tcp = TcpStream::connect_timeout(&address, timeout)?;
    tcp.set_nodelay(true)?;
    tcp.set_read_timeout(Some(Duration::from_millis(50)))?;
    tcp.set_write_timeout(Some(Duration::from_millis(50)))?;
    let mut connection = rustls::Connection::Client(
        rustls::ClientConnection::new(config, server_name)
            .map_err(|error| ClientError::Tls(error.to_string()))?,
    );
    let deadline = Instant::now() + timeout;
    let mut decoder = FrameDecoder::new();
    tlsio::handshake(&mut connection, &mut tcp, deadline, &mut decoder)
        .map_err(|error| ClientError::Tls(format!("TLS handshake failed: {error}")))?;
    if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(ClientError::Tls("compact pairing requires TLS 1.3".into()));
    }
    let ekm = connection
        .export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", Some(b""))
        .map_err(|error| ClientError::Tls(format!("no exporter: {error}")))?;

    let mut nc = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut nc)
        .map_err(|_| ClientError::Authentication("no system randomness".into()))?;
    let hello = CompactHello::new(nc, role, purpose, None);
    write_compact(&mut connection, &mut tcp, &hello, deadline)?;
    let challenge = match read_compact_frame(&mut connection, &mut tcp, &mut decoder, deadline)? {
        CompactFrame::Challenge(challenge) => challenge,
        _ => {
            return Err(ClientError::Authentication(
                "the host did not send a compact challenge".into(),
            ))
        }
    };
    let ns = challenge.nonce().ok_or_else(|| {
        ClientError::Authentication("the host sent an invalid compact nonce".into())
    })?;
    let transcript = compact_transcript(role, purpose, &nc, &ns, &ekm);
    let client_tag = compact_client_tag(key, role, purpose, &transcript);
    let confirm = CompactConfirm::new(client_tag);
    write_compact(&mut connection, &mut tcp, &confirm, deadline)?;
    let result = match read_compact_frame(&mut connection, &mut tcp, &mut decoder, deadline)? {
        CompactFrame::Result(result) => result,
        _ => {
            return Err(ClientError::Authentication(
                "the host did not send a compact result".into(),
            ))
        }
    };
    let host_tag = result.tag().ok_or_else(|| {
        ClientError::Authentication("the host sent an invalid compact tag".into())
    })?;
    let payload = result
        .payload()
        .and_then(|payload| payload)
        .ok_or_else(|| ClientError::Authentication("the host sent no payload".into()))?;
    // Verify before parsing or trusting anything in the payload.
    let expected = serial_nexus_protocol::compact_host_tag(
        key,
        role,
        purpose,
        &transcript,
        &client_tag,
        &payload,
    );
    if !tags_equal(&host_tag, &expected) {
        return Err(ClientError::HostRejected(
            "the compact host proof did not verify".into(),
        ));
    }
    Ok((connection, tcp, decoder, payload))
}

/// Enroll this terminal as an AI peer with a compact key. Returns the verified
/// host information and the normal session AI credential; nothing is saved.
pub fn enroll_compact_ai(
    endpoint: RemoteEndpoint,
    key: &CompactKey,
    timeout: Duration,
) -> Result<CompactEnrolled, ClientError> {
    let (_connection, _tcp, _decoder, payload) = compact_handshake(
        endpoint,
        key,
        CompactRole::Ai,
        CompactPurpose::Enroll,
        timeout,
    )?;
    let enrolled: CompactEnrolled = serde_json::from_slice(&payload)
        .map_err(|_| ClientError::Protocol(ProtocolError::InvalidCompactPayload))?;
    enrolled.validate().map_err(|_| {
        ClientError::Authentication("the host sent an invalid compact enrollment".into())
    })?;
    Ok(enrolled)
}

fn pairing_fingerprint(
    endpoint: RemoteEndpoint,
    paired: &PairedHost,
    secret: &PairingSecret,
) -> [u8; 32] {
    let endpoint = endpoint.to_string();
    let paired_address = paired.address.to_string();
    let role = match secret.role {
        PairingRole::Human => b"human".as_slice(),
        PairingRole::Ai => b"ai".as_slice(),
    };
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(b"SerialNexus pairing fingerprint v1");
    for part in [
        endpoint.as_bytes(),
        paired_address.as_bytes(),
        paired.host_name.as_bytes(),
        paired.ca_cert_der_b64.as_bytes(),
        paired.host_cert_fingerprint_sha256.as_bytes(),
        role,
        secret.credential.as_bytes(),
    ] {
        context.update(&(part.len() as u64).to_be_bytes());
        context.update(part);
    }
    let digest = context.finish();
    let mut fingerprint = [0; 32];
    fingerprint.copy_from_slice(digest.as_ref());
    fingerprint
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_fingerprint_distinguishes_credentials_and_endpoints() {
        let paired = PairedHost {
            address: "192.0.2.10:7000".parse().unwrap(),
            host_name: "192.0.2.10".into(),
            ca_cert_der_b64: "ca".into(),
            host_cert_fingerprint_sha256: "fingerprint".into(),
        };
        let secret = PairingSecret {
            role: PairingRole::Human,
            credential: "first".into(),
        };
        let endpoint = RemoteEndpoint::from_socket_addr(paired.address);
        let original = pairing_fingerprint(endpoint, &paired, &secret);
        let changed_secret = PairingSecret {
            credential: "second".into(),
            ..secret.clone()
        };
        assert_ne!(
            original,
            pairing_fingerprint(endpoint, &paired, &changed_secret)
        );
        assert_ne!(
            original,
            pairing_fingerprint(
                RemoteEndpoint::new("192.0.2.11".parse().unwrap(), 7000),
                &paired,
                &secret
            )
        );
    }

    #[test]
    fn a_dropped_device_closed_event_sets_the_overflow_signal() {
        let (tx, rx) = bounded(1);
        let overflow = Arc::new(AtomicBool::new(false));
        let subscribers = Arc::new(Mutex::new(vec![EventSubscriber {
            sender: tx,
            critical_overflow: Some(Arc::clone(&overflow)),
        }]));
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        dispatch(
            ServerMessage::Event {
                event: Event::TransportClosed {
                    reason: "queued".into(),
                },
            },
            &pending,
            &subscribers,
        );
        dispatch(
            ServerMessage::Event {
                event: Event::DeviceClosed {
                    device_id: 7,
                    path: "/dev/ttyUSB0".into(),
                    reason: "unplugged".into(),
                },
            },
            &pending,
            &subscribers,
        );

        assert!(overflow.load(Ordering::SeqCst));
        assert_eq!(subscribers.lock().expect("subscribers lock").len(), 1);
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn scoped_ipv6_socket_addresses_keep_their_interface_index() {
        let socket: SocketAddr = "[fe80::1%3]:7331".parse().expect("scoped socket address");
        let endpoint = RemoteEndpoint::from_socket_addr(socket);
        assert_eq!(endpoint.scope_id, 3);
        assert_eq!(endpoint.socket_addr(), socket);
        assert!(endpoint.validate().is_ok());
    }

    #[test]
    fn a_full_bounded_subscriber_drops_events_without_blocking_or_unsubscribing() {
        let (tx, rx) = bounded(1);
        let subscribers = Arc::new(Mutex::new(vec![EventSubscriber {
            sender: tx,
            critical_overflow: None,
        }]));
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        for reason in ["first", "dropped"] {
            dispatch(
                ServerMessage::Event {
                    event: Event::TransportClosed {
                        reason: reason.into(),
                    },
                },
                &pending,
                &subscribers,
            );
        }
        assert_eq!(
            subscribers.lock().expect("subscribers lock").len(),
            1,
            "a full subscriber remains active after dropping an event"
        );
        match rx.try_recv().expect("the first event") {
            Event::TransportClosed { reason } => assert_eq!(reason, "first"),
            other => panic!("unexpected event {other:?}"),
        }
        dispatch(
            ServerMessage::Event {
                event: Event::TransportClosed {
                    reason: "resumed".into(),
                },
            },
            &pending,
            &subscribers,
        );
        match rx.try_recv().expect("delivery resumes after draining") {
            Event::TransportClosed { reason } => assert_eq!(reason, "resumed"),
            other => panic!("unexpected event {other:?}"),
        }
    }
}

#[cfg(test)]
mod compact_config_tests {
    use super::*;

    #[test]
    fn the_compact_tls_config_disables_resumption() {
        let config = compact_client_config().expect("config");
        assert!(
            format!("{:?}", config.resumption).contains("Disabled"),
            "every compact connection must be a full handshake: {:?}",
            config.resumption
        );
    }
}

#[cfg(test)]
mod post_auth_discriminator_tests {
    use super::*;

    #[test]
    fn post_auth_compact_hybrids_are_rejected_on_both_decoders() {
        let hybrid = br#"{"type":"event","event":"device_output","device_id":1,"data_b64":"","cx":"e","v":2,"code":"refused"}"#;
        assert!(matches!(
            decode_server_message(hybrid),
            Err(ClientError::Protocol(ProtocolError::CompactAfterAuth))
        ));
        assert!(!has_top_level_cx(
            br#"{"credential":"x","protocol":1,"ignored":null}"#
        ));
        assert!(has_top_level_cx(
            br#"{"credential":"x","protocol":1,"cx":"e"}"#
        ));
    }
}
