//! Opt-in LAN sharing: session allowlist, pairing credentials, TLS listener and
//! the remote-connection handler.
//!
//! A [`SharingSession`] exists only while the local owner connection that
//! started it is alive, and only for one concrete bind address. It owns an
//! in-memory allowlist of detected device identities, two fresh pairing
//! credentials (one human, one AI) and a per-session TLS certificate
//! authority. Remote requests reach the same engine as local clients, so the
//! allowlist, role and write-control rules apply to every operation, not just
//! to what a UI happens to show.

mod tls;

use std::collections::BTreeMap;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::{bounded, unbounded, Sender};
use ring::rand::SecureRandom;
use serial_nexus_protocol::share::tlsio;
use serial_nexus_protocol::{
    classify_remote_frame, decode_bytes, encode_bytes, encode_frame, has_top_level_cx, CompactAuth,
    CompactChallenge, CompactError, CompactFrame, CompactHello, CompactKey, CompactPurpose,
    CompactResult, CompactRole, ErrorBody, ErrorCode, FrameDecoder, PairedHost, PairingRole,
    PairingSecret, RemoteAuth, RemoteAuthResult, RemoteRequestMessage, ResponseData, ServerMessage,
    ShareSessionInfo, ShareStartParams, SharedDevice, SharingSnapshot, MAX_REMOTE_CONNECTIONS,
    MAX_REMOTE_FRAME_BYTES, MAX_SHARED_DEVICES, SHARE_PROTOCOL_VERSION,
};

use crate::device::DeviceIdentity;
use crate::engine::{CompactAuthOutcome, Engine, PendingWrite, WriteStart};

/// Opt-in integration-test hooks to pin nonces or run the no-exporter control.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod compact_test_hooks {
    use std::sync::{Mutex, OnceLock};

    #[derive(Clone, Default)]
    pub struct Hooks {
        pub host_nonce: Option<[u8; 16]>,
        pub omit_exporter: bool,
    }

    fn hooks() -> &'static Mutex<Hooks> {
        static HOOKS: OnceLock<Mutex<Hooks>> = OnceLock::new();
        HOOKS.get_or_init(|| Mutex::new(Hooks::default()))
    }

    pub fn set(host_nonce: Option<[u8; 16]>, omit_exporter: bool) {
        *hooks().lock().expect("compact test hooks") = Hooks {
            host_nonce,
            omit_exporter,
        };
    }

    pub fn clear() {
        set(None, false);
    }

    pub(crate) fn host_nonce() -> Option<[u8; 16]> {
        hooks().lock().expect("compact test hooks").host_nonce
    }

    pub(crate) fn omit_exporter() -> bool {
        hooks().lock().expect("compact test hooks").omit_exporter
    }
}

/// Observe actual negotiated TLS state at the real listener, before any gate.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod tls_test_hooks {
    use std::sync::{mpsc::Sender, Mutex};

    pub type Negotiated = (
        Option<rustls::HandshakeKind>,
        Option<rustls::ProtocolVersion>,
    );
    static OBSERVER: Mutex<Option<(Sender<Negotiated>, usize)>> = Mutex::new(None);

    pub fn observe_next_handshakes(sender: Sender<Negotiated>, count: usize) {
        assert!(count > 0, "handshake observation count must be positive");
        *OBSERVER.lock().expect("TLS observer") = Some((sender, count));
    }

    pub(crate) fn negotiated(connection: &rustls::Connection) {
        let mut observer = OBSERVER.lock().expect("TLS observer");
        if let Some((sender, remaining)) = observer.as_mut() {
            let _ = sender.send((connection.handshake_kind(), connection.protocol_version()));
            *remaining -= 1;
            if *remaining == 0 {
                *observer = None;
            }
        }
    }
}

fn fresh_host_nonce() -> Result<[u8; 16], ()> {
    #[cfg(feature = "test-hooks")]
    if let Some(pinned) = compact_test_hooks::host_nonce() {
        return Ok(pinned);
    }
    let mut nonce = [0u8; 16];
    loop {
        ring::rand::SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| ())?;
        if nonce != [0u8; 16] {
            return Ok(nonce);
        }
    }
}

/// Bind a sharing listener with `SO_REUSEADDR`, so stopping and restarting a
/// session on the same port works even while an old accepted socket is still
/// finishing its close (or in `TIME_WAIT`). Without it the kernel answers
/// `EADDRINUSE` for a rapid restart on the same port.
fn bind_reusing_address(address: SocketAddr) -> std::io::Result<TcpListener> {
    use nix::sys::socket::{
        bind, listen, setsockopt, socket, sockopt::ReuseAddr, AddressFamily, Backlog, SockFlag,
        SockType, SockaddrIn, SockaddrIn6,
    };
    use std::os::fd::AsRawFd;

    let family = if address.is_ipv4() {
        AddressFamily::Inet
    } else {
        AddressFamily::Inet6
    };
    let fd = socket(family, SockType::Stream, SockFlag::SOCK_CLOEXEC, None)
        .map_err(std::io::Error::from)?;
    setsockopt(&fd, ReuseAddr, &true).map_err(std::io::Error::from)?;
    match address {
        SocketAddr::V4(address) => bind(fd.as_raw_fd(), &SockaddrIn::from(address)),
        SocketAddr::V6(address) => bind(fd.as_raw_fd(), &SockaddrIn6::from(address)),
    }
    .map_err(std::io::Error::from)?;
    listen(&fd, Backlog::new(128).map_err(std::io::Error::from)?).map_err(std::io::Error::from)?;
    Ok(TcpListener::from(fd))
}

/// Bounded sharing defaults, taken from [`crate::CoreConfig`].
#[derive(Clone, Debug)]
pub struct ShareLimits {
    pub handshake_timeout: Duration,
    pub auth_timeout: Duration,
    pub max_connections: usize,
    pub max_pending_writes: usize,
}

impl Default for ShareLimits {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(serial_nexus_protocol::HANDSHAKE_TIMEOUT_SECS),
            auth_timeout: Duration::from_secs(serial_nexus_protocol::AUTH_TIMEOUT_SECS),
            max_connections: MAX_REMOTE_CONNECTIONS,
            max_pending_writes: serial_nexus_protocol::MAX_PENDING_REMOTE_WRITES,
        }
    }
}

#[derive(Clone)]
struct Credential {
    digest: [u8; 32],
    role: PairingRole,
}

impl Credential {
    fn generate(role: PairingRole) -> Result<(Self, String), String> {
        let mut bytes = [0u8; 32];
        ring::rand::SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| "could not obtain system randomness".to_string())?;
        let credential = encode_bytes(&bytes);
        Ok((
            Self {
                digest: tls::sha256(credential.as_bytes()),
                role,
            },
            credential,
        ))
    }

    /// Constant-time check: the role comes from which stored credential
    /// matched, never from what the client claims.
    fn matches(&self, presented: &str) -> bool {
        let digest = tls::sha256(presented.as_bytes());
        use subtle::ConstantTimeEq;
        digest.ct_eq(&self.digest).into()
    }
}

struct RemoteSocket {
    stream: TcpStream,
    authenticated: bool,
    client_id: Option<u64>,
}

/// One consistent snapshot of a session's security material and epoch.
///
/// Readers take one `RwLock` read to get keys, credentials, compact keys and
/// the epoch together; rotation swaps the whole value under the write lock.
pub struct SessionKeys {
    tls_config: Arc<rustls::ServerConfig>,
    ca_cert_der: Vec<u8>,
    host_cert_fingerprint_sha256: String,
    human: Credential,
    ai: Credential,
    /// Raw credentials, retained for the owner's display and compact
    /// enrollment. RAM only, never serialized.
    human_secret: PairingSecret,
    ai_secret: PairingSecret,
    compact: CompactKey,
    auth: Arc<Mutex<CompactAuth>>,
    pub(crate) epoch: u64,
}

impl SessionKeys {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn compact_key(&self) -> &CompactKey {
        &self.compact
    }

    pub fn compact_auth(&self) -> Arc<Mutex<CompactAuth>> {
        Arc::clone(&self.auth)
    }

    pub(crate) fn credential_role(&self, presented: &str) -> Option<PairingRole> {
        if self.human.matches(presented) {
            Some(self.human.role)
        } else if self.ai.matches(presented) {
            Some(self.ai.role)
        } else {
            None
        }
    }

    pub(crate) fn paired_host(&self, bind: SocketAddr) -> PairedHost {
        PairedHost {
            address: bind,
            host_name: bind.ip().to_string(),
            ca_cert_der_b64: encode_bytes(&self.ca_cert_der),
            host_cert_fingerprint_sha256: self.host_cert_fingerprint_sha256.clone(),
        }
    }

    pub(crate) fn ai_secret(&self) -> &PairingSecret {
        &self.ai_secret
    }
}

/// One entry in the session allowlist.
struct AuthorizedDevice {
    identity: DeviceIdentity,
    /// Set when the device closed, failed or changed. An expired entry still
    /// names the path so that remote clients attached to it receive the
    /// `DeviceClosed` event, but it grants no access and is not "checked".
    expired: bool,
}

fn insert_authorized_devices(
    entries: &mut BTreeMap<String, AuthorizedDevice>,
    identities: impl IntoIterator<Item = DeviceIdentity>,
) {
    for identity in identities {
        entries.insert(
            identity.canonical.clone(),
            AuthorizedDevice {
                identity,
                expired: false,
            },
        );
    }
}

struct SessionState {
    /// Canonical path to the identity authorized at check time.
    devices: BTreeMap<String, AuthorizedDevice>,
    /// Paths whose shared device just closed. Only these paths may deliver a
    /// `DeviceClosed` event to remote clients; a later open clears the mark so
    /// unrelated device instances at the same path stay invisible.
    vacated: std::collections::BTreeSet<String>,
    /// Latest published engine instance per path. Suppresses delayed close
    /// bookkeeping when a newer instance already opened after state removal.
    instances: BTreeMap<String, u64>,
    authenticated: usize,
    pending: usize,
}

/// One live sharing session.
pub struct SharingSession {
    id: String,
    bind: SocketAddr,
    owner_client_id: u64,
    keys: RwLock<SessionKeys>,
    state: Mutex<SessionState>,
    stop: AtomicBool,
    listener: Mutex<Option<TcpListener>>,
    connections: Mutex<BTreeMap<u64, RemoteSocket>>,
    next_connection_id: AtomicU64,
    limits: ShareLimits,
}

/// A prepared session and the secrets the owner gets exactly once.
pub struct Prepared {
    pub session: Arc<SharingSession>,
    pub info: ShareSessionInfo,
}

/// Bind the listener and build the session's credentials and TLS material.
///
/// `compact` and `auth` are supplied by the caller: a fresh start generates
/// them; an endpoint handover passes the active session's keys and **the same**
/// `Arc<Mutex<CompactAuth>>`, so cooldown state is shared rather than copied.
/// Any failure here leaves sharing off: nothing is registered with the engine.
pub fn prepare(
    owner_client_id: u64,
    params: &ShareStartParams,
    devices: Vec<DeviceIdentity>,
    limits: ShareLimits,
    compact: CompactKey,
    auth: Arc<Mutex<CompactAuth>>,
    epoch: u64,
) -> Result<Prepared, String> {
    #[cfg(feature = "test-hooks")]
    let compact = refresh_test_hooks::take_host_compact_key().unwrap_or(compact);
    params.bind.validate()?;
    if devices.len() > MAX_SHARED_DEVICES {
        return Err(format!(
            "at most {MAX_SHARED_DEVICES} devices may be shared in one session"
        ));
    }
    let listener = bind_reusing_address(params.bind.socket_addr())
        .map_err(|error| format!("could not bind {}: {error}", params.bind))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("could not configure the listener: {error}"))?;
    let bind = listener
        .local_addr()
        .map_err(|error| format!("could not read the bound address: {error}"))?;

    let mut session_id_bytes = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut session_id_bytes)
        .map_err(|_| "could not obtain system randomness".to_string())?;
    let session_id = tls::hex(&session_id_bytes);

    let tls = tls::build(&session_id, bind.ip())?;
    let (human, human_credential) = Credential::generate(PairingRole::Human)?;
    let (ai, ai_credential) = Credential::generate(PairingRole::Ai)?;
    debug_assert!(!human.matches(&ai_credential));

    let mut allowlist = BTreeMap::new();
    insert_authorized_devices(&mut allowlist, devices);

    let keys = SessionKeys {
        tls_config: tls.server_config,
        ca_cert_der: tls.ca_cert_der,
        host_cert_fingerprint_sha256: tls.host_cert_fingerprint_sha256,
        human,
        ai,
        human_secret: PairingSecret {
            role: PairingRole::Human,
            credential: human_credential.clone(),
        },
        ai_secret: PairingSecret {
            role: PairingRole::Ai,
            credential: ai_credential.clone(),
        },
        compact: compact.clone(),
        auth,
        epoch,
    };
    let info = ShareSessionInfo {
        session_id: session_id.clone(),
        bind,
        host: keys.paired_host(bind),
        human: PairingSecret {
            role: PairingRole::Human,
            credential: human_credential,
        },
        ai: PairingSecret {
            role: PairingRole::Ai,
            credential: ai_credential,
        },
        compact: compact.clone(),
    };
    let session = Arc::new(SharingSession {
        id: session_id,
        bind,
        owner_client_id,
        keys: RwLock::new(keys),
        state: Mutex::new(SessionState {
            devices: allowlist,
            vacated: std::collections::BTreeSet::new(),
            instances: BTreeMap::new(),
            authenticated: 0,
            pending: 0,
        }),
        stop: AtomicBool::new(false),
        listener: Mutex::new(Some(listener)),
        connections: Mutex::new(BTreeMap::new()),
        next_connection_id: AtomicU64::new(1),
        limits,
    });
    Ok(Prepared { session, info })
}

#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub mod refresh_test_hooks {
    use std::sync::Mutex;

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Material {
        Compact,
        Ca,
        Tls,
        Human,
        Ai,
    }

    static FAULT: Mutex<Option<Material>> = Mutex::new(None);
    static NEXT_COMPACT: Mutex<Option<serial_nexus_protocol::CompactKey>> = Mutex::new(None);
    static ENROLLMENT: Mutex<Option<EnrollmentFault>> = Mutex::new(None);
    static UNSUPPORTED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    pub fn refuse_next_compact_as_unsupported() {
        UNSUPPORTED.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn take_unsupported() -> bool {
        UNSUPPORTED.swap(false, std::sync::atomic::Ordering::SeqCst)
    }
    static ATTEMPTS: Mutex<Vec<(String, usize)>> = Mutex::new(Vec::new());

    pub fn observe_compact_attempts(session_id: &str) {
        ATTEMPTS
            .lock()
            .expect("compact attempts")
            .push((session_id.into(), 0));
    }

    pub fn compact_attempts(session_id: &str) -> usize {
        ATTEMPTS
            .lock()
            .expect("compact attempts")
            .iter()
            .find(|(id, _)| id == session_id)
            .map_or(0, |(_, count)| *count)
    }

    pub(crate) fn compact_attempt(session_id: &str) {
        if let Some((_, count)) = ATTEMPTS
            .lock()
            .expect("compact attempts")
            .iter_mut()
            .find(|(id, _)| id == session_id)
        {
            *count += 1;
        }
    }

    #[derive(Clone, Copy)]
    pub enum EnrollmentFault {
        WrongRole,
        EmptyCa,
        InvalidCa,
        BadPin,
    }

    /// Sign invalid enrollment metadata through the real listener, test builds only.
    pub fn corrupt_next_enrollment(fault: EnrollmentFault) {
        *ENROLLMENT.lock().expect("enrollment fault") = Some(fault);
    }

    pub(crate) fn take_enrollment_fault() -> Option<EnrollmentFault> {
        ENROLLMENT.lock().expect("enrollment fault").take()
    }

    /// Give two real test hosts the same known key, without changing production RNG.
    pub fn set_next_host_compact_key(key: serial_nexus_protocol::CompactKey) {
        *NEXT_COMPACT.lock().expect("next host key") = Some(key);
    }

    pub(crate) fn take_host_compact_key() -> Option<serial_nexus_protocol::CompactKey> {
        NEXT_COMPACT.lock().expect("next host key").take()
    }

    pub fn fail_next(material: Material) {
        *FAULT.lock().expect("material fault") = Some(material);
    }

    pub(crate) fn check_fault(material: Material) -> Result<(), String> {
        let mut fault = FAULT.lock().expect("material fault");
        if *fault == Some(material) {
            *fault = None;
            return Err("injected material generation failure".into());
        }
        Ok(())
    }
}

/// Generate a complete new set of session material (Refresh). All fallible
/// work happens here, before any lock is taken; a failure changes nothing.
pub fn build_session_keys(
    session_id: &str,
    bind: SocketAddr,
    epoch: u64,
    compact: CompactKey,
    auth: Arc<Mutex<CompactAuth>>,
) -> Result<SessionKeys, String> {
    #[cfg(feature = "test-hooks")]
    use refresh_test_hooks::{check_fault, Material};
    let tls = tls::build(session_id, bind.ip())?;
    #[cfg(feature = "test-hooks")]
    check_fault(Material::Human)?;
    let (human, human_credential) = Credential::generate(PairingRole::Human)?;
    #[cfg(feature = "test-hooks")]
    check_fault(Material::Ai)?;
    let (ai, ai_credential) = Credential::generate(PairingRole::Ai)?;
    Ok(SessionKeys {
        tls_config: tls.server_config,
        ca_cert_der: tls.ca_cert_der,
        host_cert_fingerprint_sha256: tls.host_cert_fingerprint_sha256,
        human,
        ai,
        human_secret: PairingSecret {
            role: PairingRole::Human,
            credential: human_credential,
        },
        ai_secret: PairingSecret {
            role: PairingRole::Ai,
            credential: ai_credential,
        },
        compact,
        auth,
        epoch,
    })
}

impl SharingSession {
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn bind(&self) -> SocketAddr {
        self.bind
    }

    pub fn owner_client_id(&self) -> u64 {
        self.owner_client_id
    }

    pub fn tls_config(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.keys.read().expect("session keys").tls_config)
    }

    pub fn max_pending_writes(&self) -> usize {
        self.limits.max_pending_writes
    }

    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// One consistent snapshot of the session's security material.
    pub fn read_keys(&self) -> std::sync::RwLockReadGuard<'_, SessionKeys> {
        self.keys.read().expect("session keys")
    }

    pub fn epoch(&self) -> u64 {
        self.keys.read().expect("session keys").epoch
    }

    /// A display-only snapshot of the material the owner may copy.
    pub fn session_info(&self) -> ShareSessionInfo {
        let keys = self.keys.read().expect("session keys");
        ShareSessionInfo {
            session_id: self.id.clone(),
            bind: self.bind,
            host: keys.paired_host(self.bind),
            human: keys.human_secret.clone(),
            ai: keys.ai_secret.clone(),
            compact: keys.compact.clone(),
        }
    }

    /// Replace the whole security material atomically (manual Refresh).
    /// Callers bump the epoch in `keys`; this never locks anything else.
    pub fn replace_keys(&self, keys: SessionKeys) {
        *self.keys.write().expect("session keys") = keys;
    }

    /// Reset the cooldown to a fresh object (Refresh). The new object is
    /// installed with the keys, so no reader can see one without the other.
    pub fn fresh_auth() -> Arc<Mutex<CompactAuth>> {
        Arc::new(Mutex::new(CompactAuth::new()))
    }

    /// The role of a presented credential in one snapshot.
    pub fn credential_role(&self, presented: &str) -> Option<PairingRole> {
        self.read_keys().credential_role(presented)
    }

    /// Authorize a device path for this session and revalidate its identity.
    ///
    /// A path that is not checked, or whose node changed since it was checked
    /// (unplugged, replaced, symlink retargeted), is refused. A changed node is
    /// marked expired and its tombstone (including the pinned descriptor) is
    /// retained until the next check, uncheck, or session end; it must be
    /// checked again explicitly.
    pub fn authorize(&self, requested: &str) -> Result<DeviceIdentity, ErrorBody> {
        let canonical = match std::fs::canonicalize(requested) {
            Ok(canonical) => canonical.to_string_lossy().into_owned(),
            Err(error) => {
                // A checked device may have disappeared; expire its stored
                // entry instead of leaving it usable or listed.
                let mut state = self.state.lock().expect("share state lock");
                if let Some(entry) = state.devices.get_mut(requested) {
                    entry.expired = true;
                }
                let _ = error;
                return Err(ErrorBody::new(
                    ErrorCode::NotFound,
                    "requested device is not available",
                ));
            }
        };
        let stored = self
            .allowed_identity(&canonical)
            .ok_or_else(|| ErrorBody::new(ErrorCode::PermissionDenied, "device is not shared"))?;
        // This convenience API is for ungated callers only. The engine uses
        // prepared observations plus memory-only commits instead.
        if stored.still_valid() {
            Ok(stored)
        } else {
            self.expire_observed(&[stored]);
            Err(ErrorBody::new(
                ErrorCode::DeviceFailed,
                "device changed since it was checked; check it again",
            ))
        }
    }

    /// Add one detected device to the allowlist (or refresh an expired entry).
    pub fn check(&self, identity: DeviceIdentity) -> Result<Vec<String>, ErrorBody> {
        self.check_many(vec![identity])
    }

    /// Add several devices as one batch. The whole batch is refused before any
    /// entry is inserted when it would exceed the limit, so a failed batch
    /// never leaves a partial authorization behind.
    pub fn check_many(&self, identities: Vec<DeviceIdentity>) -> Result<Vec<String>, ErrorBody> {
        let mut state = self.state.lock().expect("share state lock");
        // Freshness observations are prepared outside the engine locks and
        // applied before this memory-only commit. Drop expired tombstones so
        // repeated checks cannot retain descriptors without bound.
        let expired = state
            .devices
            .values()
            .filter(|entry| entry.expired)
            .map(|entry| entry.identity.canonical.clone())
            .collect();
        state.devices.retain(|_, entry| !entry.expired);
        let SessionState {
            devices, instances, ..
        } = &mut *state;
        instances.retain(|path, _| devices.contains_key(path));
        let live = state.devices.len();
        let mut additions = 0;
        let mut seen = std::collections::HashSet::new();
        for identity in &identities {
            if !state.devices.contains_key(&identity.canonical)
                && seen.insert(identity.canonical.clone())
            {
                additions += 1;
            }
        }
        if live.saturating_add(additions) > MAX_SHARED_DEVICES {
            return Err(ErrorBody::new(
                ErrorCode::LimitExceeded,
                format!("at most {MAX_SHARED_DEVICES} devices may be shared"),
            ));
        }
        insert_authorized_devices(&mut state.devices, identities);
        Ok(expired)
    }

    /// Replace the whole allowlist in one step. Nothing is inserted or
    /// removed when the new set is too large, so a failed Save has no effect.
    /// Returns the expired and removed canonical paths for revocation.
    pub fn replace(
        &self,
        identities: Vec<DeviceIdentity>,
    ) -> Result<(Vec<String>, Vec<String>), ErrorBody> {
        let mut state = self.state.lock().expect("share state lock");
        let expired: Vec<String> = state
            .devices
            .values()
            .filter(|entry| entry.expired)
            .map(|entry| entry.identity.canonical.clone())
            .collect();
        let keep: std::collections::HashSet<String> = identities
            .iter()
            .map(|identity| identity.canonical.clone())
            .collect();
        if keep.len() > MAX_SHARED_DEVICES {
            return Err(ErrorBody::new(
                ErrorCode::LimitExceeded,
                format!("at most {MAX_SHARED_DEVICES} devices may be shared"),
            ));
        }
        let removed: Vec<String> = state
            .devices
            .keys()
            .filter(|path| !keep.contains(*path) && !expired.contains(path))
            .cloned()
            .collect();
        state.devices.retain(|path, _| keep.contains(path));
        state.instances.retain(|path, _| keep.contains(path));
        insert_authorized_devices(&mut state.devices, identities);
        Ok((expired, removed))
    }

    /// Remove one device from the allowlist and return it when it was checked.
    pub fn uncheck(&self, requested: &str) -> Option<DeviceIdentity> {
        let mut state = self.state.lock().expect("share state lock");
        // Callers resolve aliases before acquiring the engine gate. A vanished
        // canonical path is still removable without any filesystem lookup.
        state.instances.remove(requested);
        state.devices.remove(requested).map(|entry| entry.identity)
    }

    /// Expire an allowlist entry (used when a device closes, fails or is
    /// replaced). Access stops immediately; the path is kept so attached
    /// remote clients still see the `DeviceClosed` event.
    pub fn revoke_path(&self, path: &str) {
        let mut state = self.state.lock().expect("share state lock");
        // Every engine record stores a canonical path. Revocation must work
        // even when that path no longer resolves, and never performs I/O.
        if let Some(entry) = state.devices.get_mut(path) {
            entry.expired = true;
        }
    }

    /// Whether a discovered identity token still matches the checked entry.
    pub fn allows_identity_token(&self, path: &str, token: Option<&str>) -> bool {
        let Some(token) = token else {
            return false;
        };
        self.state
            .lock()
            .expect("share state lock")
            .devices
            .get(path)
            .filter(|entry| !entry.expired)
            .is_some_and(|entry| entry.identity.token() == token)
    }

    /// Snapshot the checked generations before any filesystem observations.
    pub fn checked_identities(&self) -> BTreeMap<String, DeviceIdentity> {
        self.state
            .lock()
            .expect("share state lock")
            .devices
            .iter()
            .filter(|(_, entry)| !entry.expired)
            .map(|(path, entry)| (path.clone(), entry.identity.clone()))
            .collect()
    }

    /// The checked identity for a path, if it is still authorized.
    pub fn allowed_identity(&self, path: &str) -> Option<DeviceIdentity> {
        self.state
            .lock()
            .expect("share state lock")
            .devices
            .get(path)
            .filter(|entry| !entry.expired)
            .map(|entry| entry.identity.clone())
    }

    /// True when the path is checked and grants access now.
    pub fn allows_path(&self, path: &str) -> bool {
        self.state
            .lock()
            .expect("share state lock")
            .devices
            .get(path)
            .is_some_and(|entry| !entry.expired)
    }

    /// Mark that a shared device just closed, so its `DeviceClosed` event may
    /// reach remote clients. A later open of the path clears it.
    pub fn mark_vacated(&self, path: &str) {
        let mut state = self.state.lock().expect("share state lock");
        // Only a live shared entry may mark a close; an expired entry that a
        // local client later opens and closes must not leak an event.
        if state.devices.get(path).is_some_and(|entry| !entry.expired) {
            state.vacated.insert(path.to_string());
        }
    }

    /// Apply an ordinary close after engine locks are released. A concurrent
    /// reopen wins over delayed bookkeeping from the previous instance.
    pub fn mark_vacated_instance(&self, path: &str, device_id: u64) {
        let mut state = self.state.lock().expect("share state lock");
        if state
            .instances
            .get(path)
            .is_some_and(|current| *current > device_id)
        {
            return;
        }
        if state.devices.get(path).is_some_and(|entry| !entry.expired) {
            state.vacated.insert(path.to_string());
        }
    }

    /// Publish an instance's visibility generation in the same gated commit
    /// as insertion, before another client can detach it.
    pub fn opened_instance(&self, path: &str, device_id: u64) {
        let mut state = self.state.lock().expect("share state lock");
        if state.devices.contains_key(path) {
            state.instances.insert(path.to_string(), device_id);
        }
        state.vacated.remove(path);
    }

    /// Mark a path vacated when an expired instance with attached remotes is
    /// being announced; unlike `mark_vacated`, the entry may already be
    /// expired because authorization detected the change first.
    pub fn mark_vacated_attached(&self, path: &str) {
        self.state
            .lock()
            .expect("share state lock")
            .vacated
            .insert(path.to_string());
    }

    /// True only for a path whose shared device just closed.
    pub fn is_vacated(&self, path: &str) -> bool {
        self.state
            .lock()
            .expect("share state lock")
            .vacated
            .contains(path)
    }

    /// A device instance opened at this path: later closure events for it are
    /// its own, not the previous instance's.
    pub fn clear_vacated(&self, path: &str) {
        self.state
            .lock()
            .expect("share state lock")
            .vacated
            .remove(path);
    }

    /// Prepare freshness evidence without holding any engine gate or state
    /// lock. Keep the pinned generation with it: a delayed observation must
    /// never expire a newer check of the same path.
    pub fn invalid_identities(&self) -> Vec<DeviceIdentity> {
        let identities: Vec<_> = self
            .state
            .lock()
            .expect("share state lock")
            .devices
            .values()
            .filter(|entry| !entry.expired)
            .map(|entry| entry.identity.clone())
            .collect();
        identities
            .into_iter()
            .filter(|identity| !identity.still_valid())
            .collect()
    }

    /// Memory-only commit of prepared evidence, conditional on the exact
    /// checked generation still being current.
    pub fn expire_observed(&self, invalid: &[DeviceIdentity]) -> Vec<String> {
        let mut state = self.state.lock().expect("share state lock");
        let mut expired = Vec::new();
        for identity in invalid {
            if let Some(entry) = state.devices.get_mut(&identity.canonical) {
                if !entry.expired && entry.identity.token() == identity.token() {
                    entry.expired = true;
                    expired.push(identity.canonical.clone());
                }
            }
        }
        expired
    }

    pub fn snapshot(&self) -> SharingSnapshot {
        let state = self.state.lock().expect("share state lock");
        SharingSnapshot {
            active: true,
            session_id: Some(self.id.clone()),
            bind: Some(self.bind),
            checked: state
                .devices
                .values()
                .filter(|entry| !entry.expired)
                .map(|entry| SharedDevice {
                    path: entry.identity.canonical.clone(),
                    identity: entry.identity.token(),
                })
                .collect(),
            remote_clients: state.authenticated,
            pending_connections: state.pending,
        }
    }

    /// Close the listener and every remote connection. Idempotent.
    pub fn stop(&self) {
        if self.stop.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Some(listener) = self.listener.lock().expect("listener lock").take() {
            drop(listener);
        }
        self.shutdown_connections();
    }

    /// Shut down and drain every remote TCP connection (authenticated and
    /// pending) exactly once, releasing its reservation, and return the
    /// engine client ids it had registered. Keeps the listener and the stop
    /// flag: this is the transport half of a Refresh or handover revocation.
    pub fn shutdown_connections(&self) -> Vec<u64> {
        // Removal and the reservation decrement are one serialized operation
        // under `connections`, in the `connections -> state` order.
        let mut connections = self.connections.lock().expect("connections lock");
        let mut state = self.state.lock().expect("share state lock");
        let mut client_ids = Vec::new();
        for (_, entry) in std::mem::take(&mut *connections) {
            let _ = entry.stream.shutdown(Shutdown::Both);
            if entry.authenticated {
                state.authenticated = state.authenticated.saturating_sub(1);
            } else {
                state.pending = state.pending.saturating_sub(1);
            }
            if let Some(client_id) = entry.client_id {
                client_ids.push(client_id);
            }
        }
        client_ids
    }

    fn accept(&self) -> std::io::Result<(TcpStream, SocketAddr)> {
        let guard = self.listener.lock().expect("listener lock");
        match guard.as_ref() {
            Some(listener) => listener.accept(),
            None => Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "the sharing listener is closed",
            )),
        }
    }

    /// Reserve a connection slot, or refuse when the bounded limits are full.
    fn register_connection(&self, stream: &TcpStream) -> Option<u64> {
        // Clone before reserving a slot: a clone failure must not leak one.
        let cloned = stream.try_clone().ok()?;
        // Keep the connections -> state lock order used by connection_closed.
        let mut connections = self.connections.lock().expect("connections lock");
        let mut state = self.state.lock().expect("share state lock");
        if self.is_stopped() {
            return None;
        }
        if state.authenticated + state.pending >= self.limits.max_connections {
            return None;
        }
        state.pending += 1;
        let id = self.next_connection_id.fetch_add(1, Ordering::SeqCst);
        connections.insert(
            id,
            RemoteSocket {
                stream: cloned,
                authenticated: false,
                client_id: None,
            },
        );
        Some(id)
    }

    /// Whether this connection still holds its live reservation. A Refresh or
    /// stop drains reservations under the share gate; a handler that read a
    /// proof before that drain must not verify or register against new keys.
    pub fn reservation_live(&self, connection_id: u64) -> bool {
        self.connections
            .lock()
            .expect("connections lock")
            .contains_key(&connection_id)
    }

    /// Mark one connection authenticated and remember its engine client id, so
    /// a forced revocation can release occupancy even before unregistering.
    pub fn mark_authenticated(&self, connection_id: u64, client_id: u64) {
        let mut connections = self.connections.lock().expect("connections lock");
        let mut state = self.state.lock().expect("share state lock");
        let Some(entry) = connections.get_mut(&connection_id) else {
            return;
        };
        entry.authenticated = true;
        entry.client_id = Some(client_id);
        state.pending = state.pending.saturating_sub(1);
        state.authenticated += 1;
    }

    /// Release the slot using the flag stored on the socket entry, not a
    /// caller's later guess. A connection already drained by a revocation is a
    /// no-op. This keeps a failed result write after `mark_authenticated` from
    /// decrementing the wrong counter.
    pub fn connection_closed(&self, connection_id: u64) {
        let mut connections = self.connections.lock().expect("connections lock");
        let removed = connections.remove(&connection_id);
        if let Some(entry) = removed {
            #[cfg(feature = "test-hooks")]
            crate::engine::lifecycle_test_hooks::pause_connection_close();
            let mut state = self.state.lock().expect("share state lock");
            if entry.authenticated {
                state.authenticated = state.authenticated.saturating_sub(1);
            } else {
                state.pending = state.pending.saturating_sub(1);
            }
        }
    }
}

/// Start an accept loop paused until the owning engine commits this prepared
/// session. Spawning before the commit keeps thread-creation failure from
/// destroying the old active listener.
pub fn spawn_listener_gated(
    engine: Arc<Engine>,
    session: Arc<SharingSession>,
) -> std::io::Result<crossbeam_channel::Sender<()>> {
    let thread_session = Arc::clone(&session);
    let (activate, ready) = crossbeam_channel::bounded(1);
    thread::Builder::new()
        .name("serial-nexus-share-listener".into())
        .spawn(move || {
            loop {
                if thread_session.is_stopped() {
                    return;
                }
                match ready.recv_timeout(Duration::from_millis(50)) {
                    Ok(()) => break,
                    Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
                    Err(crossbeam_channel::RecvTimeoutError::Disconnected) => return,
                }
            }
            accept_loop(engine, thread_session);
        })
        .map(|_| activate)
}

/// Start the accept loop for a session. The thread ends when the session stops.
pub fn spawn_listener(engine: Arc<Engine>, session: Arc<SharingSession>) -> std::io::Result<()> {
    let thread_session = Arc::clone(&session);
    thread::Builder::new()
        .name("serial-nexus-share-listener".into())
        .spawn(move || accept_loop(engine, thread_session))
        .map(|_| ())
        .inspect_err(|_| {
            // No listener thread means no usable sharing: fail closed.
            session.stop();
        })
}

fn accept_loop(engine: Arc<Engine>, session: Arc<SharingSession>) {
    while !session.is_stopped() {
        match session.accept() {
            Ok((stream, _address)) => {
                let _ = stream.set_nonblocking(false);
                let Some(connection_id) = session.register_connection(&stream) else {
                    // At the connection limit: close immediately, saying nothing.
                    let _ = stream.shutdown(Shutdown::Both);
                    continue;
                };
                let connection_engine = Arc::clone(&engine);
                let connection_session = Arc::clone(&session);
                let spawned = thread::Builder::new()
                    .name("serial-nexus-share-connection".into())
                    .spawn(move || {
                        serve_connection(
                            connection_engine,
                            connection_session,
                            stream,
                            connection_id,
                        )
                    });
                if spawned.is_err() {
                    session.connection_closed(connection_id);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                // A closed listener (stop) or a transient accept error: back
                // off briefly, then re-check the stop flag.
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

fn serve_connection(
    engine: Arc<Engine>,
    session: Arc<SharingSession>,
    tcp: TcpStream,
    connection_id: u64,
) {
    let mut client_id = None;
    let _ = run_connection(&engine, &session, &tcp, connection_id, &mut client_id);
    // Close the transport before any blocking device cleanup, so stop can
    // always tear this peer down even if unregistering drains a writer.
    let _ = tcp.shutdown(Shutdown::Both);
    #[cfg(feature = "test-hooks")]
    crate::engine::lifecycle_test_hooks::pause_before_connection_closed();
    // Release the connection slot before unregistering: unregistering the last
    // attachment may drain a stalled serial writer.
    session.connection_closed(connection_id);
    #[cfg(feature = "test-hooks")]
    crate::engine::lifecycle_test_hooks::pause_after_connection_decrement();
    if let Some(client_id) = client_id {
        engine.unregister_client(client_id);
    }
    #[cfg(feature = "test-hooks")]
    crate::engine::lifecycle_test_hooks::pause_connection_done();
}

fn run_connection(
    engine: &Arc<Engine>,
    session: &Arc<SharingSession>,
    tcp: &TcpStream,
    connection_id: u64,
    client_id: &mut Option<u64>,
) -> Result<(), ()> {
    let mut tcp = tcp.try_clone().map_err(|_| ())?;
    let mut connection = rustls::Connection::Server(
        rustls::ServerConnection::new(session.tls_config()).map_err(|_| ())?,
    );
    let handshake_deadline = Instant::now() + session.limits.handshake_timeout;
    tcp.set_write_timeout(Some(Duration::from_millis(200)))
        .map_err(|_| ())?;
    // Keep one decoder across the handshake and the auth read: a client may
    // send its pairing frame in the same TLS flight.
    let mut decoder = FrameDecoder::new();
    tlsio::handshake(&mut connection, &mut tcp, handshake_deadline, &mut decoder)
        .map_err(|_| ())?;
    let tls_complete = Instant::now();
    #[cfg(feature = "test-hooks")]
    tls_test_hooks::negotiated(&connection);

    // Events are droppable for a slow remote peer (it can re-read history);
    // responses and waited-write answers use their own unbounded-by-limit path
    // so they are never dropped.
    let (events_tx, events_rx) = bounded::<ServerMessage>(1024);
    let (responses_tx, responses_rx) = unbounded::<ServerMessage>();
    let auth_deadline = tls_complete + session.limits.auth_timeout;
    let compact_deadline = tls_complete + Duration::from_secs(5);

    let first_body = read_auth_frame(
        session,
        &mut connection,
        &mut tcp,
        &mut decoder,
        // Before classification, a silent/partial frame could be compact.
        // Bound this shared admission phase by the earlier deadline; Long
        // authentication retains its own deadline after dispatch.
        auth_deadline.min(compact_deadline),
    )?;
    let classified = match classify_remote_frame(&first_body) {
        Ok(frame) => frame,
        Err(_) => {
            // A well-formed compact envelope with a different version gets the
            // bounded unsupported answer; other malformed frames close.
            if Instant::now() < compact_deadline
                && serial_nexus_protocol::compact_version_mismatch(&first_body)
            {
                let frame = encode_frame(&CompactError::unsupported()).map_err(|_| ())?;
                let _ = tlsio::write_frame(&mut connection, &mut tcp, &frame, compact_deadline);
            }
            return Ok(());
        }
    };
    match classified {
        Some(CompactFrame::Hello(hello)) => {
            // The compact exchange has one absolute five-second deadline,
            // independent of the configurable Long authentication timeout.
            // One absolute compact window starts at TLS completion, including
            // the hello wait. The Long auth timeout remains separate.
            if Instant::now() >= compact_deadline {
                return Ok(());
            }
            match run_compact_exchange(
                engine,
                session,
                &mut connection,
                &mut tcp,
                &mut decoder,
                compact_deadline,
                hello,
                events_tx.clone(),
                connection_id,
                client_id,
            )? {
                CompactExchange::Session => {}
                CompactExchange::Closed => return Ok(()),
            }
        }
        // A compact frame in a later exchange position, or a compact frame
        // whose type is not the hello the host expects, is fatal.
        Some(_) => return Err(()),
        None => {
            let auth: RemoteAuth = serde_json::from_slice(&first_body).map_err(|_| ())?;
            if auth.protocol != SHARE_PROTOCOL_VERSION {
                return Err(());
            }
            let name = auth
                .client
                .as_ref()
                .and_then(|client| client.name.as_deref())
                .map(serial_nexus_protocol::sanitized_display_name)
                .or_else(|| Some("remote".to_string()));
            let Some((id, role)) = engine.authenticate_legacy(
                session,
                connection_id,
                &auth.credential,
                events_tx.clone(),
                name,
            ) else {
                return Err(());
            };
            *client_id = Some(id);
            let result = RemoteAuthResult {
                client_id: id,
                protocol: SHARE_PROTOCOL_VERSION,
                core_version: env!("CARGO_PKG_VERSION").to_string(),
                role,
                limits: engine.config().limits(),
                max_frame_bytes: MAX_REMOTE_FRAME_BYTES,
                max_pending_writes: session.max_pending_writes(),
            };
            let frame = encode_frame(&result).map_err(|_| ())?;
            tlsio::write_frame(&mut connection, &mut tcp, &frame, auth_deadline).map_err(|_| ())?;
        }
    }

    let pending_writes = Arc::new(AtomicUsize::new(0));
    let client_id = client_id.expect("authenticated remote connection");
    loop {
        while let Some(body) = decoder.next_frame().map_err(|_| ())? {
            // A top-level `cx` after authentication is always fatal on both
            // authenticated paths, before the permissive request parse.
            if has_top_level_cx(&body) {
                return Err(());
            }
            let message = RemoteRequestMessage::decode(&body).map_err(|_| ())?;
            #[cfg(feature = "test-hooks")]
            crate::engine::lifecycle_test_hooks::pause_before_dispatch();
            handle_remote_request(
                engine,
                session,
                client_id,
                message,
                &responses_tx,
                &pending_writes,
            );
        }
        while let Ok(message) = responses_rx.try_recv() {
            write_server_message(&mut connection, &mut tcp, &message)?;
        }
        while let Ok(message) = events_rx.try_recv() {
            write_server_message(&mut connection, &mut tcp, &message)?;
        }
        if session.is_stopped() {
            break;
        }
        match tlsio::pump(&mut connection, &mut tcp, &mut decoder) {
            Ok(tlsio::TlsRead::Closed) => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(())
}

/// Read one frame within the one absolute authentication deadline.
fn read_auth_frame(
    session: &Arc<SharingSession>,
    connection: &mut rustls::Connection,
    tcp: &mut TcpStream,
    decoder: &mut FrameDecoder,
    deadline: Instant,
) -> Result<Vec<u8>, ()> {
    loop {
        // Check the one absolute deadline before consuming a buffered frame.
        if Instant::now() >= deadline || session.is_stopped() {
            return Err(());
        }
        if let Some(body) = decoder.next_frame().map_err(|_| ())? {
            return Ok(body);
        }
        match tlsio::pump(connection, tcp, decoder) {
            Ok(tlsio::TlsRead::Closed) => return Err(()),
            Ok(_) => {}
            Err(_) => return Err(()),
        }
    }
}

enum CompactExchange {
    Session,
    Closed,
}

/// The two-round compact exchange, all inside the one authentication deadline.
#[allow(clippy::too_many_arguments)]
fn run_compact_exchange(
    engine: &Arc<Engine>,
    session: &Arc<SharingSession>,
    connection: &mut rustls::Connection,
    tcp: &mut TcpStream,
    decoder: &mut FrameDecoder,
    deadline: Instant,
    hello: CompactHello,
    events: Sender<ServerMessage>,
    connection_id: u64,
    client_id: &mut Option<u64>,
) -> Result<CompactExchange, ()> {
    #[cfg(feature = "test-hooks")]
    {
        refresh_test_hooks::compact_attempt(session.id());
        if refresh_test_hooks::take_unsupported() {
            let frame = encode_frame(&CompactError::unsupported()).map_err(|_| ())?;
            tlsio::write_frame(connection, tcp, &frame, deadline).map_err(|_| ())?;
            return Ok(CompactExchange::Closed);
        }
    }
    // The host refuses anything but TLS 1.3 on the compact path.
    if connection.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        let error = CompactError::unsupported();
        let frame = encode_frame(&error).map_err(|_| ())?;
        let _ = tlsio::write_frame(connection, tcp, &frame, deadline);
        return Ok(CompactExchange::Closed);
    }
    // Refuse a forbidden capability pair at the hello, before exporting key
    // material, generating a nonce or touching the cooldown.
    if !matches!(
        (hello.role, hello.purpose),
        (CompactRole::Human, CompactPurpose::Session) | (CompactRole::Ai, CompactPurpose::Enroll)
    ) {
        let error = CompactError::refused();
        let frame = encode_frame(&error).map_err(|_| ())?;
        let _ = tlsio::write_frame(connection, tcp, &frame, deadline);
        return Ok(CompactExchange::Closed);
    }
    let ekm = connection
        .export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", Some(b""))
        .map_err(|_| ())?;
    // The test control deliberately removes TLS binding, not just freshness.
    #[cfg(feature = "test-hooks")]
    let ekm = if compact_test_hooks::omit_exporter() {
        [0u8; 32]
    } else {
        ekm
    };
    let ns = fresh_host_nonce()?;
    let challenge = CompactChallenge::new(ns);
    let frame = encode_frame(&challenge).map_err(|_| ())?;
    tlsio::write_frame(connection, tcp, &frame, deadline).map_err(|_| ())?;

    let body = read_auth_frame(session, connection, tcp, decoder, deadline)?;
    let Some(CompactFrame::Confirm(confirm)) = classify_remote_frame(&body).map_err(|_| ())? else {
        return Err(());
    };
    let client_tag = confirm.tag().ok_or(())?;
    // A confirm read before the deadline must not wait indefinitely on a
    // queued gate and then mutate after the exchange deadline.
    if Instant::now() >= deadline {
        return Err(());
    }
    let name = hello
        .name
        .as_deref()
        .map(serial_nexus_protocol::sanitized_display_name)
        .or_else(|| Some("remote".to_string()));
    #[cfg(feature = "test-hooks")]
    crate::engine::lifecycle_test_hooks::pause_before_compact_auth();
    let outcome = engine.authenticate_compact(
        session,
        connection_id,
        &hello,
        &ns,
        &ekm,
        &client_tag,
        deadline,
        events,
        name,
    );
    #[cfg(feature = "test-hooks")]
    crate::engine::lifecycle_test_hooks::pause_compact_auth_done();
    match outcome {
        CompactAuthOutcome::Session {
            client_id: id,
            host_tag,
            payload,
        } => {
            let result = CompactResult::new(host_tag, Some(&payload));
            let frame = encode_frame(&result).map_err(|_| ())?;
            if tlsio::write_frame(connection, tcp, &frame, deadline).is_err() {
                // The peer never received a verified result: revoke the
                // registration so no half-published session remains.
                engine.unregister_client(id);
                return Err(());
            }
            *client_id = Some(id);
            Ok(CompactExchange::Session)
        }
        CompactAuthOutcome::Enroll { host_tag, payload } => {
            #[cfg(feature = "test-hooks")]
            let (host_tag, payload) = if let Some(fault) =
                refresh_test_hooks::take_enrollment_fault()
            {
                use refresh_test_hooks::EnrollmentFault;
                use serial_nexus_protocol::{
                    compact_direction_keys, compact_host_tag_with_key, compact_transcript,
                    CompactEnrolled,
                };
                let mut enrolled: CompactEnrolled =
                    serde_json::from_slice(&payload).map_err(|_| ())?;
                match fault {
                    EnrollmentFault::WrongRole => enrolled.secret.role = PairingRole::Human,
                    EnrollmentFault::EmptyCa => enrolled.host.ca_cert_der_b64.clear(),
                    EnrollmentFault::InvalidCa => {
                        enrolled.host.ca_cert_der_b64 = encode_bytes(b"not a CA")
                    }
                    EnrollmentFault::BadPin => {
                        enrolled.host.host_cert_fingerprint_sha256 = "invalid".into()
                    }
                }
                let payload = serde_json::to_vec(&enrolled).map_err(|_| ())?;
                let keys = session.keys.read().expect("session keys");
                let (_, host_direction) =
                    compact_direction_keys(&keys.compact, hello.role, hello.purpose);
                let transcript = compact_transcript(
                    hello.role,
                    hello.purpose,
                    &hello.nonce().ok_or(())?,
                    &ns,
                    &ekm,
                );
                let tag =
                    compact_host_tag_with_key(&host_direction, &transcript, &client_tag, &payload);
                (tag, payload)
            } else {
                (host_tag, payload)
            };
            let result = CompactResult::new(host_tag, Some(&payload));
            let frame = encode_frame(&result).map_err(|_| ())?;
            tlsio::write_frame(connection, tcp, &frame, deadline).map_err(|_| ())?;
            Ok(CompactExchange::Closed)
        }
        CompactAuthOutcome::Paused {
            retry_after_seconds,
        } => {
            let error = CompactError::paused(retry_after_seconds);
            let frame = encode_frame(&error).map_err(|_| ())?;
            let _ = tlsio::write_frame(connection, tcp, &frame, deadline);
            Ok(CompactExchange::Closed)
        }
        CompactAuthOutcome::Refused => {
            let error = CompactError::refused();
            let frame = encode_frame(&error).map_err(|_| ())?;
            let _ = tlsio::write_frame(connection, tcp, &frame, deadline);
            Ok(CompactExchange::Closed)
        }
    }
}

/// Keep a successful waited-write answer inside one remote frame by trimming
/// whole lines from the oldest end until the serialized response fits. The
/// write outcome (`bytes_written`, `timed_out`) is never changed.
fn fit_write_answer(
    id: u64,
    mut result: serial_nexus_protocol::WriteResult,
) -> serial_nexus_protocol::WriteResult {
    fn fits(id: u64, result: &serial_nexus_protocol::WriteResult) -> bool {
        encode_frame(&ServerMessage::Response {
            id,
            result: ResponseData::Written(result.clone()),
        })
        .is_ok()
    }
    if fits(id, &result) {
        return result;
    }
    let total = result.lines.len();
    let mut low = 0usize;
    let mut high = total;
    while low < high {
        let middle = (low + high).div_ceil(2);
        let mut candidate = result.clone();
        candidate.lines = result.lines[total - middle..].to_vec();
        if fits(id, &candidate) {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    let original = result.lines.clone();
    result.lines = original[total - low..].to_vec();
    if result.lines.is_empty() && total > 0 {
        result.lines = original[total - 1..].to_vec();
        // A single oversized line is trimmed to the frame by the caller's
        // encoded-size check if needed; dropping it would lose the answer.
        while !result.lines.is_empty() && !fits(id, &result) {
            let last = result.lines.len() - 1;
            if result.lines[last].text.is_empty() {
                break;
            }
            let cut = result.lines[last].text.len() / 2;
            let mut cut = cut;
            while cut > 0 && !result.lines[last].text.is_char_boundary(cut) {
                cut -= 1;
            }
            result.lines[last].text.truncate(cut);
        }
    }
    result.truncated = true;
    result
}

fn fit_read_answer(
    id: u64,
    mut result: serial_nexus_protocol::ReadResult,
) -> serial_nexus_protocol::ReadResult {
    fn fits(id: u64, result: &serial_nexus_protocol::ReadResult) -> bool {
        encode_frame(&ServerMessage::Response {
            id,
            result: ResponseData::Read(result.clone()),
        })
        .is_ok()
    }
    if fits(id, &result) {
        return result;
    }
    let total = result.lines.len();
    let mut low = 0usize;
    let mut high = total;
    while low < high {
        let middle = (low + high).div_ceil(2);
        let mut candidate = result.clone();
        candidate.lines = result.lines[total - middle..].to_vec();
        if fits(id, &candidate) {
            low = middle;
        } else {
            high = middle - 1;
        }
    }
    let original = result.lines.clone();
    result.lines = original[total - low..].to_vec();
    if result.lines.is_empty() && total > 0 {
        // A single oversized line cannot be made to fit by dropping lines;
        // keep the newest one and trim its text below.
        result.lines = original[total - 1..].to_vec();
    }
    result.truncated = true;
    if !result.lines.is_empty() && !fits(id, &result) {
        // One line/tail can exceed the frame by itself; trim its tail.
        let last = result.lines.len() - 1;
        let mut low = 0usize;
        let mut high = result.lines[last].text.len();
        while low < high {
            let middle = (low + high).div_ceil(2);
            let mut cut = middle;
            while cut > 0 && !result.lines[last].text.is_char_boundary(cut) {
                cut -= 1;
            }
            let mut candidate = result.clone();
            candidate.lines[last].text.truncate(cut);
            if fits(id, &candidate) {
                low = middle;
            } else {
                high = middle.saturating_sub(1);
            }
        }
        while low > 0 && !result.lines[last].text.is_char_boundary(low) {
            low -= 1;
        }
        result.lines[last].text.truncate(low);
    }
    result
}

/// Write one bounded frame. A response that cannot fit the remote frame limit
/// becomes a request-level error instead of closing the whole connection.
fn write_server_message(
    connection: &mut rustls::Connection,
    tcp: &mut TcpStream,
    message: &ServerMessage,
) -> Result<(), ()> {
    let deadline = Instant::now() + Duration::from_secs(30);
    let frame = match encode_frame(message) {
        Ok(frame) => frame,
        Err(serial_nexus_protocol::ProtocolError::TooLarge { .. }) => {
            let id = match message {
                ServerMessage::Response { id, .. } | ServerMessage::Error { id, .. } => *id,
                ServerMessage::Event {
                    event:
                        serial_nexus_protocol::Event::Write {
                            device_id,
                            source,
                            data_b64,
                            ..
                        },
                } => {
                    let bytes = decode_bytes(data_b64).unwrap_or_default();
                    let mut keep = bytes.len();
                    while keep > 0 {
                        keep /= 2;
                        let candidate = ServerMessage::Event {
                            event: serial_nexus_protocol::Event::Write {
                                device_id: *device_id,
                                source: *source,
                                data_b64: encode_bytes(&bytes[..keep]),
                                truncated: true,
                            },
                        };
                        if let Ok(frame) = encode_frame(&candidate) {
                            return tlsio::write_frame(connection, tcp, &frame, deadline)
                                .map_err(|_| ());
                        }
                    }
                    return Ok(());
                }
                ServerMessage::Event { .. } => return Ok(()),
            };
            let fallback = ServerMessage::Error {
                id,
                error: ErrorBody::new(
                    ErrorCode::BadRequest,
                    "response too large for a remote frame; request fewer lines",
                ),
            };
            encode_frame(&fallback).map_err(|_| ())?
        }
        Err(_) => return Err(()),
    };
    tlsio::write_frame(connection, tcp, &frame, deadline).map_err(|_| ())
}

/// Handle one remote request. Writes enqueue in arrival order and, when they
/// wait for output, the wait runs off this loop so later requests are not
/// delayed or reordered behind it.
fn handle_remote_request(
    engine: &Arc<Engine>,
    session: &Arc<SharingSession>,
    client_id: u64,
    message: RemoteRequestMessage,
    events: &crossbeam_channel::Sender<ServerMessage>,
    pending_writes: &Arc<AtomicUsize>,
) {
    let id = message.0.id;
    let request = message.0.request;
    let answer = match request {
        serial_nexus_protocol::Request::Write(params) => {
            // The limit applies only to requests that actually create a
            // waiter; a non-waited write never consumes a wait slot.
            let waits = params.wait.as_ref().is_some_and(|wait| wait.lines > 0);
            if waits && pending_writes.load(Ordering::SeqCst) >= session.max_pending_writes() {
                Err(ErrorBody::new(
                    ErrorCode::LimitExceeded,
                    format!(
                        "at most {} writes may wait at once",
                        session.max_pending_writes()
                    ),
                ))
            } else {
                match engine.handle_remote_write(client_id, params) {
                    Err(error) => Err(error),
                    Ok(WriteStart::Done(result)) => Ok(ResponseData::Written(result)),
                    Ok(WriteStart::Pending(pending)) => {
                        pending_writes.fetch_add(1, Ordering::SeqCst);
                        spawn_write_wait(
                            Arc::clone(engine),
                            pending,
                            id,
                            events.clone(),
                            Arc::clone(pending_writes),
                        );
                        return;
                    }
                }
            }
        }
        other => engine.handle_remote(client_id, other),
    };
    let answer = answer.map(|result| match result {
        ResponseData::Written(result) => ResponseData::Written(fit_write_answer(id, result)),
        ResponseData::Read(result) => ResponseData::Read(fit_read_answer(id, result)),
        other => other,
    });
    let message = match answer {
        Ok(result) => ServerMessage::Response { id, result },
        Err(error) => ServerMessage::Error { id, error },
    };
    let _ = events.send(message);
}

fn spawn_write_wait(
    engine: Arc<Engine>,
    pending: PendingWrite,
    id: u64,
    events: crossbeam_channel::Sender<ServerMessage>,
    pending_writes: Arc<AtomicUsize>,
) {
    let pending_counter = Arc::clone(&pending_writes);
    let failure_events = events.clone();
    let spawned = thread::Builder::new()
        .name("serial-nexus-share-write-wait".into())
        .spawn(move || {
            let answer = engine
                .finish_write(pending)
                .map(ResponseData::Written)
                .map(|result| match result {
                    // Trim a large successful write answer so it always fits a
                    // remote frame; the write itself already happened.
                    ResponseData::Written(written) => {
                        ResponseData::Written(fit_write_answer(id, written))
                    }
                    other => other,
                });
            pending_counter.fetch_sub(1, Ordering::SeqCst);
            let message = match answer {
                Ok(result) => ServerMessage::Response { id, result },
                Err(error) => ServerMessage::Error { id, error },
            };
            let _ = events.send(message);
        });
    if spawned.is_err() {
        pending_writes.fetch_sub(1, Ordering::SeqCst);
        let _ = failure_events.send(ServerMessage::Error {
            id,
            error: ErrorBody::new(
                ErrorCode::DeviceFailed,
                "could not await the write's response lines; the bytes may already have reached the device",
            )
            .with_details(serde_json::json!({ "may_have_reached_device": true })),
        });
    }
}

/// The result type used by tests and the client adapter: a session's snapshot
/// when it is active.
pub fn inactive_snapshot() -> SharingSnapshot {
    SharingSnapshot {
        active: false,
        session_id: None,
        bind: None,
        checked: Vec::new(),
        remote_clients: 0,
        pending_connections: 0,
    }
}

#[cfg(test)]
mod rebind_tests {
    use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
    use std::time::Duration;

    use super::bind_reusing_address;

    /// A session's listener sets `SO_REUSEADDR`, and the kernel gives it to
    /// the connections it accepts. After such a connection is closed, the
    /// port can be bound again at once; a listener created without it cannot
    /// be reused (the old behaviour, which made a rapid restart fail).
    #[test]
    fn a_reused_listener_binds_a_port_after_a_closed_connection() {
        let address = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let first = bind_reusing_address(address).expect("first listener");
        let bound = first.local_addr().expect("bound address");

        // Let the server close first, so it ends up in TIME_WAIT; the client
        // then closes too, as it would after an owner stop.
        let client = TcpStream::connect(bound).expect("client connects");
        let (accepted, _) = first.accept().expect("accepted");
        drop(first);
        accepted.shutdown(Shutdown::Both).expect("server closes");
        drop(accepted);
        let mut buf = [0u8; 1];
        use std::io::Read;
        let _ = (&client).read(&mut buf);
        drop(client);
        std::thread::sleep(Duration::from_millis(30));

        // The provider of the reuse is the *first* session's listener; a
        // listener created without it would leave an unreusable port behind.
        let reused = TcpListener::bind(bound).expect("the closed port is reusable");
        drop(reused);
        let second = bind_reusing_address(bound).expect("reused listener");
        assert_eq!(second.local_addr().expect("address"), bound);
    }
}
