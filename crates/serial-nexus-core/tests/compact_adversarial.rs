//! Production-seam compact exchange tests: raw TLS peers against the real
//! listener and the real client adapter. These cover replay/no-exporter,
//! reflection/tampered host proofs, role confusion, TLS version refusal,
//! malformed error frames and deadline handling.

mod support;

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serial_nexus_client::{Client, ClientError, ClientInfo, RemoteClient, RemoteEndpoint};
#[cfg(feature = "test-hooks")]
use serial_nexus_core::share::compact_test_hooks;
use serial_nexus_protocol::{
    classify_remote_frame, compact_client_tag, compact_host_tag, compact_transcript,
    CompactChallenge, CompactConfirm, CompactErrorCode, CompactFrame, CompactHello, CompactKey,
    CompactPurpose, CompactResult, CompactRole, ShareBind, ShareSessionInfo,
};
use support::{connect, wait_until, SimulatedDevice};
use tempfile::TempDir;

/// These tests share process-global compact test hooks (pinned nonce and
/// exporter omission), so they must not overlap.
fn test_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|poison| poison.into_inner())
}

struct SharedCore {
    _dir: TempDir,
    socket: PathBuf,
}

fn shared_core() -> SharedCore {
    shared_core_with_auth_timeout(Duration::from_secs(3))
}

fn shared_core_with_auth_timeout(auth_timeout: Duration) -> SharedCore {
    let directory = TempDir::new().expect("tempdir");
    let socket = directory.path().join("core.sock");
    let config = serial_nexus_core::CoreConfig {
        socket: socket.clone(),
        grace: Duration::from_secs(30),
        control_idle: Duration::from_secs(300),
        history_max_lines: 500,
        history_max_bytes: 128 * 1024,
        share_handshake_timeout: Duration::from_secs(3),
        share_auth_timeout: auth_timeout,
        ..serial_nexus_core::CoreConfig::default()
    };
    std::thread::spawn(move || {
        if let Err(error) = serial_nexus_core::server::run(config) {
            eprintln!("test core failed: {error}");
        }
    });
    wait_until(Duration::from_secs(5), || {
        std::os::unix::net::UnixStream::connect(&socket).is_ok()
    });
    SharedCore {
        _dir: directory,
        socket,
    }
}

fn local_owner(core: &SharedCore) -> Client {
    connect(&core.socket, ClientInfo::human("owner"))
}

fn localhost_bind() -> ShareBind {
    ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn started() -> (Client, SimulatedDevice, ShareSessionInfo) {
    let core = shared_core();
    let owner = local_owner(&core);
    let device = SimulatedDevice::new();
    owner
        .open(&device.path, Some(115_200), false)
        .expect("open");
    let info = owner
        .start_sharing(localhost_bind(), vec![device.path.clone()])
        .expect("start");
    // Keep the core directory alive for the test (moved into a leaked box so
    // the socket stays valid for the whole test process).
    std::mem::forget(core);
    (owner, device, info)
}

#[derive(Debug)]
struct AcceptAnyCert;
impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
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

fn client_config(
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}

fn server_config() -> Arc<rustls::ServerConfig> {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
    params.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let cert = params.self_signed(&key).expect("cert");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions = [&rustls::version::TLS13, &rustls::version::TLS12];
    Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&versions)
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("server config"),
    )
}

fn read_frame(stream: &mut impl Read) -> Result<Vec<u8>, String> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).map_err(|e| e.to_string())?;
    let mut body = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut body).map_err(|e| e.to_string())?;
    Ok(body)
}

fn write_frame(stream: &mut impl Write, body: &[u8]) -> Result<(), String> {
    stream
        .write_all(&(body.len() as u32).to_be_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| e.to_string())
}

fn complete_tls(conn: &mut rustls::ClientConnection, tcp: &mut TcpStream) -> Result<(), String> {
    while conn.is_handshaking() {
        conn.complete_io(tcp).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn server_complete_tls(
    conn: &mut rustls::ServerConnection,
    tcp: &mut TcpStream,
) -> Result<(), String> {
    while conn.is_handshaking() {
        conn.complete_io(tcp).map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// A raw compact client. It can claim one role while computing the MAC for
/// another candidate role, and it supplies its own `nc`.
struct RawPeer {
    stream: rustls::StreamOwned<rustls::ClientConnection, TcpStream>,
    ekm: [u8; 32],
}

impl RawPeer {
    fn connect(addr: std::net::SocketAddr) -> Result<Self, String> {
        let config = client_config(&[&rustls::version::TLS13]);
        let mut tcp =
            TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
        let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
        let mut client =
            rustls::ClientConnection::new(config, server_name).map_err(|e| e.to_string())?;
        complete_tls(&mut client, &mut tcp)?;
        let ekm = client
            .export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", Some(b""))
            .map_err(|e| e.to_string())?;
        Ok(Self {
            stream: rustls::StreamOwned::new(client, tcp),
            ekm,
        })
    }

    fn send<T: serde::Serialize>(&mut self, message: &T) -> Result<(), String> {
        let body = serde_json::to_vec(message).map_err(|e| e.to_string())?;
        write_frame(&mut self.stream, &body)
    }

    fn recv(&mut self) -> Result<CompactFrame, String> {
        let body = read_frame(&mut self.stream)?;
        match classify_remote_frame(&body) {
            Ok(Some(frame)) => Ok(frame),
            Ok(None) => Err("no compact frame".into()),
            Err(_) => Err("invalid compact frame".into()),
        }
    }
}

fn is_terminal_close(outcome: std::io::Result<usize>) -> bool {
    use std::io::ErrorKind::*;
    match outcome {
        Ok(0) => true,
        Err(error) => matches!(
            error.kind(),
            UnexpectedEof | ConnectionReset | ConnectionAborted
        ),
        Ok(_) => false,
    }
}

/// Run the raw compact exchange. `candidate` is hashed in the transcript;
/// `claim` is the hello's role claim. Returns the host's final frame.
#[allow(clippy::too_many_arguments)]
fn raw_exchange(
    addr: std::net::SocketAddr,
    key: &CompactKey,
    candidate: CompactRole,
    candidate_purpose: CompactPurpose,
    claim: CompactRole,
    claim_purpose: CompactPurpose,
    nc: [u8; 16],
    omit_ekm: bool,
) -> Result<(CompactFrame, [u8; 32]), String> {
    let mut peer = RawPeer::connect(addr)?;
    let hello = CompactHello::new(nc, claim, claim_purpose, None);
    peer.send(&hello)?;
    let ns = match peer.recv()? {
        CompactFrame::Challenge(challenge) => challenge.nonce().ok_or("bad ns")?,
        CompactFrame::Error(error) => return Ok((CompactFrame::Error(error), [0u8; 32])),
        other => return Err(format!("unexpected frame {other:?}")),
    };
    let ekm = if omit_ekm { [0u8; 32] } else { peer.ekm };
    let transcript = compact_transcript(candidate, candidate_purpose, &nc, &ns, &ekm);
    let tag = compact_client_tag(key, candidate, candidate_purpose, &transcript);
    peer.send(&CompactConfirm::new(tag))?;
    Ok((peer.recv()?, tag))
}

/// Like `raw_exchange`, but keeps the authenticated peer so a post-auth frame
/// can be sent on the real connection loop.
#[allow(clippy::too_many_arguments)]
fn raw_exchange_keep_peer(
    addr: std::net::SocketAddr,
    key: &CompactKey,
    role: CompactRole,
    purpose: CompactPurpose,
    nc: [u8; 16],
) -> Result<(RawPeer, CompactFrame), String> {
    let mut peer = RawPeer::connect(addr)?;
    peer.send(&CompactHello::new(nc, role, purpose, None))?;
    let ns = match peer.recv()? {
        CompactFrame::Challenge(challenge) => challenge.nonce().ok_or("bad ns")?,
        other => return Err(format!("unexpected frame {other:?}")),
    };
    let transcript = compact_transcript(role, purpose, &nc, &ns, &peer.ekm);
    let tag = compact_client_tag(key, role, purpose, &transcript);
    peer.send(&CompactConfirm::new(tag))?;
    let result = peer.recv()?;
    Ok((peer, result))
}

#[cfg(feature = "test-hooks")]
#[test]
fn the_exporter_alone_refuses_a_replayed_compact_confirm() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let key = info.compact.clone();
    let nc = [0x42u8; 16];
    let ns = [0x77u8; 16];
    compact_test_hooks::set(Some(ns), false);
    let addr = info.host.address;
    let (first, recorded_tag) = raw_exchange(
        addr,
        &key,
        CompactRole::Human,
        CompactPurpose::Session,
        CompactRole::Human,
        CompactPurpose::Session,
        nc,
        false,
    )
    .expect("first exchange");
    assert!(
        matches!(first, CompactFrame::Result(_)),
        "the first proof should authenticate: {first:?}"
    );
    // Replay the exact same hello and confirm on a new connection with the
    // same pinned nc/ns. Only the exporter differs.
    let mut replay = RawPeer::connect(addr).expect("new tls");
    replay
        .send(&CompactHello::new(
            nc,
            CompactRole::Human,
            CompactPurpose::Session,
            None,
        ))
        .expect("hello");
    let _ = replay.recv().expect("challenge");
    replay
        .send(&CompactConfirm::new(recorded_tag))
        .expect("confirm");
    let refused = replay.recv().expect("refusal");
    assert!(
        matches!(&refused, CompactFrame::Error(error) if error.code == CompactErrorCode::Refused),
        "a proof bound to another exporter must be refused: {refused:?}"
    );

    // Control: omitting the exporter from the transcript makes the same replay
    // acceptable, proving the exporter is what refused it.
    compact_test_hooks::set(Some(ns), true);
    let (control_first, control_tag) = raw_exchange(
        addr,
        &key,
        CompactRole::Human,
        CompactPurpose::Session,
        CompactRole::Human,
        CompactPurpose::Session,
        nc,
        true,
    )
    .expect("control exchange");
    assert!(matches!(control_first, CompactFrame::Result(_)));
    let mut control_replay = RawPeer::connect(addr).expect("control tls");
    control_replay
        .send(&CompactHello::new(
            nc,
            CompactRole::Human,
            CompactPurpose::Session,
            None,
        ))
        .expect("control hello");
    let _ = control_replay.recv().expect("control challenge");
    control_replay
        .send(&CompactConfirm::new(control_tag))
        .expect("control confirm");
    let accepted = control_replay.recv().expect("control result");
    assert!(
        matches!(accepted, CompactFrame::Result(_)),
        "the no-exporter control must accept the replay: {accepted:?}"
    );
    compact_test_hooks::clear();
    owner.stop_sharing().expect("stop");
}

#[test]
fn legacy_connect_to_cannot_use_the_compact_certificate_verifier() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let endpoint = RemoteEndpoint::from_socket_addr(info.bind);
    let long = RemoteClient::connect_to(
        endpoint,
        &info.host,
        &info.human,
        None,
        Duration::from_secs(3),
    );
    assert!(long.is_ok(), "trusted Long identity did not authenticate");
    drop(long);
    // A different, syntactically valid CA isolates trust validation from decoding.
    let key = rcgen::KeyPair::generate().expect("CA key");
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("CA params");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = params.self_signed(&key).expect("unrelated CA");
    let mut bad_ca = info.host.clone();
    bad_ca.ca_cert_der_b64 = serial_nexus_protocol::encode_bytes(ca.der().as_ref());
    let rejected =
        RemoteClient::connect_to(endpoint, &bad_ca, &info.human, None, Duration::from_secs(3));
    assert!(
        matches!(rejected, Err(ClientError::Tls(_))),
        "Long reached an accept-any verifier instead of validating its CA"
    );
    let mut bad_pin = info.host.clone();
    bad_pin.host_cert_fingerprint_sha256 = "00".repeat(32);
    let rejected = RemoteClient::connect_to(
        endpoint,
        &bad_pin,
        &info.human,
        None,
        Duration::from_secs(3),
    );
    assert!(
        matches!(rejected, Err(ClientError::HostRejected(_))),
        "Long bypassed its leaf pin after a valid CA handshake"
    );
    let compact = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(3));
    assert!(
        compact.is_ok(),
        "same certificate was not accepted through compact mutual proof"
    );
    drop(compact);
    owner.stop_sharing().expect("stop");
}

#[test]
fn the_compact_certificate_verifier_is_not_exported_to_core_callers() {
    // Compile against the actual client artifact, with a successful public-API
    // control so a bad compiler/dependency path cannot satisfy privacy checks.
    let deps = std::env::current_exe()
        .expect("test executable")
        .parent()
        .expect("deps directory")
        .to_path_buf();
    let mut libraries: Vec<_> = std::fs::read_dir(&deps)
        .expect("deps")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.starts_with("libserial_nexus_client-") && name.ends_with(".rlib")
                })
        })
        .collect();
    libraries.sort_by_key(|path| {
        std::fs::metadata(path)
            .and_then(|metadata| metadata.modified())
            .ok()
    });
    let library = libraries.last().expect("compiled client library");
    let dir = TempDir::new().expect("compiler tempdir");
    let source = dir.path().join("verifier_boundary.rs");
    let compile = |code: &str| {
        std::fs::write(&source, code).expect("compiler input");
        std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
            .arg("--edition=2021")
            .arg("--crate-type=lib")
            .arg("--emit=metadata")
            .arg("--out-dir")
            .arg(dir.path())
            .arg("-L")
            .arg(format!("dependency={}", deps.display()))
            .arg("--extern")
            .arg(format!("serial_nexus_client={}", library.display()))
            .arg(&source)
            .output()
            .expect("compiler process")
    };
    assert!(
        compile("pub use serial_nexus_client::{RemoteClient, RemoteEndpoint};")
            .status
            .success(),
        "public API compile control failed"
    );
    let private = compile("pub use serial_nexus_client::remote::AcceptAnyCert;");
    assert!(
        !private.status.success() && String::from_utf8_lossy(&private.stderr).contains("E0603"),
        "compact verifier was reachable through the private client module"
    );
    let unexported = compile("pub use serial_nexus_client::AcceptAnyCert;");
    assert!(
        !unexported.status.success()
            && String::from_utf8_lossy(&unexported.stderr).contains("E0432"),
        "compact verifier was exported from the client crate"
    );
}

#[cfg(feature = "test-hooks")]
#[test]
fn repeated_compact_connections_are_full_handshakes_beside_a_resumed_long_connection() {
    use serial_nexus_protocol::{
        decode_bytes, RemoteAuth, RemoteAuthResult, SHARE_PROTOCOL_VERSION,
    };
    let _guard = test_lock();
    let (owner, device, info) = started();
    let (observed_tx, observed_rx) = std::sync::mpsc::channel();
    serial_nexus_core::share::tls_test_hooks::observe_next_handshakes(observed_tx, 5);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from(
            decode_bytes(&info.host.ca_cert_der_b64).expect("CA encoding"),
        ))
        .expect("CA");
    let config = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS13")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    // Reuse the same trusted Long config so the second connection really can resume.
    for expected in [rustls::HandshakeKind::Full, rustls::HandshakeKind::Resumed] {
        let mut tcp = TcpStream::connect(info.bind).expect("Long TCP");
        tcp.set_read_timeout(Some(Duration::from_secs(3)))
            .expect("read timeout");
        tcp.set_write_timeout(Some(Duration::from_secs(3)))
            .expect("write timeout");
        let mut conn = rustls::ClientConnection::new(
            Arc::clone(&config),
            ServerName::IpAddress(info.bind.ip().into()),
        )
        .expect("Long TLS");
        assert!(
            complete_tls(&mut conn, &mut tcp).is_ok(),
            "trusted Long handshake failed"
        );
        assert!(
            conn.handshake_kind() == Some(expected),
            "Long resumption positive control did not negotiate the expected handshake"
        );
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        let auth = RemoteAuth {
            credential: info.human.credential.clone(),
            client: None,
            protocol: SHARE_PROTOCOL_VERSION,
        };
        assert!(
            write_frame(
                &mut stream,
                &serde_json::to_vec(&auth).expect("auth encoding")
            )
            .is_ok(),
            "Long auth send failed"
        );
        let body = read_frame(&mut stream);
        assert!(
            body.as_ref()
                .is_ok_and(|body| serde_json::from_slice::<RemoteAuthResult>(body).is_ok()),
            "Long connection did not authenticate"
        );
        let observed = observed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("server handshake observation");
        assert!(
            observed == (Some(expected), Some(rustls::ProtocolVersion::TLSv1_3)),
            "real listener did not observe the expected Long handshake kind"
        );
    }
    for _ in 0..3 {
        let compact = RemoteClient::connect_compact(
            RemoteEndpoint::from_socket_addr(info.bind),
            &info.compact,
            Duration::from_secs(3),
        );
        assert!(
            compact.is_ok(),
            "full compact connection did not complete its mutual proof"
        );
        let compact = compact.unwrap();
        assert!(
            compact.open(&device.path, None, false).is_ok(),
            "compact proof did not grant checked-device access"
        );
        let observed = observed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("compact handshake observation");
        assert!(
            observed
                == (
                    Some(rustls::HandshakeKind::Full),
                    Some(rustls::ProtocolVersion::TLSv1_3)
                ),
            "compact connection resumed or negotiated a non-TLS13 version"
        );
    }
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_tag_computed_for_one_capability_is_refused_when_the_same_hello_claims_another() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let (frame, _) = raw_exchange(
        info.host.address,
        &info.compact,
        CompactRole::Human,
        CompactPurpose::Session,
        CompactRole::Ai,
        CompactPurpose::Enroll,
        [0x5au8; 16],
        false,
    )
    .expect("same-connection capability confusion exchange");
    assert!(
        matches!(&frame, CompactFrame::Error(error) if error.code == CompactErrorCode::Refused),
        "a Human-session tag under an AI-enroll claim must be refused: {frame:?}"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_recorded_human_proof_cannot_be_relabelled_as_ai_enrollment() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    // Obtain a real, accepted (human, session) confirm and its tag.
    let (first, recorded_tag) = raw_exchange(
        info.host.address,
        &info.compact,
        CompactRole::Human,
        CompactPurpose::Session,
        CompactRole::Human,
        CompactPurpose::Session,
        [9u8; 16],
        false,
    )
    .expect("human exchange");
    assert!(matches!(first, CompactFrame::Result(_)));

    // Replay that exact confirm with a hello claiming (ai, enroll) on a new
    // connection. The host must derive the claimed capability and refuse.
    let mut replay = RawPeer::connect(info.host.address).expect("tls");
    replay
        .send(&CompactHello::new(
            [9u8; 16],
            CompactRole::Ai,
            CompactPurpose::Enroll,
            None,
        ))
        .expect("hello");
    let _ = replay.recv().expect("challenge");
    replay
        .send(&CompactConfirm::new(recorded_tag))
        .expect("confirm");
    let refused = replay.recv().expect("refusal");
    assert!(
        matches!(&refused, CompactFrame::Error(error) if error.code == CompactErrorCode::Refused),
        "a recorded human confirm must not become enrollment: {refused:?}"
    );

    // Both forbidden matrix pairs are refused before derivation and do not
    // count. Four such attempts followed by a good proof still works.
    for (role, purpose) in [
        (CompactRole::Human, CompactPurpose::Enroll),
        (CompactRole::Ai, CompactPurpose::Session),
    ] {
        for _ in 0..2 {
            let (frame, _) = raw_exchange(
                info.host.address,
                &info.compact,
                role,
                purpose,
                role,
                purpose,
                [10u8; 16],
                false,
            )
            .expect("matrix exchange");
            assert!(
                matches!(&frame, CompactFrame::Error(error) if error.code == CompactErrorCode::Refused),
                "matrix pair {role:?}/{purpose:?} must be refused: {frame:?}"
            );
        }
    }
    let good = RemoteClient::connect_compact(
        RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), info.host.address.port()),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("matrix refusals did not consume the cooldown");
    drop(good);
    owner.stop_sharing().expect("stop");
}

fn fake_host(
    listener: TcpListener,
    key: CompactKey,
    mode: &'static str,
    valid_ca: String,
) -> std::thread::JoinHandle<Result<(), String>> {
    std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut conn = rustls::ServerConnection::new(server_config()).map_err(|e| e.to_string())?;
        server_complete_tls(&mut conn, &mut tcp)?;
        let ekm = conn
            .export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", Some(b""))
            .map_err(|e| e.to_string())?;
        let mut conn = rustls::StreamOwned::new(conn, tcp);
        let hello_body = read_frame(&mut conn)?;
        let Some(CompactFrame::Hello(hello)) =
            classify_remote_frame(&hello_body).map_err(|_| "hello")?
        else {
            return Err("not a hello".into());
        };
        let ns = [0x55u8; 16];
        let challenge = CompactChallenge::new(ns);
        let body = serde_json::to_vec(&challenge).map_err(|e| e.to_string())?;
        write_frame(&mut conn, &body)?;
        let confirm_body = read_frame(&mut conn)?;
        let Some(CompactFrame::Confirm(confirm)) =
            classify_remote_frame(&confirm_body).map_err(|_| "confirm")?
        else {
            return Err("not a confirm".into());
        };
        let client_tag = confirm.tag().ok_or("no client tag")?;
        let nc = hello.nonce().ok_or("no nc")?;
        let role = hello.role;
        let transcript = compact_transcript(role, hello.purpose, &nc, &ns, &ekm);
        let payload = b"authenticated-payload".to_vec();
        let host_tag = compact_host_tag(
            &key,
            role,
            hello.purpose,
            &transcript,
            &client_tag,
            &payload,
        );
        let body = match mode {
            "missing-payload" | "null-payload" => {
                // A valid tag cannot make a structurally incomplete result
                // reach host-proof or inner-payload processing.
                let tag =
                    compact_host_tag(&key, role, hello.purpose, &transcript, &client_tag, b"");
                let mut result = serde_json::json!({
                    "cx": "r", "v": 2,
                    "tag": serial_nexus_protocol::encode_canonical_base64url(&tag),
                });
                if mode == "null-payload" {
                    result["payload_b64"] = serde_json::Value::Null;
                }
                serde_json::to_vec(&result).expect("wire result")
            }
            "reflection" => {
                serde_json::to_vec(&CompactResult::new(client_tag, Some(&payload))).unwrap()
            }
            "tampered-payload" => {
                serde_json::to_vec(&CompactResult::new(host_tag, Some(b"tampered-payload")))
                    .unwrap()
            }
            "substituted-enroll-payload" => {
                // The unchanged session tag is valid for the original payload,
                // but the host substitutes enrollment-shaped octets.
                serde_json::to_vec(&CompactResult::new(
                    host_tag,
                    Some(br#"{"host":{},"secret":{"role":"ai","credential":"x"}}"#),
                ))
                .unwrap()
            }
            "bad-tag" => {
                let mut bad = host_tag;
                bad[0] ^= 1;
                serde_json::to_vec(&CompactResult::new(bad, Some(&payload))).unwrap()
            }
            "signed-enroll-schema" => {
                // The host holds the key, so it can correctly sign any bytes.
                // The tag verifies; the session schema must then reject these
                // enrollment-shaped octets before anything is trusted.
                let wrong_schema = br#"{"host":{"address":"127.0.0.1:1","host_name":"127.0.0.1","ca_cert_der_b64":"AA==","host_cert_fingerprint_sha256":"00"},"secret":{"role":"ai","credential":"x"}}"#;
                let tag = compact_host_tag(
                    &key,
                    CompactRole::Human,
                    CompactPurpose::Session,
                    &transcript,
                    &client_tag,
                    wrong_schema,
                );
                serde_json::to_vec(&CompactResult::new(tag, Some(wrong_schema))).unwrap()
            }
            "malformed-inner" => {
                let wrong = b"{";
                let tag =
                    compact_host_tag(&key, role, hello.purpose, &transcript, &client_tag, wrong);
                serde_json::to_vec(&CompactResult::new(tag, Some(wrong))).unwrap()
            }
            "bad-enroll-ca" | "bad-enroll-pin" => {
                let ca = if mode == "bad-enroll-ca" {
                    ""
                } else {
                    &valid_ca
                };
                let pin = if mode == "bad-enroll-pin" {
                    "00"
                } else {
                    &"ab".repeat(32)
                };
                let payload = format!(
                    r#"{{"host":{{"address":"127.0.0.1:1","host_name":"127.0.0.1","ca_cert_der_b64":"{ca}","host_cert_fingerprint_sha256":"{pin}"}},"secret":{{"role":"ai","credential":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}}}"#
                );
                let tag = compact_host_tag(
                    &key,
                    role,
                    hello.purpose,
                    &transcript,
                    &client_tag,
                    payload.as_bytes(),
                );
                serde_json::to_vec(&CompactResult::new(tag, Some(payload.as_bytes()))).unwrap()
            }
            "secret-in-role" => {
                let payload = format!(
                    r#"{{"host":{{"address":"127.0.0.1:1","host_name":"127.0.0.1","ca_cert_der_b64":"AA==","host_cert_fingerprint_sha256":"{}"}},"secret":{{"role":"{}","credential":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}}}}"#,
                    "ab".repeat(32),
                    key.encode()
                );
                let tag = compact_host_tag(
                    &key,
                    role,
                    hello.purpose,
                    &transcript,
                    &client_tag,
                    payload.as_bytes(),
                );
                serde_json::to_vec(&CompactResult::new(tag, Some(payload.as_bytes()))).unwrap()
            }
            "key-as-credential" => {
                let payload = format!(
                    r#"{{"host":{{"address":"127.0.0.1:1","host_name":"127.0.0.1","ca_cert_der_b64":"{}","host_cert_fingerprint_sha256":"{}"}},"secret":{{"role":"ai","credential":"{}"}}}}"#,
                    valid_ca,
                    "ab".repeat(32),
                    key.encode()
                );
                let tag = compact_host_tag(
                    &key,
                    role,
                    hello.purpose,
                    &transcript,
                    &client_tag,
                    payload.as_bytes(),
                );
                serde_json::to_vec(&CompactResult::new(tag, Some(payload.as_bytes()))).unwrap()
            }
            "noncanonical-payload" => {
                let canonical = serial_nexus_protocol::encode_bytes(&payload);
                let padded = format!("{canonical}==");
                serde_json::json!({
                    "cx": "r",
                    "v": 2,
                    "tag": serial_nexus_protocol::encode_canonical_base64url(&host_tag),
                    "payload_b64": padded,
                })
                .to_string()
                .into_bytes()
            }
            _ => serde_json::to_vec(&CompactResult::new(host_tag, Some(&payload))).unwrap(),
        };
        write_frame(&mut conn, &body)?;
        Ok(())
    })
}

#[test]
fn a_hostile_host_reflection_and_tampered_payload_are_refused() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    for mode in [
        "missing-payload",
        "null-payload",
        "reflection",
        "tampered-payload",
        "substituted-enroll-payload",
        "bad-tag",
        "signed-enroll-schema",
        "noncanonical-payload",
        "malformed-inner",
        "secret-in-role",
        "key-as-credential",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("fake bind");
        let addr = listener.local_addr().expect("addr");
        let key = info.compact.clone();
        let host = fake_host(listener, key, mode, info.host.ca_cert_der_b64.clone());
        let endpoint = RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
        let error = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(3))
            .expect_err("a hostile host must be refused");
        match mode {
            "missing-payload" | "null-payload" => assert!(
                matches!(&error, ClientError::Authentication(message) if message == "invalid compact frame"),
                "a missing or null payload must fail at the frame boundary"
            ),
            "signed-enroll-schema" => assert!(
                matches!(error, ClientError::Protocol(_)),
                "a correctly signed wrong-schema payload must fail post-authentication parsing"
            ),
            "noncanonical-payload" => assert!(
                matches!(
                    error,
                    ClientError::Protocol(_) | ClientError::Authentication(_)
                ),
                "a non-canonical payload must fail before parsing"
            ),
            "malformed-inner" | "secret-in-role" | "key-as-credential" => {
                assert!(
                    matches!(
                        error,
                        ClientError::Protocol(_) | ClientError::Authentication(_)
                    ),
                    "a valid MAC over rejected inner JSON must fail post-authentication parsing"
                );
                assert!(
                    !format!("{error}").contains(&info.compact.encode())
                        && !format!("{error:?}").contains(&info.compact.encode()),
                    "a rejected secret-bearing payload leaked the compact key"
                );
            }
            _ => assert!(
                matches!(error, ClientError::HostRejected(_)),
                "a bad host proof must fail verification, not framing/close"
            ),
        }
        host.join().expect("host thread").expect("host completed");
    }
    owner.stop_sharing().expect("stop");
}

#[test]
fn enrollment_rejects_invalid_ca_and_pin_payloads_before_any_save() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    for mode in ["bad-enroll-ca", "bad-enroll-pin", "key-as-credential"] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("fake bind");
        let addr = listener.local_addr().expect("addr");
        let host = fake_host(
            listener,
            info.compact.clone(),
            mode,
            info.host.ca_cert_der_b64.clone(),
        );
        let endpoint = RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
        let error =
            serial_nexus_client::enroll_compact_ai(endpoint, &info.compact, Duration::from_secs(3))
                .expect_err("invalid enrollment host material must be refused");
        assert!(
            matches!(
                error,
                ClientError::Protocol(_) | ClientError::Authentication(_)
            ),
            "{mode} failed for an unexpected reason: {error}"
        );
        host.join().expect("host thread").expect("host completed");
    }
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_tls12_only_client_is_refused_without_a_session() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let config = client_config(&[&rustls::version::TLS12]);
    let mut tcp =
        TcpStream::connect_timeout(&info.host.address, Duration::from_secs(3)).expect("connect");
    let server_name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let mut client = rustls::ClientConnection::new(config, server_name).expect("client");
    complete_tls(&mut client, &mut tcp).expect("the host negotiates TLS 1.2");
    // A successfully negotiated TLS 1.2 compact hello must receive the bounded
    // unsupported error and close, never a challenge or downgrade.
    let hello = CompactHello::new([1u8; 16], CompactRole::Human, CompactPurpose::Session, None);
    let body = serde_json::to_vec(&hello).expect("hello");
    let mut stream = rustls::StreamOwned::new(client, tcp);
    write_frame(&mut stream, &body).expect("write compact hello over TLS 1.2");
    let body = read_frame(&mut stream).expect("the host answers unsupported before closing");
    let frame = classify_remote_frame(&body)
        .expect("frame")
        .expect("compact");
    assert!(
        matches!(&frame, CompactFrame::Error(error) if error.code == CompactErrorCode::Unsupported),
        "TLS 1.2 compact must be unsupported: {frame:?}"
    );
    // Either the handshake failed cleanly or the compact path refused; no
    // session may exist.
    assert_eq!(owner.sharing_status().expect("status").remote_clients, 0);
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_malformed_error_frame_is_treated_as_a_plain_close() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let listener = TcpListener::bind("127.0.0.1:0").expect("fake bind");
    let addr = listener.local_addr().expect("addr");
    let host = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        let mut conn = rustls::ServerConnection::new(server_config()).expect("server");
        server_complete_tls(&mut conn, &mut tcp).expect("handshake");
        let mut conn = rustls::StreamOwned::new(conn, tcp);
        let _ = read_frame(&mut conn);
        let bad = br#"{"cx":"e","v":1,"code":"refused","retry_after_seconds":null}"#;
        write_frame(&mut conn, bad).expect("write");
    });
    let endpoint = RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
    let error = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(3))
        .expect_err("a null retry field is not a valid error frame");
    assert!(
        error.to_string().contains("compact") || error.to_string().contains("authentication"),
        "unexpected: {error}"
    );
    host.join().expect("host");
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_legacy_only_host_gets_no_compact_fallback() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let listener = TcpListener::bind("127.0.0.1:0").expect("fake bind");
    let addr = listener.local_addr().expect("addr");
    let host = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        let mut conn = rustls::ServerConnection::new(server_config()).expect("server");
        server_complete_tls(&mut conn, &mut tcp).expect("handshake");
        let mut conn = rustls::StreamOwned::new(conn, tcp);
        // A legacy-only host would try RemoteAuth, fail, and close. It never
        // sends a compact challenge and the client never retries as snx1.
        let _ = read_frame(&mut conn);
    });
    let endpoint = RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
    let error = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(2))
        .expect_err("no compact challenge");
    assert!(
        error.to_string().contains("authentication") || error.to_string().contains("compact"),
        "unexpected: {error}"
    );
    host.join().expect("host");
    owner.stop_sharing().expect("stop");
}

#[test]
fn one_absolute_deadline_covers_the_whole_exchange() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let listener = TcpListener::bind("127.0.0.1:0").expect("fake bind");
    let addr = listener.local_addr().expect("addr");
    let host = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        let mut conn = rustls::ServerConnection::new(server_config()).expect("server");
        server_complete_tls(&mut conn, &mut tcp).expect("handshake");
        let mut conn = rustls::StreamOwned::new(conn, tcp);
        let _ = read_frame(&mut conn);
        // Consume most of the budget before the challenge, then stall so a
        // per-frame timer would pass while an absolute deadline fails.
        std::thread::sleep(Duration::from_millis(250));
        let body = serde_json::to_vec(&CompactChallenge::new([4u8; 16])).unwrap();
        write_frame(&mut conn, &body).expect("challenge");
        std::thread::sleep(Duration::from_millis(500));
    });
    let endpoint = RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
    let started = std::time::Instant::now();
    let error = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_millis(300))
        .expect_err("stalled host must time out");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "a per-frame timer restarted after the challenge: {:?}",
        started.elapsed()
    );
    assert!(
        format!("{error}").to_lowercase().contains("time")
            || format!("{error}").contains("compact"),
        "unexpected: {error}"
    );
    host.join().expect("host");
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_tls12_only_host_cannot_complete_the_tls13_compact_handshake() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let host = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        let key = rcgen::KeyPair::generate().expect("key");
        let params = rcgen::CertificateParams::new(vec!["127.0.0.1".into()]).expect("params");
        let cert = params.self_signed(&key).expect("cert");
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .expect("config");
        let mut conn = rustls::ServerConnection::new(Arc::new(config)).expect("server");
        let _ = server_complete_tls(&mut conn, &mut tcp);
    });
    let endpoint = RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
    let error = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(3))
        .expect_err("a TLS 1.2-only host is unusable");
    assert!(
        format!("{error}").to_lowercase().contains("tls")
            || format!("{error}").to_lowercase().contains("protocol")
            || format!("{error}").to_lowercase().contains("connect"),
        "unexpected: {error}"
    );
    let _ = host.join();
    assert_eq!(owner.sharing_status().expect("status").remote_clients, 0);
    owner.stop_sharing().expect("stop");
}

#[test]
fn silent_and_partial_first_frames_obey_the_host_compact_deadline() {
    let _guard = test_lock();
    let core = shared_core_with_auth_timeout(Duration::from_secs(30));
    let owner = local_owner(&core);
    let device = SimulatedDevice::new();
    owner.open(&device.path, None, false).expect("local open");
    let info = owner
        .start_sharing(localhost_bind(), vec![device.path.clone()])
        .expect("share");
    for partial in [false, true] {
        let mut peer = RawPeer::connect(info.bind).expect("TLS");
        peer.stream
            .sock
            .set_read_timeout(Some(Duration::from_secs(7)))
            .expect("read bound");
        let start = std::time::Instant::now();
        if partial {
            peer.stream
                .write_all(&[0, 0, 0, 50, b'{'])
                .expect("partial first frame");
            peer.stream.flush().expect("flush partial frame");
        }
        let mut response = [0; 1];
        let closed = match peer.stream.read(&mut response) {
            Ok(0) => true,
            Err(error) => matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
            ),
            _ => false,
        };
        assert!(
            closed,
            "host must close a silent or partial first frame, not reply or time out"
        );
        assert!(
            start.elapsed() < Duration::from_millis(5800),
            "Long timeout must not extend compact first-frame admission"
        );
        wait_until(Duration::from_secs(1), || {
            owner
                .sharing_status()
                .is_ok_and(|status| status.pending_connections == 0)
        });
    }
    owner.stop_sharing().expect("stop");
}

#[test]
fn only_structurally_valid_version_mismatches_receive_a_diagnostic() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let original = serde_json::to_string(&CompactHello::new(
        [4; 16],
        CompactRole::Human,
        CompactPurpose::Session,
        None,
    ))
    .expect("hello")
    .replace("\"v\":2", "\"v\":1");
    for body in [
        original.replacen('{', "{\"extra\":0,", 1),
        original.replacen('{', "{\"v\":1,", 1),
        original.replacen('{', "{\"\\u0076\":1,", 1),
        original.replacen('{', "{\"\\u0063x\":\"h\",", 1),
        original.replace("\"human\"", "null"),
        original.replace("\"nc\":", "\"missing_nonce\":"),
    ] {
        let mut peer = RawPeer::connect(info.bind).expect("peer");
        peer.stream
            .sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read bound");
        write_frame(&mut peer.stream, body.as_bytes()).expect("malformed hello");
        let mut reply = [0u8; 1];
        let closed = match peer.stream.read(&mut reply) {
            Ok(0) => true,
            Err(error) => matches!(
                error.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ),
            _ => false,
        };
        assert!(
            closed,
            "malformed envelope must close, not reply or time out"
        );
    }
    for body in [
        original.clone(),
        original
            .replace("\"v\"", "\"\\u0076\"")
            .replace("\"cx\"", "\"\\u0063x\""),
    ] {
        let mut peer = RawPeer::connect(info.bind).expect("peer");
        write_frame(&mut peer.stream, body.as_bytes()).expect("version hello");
        assert!(
            matches!(peer.recv(), Ok(CompactFrame::Error(error)) if error.code == CompactErrorCode::Unsupported),
            "valid wrong-version envelope must get the bounded diagnostic"
        );
    }
    assert_eq!(owner.sharing_status().expect("status").remote_clients, 0);
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_v1_hello_and_out_of_order_or_oversized_frames_close_without_a_session() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let addr = info.host.address;
    // v1 hello: the host refuses/version-checks it and never derives v1 labels.
    let mut peer = RawPeer::connect(addr).expect("tls");
    let v1 =
        br#"{"cx":"h","v":1,"role":"human","purpose":"session","nc":"AAAAAAAAAAAAAAAAAAAAAA"}"#;
    write_frame(&mut peer.stream, v1).expect("v1 hello");
    match peer.recv() {
        Ok(CompactFrame::Error(error)) => {
            assert_eq!(error.code, CompactErrorCode::Unsupported)
        }
        Ok(CompactFrame::Challenge(_) | CompactFrame::Result(_)) => {
            panic!("a v1 hello was accepted")
        }
        Ok(CompactFrame::Hello(_) | CompactFrame::Confirm(_)) => {
            panic!("the host sent a client frame")
        }
        Err(_) => panic!("a v1 hello closed without the unsupported frame"),
    }
    drop(peer);
    assert_eq!(owner.sharing_status().expect("status").remote_clients, 0);

    // Confirm before hello is out of order.
    let mut peer = RawPeer::connect(addr).expect("tls");
    peer.send(&CompactConfirm::new([7u8; 32])).expect("confirm");
    match peer.recv() {
        Ok(CompactFrame::Challenge(_) | CompactFrame::Result(_)) => {
            panic!("a confirm before hello was accepted")
        }
        Ok(CompactFrame::Error(_)) | Ok(CompactFrame::Hello(_) | CompactFrame::Confirm(_)) => {}
        Err(_) => {}
    }
    drop(peer);
    assert_eq!(owner.sharing_status().expect("status").remote_clients, 0);

    // A four-byte length with no body cannot be framed.
    let mut peer = RawPeer::connect(addr).expect("tls");
    peer.stream
        .write_all(&u32::MAX.to_be_bytes())
        .expect("oversized length");
    let _ = peer.stream.flush();
    peer.stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    let mut byte = [0u8; 1];
    let closed = is_terminal_close(peer.stream.read(&mut byte));
    assert!(closed, "the host did not close an oversized frame");
    drop(peer);
    assert_eq!(owner.sharing_status().expect("status").remote_clients, 0);
    owner.stop_sharing().expect("stop");
}

#[test]
fn eight_tls_connections_without_a_hello_do_not_survive_refresh() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let mut peers = Vec::new();
    for _ in 0..8 {
        peers.push(RawPeer::connect(info.host.address).expect("pre-gate TLS"));
    }
    let rotated = owner
        .rotate_share_keys()
        .expect("Refresh disconnects pending sockets");
    assert_eq!(
        owner.sharing_status().expect("status").pending_connections,
        0,
        "Refresh must release pre-gate reservations before returning"
    );
    // Keep every old peer open: the first new authentication must work from
    // released accounting, not from ordinary cleanup after dropping them.
    let fresh = RemoteClient::connect_compact(
        RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rotated.host.address.port()),
        &rotated.compact,
        Duration::from_secs(5),
    )
    .expect("the first new pairing works before old peers are dropped");
    drop(fresh);
    drop(peers);
    wait_until(Duration::from_secs(5), || {
        owner.sharing_status().expect("status").pending_connections == 0
    });
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_post_auth_compact_frame_is_fatal_and_releases_the_session_slot() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let (mut peer, result) = raw_exchange_keep_peer(
        info.host.address,
        &info.compact,
        CompactRole::Human,
        CompactPurpose::Session,
        [0x33u8; 16],
    )
    .expect("authenticated exchange");
    assert!(matches!(result, CompactFrame::Result(_)));
    let extra = serde_json::to_vec(&CompactHello::new(
        [0x44u8; 16],
        CompactRole::Human,
        CompactPurpose::Session,
        None,
    ))
    .unwrap();
    write_frame(&mut peer.stream, &extra).expect("post-auth frame");
    // The real connection loop must close before the client drops; an
    // ordinary request error or a still-authenticated connection fails here.
    peer.stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("read timeout");
    let mut byte = [0u8; 1];
    let closed = matches!(peer.stream.read(&mut byte), Ok(0) | Err(_));
    assert!(
        closed,
        "the host did not close after a post-auth compact frame"
    );
    wait_until(Duration::from_secs(5), || {
        owner.sharing_status().expect("status").remote_clients == 0
    });
    assert_eq!(
        owner.sharing_status().expect("status").remote_clients,
        0,
        "the closed authenticated session leaked its slot"
    );
    drop(peer);
    owner.stop_sharing().expect("stop");
}

#[cfg(feature = "test-hooks")]
#[test]
fn compact_admission_closes_with_no_late_reply_while_the_gate_or_cooldown_is_held() {
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    use std::sync::mpsc::channel;
    use std::time::Instant;
    let _guard = test_lock();
    for hold_gate in [true, false] {
        let (owner, _device, mut info) = started();
        let (held_tx, held_rx) = channel();
        let (release_tx, release_rx) = channel();
        let mut holder = None;
        std::thread::scope(|scope| {
            let writer = if hold_gate {
                hooks::install_refresh_gate_pause(held_tx, release_rx);
                let owner = &owner;
                Some(scope.spawn(move || owner.rotate_share_keys()))
            } else {
                hooks::install_compact_mutex_pause(held_tx, release_rx);
                let mut peer = RawPeer::connect(info.bind).expect("mutex holder TLS");
                let confirm = human_confirm(&mut peer, &info.compact);
                peer.send(&confirm).expect("mutex holder Confirm");
                holder = Some(peer);
                None
            };
            held_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("admission lock held");
            let started = Instant::now();
            let mut delayed = RawPeer::connect(info.bind).expect("waiting peer TLS");
            let confirm = human_confirm(&mut delayed, &info.compact);
            delayed.send(&confirm).expect("waiting peer valid Confirm");
            delayed
                .stream
                .sock
                .set_read_timeout(Some(Duration::from_secs(7)))
                .expect("read bound");
            let mut byte = [0u8; 1];
            let closed = is_terminal_close(delayed.stream.read(&mut byte));
            let elapsed = started.elapsed();
            release_tx.send(()).expect("release admission lock");
            if let Some(writer) = writer {
                info = writer.join().expect("owner thread").expect("Refresh");
            }
            assert!(
                closed && elapsed >= Duration::from_secs(4) && elapsed < Duration::from_secs(7),
                "blocked compact admission must close near its absolute deadline without any reply"
            );
        });
        if let Some(mut holder) = holder {
            assert!(
                is_terminal_close(holder.stream.read(&mut [0])),
                "the expired mutex holder also must not reply"
            );
        }
        assert!(
            owner.sharing_status().expect("status").remote_clients == 0,
            "expired valid proof registered"
        );
        let fresh = RemoteClient::connect_compact(
            RemoteEndpoint::from_socket_addr(info.bind),
            &info.compact,
            Duration::from_secs(3),
        )
        .expect("normal admission resumes");
        drop(fresh);
        owner.stop_sharing().expect("stop");
    }
}

#[cfg(feature = "test-hooks")]
fn human_confirm(peer: &mut RawPeer, key: &CompactKey) -> CompactConfirm {
    let nc = [9; 16];
    let role = CompactRole::Human;
    let purpose = CompactPurpose::Session;
    peer.send(&CompactHello::new(nc, role, purpose, None))
        .expect("Hello");
    let Ok(CompactFrame::Challenge(challenge)) = peer.recv() else {
        panic!("valid Hello did not receive a Challenge");
    };
    let ns = challenge.nonce().expect("nonce");
    let transcript = compact_transcript(role, purpose, &nc, &ns, &peer.ekm);
    CompactConfirm::new(compact_client_tag(key, role, purpose, &transcript))
}

#[cfg(feature = "test-hooks")]
#[test]
fn mixed_bad_proofs_have_an_exact_threshold_and_keep_the_live_handover_cooldown_generation() {
    let _guard = test_lock();
    let (owner, mut device, info) = started();
    let existing = RemoteClient::connect_compact(
        RemoteEndpoint::from_socket_addr(info.bind),
        &info.compact,
        Duration::from_secs(3),
    )
    .expect("existing compact session");
    let opened = existing
        .open(&device.path, None, false)
        .expect("existing attachment");
    let wrong = CompactKey::generate().expect("wrong key");
    let capabilities = [
        (CompactRole::Human, CompactPurpose::Session),
        (CompactRole::Ai, CompactPurpose::Enroll),
    ];
    let verifications = serial_nexus_core::engine::lifecycle_test_hooks::compact_verifications();
    // Seven peers plus the existing session fill all eight slots. Every peer
    // obtains a real Challenge BEFORE any Confirm is released; transport/slot
    // rejection cannot satisfy this test.
    let barrier = Arc::new(std::sync::Barrier::new(8));
    let mut handles = Vec::new();
    for index in 0..7 {
        let (role, purpose) = capabilities[index % 2];
        let mut peer = RawPeer::connect(info.bind).expect("TLS peer");
        peer.stream
            .sock
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("read timeout");
        peer.stream
            .sock
            .set_write_timeout(Some(Duration::from_secs(3)))
            .expect("write timeout");
        let nc = [index as u8 + 1; 16];
        assert!(
            peer.send(&CompactHello::new(nc, role, purpose, None))
                .is_ok(),
            "mixed proof Hello did not reach listener"
        );
        let ns = match peer.recv() {
            Ok(CompactFrame::Challenge(challenge)) => challenge.nonce().expect("challenge nonce"),
            _ => panic!(
                "mixed proof did not reach Challenge; slot rejection is not proof verification"
            ),
        };
        let transcript = compact_transcript(role, purpose, &nc, &ns, &peer.ekm);
        let tag = compact_client_tag(&wrong, role, purpose, &transcript);
        let release = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            release.wait();
            peer.send(&CompactConfirm::new(tag))?;
            peer.recv()
        }));
    }
    barrier.wait();
    let mut refused = 0;
    let mut paused = 0;
    for handle in handles {
        match handle.join().expect("proof thread") {
            Ok(CompactFrame::Error(error)) if error.code == CompactErrorCode::Refused => {
                refused += 1
            }
            Ok(CompactFrame::Error(error)) if error.code == CompactErrorCode::Paused => paused += 1,
            _ => panic!("mixed Confirm was neither a bounded refusal nor a pause"),
        }
    }
    assert!(
        refused == 4 && paused == 3,
        "mixed proofs did not pause exactly on the fifth proof failure"
    );
    // The remaining thirteen of twenty mixed attempts must be explicit paused
    // replies, not connection-limit errors, EOF, or timeouts.
    for index in 7..20 {
        let (role, purpose) = capabilities[index % 2];
        let result = raw_exchange(
            info.bind,
            &wrong,
            role,
            purpose,
            role,
            purpose,
            [index as u8; 16],
            false,
        );
        assert!(
            matches!(result, Ok((CompactFrame::Error(error), _)) if error.code == CompactErrorCode::Paused),
            "post-threshold mixed attempt was not explicitly paused"
        );
    }
    assert!(
        serial_nexus_core::engine::lifecycle_test_hooks::compact_verifications()
            == verifications + 5,
        "paused mixed attempts performed extra proof derivations"
    );
    existing
        .write_bytes(opened.device_id, b"during pause", None)
        .expect("existing session write");
    assert!(
        device.read_n(12, Duration::from_secs(3)) == b"during pause",
        "cooldown interrupted existing compact serial I/O"
    );
    wait_until(Duration::from_secs(3), || {
        owner.sharing_status().expect("status").remote_clients == 1
    });
    let fresh = owner
        .rotate_share_keys()
        .expect("Refresh resets generation");
    assert!(
        fresh.compact.as_bytes() != info.compact.as_bytes(),
        "Refresh retained the old compact key generation"
    );
    // Mutate the LIVE budget after prepare, not just before it: a copied
    // cooldown snapshot would lose failures three and four at commit.
    for index in 0..2 {
        let (role, purpose) = capabilities[index % 2];
        let result = raw_exchange(
            fresh.bind,
            &wrong,
            role,
            purpose,
            role,
            purpose,
            [30 + index as u8; 16],
            false,
        );
        assert!(
            matches!(result, Ok((CompactFrame::Error(error), _)) if error.code == CompactErrorCode::Refused),
            "Refresh failed to reset mixed failure budget"
        );
    }
    let prepared = owner
        .prepare_share_rebind_expected(
            localhost_bind(),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare handover");
    for index in 2..4 {
        let (role, purpose) = capabilities[index % 2];
        let result = raw_exchange(
            fresh.bind,
            &wrong,
            role,
            purpose,
            role,
            purpose,
            [30 + index as u8; 16],
            false,
        );
        assert!(
            matches!(result, Ok((CompactFrame::Error(error), _)) if error.code == CompactErrorCode::Refused),
            "pre-commit failure did not charge the live cooldown"
        );
    }
    let handed = owner.commit_share_rebind(prepared.token).expect("handover");
    assert!(
        handed.compact.as_bytes() == fresh.compact.as_bytes(),
        "handover changed the compact generation"
    );
    let fifth = raw_exchange(
        handed.bind,
        &wrong,
        CompactRole::Ai,
        CompactPurpose::Enroll,
        CompactRole::Ai,
        CompactPurpose::Enroll,
        [35; 16],
        false,
    );
    assert!(
        matches!(fifth, Ok((CompactFrame::Error(error), _)) if error.code == CompactErrorCode::Paused),
        "handover lost post-prepare failures or replaced the cooldown generation"
    );
    // Also mutate a prepared generation all the way into paused state.
    let reset = owner.rotate_share_keys().expect("reset after handover");
    let prepared = owner
        .prepare_share_rebind_expected(
            localhost_bind(),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare before pause");
    for index in 0..5 {
        let (role, purpose) = capabilities[index % 2];
        let result = raw_exchange(
            reset.bind,
            &wrong,
            role,
            purpose,
            role,
            purpose,
            [40 + index as u8; 16],
            false,
        );
        let expected = if index == 4 {
            CompactErrorCode::Paused
        } else {
            CompactErrorCode::Refused
        };
        assert!(
            matches!(result, Ok((CompactFrame::Error(error), _)) if error.code == expected),
            "new mixed budget did not have exactly five failures"
        );
    }
    let handed = owner
        .commit_share_rebind(prepared.token)
        .expect("commit during pause");
    let result = raw_exchange(
        handed.bind,
        &handed.compact,
        CompactRole::Human,
        CompactPurpose::Session,
        CompactRole::Human,
        CompactPurpose::Session,
        [46; 16],
        false,
    );
    assert!(
        matches!(result, Ok((CompactFrame::Error(error), _)) if error.code == CompactErrorCode::Paused),
        "handover lost a pause started after preparation"
    );
    assert!(
        owner.sharing_status().expect("status").remote_clients == 0,
        "mixed failure or late cleanup leaked a registered session"
    );
    owner.stop_sharing().expect("stop");
}

#[cfg(feature = "test-hooks")]
#[test]
fn a_confirm_paused_before_compact_auth_cannot_charge_the_new_cooldown_or_register() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    serial_nexus_core::engine::lifecycle_test_hooks::install_compact_auth_pause(
        reached_tx, resume_rx,
    );
    let addr = info.host.address;
    let key = info.compact.clone();
    let peer = std::thread::spawn(move || {
        let mut peer = RawPeer::connect(addr).expect("TLS peer");
        peer.stream
            .sock
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("read timeout");
        let nc = [0x6bu8; 16];
        assert!(
            peer.send(&CompactHello::new(
                nc,
                CompactRole::Human,
                CompactPurpose::Session,
                None
            ))
            .is_ok(),
            "stale peer Hello failed"
        );
        let ns = match peer.recv() {
            Ok(CompactFrame::Challenge(challenge)) => challenge.nonce().expect("challenge nonce"),
            _ => panic!("stale peer did not reach Challenge"),
        };
        let transcript = compact_transcript(
            CompactRole::Human,
            CompactPurpose::Session,
            &nc,
            &ns,
            &peer.ekm,
        );
        let tag = compact_client_tag(
            &key,
            CompactRole::Human,
            CompactPurpose::Session,
            &transcript,
        );
        assert!(
            peer.send(&CompactConfirm::new(tag)).is_ok(),
            "stale peer Confirm failed"
        );
        is_terminal_close(peer.stream.read(&mut [0u8; 1]))
    });
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("compact auth pause reached");
    let rotated = owner
        .rotate_share_keys()
        .expect("Refresh drains the reservation");
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    serial_nexus_core::engine::lifecycle_test_hooks::install_compact_auth_done_pause(
        done_tx, finish_rx,
    );
    let verifications = serial_nexus_core::engine::lifecycle_test_hooks::compact_verifications();
    resume_tx.send(()).expect("resume compact auth");
    done_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("stale proof completed its engine admission");
    finish_tx.send(()).expect("release completed admission");
    let outcome = peer.join().expect("peer thread");
    assert!(
        outcome,
        "a drained proof received a late reply or timed out instead of closing"
    );
    assert!(
        serial_nexus_core::engine::lifecycle_test_hooks::compact_verifications() == verifications,
        "a drained old-generation Confirm reached new-generation proof derivation"
    );
    assert_eq!(
        owner.sharing_status().expect("status").remote_clients,
        0,
        "a drained proof registered a session"
    );
    let wrong = CompactKey::generate().expect("wrong key");
    for index in 0..5 {
        let (frame, _) = raw_exchange(
            rotated.bind,
            &wrong,
            CompactRole::Human,
            CompactPurpose::Session,
            CompactRole::Human,
            CompactPurpose::Session,
            [index as u8; 16],
            false,
        )
        .unwrap_or_else(|_| panic!("new-generation attempt did not reach proof verification"));
        if index < 4 {
            assert!(
                matches!(frame, CompactFrame::Error(error) if error.code == CompactErrorCode::Refused),
                "old Confirm charged the new failure budget"
            );
        } else {
            assert!(
                matches!(frame, CompactFrame::Error(error) if error.code == CompactErrorCode::Paused),
                "fifth new-generation bad proof did not start the pause"
            );
        }
    }
    assert!(
        serial_nexus_core::engine::lifecycle_test_hooks::compact_verifications()
            == verifications + 5,
        "new-generation budget did not perform exactly five proof verifications"
    );
    let rotated = owner
        .rotate_share_keys()
        .expect("Refresh clears the new generation pause");
    let fresh = RemoteClient::connect_compact(
        RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rotated.host.address.port()),
        &rotated.compact,
        Duration::from_secs(5),
    )
    .expect("fresh key works");
    drop(fresh);
    owner.stop_sharing().expect("stop");
}
