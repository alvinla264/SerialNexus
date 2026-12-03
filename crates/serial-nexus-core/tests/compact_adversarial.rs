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
    server_identity().0
}

fn server_identity() -> (Arc<rustls::ServerConfig>, serial_nexus_protocol::PairedHost) {
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
    params.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let cert = params.self_signed(&key).expect("cert");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions = [&rustls::version::TLS13, &rustls::version::TLS12];
    use base64::Engine as _;
    let pin = ring::digest::digest(&ring::digest::SHA256, cert.der().as_ref())
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let paired = serial_nexus_protocol::PairedHost {
        address: "127.0.0.1:1".parse().expect("address"),
        host_name: "127.0.0.1".into(),
        ca_cert_der_b64: base64::engine::general_purpose::STANDARD.encode(cert.der()),
        host_cert_fingerprint_sha256: pin,
    };
    (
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
        ),
        paired,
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
    assert!(!libraries.is_empty(), "compiled client library");
    let dir = TempDir::new().expect("compiler tempdir");
    let source = dir.path().join("verifier_boundary.rs");
    let compile = |library: &std::path::Path, code: &str| {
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
    // A shared target directory can hold artifacts from another toolchain or
    // feature set; only a library the same compiler can use proves anything.
    let public = "pub use serial_nexus_client::{RemoteClient, RemoteEndpoint};";
    let mut usable = false;
    for library in libraries.iter().rev() {
        if !compile(library, public).status.success() {
            continue;
        }
        usable = true;
        let private = compile(
            library,
            "pub use serial_nexus_client::remote::AcceptAnyCert;",
        );
        assert!(
            !private.status.success() && String::from_utf8_lossy(&private.stderr).contains("E0603"),
            "compact verifier was reachable through the private client module"
        );
        let unexported = compile(library, "pub use serial_nexus_client::AcceptAnyCert;");
        assert!(
            !unexported.status.success()
                && String::from_utf8_lossy(&unexported.stderr).contains("E0432"),
            "compact verifier was exported from the client crate"
        );
        break;
    }
    assert!(
        usable,
        "public API compile control failed for every artifact"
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

fn response_for(peer: &mut RawPeer, wanted: u64) -> serial_nexus_protocol::ServerMessage {
    loop {
        let body = read_frame(&mut peer.stream).unwrap_or_else(|_| panic!("response frame"));
        let message: serial_nexus_protocol::ServerMessage =
            serde_json::from_slice(&body).unwrap_or_else(|_| panic!("response shape"));
        match &message {
            serial_nexus_protocol::ServerMessage::Response { id, .. }
            | serial_nexus_protocol::ServerMessage::Error { id, .. }
                if *id == wanted =>
            {
                return message
            }
            _ => {}
        }
    }
}

#[test]
fn changing_the_wire_display_name_preserves_human_authorization_and_the_full_bounded_name() {
    use serial_nexus_protocol::{Event, PairingRole, ResponseData, ServerMessage};
    let _guard = test_lock();
    let (owner, device, info) = started();
    let unchecked = SimulatedDevice::new();
    let events = owner.subscribe();
    for name in [
        "original display".to_owned(),
        "ai".to_owned(),
        "owner-terminal".to_owned(),
        "界".repeat(64),
    ] {
        let mut peer = RawPeer::connect(info.bind).unwrap_or_else(|_| panic!("name peer"));
        peer.stream
            .sock
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("name timeout");
        // Simulates changing only the display field in transit. The proof is
        // still calculated solely for the original Human/session capability.
        peer.send(&CompactHello::new(
            [51; 16],
            CompactRole::Human,
            CompactPurpose::Session,
            Some(name.clone()),
        ))
        .unwrap_or_else(|_| panic!("named Hello"));
        let ns = match peer.recv() {
            Ok(CompactFrame::Challenge(c)) => c.nonce().expect("nonce"),
            _ => panic!("bounded display name rejected"),
        };
        let transcript = compact_transcript(
            CompactRole::Human,
            CompactPurpose::Session,
            &[51; 16],
            &ns,
            &peer.ekm,
        );
        peer.send(&CompactConfirm::new(compact_client_tag(
            &info.compact,
            CompactRole::Human,
            CompactPurpose::Session,
            &transcript,
        )))
        .unwrap_or_else(|_| panic!("named Confirm"));
        let result = match peer.recv() {
            Ok(CompactFrame::Result(result)) => result,
            _ => panic!("display name affected authentication"),
        };
        let payload = result
            .payload()
            .expect("canonical session payload")
            .expect("session payload");
        let auth: serial_nexus_protocol::RemoteAuthResult =
            serde_json::from_slice(&payload).unwrap_or_else(|_| panic!("session result"));
        assert!(
            auth.role == PairingRole::Human,
            "display name escalated role"
        );
        peer.send(&serde_json::json!({"id":1,"method":"open","params":{"port":device.path,"request_control":false}}))
            .unwrap_or_else(|_| panic!("checked Open"));
        assert!(
            matches!(response_for(&mut peer, 1), ServerMessage::Response { result: ResponseData::Opened(ref opened), .. }
            if opened.role == serial_nexus_protocol::Role::Human),
            "name changed checked-device authorization"
        );
        let until = std::time::Instant::now() + Duration::from_secs(3);
        loop {
            assert!(
                std::time::Instant::now() < until,
                "named join event missing"
            );
            if let Ok(Event::ClientJoined { client, .. }) =
                events.recv_timeout(Duration::from_millis(50))
            {
                if client.client_id == auth.client_id {
                    assert!(
                        client.name.as_deref() == Some(name.as_str()),
                        "full wire display name was not preserved"
                    );
                    break;
                }
            }
        }
        peer.send(&serde_json::json!({"id":2,"method":"open","params":{"port":unchecked.path,"request_control":false}}))
            .unwrap_or_else(|_| panic!("unchecked Open"));
        assert!(
            matches!(response_for(&mut peer, 2), ServerMessage::Error { .. }),
            "name bypassed unchecked-device restriction"
        );
        drop(peer);
        wait_until(Duration::from_secs(3), || {
            owner.sharing_status().is_ok_and(|s| s.remote_clients == 0)
        });
    }
    // An overlong name is refused before the proof (#33). A bounded name with
    // control bytes is sanitised and displayed, never used as an auth result
    // (#11c): the same key still authenticates and the stored name is clean.
    let mut overlong = RawPeer::connect(info.bind).expect("overlong name peer");
    overlong
        .stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("overlong name timeout");
    overlong
        .send(&CompactHello::new(
            [52; 16],
            CompactRole::Human,
            CompactPurpose::Session,
            Some("x".repeat(65)),
        ))
        .expect("overlong Hello");
    assert!(
        is_terminal_close(overlong.stream.read(&mut [0])),
        "overlong display name reached Challenge"
    );
    let events = owner.subscribe();
    let mut peer = RawPeer::connect(info.bind).expect("control name peer");
    peer.send(&CompactHello::new(
        [53; 16],
        CompactRole::Human,
        CompactPurpose::Session,
        Some("na\u{1b}[31mme\ncontrol".to_string()),
    ))
    .expect("control name Hello");
    let ns = match peer.recv() {
        Ok(CompactFrame::Challenge(challenge)) => challenge.nonce().expect("control nonce"),
        _ => panic!("bounded control display name refused"),
    };
    let transcript = compact_transcript(
        CompactRole::Human,
        CompactPurpose::Session,
        &[53; 16],
        &ns,
        &peer.ekm,
    );
    peer.send(&CompactConfirm::new(compact_client_tag(
        &info.compact,
        CompactRole::Human,
        CompactPurpose::Session,
        &transcript,
    )))
    .expect("control name Confirm");
    let result = match peer.recv() {
        Ok(CompactFrame::Result(result)) => result,
        _ => panic!("control display name affected authentication"),
    };
    let payload = result.payload().expect("payload").expect("session payload");
    let auth: serial_nexus_protocol::RemoteAuthResult =
        serde_json::from_slice(&payload).expect("session result");
    // ClientJoined is emitted on attachment, so open the checked device with
    // the same sanitised identity before observing the stored name.
    peer.send(&serde_json::json!({"id":1,"method":"open","params":{"port":device.path,"request_control":false}}))
        .expect("control-name Open");
    assert!(
        matches!(response_for(&mut peer, 1), ServerMessage::Response { result: ResponseData::Opened(ref opened), .. }
            if opened.role == serial_nexus_protocol::Role::Human),
        "control name changed authorization"
    );
    let until = std::time::Instant::now() + Duration::from_secs(3);
    let mut stored = None;
    while std::time::Instant::now() < until && stored.is_none() {
        if let Ok(Event::ClientJoined { client, .. }) =
            events.recv_timeout(Duration::from_millis(50))
        {
            if client.client_id == auth.client_id {
                stored = client.name;
            }
        }
    }
    let stored = stored.expect("named join event");
    assert!(
        !stored.chars().any(|ch| ch.is_control()),
        "a control byte reached the stored display name"
    );
    assert!(
        stored.contains("na") && stored.contains("me") && stored.contains("control"),
        "sanitising a bounded name changed its visible text"
    );
    drop(peer);
    wait_until(Duration::from_secs(3), || {
        owner.sharing_status().is_ok_and(|s| s.remote_clients == 0)
    });
    let _ = &device;
    let _ = &unchecked;
    owner.stop_sharing().expect("stop");
}

#[test]
fn each_forbidden_matrix_pair_preserves_a_near_threshold_failure_budget() {
    let _guard = test_lock();
    for (role, purpose) in [
        (CompactRole::Human, CompactPurpose::Enroll),
        (CompactRole::Ai, CompactPurpose::Session),
    ] {
        for finish_good in [true, false] {
            let (owner, _device, info) = started();
            let wrong = CompactKey::from_bytes([0x73; 16]);
            for _ in 0..4 {
                let (frame, _) = raw_exchange(
                    info.host.address,
                    &wrong,
                    CompactRole::Human,
                    CompactPurpose::Session,
                    CompactRole::Human,
                    CompactPurpose::Session,
                    [31; 16],
                    false,
                )
                .unwrap_or_else(|_| panic!("bad proof exchange"));
                assert!(
                    matches!(frame, CompactFrame::Error(e) if e.code == CompactErrorCode::Refused),
                    "budget reached threshold too early"
                );
            }
            #[cfg(feature = "test-hooks")]
            let verified = serial_nexus_core::engine::lifecycle_test_hooks::compact_verifications();
            for _ in 0..4 {
                let (frame, _) = raw_exchange(
                    info.host.address,
                    &info.compact,
                    role,
                    purpose,
                    role,
                    purpose,
                    [32; 16],
                    false,
                )
                .expect("matrix exchange");
                assert!(
                    matches!(frame, CompactFrame::Error(e) if e.code == CompactErrorCode::Refused),
                    "forbidden capability charged the budget"
                );
            }
            #[cfg(feature = "test-hooks")]
            assert!(
                serial_nexus_core::engine::lifecycle_test_hooks::compact_verifications()
                    == verified,
                "forbidden matrix reached proof derivation"
            );
            let (frame, _) = raw_exchange(
                info.host.address,
                if finish_good { &info.compact } else { &wrong },
                CompactRole::Ai,
                CompactPurpose::Enroll,
                CompactRole::Ai,
                CompactPurpose::Enroll,
                [33; 16],
                false,
            )
            .unwrap_or_else(|_| panic!("good proof exchange"));
            if finish_good {
                assert!(
                    matches!(frame, CompactFrame::Result(_)),
                    "matrix refusals consumed budget"
                );
            } else {
                assert!(
                    matches!(frame, CompactFrame::Error(e) if e.code == CompactErrorCode::Paused),
                    "matrix refusals reset the pre-existing budget"
                );
            }
            owner.stop_sharing().expect("stop");
        }
    }
}

fn fake_host(
    listener: TcpListener,
    key: CompactKey,
    mode: &'static str,
    valid_ca: String,
) -> std::thread::JoinHandle<Result<(), String>> {
    fake_host_with_config(listener, key, mode, valid_ca, server_config())
}

fn fake_host_with_config(
    listener: TcpListener,
    key: CompactKey,
    mode: &'static str,
    valid_ca: String,
    config: Arc<rustls::ServerConfig>,
) -> std::thread::JoinHandle<Result<(), String>> {
    std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().map_err(|e| e.to_string())?;
        let mut conn = rustls::ServerConnection::new(config).map_err(|e| e.to_string())?;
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
            "nested-extra" | "outer-extra" | "wrong-enroll-role" | "valid-enroll" => {
                let mut payload = serde_json::json!({
                    "host": {"address":"127.0.0.1:1", "host_name":"127.0.0.1",
                        "ca_cert_der_b64":valid_ca, "host_cert_fingerprint_sha256":"ab".repeat(32)},
                    "secret": {"role":"ai", "credential":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}
                });
                match mode {
                    "nested-extra" => {
                        payload["host"]["future"] = serde_json::json!({"nested":[1,2]});
                        payload["secret"]["future"] = serde_json::json!(true);
                    }
                    "outer-extra" => payload["future"] = serde_json::json!(true),
                    "wrong-enroll-role" => payload["secret"]["role"] = serde_json::json!("human"),
                    _ => {}
                }
                let bytes = serde_json::to_vec(&payload).expect("inner bytes");
                let tag =
                    compact_host_tag(&key, role, hello.purpose, &transcript, &client_tag, &bytes);
                serde_json::to_vec(&CompactResult::new(tag, Some(&bytes))).expect("signed result")
            }
            "valid-session" | "wrong-session-protocol" | "wrong-session-role" => {
                let mut payload = serde_json::json!({
                    "client_id":77, "protocol":serial_nexus_protocol::SHARE_PROTOCOL_VERSION,
                    "core_version":"test", "role":"human",
                    "limits":{"read_default_lines":100, "read_max_lines":1000,
                        "write_default_timeout_ms":1000, "write_max_timeout_ms":5000,
                        "control_idle_ms":60000, "history_max_lines":500},
                    "max_frame_bytes":serial_nexus_protocol::MAX_REMOTE_FRAME_BYTES,
                    "max_pending_writes":8
                });
                if mode == "wrong-session-protocol" {
                    payload["protocol"] = serde_json::json!(999);
                }
                if mode == "wrong-session-role" {
                    payload["role"] = serde_json::json!("ai");
                }
                let bytes = serde_json::to_vec(&payload).expect("session bytes");
                let tag =
                    compact_host_tag(&key, role, hello.purpose, &transcript, &client_tag, &bytes);
                serde_json::to_vec(&CompactResult::new(tag, Some(&bytes))).expect("signed result")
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
                matches!(&error, ClientError::Authentication(message) if message == "the host closed the connection during the compact exchange"),
                "a missing or null payload must fail at the frame boundary as a plain close"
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
fn valid_long_ca_and_pin_do_not_substitute_for_the_compact_host_proof() {
    let _guard = test_lock();
    let (config, mut paired) = server_identity();
    let listener = TcpListener::bind("127.0.0.1:0").expect("host bind");
    paired.address = listener.local_addr().expect("host address");
    let endpoint = RemoteEndpoint::from_socket_addr(paired.address);
    let legacy_config = config.clone();
    let legacy = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("legacy accept");
        let mut tls = rustls::ServerConnection::new(legacy_config).expect("legacy TLS");
        assert!(
            server_complete_tls(&mut tls, &mut tcp).is_ok(),
            "legacy handshake failed"
        );
        let mut stream = rustls::StreamOwned::new(tls, tcp);
        let auth = read_frame(&mut stream).expect("legacy auth");
        assert!(
            serde_json::from_slice::<serial_nexus_protocol::RemoteAuth>(&auth).is_ok(),
            "not legacy auth"
        );
        let result = serde_json::json!({"client_id":77,
            "protocol":serial_nexus_protocol::SHARE_PROTOCOL_VERSION, "core_version":"test", "role":"human",
            "limits":{"read_default_lines":100,"read_max_lines":1000,"write_default_timeout_ms":1000,
                "write_max_timeout_ms":5000,"control_idle_ms":60000,"history_max_lines":500},
            "max_frame_bytes":serial_nexus_protocol::MAX_REMOTE_FRAME_BYTES,"max_pending_writes":8});
        assert!(
            write_frame(
                &mut stream,
                &serde_json::to_vec(&result).expect("legacy result")
            )
            .is_ok(),
            "legacy response failed"
        );
        listener
    });
    let secret = serial_nexus_protocol::PairingSecret {
        role: serial_nexus_protocol::PairingRole::Human,
        credential: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
    };
    let connected =
        RemoteClient::connect_to(endpoint, &paired, &secret, None, Duration::from_secs(3));
    assert!(connected.is_ok(), "valid CA/pin long control failed");
    drop(connected);
    let listener = legacy.join().expect("legacy fixture");
    let expected_key = CompactKey::from_bytes([18; 16]);
    let wrong_key = CompactKey::from_bytes([19; 16]);
    // Same endpoint, certificate, CA and pin that just passed Long auth.
    let host = fake_host_with_config(
        listener,
        wrong_key,
        "valid-session",
        paired.ca_cert_der_b64.clone(),
        config,
    );
    let result = RemoteClient::connect_compact(endpoint, &expected_key, Duration::from_secs(3));
    assert!(
        matches!(result, Err(ClientError::HostRejected(_))),
        "legacy trust substituted for compact host proof"
    );
    assert!(
        host.join().is_ok_and(|result| result.is_ok()),
        "host-proof fixture failed"
    );
}

#[test]
fn signed_inner_payloads_keep_nested_leniency_but_validate_outer_shape_protocol_and_role() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    for mode in [
        "valid-enroll",
        "nested-extra",
        "outer-extra",
        "wrong-enroll-role",
        "valid-session",
        "wrong-session-protocol",
        "wrong-session-role",
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("fake bind");
        let endpoint = RemoteEndpoint::from_socket_addr(listener.local_addr().expect("address"));
        let host = fake_host(
            listener,
            info.compact.clone(),
            mode,
            info.host.ca_cert_der_b64.clone(),
        );
        if mode.contains("session") {
            let result =
                RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(3));
            if mode == "valid-session" {
                assert!(result.is_ok(), "valid signed RemoteAuthResult refused");
            } else if mode == "wrong-session-protocol" {
                assert!(
                    matches!(
                        result,
                        Err(ClientError::UnsupportedProtocol { core: 999, .. })
                    ),
                    "signed wrong session protocol did not fail version validation"
                );
            } else {
                assert!(
                    matches!(result, Err(ClientError::Authentication(message)) if message == "the host did not authenticate this compact key as human"),
                    "signed wrong session role did not fail role validation"
                );
            }
        } else {
            let result = serial_nexus_client::enroll_compact_ai(
                endpoint,
                &info.compact,
                Duration::from_secs(3),
            );
            if mode == "valid-enroll" || mode == "nested-extra" {
                assert!(result.is_ok(), "valid or nested-lenient enrollment refused");
            } else if mode == "wrong-enroll-role" {
                assert!(
                    matches!(result, Err(ClientError::Authentication(message)) if message == "the host sent an invalid compact enrollment"),
                    "wrong enrollment role did not fail semantic validation"
                );
            } else {
                assert!(
                    matches!(result, Err(ClientError::Protocol(_))),
                    "invalid outer enrollment did not fail payload parsing"
                );
            }
        }
        assert!(
            host.join().is_ok_and(|result| result.is_ok()),
            "signed payload fixture failed"
        );
    }
    owner.stop_sharing().expect("stop");
}

// Every mutation below starts with an independently valid envelope. This is
// deliberately shared by both wire directions, not a compound malformed blob.
fn envelope_mutations(
    value: serde_json::Value,
    binary: &[(&str, usize)],
    limit: usize,
) -> Vec<Vec<u8>> {
    use serde_json::json;
    let mut cases = Vec::new();
    let encode = |value: &serde_json::Value| serde_json::to_vec(value).expect("corpus encode");
    for (field, replacement) in [
        ("v", json!(1)),
        ("v", json!(3)),
        ("v", json!("2")),
        ("cx", json!(null)),
        ("cx", json!("unknown")),
        ("unknown", json!(true)),
    ] {
        let mut changed = value.clone();
        changed[field] = replacement;
        cases.push(encode(&changed));
    }
    for (field, original) in value.as_object().expect("corpus object") {
        let text = String::from_utf8(encode(&value)).expect("JSON utf8");
        cases.push(
            format!(
                "{{{}:{},{}",
                serde_json::to_string(field).unwrap(),
                original,
                &text[1..]
            )
            .into_bytes(),
        );
        let mut changed = value.clone();
        changed[field] = json!([]);
        cases.push(encode(&changed));
        let mut changed = value.clone();
        changed.as_object_mut().unwrap().remove(field);
        cases.push(encode(&changed));
    }
    for (field, length) in binary {
        for bytes in [vec![0; length.saturating_sub(1)], vec![0; length + 1]] {
            let mut changed = value.clone();
            changed[*field] = json!(serial_nexus_protocol::encode_bytes(&bytes));
            cases.push(encode(&changed));
        }
        let canonical = serial_nexus_protocol::encode_bytes(&vec![0; *length]);
        let mut noncanonical = canonical.clone();
        noncanonical.pop();
        noncanonical.push('B'); // same decoded length, nonzero unused bits
        for text in [format!("{canonical}="), noncanonical] {
            let mut changed = value.clone();
            changed[*field] = json!(text);
            cases.push(encode(&changed));
        }
        for text in ["A+", "AA=", "AB", "AA/"] {
            let mut changed = value.clone();
            changed[*field] = json!(text);
            cases.push(encode(&changed));
        }
    }
    // Whitespace is legal JSON; this exceeds only the compact per-frame bound.
    let mut oversized = encode(&value);
    oversized.resize(limit + 1, b' ');
    cases.push(oversized);
    let mut truncated = encode(&value);
    truncated.pop();
    cases.push(truncated);
    cases
}

#[test]
fn every_host_received_compact_envelope_mutation_closes_the_real_listener_peer() {
    use serde_json::json;
    let _guard = test_lock();
    let (owner, _device, info) = started();
    for after_hello in [false, true] {
        let value = if after_hello {
            serde_json::to_value(CompactConfirm::new([7; 32])).unwrap()
        } else {
            serde_json::to_value(CompactHello::new(
                [8; 16],
                CompactRole::Human,
                CompactPurpose::Session,
                None,
            ))
            .unwrap()
        };
        let mut cases = envelope_mutations(
            value.clone(),
            if after_hello {
                &[("tag", 32)]
            } else {
                &[("nc", 16)]
            },
            if after_hello { 256 } else { 512 },
        );
        if !after_hello {
            for (field, replacement) in [
                ("role", json!("unknown")),
                ("purpose", json!("unknown")),
                ("name", json!("x".repeat(65))),
                ("name", json!(null)),
                ("name", json!(7)),
            ] {
                let mut changed = value.clone();
                changed[field] = replacement;
                cases.push(serde_json::to_vec(&changed).unwrap());
            }
        }
        if !after_hello {
            let mut named = value.clone();
            named["name"] = json!("display");
            let text = String::from_utf8(serde_json::to_vec(&named).unwrap()).unwrap();
            cases.push(format!(r#"{{"name":"display",{}"#, &text[1..]).into_bytes());
        }
        cases.push(br#"{"credential":"not-a-secret","protocol":1}"#.to_vec());
        cases.push(serde_json::to_vec(&CompactChallenge::new([1; 16])).unwrap());
        cases.push(serde_json::to_vec(&CompactResult::new([2; 32], Some(b"{}"))).unwrap());
        cases.push(br#"{"cx":"e","v":2,"code":"refused"}"#.to_vec());
        // cx + otherwise-valid legacy auth can never be interpreted as legacy.
        cases.push(br#"{"cx":"h","v":2,"credential":"not-a-secret","protocol":1}"#.to_vec());
        for (index, body) in cases.into_iter().enumerate() {
            let mut peer =
                RawPeer::connect(info.bind).unwrap_or_else(|_| panic!("host mutation TLS"));
            peer.stream
                .sock
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            if after_hello {
                peer.send(&CompactHello::new(
                    [9; 16],
                    CompactRole::Human,
                    CompactPurpose::Session,
                    None,
                ))
                .expect("host mutation Hello");
                assert!(
                    matches!(peer.recv(), Ok(CompactFrame::Challenge(_))),
                    "host mutation did not reach Confirm step"
                );
            }
            assert!(
                write_frame(&mut peer.stream, &body).is_ok(),
                "host mutation write failed"
            );
            if !after_hello && index < 2 {
                assert!(
                    matches!(peer.recv(), Ok(CompactFrame::Error(e)) if e.code == CompactErrorCode::Unsupported),
                    "valid version mismatch lacked diagnostic"
                );
            }
            assert!(
                is_terminal_close(peer.stream.read(&mut [0])),
                "host mutation did not produce a terminal close"
            );
            wait_until(Duration::from_secs(2), || {
                owner
                    .sharing_status()
                    .is_ok_and(|s| s.pending_connections == 0 && s.remote_clients == 0)
            });
        }
    }
    owner.stop_sharing().expect("stop");
}

#[test]
fn each_client_received_envelope_is_independently_rejected_at_both_compact_steps() {
    use serde_json::json;
    let _guard = test_lock();
    let challenge = serde_json::to_value(CompactChallenge::new([5; 16])).unwrap();
    let (owner, _device, info) = started();
    let enrolled = serial_nexus_protocol::CompactEnrolled {
        host: info.host.clone(),
        secret: info.ai.clone(),
    };
    assert!(
        enrolled.validate().is_ok(),
        "valid enrollment fixture required"
    );
    let enrollment_payload = serde_json::to_vec(&enrolled).expect("enrollment fixture");
    let session_payload = serde_json::to_vec(&json!({
        "client_id":77, "protocol":serial_nexus_protocol::SHARE_PROTOCOL_VERSION,
        "core_version":"test", "role":"human",
        "limits":{"read_default_lines":100,"read_max_lines":1000,
            "write_default_timeout_ms":1000,"write_max_timeout_ms":5000,
            "control_idle_ms":60000,"history_max_lines":500},
        "max_frame_bytes":serial_nexus_protocol::MAX_REMOTE_FRAME_BYTES,
        "max_pending_writes":8
    }))
    .expect("session fixture");
    let result =
        serde_json::to_value(CompactResult::new([6; 32], Some(&enrollment_payload))).unwrap();
    let error = json!({"cx":"e","v":2,"code":"paused","retry_after_seconds":60});
    // The generator emits six leading cases, then duplicate/type/missing
    // for each field. A missing cx follows the explicitly specified legacy
    // discriminator; every other malformed envelope is a plain close.
    let missing_cx_index = |value: &serde_json::Value| {
        6 + 3 * value
            .as_object()
            .unwrap()
            .keys()
            .position(|field| field == "cx")
            .unwrap()
            + 2
    };
    let error_missing_cx = missing_cx_index(&error);
    let mut errors = envelope_mutations(error.clone(), &[], 256);
    for (field, replacement) in [
        ("code", json!("unknown")),
        ("retry_after_seconds", json!(3601)),
        ("retry_after_seconds", json!(-1)),
        ("retry_after_seconds", json!(null)),
        ("code", json!("refused")),
        ("code", json!("unsupported")),
    ] {
        let mut changed = error.clone();
        changed[field] = replacement;
        errors.push(serde_json::to_vec(&changed).unwrap());
    }
    for enroll in [false, true] {
        for after_confirm in [false, true] {
            // Indices select the same single-field mutation after the host has
            // signed the REAL payload using this TLS connection's exporter.
            // No production classifier determines any expected outcome.
            let primary = if after_confirm {
                envelope_mutations(result.clone(), &[("tag", 32)], 8192)
            } else {
                envelope_mutations(challenge.clone(), &[("ns", 16)], 256)
            };
            let plain_close = "the host closed the connection during the compact exchange";
            let mut cases: Vec<(Option<usize>, Vec<u8>, &str)> = primary
                .into_iter()
                .enumerate()
                .map(|(index, body)| {
                    (
                        Some(index),
                        body,
                        if index
                            == missing_cx_index(if after_confirm { &result } else { &challenge })
                        {
                            "the host did not answer with a compact frame"
                        } else {
                            plain_close
                        },
                    )
                })
                .collect();
            if after_confirm {
                for payload in [json!(null), json!("AB"), json!("AA=")] {
                    let mut changed = result.clone();
                    changed["payload_b64"] = payload;
                    cases.push((None, serde_json::to_vec(&changed).unwrap(), plain_close));
                }
            }
            cases.extend(errors.iter().cloned().enumerate().map(|(index, body)| {
                (
                    None,
                    body,
                    if index == error_missing_cx {
                        "the host did not answer with a compact frame"
                    } else {
                        plain_close
                    },
                )
            }));
            // Valid unauthenticated errors may select ONLY their bounded UX.
            for (body, message) in [
                (
                    br#"{"cx":"e","v":2,"code":"paused","retry_after_seconds":12}"#.as_slice(),
                    "compact pairing is paused; try again in 12 s",
                ),
                (
                    br#"{"cx":"e","v":2,"code":"refused"}"#.as_slice(),
                    "the host refused the compact key; check the key and address",
                ),
                (
                    br#"{"cx":"e","v":2,"code":"unsupported"}"#.as_slice(),
                    "the host does not support compact pairing",
                ),
            ] {
                cases.push((None, body.to_vec(), message));
            }
            // Bare legacy auth in EACH client-received compact step.
            cases.push((
                None,
                br#"{"credential":"not-a-secret","protocol":1}"#.to_vec(),
                "the host did not answer with a compact frame",
            ));
            // Valid envelopes in the wrong direction/order are also fatal.
            let wrong_order = if after_confirm {
                "the host did not send a compact result"
            } else {
                "the host did not send a compact challenge"
            };
            for body in [
                serde_json::to_vec(&CompactHello::new(
                    [1; 16],
                    CompactRole::Human,
                    CompactPurpose::Session,
                    None,
                ))
                .unwrap(),
                serde_json::to_vec(&CompactConfirm::new([2; 32])).unwrap(),
                serde_json::to_vec(if after_confirm { &challenge } else { &result }).unwrap(),
            ] {
                cases.push((None, body, wrong_order));
            }
            for (mutation, body, expected_message) in cases {
                let key = info.compact.clone();
                let host_key = key.clone();
                let payload = if enroll {
                    enrollment_payload.clone()
                } else {
                    session_payload.clone()
                };
                let listener = TcpListener::bind("127.0.0.1:0").expect("mutation bind");
                let endpoint = RemoteEndpoint::from_socket_addr(listener.local_addr().unwrap());
                let host = std::thread::spawn(move || {
                    let (mut tcp, _) = listener.accept().expect("mutation accept");
                    tcp.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let mut tls = rustls::ServerConnection::new(server_config()).unwrap();
                    assert!(
                        server_complete_tls(&mut tls, &mut tcp).is_ok(),
                        "mutation TLS failed"
                    );
                    let ekm = tls
                        .export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", Some(b""))
                        .expect("mutation exporter");
                    let mut stream = rustls::StreamOwned::new(tls, tcp);
                    let hello_body = read_frame(&mut stream).expect("mutation Hello");
                    let hello: CompactHello = serde_json::from_slice(&hello_body)
                        .unwrap_or_else(|_| panic!("mutation Hello missing"));
                    let mut body = body;
                    if after_confirm {
                        let challenge =
                            serde_json::to_vec(&CompactChallenge::new([5; 16])).unwrap();
                        assert!(
                            write_frame(&mut stream, &challenge).is_ok(),
                            "mutation Challenge failed"
                        );
                        let confirm_body = read_frame(&mut stream).expect("mutation Confirm");
                        let confirm: CompactConfirm = serde_json::from_slice(&confirm_body)
                            .unwrap_or_else(|_| panic!("mutation Confirm missing"));
                        let transcript = compact_transcript(
                            hello.role,
                            hello.purpose,
                            &hello.nonce().expect("client nonce"),
                            &[5; 16],
                            &ekm,
                        );
                        let client_tag =
                            compact_client_tag(&host_key, hello.role, hello.purpose, &transcript);
                        assert!(
                            confirm.tag() == Some(client_tag),
                            "client proof must bind actual TLS exporter"
                        );
                        let host_tag = compact_host_tag(
                            &host_key,
                            hello.role,
                            hello.purpose,
                            &transcript,
                            &client_tag,
                            &payload,
                        );
                        if let Some(index) = mutation {
                            let signed =
                                serde_json::to_value(CompactResult::new(host_tag, Some(&payload)))
                                    .expect("signed Result fixture");
                            body =
                                envelope_mutations(signed, &[("tag", 32)], 8192).swap_remove(index);
                        }
                    }
                    assert!(
                        write_frame(&mut stream, &body).is_ok(),
                        "mutation write failed"
                    );
                    assert!(
                        is_terminal_close(stream.read(&mut [0])),
                        "client replied or timed out instead of closing malformed exchange"
                    );
                    listener.set_nonblocking(true).unwrap();
                    assert!(
                        matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                        "client redialed after malformed exchange"
                    );
                });
                let error = if enroll {
                    serial_nexus_client::enroll_compact_ai(endpoint, &key, Duration::from_secs(2))
                        .err()
                } else {
                    RemoteClient::connect_compact(endpoint, &key, Duration::from_secs(2)).err()
                }
                .expect("client trusted malformed or wrong-order envelope");
                assert!(
                    matches!(error, ClientError::Authentication(ref actual) if actual == expected_message),
                    "incoming mutation must fail at its specified frame/state layer"
                );
                assert!(host.join().is_ok(), "client mutation observation failed");
            }
        }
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
    let key = CompactKey::from_bytes([17; 16]);
    let bodies = [
        None,
        Some(br#"{"cx":"e","v":1,"code":"refused"}"#.to_vec()),
        Some(br#"{"cx":"e","v":2,"code":"refused","code":"refused"}"#.to_vec()),
        Some(
            format!(
                r#"{{"cx":"e","v":2,"code":"refused","extra":"{}"}}"#,
                "x".repeat(300)
            )
            .into_bytes(),
        ),
        Some(br#"{"cx":"e","v":2,"code":"unknown"}"#.to_vec()),
        Some(br#"{"cx":"e","v":2,"code":"refused","retry_after_seconds":null}"#.to_vec()),
    ];
    for enroll in [false, true] {
        let mut plain_close = None;
        for body in &bodies {
            let body = body.clone();
            let listener = TcpListener::bind("127.0.0.1:0").expect("fake bind");
            let endpoint = RemoteEndpoint::from_socket_addr(listener.local_addr().expect("addr"));
            let host = std::thread::spawn(move || {
                let (mut tcp, _) = listener.accept().expect("accept");
                let mut conn = rustls::ServerConnection::new(server_config()).expect("server");
                server_complete_tls(&mut conn, &mut tcp).expect("handshake");
                let mut stream = rustls::StreamOwned::new(conn, tcp);
                assert!(read_frame(&mut stream).is_ok(), "hello missing");
                if let Some(body) = body {
                    assert!(
                        write_frame(&mut stream, &body).is_ok(),
                        "error write failed"
                    );
                }
                stream.conn.send_close_notify();
                assert!(stream.flush().is_ok(), "close notify failed");
            });
            let error = if enroll {
                serial_nexus_client::enroll_compact_ai(endpoint, &key, Duration::from_secs(3)).err()
            } else {
                RemoteClient::connect_compact(endpoint, &key, Duration::from_secs(3)).err()
            }
            .expect("malformed error granted access");
            assert!(
                matches!(error, serial_nexus_client::ClientError::Authentication(_)),
                "wrong error category"
            );
            let message = error.to_string();
            if let Some(expected) = &plain_close {
                assert!(
                    message == *expected,
                    "malformed error differs from EOF for the user"
                );
            } else {
                plain_close = Some(message);
            }
            assert!(host.join().is_ok(), "error stub failed");
        }
    }
}

#[test]
fn a_v9_shaped_host_observes_v2_hello_and_no_retry_or_legacy_fallback() {
    let _guard = test_lock();
    for enroll in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("stub bind");
        let endpoint = RemoteEndpoint::from_socket_addr(listener.local_addr().expect("address"));
        let host = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("stub accept");
            tcp.set_read_timeout(Some(Duration::from_secs(2)))
                .expect("read timeout");
            let mut tls = rustls::ServerConnection::new(server_config()).expect("stub TLS");
            assert!(
                server_complete_tls(&mut tls, &mut tcp).is_ok(),
                "stub handshake failed"
            );
            let mut stream = rustls::StreamOwned::new(tls, tcp);
            let body = read_frame(&mut stream).expect("hello frame");
            assert!(
                matches!(classify_remote_frame(&body), Ok(Some(CompactFrame::Hello(h))) if h.v == 2),
                "client did not send the current hello"
            );
            // v9 had a version-1, role-key-shaped exchange. A v10 client must
            // not answer it with v9 labels, a Long credential, or a redial.
            assert!(
                write_frame(
                    &mut stream,
                    br#"{"cx":"c","v":1,"ns":"VVVVVVVVVVVVVVVVVVVVVQ"}"#
                )
                .is_ok(),
                "version stub write failed"
            );
            assert!(
                is_terminal_close(stream.read(&mut [0])),
                "client continued an unsupported version"
            );
            listener
                .set_nonblocking(true)
                .expect("nonblocking listener");
            let until = std::time::Instant::now() + Duration::from_millis(300);
            while std::time::Instant::now() < until {
                assert!(
                    matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                    "client retried after a version mismatch"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let key = CompactKey::from_bytes([17; 16]);
        if enroll {
            assert!(
                serial_nexus_client::enroll_compact_ai(endpoint, &key, Duration::from_secs(3))
                    .is_err(),
                "enrollment accepted v9 challenge"
            );
        } else {
            assert!(
                RemoteClient::connect_compact(endpoint, &key, Duration::from_secs(3)).is_err(),
                "session accepted v9 challenge"
            );
        }
        assert!(host.join().is_ok(), "version stub failed");
    }
}

#[test]
fn a_legacy_only_host_gets_no_compact_fallback() {
    let _guard = test_lock();
    for enroll in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("legacy bind");
        let endpoint = RemoteEndpoint::from_socket_addr(listener.local_addr().expect("address"));
        let host = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("legacy accept");
            tcp.set_read_timeout(Some(Duration::from_secs(2)))
                .expect("legacy bound");
            let mut tls = rustls::ServerConnection::new(server_config()).expect("legacy TLS");
            assert!(
                server_complete_tls(&mut tls, &mut tcp).is_ok(),
                "legacy handshake failed"
            );
            let mut stream = rustls::StreamOwned::new(tls, tcp);
            let body = read_frame(&mut stream).expect("legacy first frame");
            assert!(
                serde_json::from_slice::<serial_nexus_protocol::RemoteAuth>(&body).is_err(),
                "client sent legacy credentials"
            );
            assert!(
                matches!(
                    classify_remote_frame(&body),
                    Ok(Some(CompactFrame::Hello(_)))
                ),
                "client did not send Hello"
            );
            stream.conn.send_close_notify();
            assert!(stream.flush().is_ok(), "legacy close failed");
            assert!(
                is_terminal_close(stream.read(&mut [0])),
                "client retried on the same transport"
            );
            drop(stream);
            // Keep the listener alive for the entire remainder of the original
            // call budget: an automatic fallback/redial cannot hide in close.
            listener.set_nonblocking(true).expect("legacy nonblocking");
            let until = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < until {
                assert!(
                    matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                    "client redialed legacy-only host"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        });
        let key = CompactKey::from_bytes([17; 16]);
        let refused = if enroll {
            serial_nexus_client::enroll_compact_ai(endpoint, &key, Duration::from_secs(2)).is_err()
        } else {
            RemoteClient::connect_compact(endpoint, &key, Duration::from_secs(2)).is_err()
        };
        assert!(refused, "legacy-only host was accepted");
        assert!(host.join().is_ok(), "legacy-only observation failed");
    }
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
        assert!(read_frame(&mut conn).is_ok(), "deadline hello missing");
        // Leave ample time for Confirm, but not a second complete frame budget.
        std::thread::sleep(Duration::from_millis(600));
        let body = serde_json::to_vec(&CompactChallenge::new([4u8; 16])).unwrap();
        write_frame(&mut conn, &body).expect("challenge");
        conn.sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("Confirm bound");
        let confirm = read_frame(&mut conn).expect("Confirm must arrive before Result stalls");
        assert!(
            matches!(
                classify_remote_frame(&confirm),
                Ok(Some(CompactFrame::Confirm(_)))
            ),
            "client failed before Confirm"
        );
        std::thread::sleep(Duration::from_millis(700));
        assert!(
            is_terminal_close(conn.read(&mut [0])),
            "client did not close at absolute deadline"
        );
    });
    let endpoint = RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::LOCALHOST), addr.port());
    let started = std::time::Instant::now();
    let error = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_millis(1000))
        .expect_err("stalled host must time out");
    assert!(
        started.elapsed() >= Duration::from_millis(900)
            && started.elapsed() < Duration::from_millis(1400),
        "a per-frame timer restarted after the challenge: {:?}",
        started.elapsed()
    );
    assert!(
        error.to_string().contains("in time"),
        "client did not report the absolute deadline"
    );
    host.join().expect("host");
    owner.stop_sharing().expect("stop");
}

#[test]
fn thirty_second_callers_still_share_five_seconds_across_challenge_and_result() {
    let _guard = test_lock();
    for enroll in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").expect("deadline bind");
        let endpoint = RemoteEndpoint::from_socket_addr(listener.local_addr().expect("address"));
        let host = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("deadline accept");
            tcp.set_read_timeout(Some(Duration::from_secs(7)))
                .expect("read bound");
            let mut tls = rustls::ServerConnection::new(server_config()).expect("TLS server");
            assert!(
                server_complete_tls(&mut tls, &mut tcp).is_ok(),
                "deadline TLS"
            );
            let mut stream = rustls::StreamOwned::new(tls, tcp);
            let hello = read_frame(&mut stream).expect("deadline Hello");
            assert!(
                serde_json::from_slice::<CompactHello>(&hello).is_ok(),
                "valid Hello required"
            );
            let began = std::time::Instant::now();
            std::thread::sleep(Duration::from_secs(3));
            let challenge = serde_json::to_vec(&CompactChallenge::new([4; 16])).expect("Challenge");
            assert!(
                write_frame(&mut stream, &challenge).is_ok(),
                "late Challenge write"
            );
            let confirm =
                read_frame(&mut stream).expect("Confirm must arrive before Result stalls");
            assert!(
                serde_json::from_slice::<CompactConfirm>(&confirm).is_ok(),
                "must hold Result only AFTER receiving Confirm"
            );
            let confirmed = std::time::Instant::now();
            assert!(
                is_terminal_close(stream.read(&mut [0])),
                "client must close stalled Result"
            );
            assert!(
                began.elapsed() >= Duration::from_millis(4500)
                    && began.elapsed() < Duration::from_millis(5800),
                "client must close near total five-second cap"
            );
            assert!(
                confirmed.elapsed() < Duration::from_millis(2800),
                "Challenge must not restart Result deadline"
            );
        });
        let key = CompactKey::from_bytes([17; 16]);
        let began = std::time::Instant::now();
        let outcome = if enroll {
            serial_nexus_client::enroll_compact_ai(endpoint, &key, Duration::from_secs(30))
                .map(|_| ())
        } else {
            RemoteClient::connect_compact(endpoint, &key, Duration::from_secs(30)).map(|_| ())
        };
        assert!(
            matches!(outcome, Err(ClientError::Authentication(ref message))
            if message == "the host did not answer the compact exchange in time"),
            "stalled Result must report absolute exchange timeout"
        );
        assert!(
            began.elapsed() >= Duration::from_millis(4500)
                && began.elapsed() < Duration::from_millis(5800),
            "caller thirty-second budget cannot extend compact five seconds"
        );
        assert!(host.join().is_ok(), "deadline peer observation");
    }
}

#[test]
fn late_valid_hello_leaves_only_the_host_absolute_confirm_remainder() {
    let _guard = test_lock();
    let core = shared_core_with_auth_timeout(Duration::from_secs(30));
    let owner = local_owner(&core);
    let device = SimulatedDevice::new();
    owner.open(&device.path, None, false).expect("local open");
    let info = owner
        .start_sharing(localhost_bind(), vec![device.path.clone()])
        .expect("share");
    for (role, purpose) in [
        (CompactRole::Human, CompactPurpose::Session),
        (CompactRole::Ai, CompactPurpose::Enroll),
    ] {
        let mut peer = RawPeer::connect(info.bind).unwrap_or_else(|_| panic!("deadline TLS"));
        peer.stream
            .sock
            .set_read_timeout(Some(Duration::from_secs(7)))
            .expect("read bound");
        let began = std::time::Instant::now();
        std::thread::sleep(Duration::from_secs(3));
        peer.send(&CompactHello::new([9; 16], role, purpose, None))
            .expect("late valid Hello");
        assert!(
            matches!(peer.recv(), Ok(CompactFrame::Challenge(_))),
            "valid Hello must arrive within initial deadline"
        );
        let challenged = std::time::Instant::now();
        assert!(
            is_terminal_close(peer.stream.read(&mut [0])),
            "host must close while waiting for Confirm, not send a proof refusal"
        );
        assert!(
            began.elapsed() >= Duration::from_millis(4500)
                && began.elapsed() < Duration::from_millis(5800),
            "valid Hello must not restart host five seconds"
        );
        assert!(
            challenged.elapsed() >= Duration::from_millis(1400)
                && challenged.elapsed() < Duration::from_millis(2800),
            "late Hello must leave approximately two seconds for Confirm"
        );
        wait_until(Duration::from_secs(1), || {
            owner
                .sharing_status()
                .is_ok_and(|status| status.pending_connections == 0 && status.remote_clients == 0)
        });
    }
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
    peer.stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("out-of-order bound");
    assert!(
        is_terminal_close(peer.stream.read(&mut [0])),
        "a confirm before Hello did not close"
    );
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
    for peer in &mut peers {
        peer.stream
            .sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("old peer bound");
        assert!(
            is_terminal_close(peer.stream.read(&mut [0])),
            "Refresh left a pending socket open"
        );
    }
    drop(peers);
    wait_until(Duration::from_secs(5), || {
        owner.sharing_status().expect("status").pending_connections == 0
    });
    owner.stop_sharing().expect("stop");
}

#[test]
fn every_compact_exit_preserves_live_occupancy_and_releases_its_reservation() {
    let _guard = test_lock();
    let (owner, _device, mut info) = started();
    let endpoint = RemoteEndpoint::from_socket_addr(info.bind);
    let live = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(3))
        .unwrap_or_else(|_| panic!("persistent occupancy control"));
    let idle = || {
        wait_until(Duration::from_secs(3), || {
            owner
                .sharing_status()
                .is_ok_and(|s| s.pending_connections == 0 && s.remote_clients == 1)
        });
        assert!(
            live.is_connected(),
            "compact exit disconnected existing session"
        );
    };
    // Human session success: precisely two authenticated reservations until
    // the new client disconnects, then the original reservation remains.
    let second = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(3))
        .unwrap_or_else(|_| panic!("session success"));
    assert!(
        owner
            .sharing_status()
            .is_ok_and(|s| s.remote_clients == 2 && s.pending_connections == 0),
        "session success occupancy incorrect"
    );
    drop(second);
    idle();
    // Keep the raw transport open: only a host-originated close satisfies this.
    let (mut enrolled, result) = raw_exchange_keep_peer(
        info.bind,
        &info.compact,
        CompactRole::Ai,
        CompactPurpose::Enroll,
        [46; 16],
    )
    .unwrap_or_else(|_| panic!("raw enrollment failed"));
    assert!(
        matches!(result, CompactFrame::Result(_)),
        "enrollment result missing"
    );
    enrolled
        .stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("enrollment close bound");
    assert!(
        is_terminal_close(enrolled.stream.read(&mut [0])),
        "host did not close enrollment transport"
    );
    idle();
    drop(enrolled);
    for (role, purpose) in [
        (CompactRole::Human, CompactPurpose::Enroll),
        (CompactRole::Ai, CompactPurpose::Session),
    ] {
        let result = raw_exchange(
            info.bind,
            &info.compact,
            role,
            purpose,
            role,
            purpose,
            [41; 16],
            false,
        );
        assert!(
            matches!(result, Ok((CompactFrame::Error(e), _)) if e.code == CompactErrorCode::Refused),
            "matrix exit failed"
        );
        idle();
    }
    // TLS failure must release a reservation that was actually observed.
    let mut tls_failure = TcpStream::connect(info.bind).expect("TLS failure peer");
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .is_ok_and(|s| s.pending_connections == 1)
    });
    assert!(
        tls_failure.write_all(b"not a TLS record").is_ok(),
        "TLS failure stimulus failed"
    );
    drop(tls_failure);
    idle();
    // Exactly one release per pending exit. Hold an unrelated pending peer so
    // a second decrement cannot hide behind a saturated zero: it would take
    // the survivor to zero and fail the wait below.
    let mut unrelated = RawPeer::connect(info.bind).unwrap_or_else(|_| panic!("unrelated peer"));
    unrelated
        .send(&CompactHello::new(
            [47; 16],
            CompactRole::Human,
            CompactPurpose::Session,
            None,
        ))
        .expect("unrelated Hello");
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .is_ok_and(|s| s.pending_connections == 1)
    });
    let mut double_release = TcpStream::connect(info.bind).expect("second TLS failure peer");
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .is_ok_and(|s| s.pending_connections == 2)
    });
    assert!(
        double_release.write_all(b"not a TLS record").is_ok(),
        "second TLS failure stimulus failed"
    );
    drop(double_release);
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .is_ok_and(|s| s.pending_connections == 1)
    });
    assert!(
        owner
            .sharing_status()
            .is_ok_and(|s| s.pending_connections == 1 && s.remote_clients == 1),
        "a pending exit released another reservation"
    );
    drop(unrelated);
    idle();
    // Challenge proves this is a compact reservation, not a TCP-limit failure.
    for (role, purpose) in [
        (CompactRole::Human, CompactPurpose::Session),
        (CompactRole::Ai, CompactPurpose::Enroll),
    ] {
        let mut timeout = RawPeer::connect(info.bind).unwrap_or_else(|_| panic!("timeout peer"));
        timeout
            .send(&CompactHello::new([42; 16], role, purpose, None))
            .expect("timeout Hello");
        assert!(
            matches!(timeout.recv(), Ok(CompactFrame::Challenge(_))),
            "timeout did not reach compact exchange"
        );
        timeout
            .stream
            .sock
            .set_read_timeout(Some(Duration::from_secs(7)))
            .expect("timeout bound");
        assert!(
            is_terminal_close(timeout.stream.read(&mut [0])),
            "compact timeout did not close"
        );
        idle();
    }
    let wrong = CompactKey::from_bytes([43; 16]);
    for index in 0..5 {
        let (role, purpose) = if index % 2 == 0 {
            (CompactRole::Human, CompactPurpose::Session)
        } else {
            (CompactRole::Ai, CompactPurpose::Enroll)
        };
        let result = raw_exchange(
            info.bind, &wrong, role, purpose, role, purpose, [44; 16], false,
        );
        let expected = if index == 4 {
            CompactErrorCode::Paused
        } else {
            CompactErrorCode::Refused
        };
        assert!(
            matches!(result, Ok((CompactFrame::Error(e), _)) if e.code == expected),
            "proof exit failed"
        );
        idle();
    }
    for (role, purpose) in [
        (CompactRole::Human, CompactPurpose::Session),
        (CompactRole::Ai, CompactPurpose::Enroll),
    ] {
        let result = raw_exchange(
            info.bind,
            &info.compact,
            role,
            purpose,
            role,
            purpose,
            [45; 16],
            false,
        );
        assert!(
            matches!(result, Ok((CompactFrame::Error(e), _)) if e.code == CompactErrorCode::Paused),
            "pause exit failed"
        );
        idle();
    }
    info = owner.rotate_share_keys().expect("Refresh");
    wait_until(Duration::from_secs(3), || !live.is_connected());
    // Fill every slot after all exit kinds. Missing releases reject an early
    // peer; double release admits a ninth or subtracts a surviving reservation.
    let mut peers = Vec::new();
    for index in 0..8 {
        let mut peer = RawPeer::connect(info.bind).unwrap_or_else(|_| panic!("capacity peer"));
        peer.send(&CompactHello::new(
            [index; 16],
            CompactRole::Human,
            CompactPurpose::Session,
            None,
        ))
        .expect("capacity Hello");
        assert!(
            matches!(peer.recv(), Ok(CompactFrame::Challenge(_))),
            "reservation leaked before capacity"
        );
        peers.push(peer);
    }
    assert!(
        owner
            .sharing_status()
            .is_ok_and(|s| s.pending_connections == 8 && s.remote_clients == 0),
        "capacity accounting incorrect"
    );
    let mut ninth = TcpStream::connect(info.bind).expect("ninth peer");
    ninth
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("ninth timeout");
    assert!(
        is_terminal_close(ninth.read(&mut [0])),
        "over-released slot admitted a ninth peer"
    );
    drop(peers);
    wait_until(Duration::from_secs(3), || {
        owner
            .sharing_status()
            .is_ok_and(|s| s.pending_connections == 0)
    });
    owner.stop_sharing().expect("stop");
}

#[test]
fn both_authenticated_paths_close_compact_hybrids_but_keep_legacy_request_leniency() {
    use serde_json::json;
    use serial_nexus_protocol::{
        RemoteAuth, RemoteAuthResult, ResponseData, ServerMessage, SHARE_PROTOCOL_VERSION,
    };
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let auth = RemoteAuth {
        credential: info.human.credential.clone(),
        client: None,
        protocol: SHARE_PROTOCOL_VERSION,
    };
    let bare_auth = serde_json::to_vec(&auth).expect("auth encoding");
    let mut cases = vec![bare_auth.clone()];
    for cx in [
        json!("h"),
        json!("c"),
        json!("p"),
        json!("r"),
        json!("e"),
        json!(null),
        json!(7),
    ] {
        cases.push(
            serde_json::to_vec(&json!({"id":8,"method":"ping","cx":cx,"v":2,"code":"refused"}))
                .unwrap(),
        );
    }
    for legacy in [false, true] {
        for body in &cases {
            let mut peer = if legacy {
                let mut peer = RawPeer::connect(info.bind).unwrap_or_else(|_| panic!("legacy TLS"));
                assert!(
                    write_frame(&mut peer.stream, &bare_auth).is_ok(),
                    "legacy auth write failed"
                );
                let result = read_frame(&mut peer.stream).expect("legacy result");
                assert!(
                    serde_json::from_slice::<RemoteAuthResult>(&result).is_ok(),
                    "legacy auth did not succeed"
                );
                peer
            } else {
                let (peer, result) = raw_exchange_keep_peer(
                    info.bind,
                    &info.compact,
                    CompactRole::Human,
                    CompactPurpose::Session,
                    [32; 16],
                )
                .unwrap_or_else(|_| panic!("compact auth failed"));
                assert!(
                    matches!(result, CompactFrame::Result(_)),
                    "compact result missing"
                );
                peer
            };
            peer.stream
                .sock
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            // Same extra auth fields without cx remain a Ping, on BOTH paths.
            let mut hybrid = serde_json::to_value(&auth).unwrap();
            hybrid["id"] = json!(7);
            hybrid["method"] = json!("ping");
            peer.send(&hybrid).expect("legacy request hybrid write");
            assert!(
                matches!(
                    response_for(&mut peer, 7),
                    ServerMessage::Response {
                        result: ResponseData::Pong,
                        ..
                    }
                ),
                "legacy request leniency changed"
            );
            assert!(
                write_frame(&mut peer.stream, body).is_ok(),
                "postauth stimulus failed"
            );
            assert!(
                is_terminal_close(peer.stream.read(&mut [0])),
                "postauth peer remained open or timed out"
            );
            wait_until(Duration::from_secs(2), || {
                owner
                    .sharing_status()
                    .is_ok_and(|s| s.remote_clients == 0 && s.pending_connections == 0)
            });
        }
    }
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
    let closed = is_terminal_close(peer.stream.read(&mut byte));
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

/// Every Compact exit releases exactly its own pending reservation. An
/// unrelated reservation is held open across each exit, so a second release
/// cannot hide behind a saturated zero.
#[test]
fn every_compact_exit_releases_only_its_own_pending_reservation() {
    let _guard = test_lock();
    let (owner, _device, info) = started();
    let endpoint = RemoteEndpoint::from_socket_addr(info.bind);
    let hold_unrelated = |nonce: u8| -> RawPeer {
        let mut peer = RawPeer::connect(info.bind).expect("unrelated peer");
        peer.send(&CompactHello::new(
            [nonce; 16],
            CompactRole::Human,
            CompactPurpose::Session,
            None,
        ))
        .expect("unrelated Hello");
        assert!(
            matches!(peer.recv(), Ok(CompactFrame::Challenge(_))),
            "unrelated reservation missing"
        );
        peer
    };
    let only_unrelated_pending = |expected_remote: usize| {
        wait_until(Duration::from_secs(3), || {
            owner
                .sharing_status()
                .is_ok_and(|s| s.pending_connections == 1 && s.remote_clients == expected_remote)
        });
        assert!(
            owner.sharing_status().is_ok_and(|s| {
                s.pending_connections == 1 && s.remote_clients == expected_remote
            }),
            "an exit released another client's reservation"
        );
    };
    let release_both = |peer: RawPeer| {
        drop(peer);
        wait_until(Duration::from_secs(3), || {
            owner
                .sharing_status()
                .is_ok_and(|s| s.pending_connections == 0 && s.remote_clients == 0)
        });
    };

    // 1. TLS failure.
    let unrelated = hold_unrelated(70);
    let mut broken = TcpStream::connect(info.bind).expect("TLS failure peer");
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .is_ok_and(|s| s.pending_connections == 2)
    });
    broken.write_all(b"not a TLS record").expect("TLS stimulus");
    drop(broken);
    only_unrelated_pending(0);
    release_both(unrelated);

    // 2. Compact exchange timeout. Both compact reservations expire at the
    // same absolute five seconds, so the unrelated reservation is opened late
    // enough to outlive the peer whose timeout releases its own slot.
    let mut slow = RawPeer::connect(info.bind).expect("timeout peer");
    slow.send(&CompactHello::new(
        [72; 16],
        CompactRole::Human,
        CompactPurpose::Session,
        None,
    ))
    .expect("timeout Hello");
    assert!(matches!(slow.recv(), Ok(CompactFrame::Challenge(_))));
    std::thread::sleep(Duration::from_secs(3));
    let unrelated = hold_unrelated(71);
    slow.stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(7)))
        .expect("timeout bound");
    assert!(is_terminal_close(slow.stream.read(&mut [0])));
    only_unrelated_pending(0);
    release_both(unrelated);

    // 3. Successful enrollment, closed by the host.
    let unrelated = hold_unrelated(73);
    let (mut enrolled, result) = raw_exchange_keep_peer(
        info.bind,
        &info.compact,
        CompactRole::Ai,
        CompactPurpose::Enroll,
        [74; 16],
    )
    .expect("enrollment");
    assert!(matches!(result, CompactFrame::Result(_)));
    enrolled
        .stream
        .sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("enrollment bound");
    assert!(is_terminal_close(enrolled.stream.read(&mut [0])));
    only_unrelated_pending(0);
    release_both(unrelated);

    // 4. Forbidden capability matrix refusal.
    let unrelated = hold_unrelated(75);
    assert!(matches!(
        raw_exchange(
            info.bind,
            &info.compact,
            CompactRole::Human,
            CompactPurpose::Enroll,
            CompactRole::Human,
            CompactPurpose::Enroll,
            [76; 16],
            false,
        ),
        Ok((CompactFrame::Error(ref error), _)) if error.code == CompactErrorCode::Refused
    ));
    only_unrelated_pending(0);
    release_both(unrelated);

    // 5. Wrong-proof refusal (first failure of a fresh budget).
    let wrong = CompactKey::from_bytes([77; 16]);
    let unrelated = hold_unrelated(78);
    assert!(matches!(
        raw_exchange(
            info.bind,
            &wrong,
            CompactRole::Human,
            CompactPurpose::Session,
            CompactRole::Human,
            CompactPurpose::Session,
            [79; 16],
            false,
        ),
        Ok((CompactFrame::Error(ref error), _)) if error.code == CompactErrorCode::Refused
    ));
    only_unrelated_pending(0);
    release_both(unrelated);

    // 6. Authenticated session success, then its own disconnect.
    let unrelated = hold_unrelated(80);
    let session = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(3))
        .expect("session success");
    wait_until(Duration::from_secs(3), || {
        owner
            .sharing_status()
            .is_ok_and(|s| s.remote_clients == 1 && s.pending_connections == 1)
    });
    drop(session);
    only_unrelated_pending(0);
    release_both(unrelated);

    // 7. Pause: four more failures reach the threshold with a survivor held,
    // then the paused attempt releases only itself.
    let unrelated = hold_unrelated(81);
    for index in 0..5 {
        let result = raw_exchange(
            info.bind,
            &wrong,
            CompactRole::Human,
            CompactPurpose::Session,
            CompactRole::Human,
            CompactPurpose::Session,
            [82 + index; 16],
            false,
        );
        let expected = if index == 4 {
            CompactErrorCode::Paused
        } else {
            CompactErrorCode::Refused
        };
        assert!(
            matches!(result, Ok((CompactFrame::Error(ref error), _)) if error.code == expected),
            "failure threshold response"
        );
        wait_until(Duration::from_secs(3), || {
            owner
                .sharing_status()
                .is_ok_and(|s| s.pending_connections == 1)
        });
    }
    assert!(matches!(
        raw_exchange(
            info.bind,
            &info.compact,
            CompactRole::Human,
            CompactPurpose::Session,
            CompactRole::Human,
            CompactPurpose::Session,
            [90; 16],
            false,
        ),
        Ok((CompactFrame::Error(ref error), _)) if error.code == CompactErrorCode::Paused
    ));
    only_unrelated_pending(0);
    release_both(unrelated);
    owner.stop_sharing().expect("stop");
}
