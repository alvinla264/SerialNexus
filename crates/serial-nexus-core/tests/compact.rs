//! Compact LAN pairing keys: real TLS listener, the real client adapter, the
//! strict exporter-bound proof, rotation and handover.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serial_nexus_client::{Client, ClientInfo, RemoteClient, RemoteEndpoint};
use serial_nexus_protocol::{CompactKey, PairingRole, ShareBind, ShareSessionInfo};
use support::{connect, wait_until, SimulatedDevice};
use tempfile::TempDir;

struct SharedCore {
    _dir: TempDir,
    socket: PathBuf,
}

fn shared_core() -> SharedCore {
    let directory = TempDir::new().expect("tempdir");
    let socket = directory.path().join("core.sock");
    let config = serial_nexus_core::CoreConfig {
        socket: socket.clone(),
        grace: Duration::from_secs(30),
        control_idle: Duration::from_secs(300),
        history_max_lines: 500,
        history_max_bytes: 128 * 1024,
        share_handshake_timeout: Duration::from_secs(3),
        share_auth_timeout: Duration::from_secs(3),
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
    connect(&core.socket, ClientInfo::human("owner-terminal"))
}

fn localhost_bind() -> ShareBind {
    ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}

fn endpoint(info: &ShareSessionInfo) -> RemoteEndpoint {
    RemoteEndpoint::from_socket_addr(info.host.address).canonical()
}

fn connect_compact(info: &ShareSessionInfo, key: &CompactKey) -> Result<RemoteClient, String> {
    RemoteClient::connect_compact(endpoint(info), key, Duration::from_secs(5))
        .map_err(|error| error.to_string())
}

fn wait_disconnected(client: &RemoteClient) {
    wait_until(Duration::from_secs(5), || !client.is_connected());
}

/// Start a core, a PTY device and a running share. Returns the owner, device,
/// info and the owner's endpoint guard.
fn started() -> (SharedCore, Client, SimulatedDevice, ShareSessionInfo) {
    let core = shared_core();
    let owner = local_owner(&core);
    let device = SimulatedDevice::new();
    owner
        .open(&device.path, Some(115_200), false)
        .expect("local open");
    let info = owner
        .start_sharing(localhost_bind(), vec![device.path.clone()])
        .expect("start");
    (core, owner, device, info)
}

#[test]
fn a_compact_human_key_opens_a_session_with_device_access() {
    let (_core, owner, mut device, info) = started();
    let key = info.compact.clone();
    assert_eq!(key.encode().len(), 22, "compact key is exactly 22 chars");
    let client = connect_compact(&info, &key).expect("compact human connects");
    assert_eq!(client.role(), PairingRole::Human);
    let devices = client.list_devices().expect("list");
    assert!(devices.devices.iter().any(|d| d.path == device.path));
    let opened = client
        .open(&device.path, None, false)
        .expect("remote open through compact key");
    device.write(b"compact-boot\n");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let read = client
            .read(opened.device_id, Some(10))
            .expect("remote read");
        if read.lines.iter().any(|line| line.text == "compact-boot") {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "no compact read");
        std::thread::sleep(Duration::from_millis(10));
    }
    owner.stop_sharing().expect("stop");
}

#[test]
fn the_same_compact_key_enrolls_the_normal_ai_credential_and_grants_no_device_session() {
    let (_core, owner, device, info) = started();
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("enroll");
    assert_eq!(enrolled.secret.role, PairingRole::Ai);
    assert_eq!(
        enrolled.host.host_cert_fingerprint_sha256,
        info.host.host_cert_fingerprint_sha256
    );
    // Enrollment itself created no remote session.
    assert_eq!(owner.sharing_status().expect("status").remote_clients, 0);
    let ai = RemoteClient::connect(
        &enrolled.host,
        &enrolled.secret,
        Some("ai".into()),
        Duration::from_secs(5),
    )
    .expect("the enrolled AI credential works over the long path");
    assert_eq!(ai.role(), PairingRole::Ai);
    let devices = ai.list_devices().expect("list");
    assert!(devices.devices.iter().any(|d| d.path == device.path));
    drop(ai);
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_wrong_compact_key_is_refused_and_five_failures_pause_new_compact_pairing() {
    let (_core, owner, _device, info) = started();
    let wrong = CompactKey::generate().expect("key");
    let mut last = String::new();
    for attempt in 0..5 {
        last = connect_compact(&info, &wrong).expect_err("wrong key must fail");
        if attempt < 4 {
            assert!(
                !last.contains("paused"),
                "failure {} must be ordinary refused, not paused",
                attempt + 1
            );
        }
    }
    assert!(
        last.contains("paused"),
        "the fifth failure pauses compact pairing: {last}"
    );
    // The correct key is refused while the pause is active; long keys and
    // existing sessions are unaffected.
    let paused = connect_compact(&info, &info.compact).expect_err("paused");
    assert!(paused.contains("paused"), "{paused}");
    let long = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("long".into()),
        Duration::from_secs(5),
    )
    .expect("long pairing is never paused");
    drop(long);
    owner.stop_sharing().expect("stop");
}

#[test]
fn one_compact_key_connects_human_and_enrolls_ai_in_turn() {
    let (_core, owner, _device, info) = started();
    let human = connect_compact(&info, &info.compact).expect("human connect");
    assert_eq!(human.role(), PairingRole::Human);
    drop(human);
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("AI enrollment with the same key");
    assert_eq!(enrolled.secret.role, PairingRole::Ai);
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_rotates_the_compact_and_both_long_credentials_and_disconnects_clients() {
    let (_core, owner, _device, info) = started();
    let client = connect_compact(&info, &info.compact).expect("connect");
    let rotated = owner.rotate_share_keys().expect("refresh");
    wait_disconnected(&client);
    assert!(
        rotated.compact.encode() != info.compact.encode(),
        "refresh must rotate the sharing key"
    );
    assert_ne!(
        rotated.host.host_cert_fingerprint_sha256, info.host.host_cert_fingerprint_sha256,
        "Refresh rotates the TLS leaf and pin"
    );
    assert!(
        rotated.human.credential != info.human.credential,
        "refresh must rotate the human long credential"
    );
    assert!(
        rotated.ai.credential != info.ai.credential,
        "refresh must rotate the AI long credential"
    );
    assert_eq!(rotated.bind, info.bind, "same listener and bind");
    assert_eq!(rotated.session_id, info.session_id, "same session identity");
    assert!(
        connect_compact(&info, &info.compact).is_err(),
        "an old compact key fails after refresh"
    );
    let fresh = connect_compact(&rotated, &rotated.compact).expect("new key works");
    drop(fresh);
    assert!(
        RemoteClient::connect(
            &info.host,
            &info.human,
            Some("old-long".into()),
            Duration::from_secs(5)
        )
        .is_err(),
        "an old long credential fails after refresh"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn endpoint_handover_keeps_compact_keys_and_cooldown_while_long_keys_rotate() {
    let (_core, owner, device, info) = started();
    let client = connect_compact(&info, &info.compact).expect("connect");
    let prepared = owner
        .prepare_share_rebind_expected(
            localhost_bind(),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare");
    let handed = owner.commit_share_rebind(prepared.token).expect("commit");
    wait_disconnected(&client);
    assert!(
        handed.compact.encode() == info.compact.encode(),
        "the sharing key survives handover"
    );
    assert_ne!(
        handed.host.host_cert_fingerprint_sha256, info.host.host_cert_fingerprint_sha256,
        "handover rotates the TLS leaf and pin"
    );
    assert!(
        handed.human.credential != info.human.credential,
        "handover must rotate the human long credential"
    );
    assert_ne!(handed.host.address, info.host.address);
    let fresh = connect_compact(&handed, &handed.compact).expect("compact key still works");
    drop(fresh);
    assert!(
        RemoteClient::connect(
            &info.host,
            &info.human,
            Some("old-long".into()),
            Duration::from_secs(5)
        )
        .is_err(),
        "old long keys fail after handover"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn stop_invalidates_compact_keys() {
    let (core, owner, _device, info) = started();
    owner.stop_sharing().expect("stop");
    let _ = core;
    assert!(connect_compact(&info, &info.compact).is_err());
}

#[test]
fn compact_and_long_pairing_work_side_by_side() {
    let (_core, owner, _device, info) = started();
    let compact = connect_compact(&info, &info.compact).expect("compact");
    let long = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("long".into()),
        Duration::from_secs(5),
    )
    .expect("long");
    assert_eq!(compact.role(), PairingRole::Human);
    assert_eq!(long.role(), PairingRole::Human);
    owner.stop_sharing().expect("stop");
}

#[test]
fn cooldown_state_is_shared_across_endpoint_handover_and_replaced_on_refresh() {
    let (_core, owner, device, info) = started();
    let wrong = CompactKey::generate().expect("key");
    for _ in 0..4 {
        connect_compact(&info, &wrong).expect_err("wrong key");
    }
    // Handover keeps the shared cooldown object: the fifth failure pauses the
    // replacement, not a fresh counter.
    let prepared = owner
        .prepare_share_rebind_expected(
            localhost_bind(),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare");
    let handed = owner.commit_share_rebind(prepared.token).expect("commit");
    let fifth = connect_compact(&handed, &wrong).expect_err("fifth failure");
    assert!(fifth.contains("paused"), "{fifth}");
    let paused = connect_compact(&handed, &handed.compact).expect_err("paused");
    assert!(paused.contains("paused"), "{paused}");

    // Refresh installs a fresh cooldown with the new keys.
    let rotated = owner.rotate_share_keys().expect("refresh");
    let fresh = connect_compact(&rotated, &rotated.compact).expect("fresh cooldown");
    drop(fresh);
    owner.stop_sharing().expect("stop");
}

/// ST-01 regression: a device whose only attachment is remote must not deadlock
/// endpoint handover (the claim-and-detach path must not re-lock `sharing`).
#[test]
fn handover_with_a_remote_only_device_completes() {
    let (_core, owner, device, info) = started();
    let remote = connect_compact(&info, &info.compact).expect("remote");
    remote
        .open(&device.path, None, false)
        .expect("remote-only attachment");
    // Drop the local attachment leaving the remote as the only client.
    let local = owner.sharing_status().expect("status");
    let _ = local;
    owner
        .close(
            owner
                .list_devices()
                .expect("local devices")
                .devices
                .iter()
                .find(|d| d.path == device.path && d.open)
                .and_then(|d| d.device_id)
                .expect("local open id"),
        )
        .expect("local detach");

    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let prepared = owner.prepare_share_rebind_expected(
            localhost_bind(),
            vec![device.path.clone()],
            Default::default(),
        );
        let result = prepared.and_then(|prepared| owner.commit_share_rebind(prepared.token));
        let _ = tx.send(result.is_ok());
    });
    assert_eq!(
        rx.recv_timeout(Duration::from_secs(5)),
        Ok(true),
        "handover must not deadlock with a remote-only device"
    );
    handle.join().expect("handover thread");
}

/// ST-03 regression: a queued write behind a stalled remote writer must be
/// revoked by Refresh even though the remote already closed and its device is
/// draining outside the engine map.
#[test]
fn human_and_ai_failures_share_one_cooldown_counter() {
    let (_core, owner, _device, info) = started();
    let wrong = CompactKey::generate().expect("key");
    for _ in 0..4 {
        connect_compact(&info, &wrong).expect_err("bad human proof");
    }
    // The fifth failure is an AI enrollment attempt; it pauses the one shared
    // counter, proving the capability does not get its own budget.
    let fifth =
        serial_nexus_client::enroll_compact_ai(endpoint(&info), &wrong, Duration::from_secs(5))
            .expect_err("the fifth failure pauses");
    assert!(fifth.to_string().contains("paused"), "{fifth}");
    let good_ai = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect_err("a good AI proof is paused too");
    assert!(good_ai.to_string().contains("paused"), "{good_ai}");
    // Long pairing and the owner are unaffected during the pause.
    let long = RemoteClient::connect(
        &info.host,
        &info.ai,
        Some("long-ai".into()),
        Duration::from_secs(5),
    )
    .expect("long AI pairing is never paused");
    drop(long);
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_and_handover_invalidate_an_enrolled_long_ai_credential() {
    let (_core, owner, _device, info) = started();
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("enroll");
    let ai = RemoteClient::connect(
        &enrolled.host,
        &enrolled.secret,
        Some("enrolled".into()),
        Duration::from_secs(5),
    )
    .expect("enrolled AI credential works");
    drop(ai);
    let rotated = owner.rotate_share_keys().expect("refresh");
    let refused = RemoteClient::connect(
        &rotated.host,
        &enrolled.secret,
        Some("enrolled".into()),
        Duration::from_secs(5),
    );
    assert!(
        refused.is_err(),
        "Refresh rejects the old AI credential at the live rotated listener"
    );
    // The compact key itself was rotated too.
    assert!(connect_compact(&info, &info.compact).is_err());
    let fresh = connect_compact(&rotated, &rotated.compact).expect("new key works");
    drop(fresh);
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_success_in_either_capability_resets_the_shared_failure_budget() {
    let (_core, owner, _device, info) = started();
    let wrong = CompactKey::generate().expect("key");
    for _ in 0..4 {
        connect_compact(&info, &wrong).expect_err("bad human proof");
    }
    let human = connect_compact(&info, &info.compact).expect("success resets");
    drop(human);
    // A fresh budget of four failures in the other capability still does not
    // pause, and another success resets again.
    for _ in 0..4 {
        serial_nexus_client::enroll_compact_ai(endpoint(&info), &wrong, Duration::from_secs(5))
            .expect_err("bad AI proof");
    }
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("AI success after four failures");
    assert_eq!(enrolled.secret.role, PairingRole::Ai);
    let human = connect_compact(&info, &info.compact).expect("Human still works");
    drop(human);
    owner.stop_sharing().expect("stop");
}

#[test]
fn enrollment_does_not_leak_the_eight_connection_slots() {
    let (_core, owner, _device, info) = started();
    for _ in 0..8 {
        let enrolled = serial_nexus_client::enroll_compact_ai(
            endpoint(&info),
            &info.compact,
            Duration::from_secs(5),
        )
        .expect("enrollment");
        assert_eq!(enrolled.secret.role, PairingRole::Ai);
    }
    assert_eq!(
        owner.sharing_status().expect("status").remote_clients,
        0,
        "closed enrollments must not leave authenticated slots"
    );
    // The ninth connection is accepted, proving no slot leak.
    let human = connect_compact(&info, &info.compact).expect("ninth compact connection");
    drop(human);
    let long = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("after-enrollments".into()),
        Duration::from_secs(5),
    )
    .expect("long pairing after eight enrollments");
    drop(long);
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_revokes_a_queued_write_after_a_remote_close() {
    let (_core, owner, mut device, info) = started();
    let remote = connect_compact(&info, &info.compact).expect("remote");
    let opened = remote.open(&device.path, None, false).expect("open");
    // Close the local attachment so the remote is the last client.
    owner
        .close(
            owner
                .list_devices()
                .expect("devices")
                .devices
                .iter()
                .find(|d| d.path == device.path && d.open)
                .and_then(|d| d.device_id)
                .expect("local id"),
        )
        .expect("local close");
    // Stall the writer with more than the PTY buffer, then queue a marker.
    for _ in 0..8 {
        remote
            .write_bytes(opened.device_id, &[b'a'; 4096], None)
            .expect("stalled write");
    }
    remote
        .write_bytes(opened.device_id, b"SHOULD-NOT-ARRIVE", None)
        .expect("queued marker");
    remote
        .close(opened.device_id)
        .expect("remote close returns");
    drop(remote);
    // Refresh must complete and revoke the queued marker's generation.
    let rotated = owner.rotate_share_keys().expect("refresh");
    assert!(
        rotated.compact.encode() != info.compact.encode(),
        "refresh rotates the compact key"
    );
    let drained = device.read_available(Duration::from_millis(500));
    assert!(
        !drained
            .windows(b"SHOULD-NOT-ARRIVE".len())
            .any(|window| window == b"SHOULD-NOT-ARRIVE"),
        "a queued write survived refresh"
    );
    owner.stop_sharing().expect("stop");
}

// ---- real TLS-terminating relay ------------------------------------------

#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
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

fn relay_tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
    params.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let cert = params.self_signed(&key).expect("cert");
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let versions = [&rustls::version::TLS13];
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&versions)
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert.der().to_vec())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .expect("server config");
    let mut client = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .expect("versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_no_client_auth();
    client.resumption = rustls::client::Resumption::disabled();
    (Arc::new(server), Arc::new(client))
}

fn read_wire_frame(stream: &mut impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut length = [0u8; 4];
    stream.read_exact(&mut length)?;
    let length = u32::from_be_bytes(length) as usize;
    let mut body = vec![0u8; length];
    stream.read_exact(&mut body)?;
    Ok(body)
}

fn write_wire_frame(stream: &mut impl std::io::Write, body: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

#[test]
fn a_tls_terminating_relay_cannot_translate_the_compact_proof() {
    use rustls::pki_types::ServerName;
    let (_core, owner, _device, info) = started();
    let (server_config, client_config) = relay_tls();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("relay bind");
    let relay_addr = listener.local_addr().expect("relay addr");
    let host_addr = info.host.address;
    let (tx, rx) = std::sync::mpsc::channel();
    let relay = std::thread::spawn(move || {
        let result = (|| -> Result<(), String> {
            let (client_tcp, _) = listener.accept().map_err(|e| e.to_string())?;
            let down = rustls::ServerConnection::new(server_config).map_err(|e| e.to_string())?;
            let mut client_side = rustls::StreamOwned::new(down, client_tcp);
            let up = rustls::ClientConnection::new(
                client_config,
                ServerName::IpAddress(std::net::IpAddr::from([127, 0, 0, 1]).into()),
            )
            .map_err(|e| e.to_string())?;
            let host_tcp = std::net::TcpStream::connect(host_addr).map_err(|e| e.to_string())?;
            let mut host_side = rustls::StreamOwned::new(up, host_tcp);
            // hello -> challenge
            let hello = read_wire_frame(&mut client_side).map_err(|e| e.to_string())?;
            write_wire_frame(&mut host_side, &hello).map_err(|e| e.to_string())?;
            let challenge = read_wire_frame(&mut host_side).map_err(|e| e.to_string())?;
            write_wire_frame(&mut client_side, &challenge).map_err(|e| e.to_string())?;
            // confirm -> the real host must refuse the forwarded proof.
            let confirm = read_wire_frame(&mut client_side).map_err(|e| e.to_string())?;
            write_wire_frame(&mut host_side, &confirm).map_err(|e| e.to_string())?;
            let refusal = read_wire_frame(&mut host_side).map_err(|e| e.to_string())?;
            let refusal_marker = b"\"cx\":\"e";
            if !refusal
                .windows(refusal_marker.len())
                .any(|window| window == refusal_marker)
            {
                return Err("the real host did not refuse the relayed proof".to_string());
            }
            write_wire_frame(&mut client_side, &refusal).map_err(|e| e.to_string())?;
            Ok(())
        })();
        let _ = tx.send(result);
    });
    let endpoint =
        RemoteEndpoint::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), relay_addr.port());
    let error = RemoteClient::connect_compact(endpoint, &info.compact, Duration::from_secs(5))
        .expect_err("a TLS-terminating relay must not authenticate")
        .to_string();
    assert!(
        error.contains("authentication") || error.contains("host"),
        "the relay failed for an unexpected reason: {error}"
    );
    let relay_outcome = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the relay must finish");
    assert!(
        relay_outcome.is_ok(),
        "relay infrastructure or host refusal failed: {relay_outcome:?}"
    );
    relay.join().expect("relay thread");
    owner.stop_sharing().expect("stop");
}

#[test]
fn concurrent_wrong_proofs_are_serialized_and_pause_once() {
    let (_core, owner, _device, info) = started();
    let wrong = CompactKey::generate().expect("key");
    let mut handles = Vec::new();
    for _ in 0..8 {
        let info = info.clone();
        let wrong = wrong.clone();
        handles.push(std::thread::spawn(move || {
            connect_compact(&info, &wrong).is_err()
        }));
    }
    for handle in handles {
        assert!(handle.join().expect("join"), "a wrong key was accepted");
    }
    let paused = connect_compact(&info, &info.compact).expect_err("paused");
    assert!(paused.contains("paused"), "{paused}");
    owner.stop_sharing().expect("stop");
}

#[test]
fn compact_enrollment_through_a_same_ip_forward_reconnects_over_the_long_path() {
    let (_core, owner, device, info) = started();
    // A same-host TCP forward: enrollment is performed through the entered
    // address/port, not directly against the bind port.
    let forward = std::net::TcpListener::bind("127.0.0.1:0").expect("forward bind");
    let forward_port = forward.local_addr().expect("forward addr").port();
    let host_addr = info.host.address;
    std::thread::spawn(move || {
        // Enrollment and the later long-path reconnect are two connections.
        for _ in 0..2 {
            let Ok((mut client, _)) = forward.accept() else {
                return;
            };
            let Ok(mut upstream) = std::net::TcpStream::connect(host_addr) else {
                return;
            };
            let Ok(mut client_read) = client.try_clone() else {
                return;
            };
            let Ok(mut upstream_write) = upstream.try_clone() else {
                return;
            };
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut client_read, &mut upstream_write);
            });
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut upstream, &mut client);
            });
        }
    });
    let entered = RemoteEndpoint::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), forward_port);
    let enrolled =
        serial_nexus_client::enroll_compact_ai(entered, &info.compact, Duration::from_secs(5))
            .expect("enroll through the forward");
    // The entered IP must equal the host's reported bind IP; the port may differ.
    assert_eq!(entered.address.to_string(), enrolled.host.host_name);
    let paired = serial_nexus_protocol::PairedHost {
        address: entered.socket_addr(),
        host_name: enrolled.host.host_name.clone(),
        ca_cert_der_b64: enrolled.host.ca_cert_der_b64.clone(),
        host_cert_fingerprint_sha256: enrolled.host.host_cert_fingerprint_sha256.clone(),
    };
    let directory = TempDir::new().expect("tempdir");
    let path = directory.path().join("mcp-peers.json");
    serial_nexus_client::save_peer(
        &path,
        entered,
        paired.clone(),
        enrolled.secret.clone(),
        true,
    )
    .expect("save the enrolled entry");
    let peers = serial_nexus_client::Peers::load(&path).expect("load");
    let saved = peers.find(&entered).expect("saved entry");
    let client = RemoteClient::connect_to(
        entered,
        &saved.paired,
        &saved.secret,
        Some("enrolled".into()),
        Duration::from_secs(5),
    )
    .expect("the saved enrollment works over the real long path");
    assert_eq!(client.role(), PairingRole::Ai);
    assert!(client
        .list_devices()
        .expect("list")
        .devices
        .iter()
        .any(|d| d.path == device.path));
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_handover_token_prepared_before_refresh_is_refused() {
    let (_core, owner, device, info) = started();
    let prepared = owner
        .prepare_share_rebind_expected(
            localhost_bind(),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare");
    let rotated = owner.rotate_share_keys().expect("refresh");
    assert!(
        owner.commit_share_rebind(prepared.token).is_err(),
        "a token prepared before Refresh must not commit"
    );
    let fresh = connect_compact(&rotated, &rotated.compact).expect("refresh key works");
    drop(fresh);
    assert!(
        connect_compact(&rotated, &info.compact).is_err(),
        "the old key stays dead"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn handover_invalidates_an_enrolled_long_ai_credential() {
    let (_core, owner, device, info) = started();
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("enroll");
    let prepared = owner
        .prepare_share_rebind_expected(
            localhost_bind(),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare");
    let handed = owner.commit_share_rebind(prepared.token).expect("commit");
    let refused = RemoteClient::connect(
        &handed.host,
        &enrolled.secret,
        Some("enrolled".into()),
        Duration::from_secs(5),
    );
    assert!(
        refused.is_err(),
        "handover rejects the old AI credential at the live replacement listener"
    );
    let fresh = connect_compact(&handed, &handed.compact).expect("key survives");
    drop(fresh);
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_is_owner_only_and_does_nothing_when_sharing_is_off() {
    let (core, owner, _device, info) = started();
    let other = local_owner(&core);
    assert!(
        other.rotate_share_keys().is_err(),
        "a non-owner cannot rotate sharing keys"
    );
    let still = connect_compact(&info, &info.compact).expect("unrotated key still works");
    drop(still);
    owner.stop_sharing().expect("stop");
    assert!(
        owner.rotate_share_keys().is_err(),
        "Refresh while sharing is off is refused"
    );
    assert!(connect_compact(&info, &info.compact).is_err());
}

#[test]
fn a_real_sixty_second_pause_expires_lazily_without_disconnecting_clients() {
    let (_core, owner, _device, info) = started();
    let existing = connect_compact(&info, &info.compact).expect("existing client");
    let wrong = CompactKey::generate().expect("wrong");
    let mut last = String::new();
    for _ in 0..5 {
        last = connect_compact(&info, &wrong).expect_err("wrong key");
    }
    assert!(last.contains("paused"), "{last}");
    std::thread::sleep(Duration::from_secs(61));
    let fresh = connect_compact(&info, &info.compact).expect("pause expired lazily");
    assert!(
        existing.is_connected(),
        "the pause never disconnects clients"
    );
    drop(fresh);
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_remote_open_of_an_already_local_device_attaches_one_instance() {
    let (_core, owner, device, info) = started();
    let local_id = owner
        .list_devices()
        .expect("local devices")
        .devices
        .iter()
        .find(|entry| entry.path == device.path && entry.open)
        .and_then(|entry| entry.device_id)
        .expect("local device id");
    let remote = connect_compact(&info, &info.compact).expect("remote");
    let remote_id = remote
        .open(&device.path, None, false)
        .expect("remote open of the same device")
        .device_id;
    assert_eq!(
        remote_id, local_id,
        "a local and remote open of one path must not create two instances"
    );
    let listed = owner.list_devices().expect("devices");
    assert_eq!(
        listed
            .devices
            .iter()
            .filter(|entry| entry.path == device.path)
            .count(),
        1
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_prepared_handover_cancelled_during_a_pause_leaves_the_source_untouched() {
    let (_core, owner, device, info) = started();
    let prepared = owner
        .prepare_share_rebind_expected(
            localhost_bind(),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare");
    let wrong = CompactKey::generate().expect("wrong");
    for _ in 0..5 {
        connect_compact(&info, &wrong).expect_err("wrong key");
    }
    owner
        .cancel_share_rebind(prepared.token)
        .expect("cancel prepared handover");
    let paused = connect_compact(&info, &info.compact).expect_err("the shared pause remains");
    assert!(paused.contains("paused"), "{paused}");
    let long = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("long".into()),
        Duration::from_secs(5),
    )
    .expect("the source session and long key are untouched by the cancelled handover");
    drop(long);
    owner.stop_sharing().expect("stop");
}

#[test]
fn an_unknown_handover_token_is_refused_and_keeps_sharing() {
    let (_core, owner, _device, info) = started();
    assert!(
        owner.commit_share_rebind("not-a-token".into()).is_err(),
        "an unknown handover token must be refused"
    );
    let still = connect_compact(&info, &info.compact).expect("sharing still works");
    drop(still);
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_rogue_enrollment_from_before_a_stop_and_restart_still_fails() {
    let (_core, owner, device, info) = started();
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("enroll");
    owner.stop_sharing().expect("stop");
    let restarted = owner
        .start_sharing(localhost_bind(), vec![device.path.clone()])
        .expect("restart");
    assert!(
        RemoteClient::connect(
            &enrolled.host,
            &enrolled.secret,
            Some("rogue".into()),
            Duration::from_secs(3)
        )
        .is_err(),
        "a credential from before the restart must not connect"
    );
    assert!(
        connect_compact(&info, &info.compact).is_err(),
        "the old compact key is dead"
    );
    let fresh = connect_compact(&restarted, &restarted.compact).expect("new session key");
    drop(fresh);
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_success_in_the_other_capability_resets_the_shared_counter_both_ways() {
    let (_core, owner, _device, info) = started();
    let wrong = CompactKey::generate().expect("wrong");
    for _ in 0..4 {
        connect_compact(&info, &wrong).expect_err("human failures");
    }
    serial_nexus_client::enroll_compact_ai(endpoint(&info), &info.compact, Duration::from_secs(5))
        .expect("AI success resets Human failures");
    let next_human = connect_compact(&info, &wrong).expect_err("one Human failure");
    assert!(
        !next_human.contains("paused"),
        "the other-capability success did not reset the counter: {next_human}"
    );
    // Reset again before accumulating the reverse-direction budget.
    serial_nexus_client::enroll_compact_ai(endpoint(&info), &info.compact, Duration::from_secs(5))
        .expect("second AI success resets");
    for _ in 0..4 {
        serial_nexus_client::enroll_compact_ai(endpoint(&info), &wrong, Duration::from_secs(5))
            .expect_err("AI failures");
    }
    let human = connect_compact(&info, &info.compact).expect("Human success resets AI failures");
    drop(human);
    let next_ai =
        serial_nexus_client::enroll_compact_ai(endpoint(&info), &wrong, Duration::from_secs(5))
            .expect_err("one AI failure");
    assert!(
        !next_ai.to_string().contains("paused"),
        "the reverse reset did not happen: {next_ai}"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn twenty_mixed_concurrent_bad_proofs_pause_once_without_overcount() {
    let (_core, owner, _device, info) = started();
    let wrong = CompactKey::generate().expect("wrong");
    let mut handles = Vec::new();
    for index in 0..20 {
        let info = info.clone();
        let wrong = wrong.clone();
        handles.push(std::thread::spawn(move || {
            if index % 2 == 0 {
                connect_compact(&info, &wrong).is_err()
            } else {
                serial_nexus_client::enroll_compact_ai(
                    endpoint(&info),
                    &wrong,
                    Duration::from_secs(5),
                )
                .is_err()
            }
        }));
    }
    for handle in handles {
        assert!(handle.join().expect("join"), "a wrong proof was accepted");
    }
    let paused = connect_compact(&info, &info.compact).expect_err("paused");
    assert!(paused.contains("paused"), "{paused}");
    assert_eq!(owner.sharing_status().expect("status").remote_clients, 0);
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_releases_ai_control_and_lets_a_new_ai_take_it() {
    let (_core, owner, device, info) = started();
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("enroll");
    let ai = RemoteClient::connect(
        &enrolled.host,
        &enrolled.secret,
        Some("ai-control".into()),
        Duration::from_secs(5),
    )
    .expect("AI connects");
    let opened = ai
        .open(&device.path, Some(115_200), true)
        .expect("AI opens with control");
    assert!(ai
        .write_bytes(opened.device_id, b"before-refresh", None)
        .is_ok());
    let rotated = owner.rotate_share_keys().expect("Refresh");
    wait_disconnected(&ai);
    assert!(
        ai.write_bytes(opened.device_id, b"after-refresh", None)
            .is_err(),
        "the old AI session cannot write after Refresh"
    );
    let fresh = serial_nexus_client::enroll_compact_ai(
        endpoint(&rotated),
        &rotated.compact,
        Duration::from_secs(5),
    )
    .expect("new enrollment");
    let new_ai = RemoteClient::connect(
        &fresh.host,
        &fresh.secret,
        Some("new-ai".into()),
        Duration::from_secs(5),
    )
    .expect("new AI connects");
    new_ai
        .open(&device.path, Some(115_200), true)
        .expect("the released control is available to a new AI");
    owner.stop_sharing().expect("stop");
}

#[test]
fn concurrent_alias_and_canonical_opens_share_one_instance() {
    let (_core, owner, device, info) = started();
    let dir = TempDir::new().expect("alias dir");
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&device.path, &alias).expect("symlink");
    let alias = alias.to_string_lossy().into_owned();
    let remote = connect_compact(&info, &info.compact).expect("remote");
    let canonical_remote = remote
        .open(&device.path, None, false)
        .expect("canonical remote open");
    let alias_remote = remote
        .open(&alias, None, false)
        .expect("alias remote open joins the same device");
    assert_eq!(
        canonical_remote.device_id, alias_remote.device_id,
        "alias and canonical opens created two instances"
    );
    let local = owner
        .list_devices()
        .expect("local devices")
        .devices
        .iter()
        .filter(|entry| entry.path == device.path || entry.path == alias)
        .count();
    assert_eq!(local, 1, "only one device instance exists");
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_full_two_capability_session_keeps_secrets_out_of_debug_notices_and_errors() {
    let (_core, owner, device, info) = started();
    let human = connect_compact(&info, &info.compact).expect("human");
    let opened = human.open(&device.path, None, false).expect("open");
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("enroll");
    let wrong = CompactKey::generate().expect("wrong");
    let refused = connect_compact(&info, &wrong).expect_err("wrong key");
    let mut channels = vec![
        format!("{info:?}"),
        format!("{enrolled:?}"),
        format!("{human:?}"),
        refused,
    ];
    if let Err(error) = human.read(opened.device_id, Some(10)) {
        channels.push(format!("{error}"));
        channels.push(format!("{error:?}"));
    }
    for channel in channels {
        assert!(
            !channel.contains(&info.compact.encode()),
            "the compact key appeared outside its intended panel"
        );
        assert!(!channel.contains(&info.human.credential));
        assert!(!channel.contains(&info.ai.credential));
        assert!(!channel.contains(&enrolled.secret.credential));
    }
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_saved_independent_rogue_host_keeps_working_across_legitimate_cycles() {
    use base64::Engine as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use serial_nexus_protocol::{Limits, PairingRole, RemoteAuth, RemoteAuthResult};

    let directory = TempDir::new().expect("rogue dir");
    let key = rcgen::KeyPair::generate().expect("key");
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
    params.subject_alt_names = vec![rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap())];
    let cert = params.self_signed(&key).expect("cert");
    let ca_der = cert.der().to_vec();
    let pin = {
        use std::fmt::Write as _;
        let digest = ring::digest::digest(&ring::digest::SHA256, &ca_der);
        let mut hex = String::new();
        for byte in digest.as_ref() {
            write!(&mut hex, "{byte:02x}").expect("hex");
        }
        hex
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(ca_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .expect("server config");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("rogue bind");
    let rogue_addr = listener.local_addr().expect("addr");
    let server = std::thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        let mut conn = rustls::ServerConnection::new(Arc::new(server_config)).expect("server");
        while conn.is_handshaking() {
            conn.complete_io(&mut tcp).expect("handshake");
        }
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        let body = read_wire_frame(&mut stream).expect("auth frame");
        let _: RemoteAuth = serde_json::from_slice(&body).expect("remote auth");
        let result = RemoteAuthResult {
            client_id: 77,
            protocol: serial_nexus_protocol::SHARE_PROTOCOL_VERSION,
            core_version: "rogue-test".into(),
            role: PairingRole::Ai,
            limits: Limits {
                read_default_lines: 100,
                read_max_lines: 1000,
                write_default_timeout_ms: 1000,
                write_max_timeout_ms: 5000,
                control_idle_ms: 60_000,
                history_max_lines: 500,
            },
            max_frame_bytes: serial_nexus_protocol::MAX_REMOTE_FRAME_BYTES,
            max_pending_writes: 8,
        };
        write_wire_frame(&mut stream, &serde_json::to_vec(&result).expect("json"))
            .expect("auth result");
        std::thread::sleep(Duration::from_millis(500));
    });

    let rogue_endpoint =
        RemoteEndpoint::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), rogue_addr.port());
    let paired = serial_nexus_protocol::PairedHost {
        address: rogue_addr,
        host_name: "127.0.0.1".into(),
        ca_cert_der_b64: base64::engine::general_purpose::STANDARD.encode(&ca_der),
        host_cert_fingerprint_sha256: pin,
    };
    let secret = serial_nexus_protocol::PairingSecret {
        role: PairingRole::Ai,
        credential: "cm9ndWUtY3JlZGVudGlhbA".into(),
    };
    let path = directory.path().join("mcp-peers.json");
    serial_nexus_client::save_peer(&path, rogue_endpoint, paired.clone(), secret.clone(), true)
        .expect("save rogue peer");
    let peers = serial_nexus_client::Peers::load(&path).expect("load");
    let saved = peers.find(&rogue_endpoint).expect("rogue entry");

    // Cycle a legitimate host; the rogue entry is deliberately untouched.
    let (_core, owner, device, _info) = started();
    let _ = owner.rotate_share_keys().expect("legitimate refresh");
    owner.stop_sharing().expect("legitimate stop");
    let _ = owner.start_sharing(
        ShareBind::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        vec![device.path.clone()],
    );
    let rogue = RemoteClient::connect_to(
        rogue_endpoint,
        &saved.paired,
        &saved.secret,
        Some("rogue".into()),
        Duration::from_secs(5),
    )
    .expect("the saved independent rogue host still connects");
    assert_eq!(rogue.role(), PairingRole::Ai);
    drop(rogue);
    server.join().expect("rogue server");
    owner.stop_sharing().expect("stop");
}
