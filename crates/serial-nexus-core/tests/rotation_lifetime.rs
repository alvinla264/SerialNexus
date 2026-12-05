//! Lifetime/rollback behavior through the production core and TLS listener.
#![cfg(feature = "test-hooks")]
mod support;

use serial_nexus_client::{Client, ClientInfo, RemoteClient, RemoteEndpoint};
use serial_nexus_protocol::{CompactKey, ErrorCode, ShareBind, ShareSessionInfo};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use support::{connect, wait_until, SimulatedDevice};
use tempfile::TempDir;

static SERIAL: Mutex<()> = Mutex::new(());
fn bind() -> ShareBind {
    ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
}
fn endpoint(info: &ShareSessionInfo) -> RemoteEndpoint {
    RemoteEndpoint::from_socket_addr(info.bind).canonical()
}
fn human(
    info: &ShareSessionInfo,
    key: &CompactKey,
) -> Result<RemoteClient, serial_nexus_client::ClientError> {
    RemoteClient::connect_compact(endpoint(info), key, Duration::from_secs(5))
}
fn attempt(info: &ShareSessionInfo, key: &CompactKey, ai: bool) -> String {
    if ai {
        match serial_nexus_client::enroll_compact_ai(endpoint(info), key, Duration::from_secs(5)) {
            Ok(_) => panic!("bad/paused proof accepted"),
            Err(error) => error.to_string(),
        }
    } else {
        match human(info, key) {
            Ok(_) => panic!("bad/paused proof accepted"),
            Err(error) => error.to_string(),
        }
    }
}
fn success(info: &ShareSessionInfo, ai: bool) {
    if ai {
        assert!(
            serial_nexus_client::enroll_compact_ai(
                endpoint(info),
                &info.compact,
                Duration::from_secs(5)
            )
            .is_ok(),
            "enrollment failed"
        );
    } else {
        assert!(human(info, &info.compact).is_ok(), "Human pairing failed");
    }
}
struct Core {
    _dir: TempDir,
    socket: PathBuf,
}
impl Core {
    fn new() -> Self {
        let dir = TempDir::new().expect("directory");
        let socket = dir.path().join("core.sock");
        let config = serial_nexus_core::CoreConfig {
            socket: socket.clone(),
            grace: Duration::from_secs(1),
            ..Default::default()
        };
        std::thread::spawn(move || {
            assert!(
                serial_nexus_core::server::run(config).is_ok(),
                "core failed"
            );
        });
        wait_until(Duration::from_secs(5), || {
            std::os::unix::net::UnixStream::connect(&socket).is_ok()
        });
        Self { _dir: dir, socket }
    }
    fn owner(&self) -> Client {
        connect(&self.socket, ClientInfo::human("rotation owner"))
    }
}

#[test]
fn correct_cross_capability_attempts_do_not_extend_either_real_pause_or_retry() {
    let _serial = SERIAL.lock().expect("serial");
    // Run the two independent identities concurrently: both use real 60s deadlines.
    let runs: Vec<_> = [false, true]
        .into_iter()
        .map(|ai_failures| {
            std::thread::spawn(move || {
                let core = Core::new();
                let owner = core.owner();
                let mut device = SimulatedDevice::new();
                let local = owner
                    .open(&device.path, Some(115200), false)
                    .expect("anchor");
                let info = owner
                    .start_sharing(bind(), vec![device.path.clone()])
                    .expect("share");
                let existing =
                    human(&info, &info.compact).unwrap_or_else(|_| panic!("existing Human"));
                let opened = existing
                    .open(&device.path, None, false)
                    .expect("remote open");
                let wrong = CompactKey::generate().expect("random key");
                for index in 1..=5 {
                    let message = attempt(&info, &wrong, ai_failures);
                    assert!(
                        message.contains(if index == 5 { "paused" } else { "refused" }),
                        "wrong threshold response"
                    );
                }
                let paused_at = Instant::now();
                // Late enough that extending on this attempt would delay expiry to ~100s.
                std::thread::sleep(Duration::from_secs(40));
                serial_nexus_core::share::refresh_test_hooks::observe_compact_attempts(
                    &info.session_id,
                );
                let message = attempt(&info, &info.compact, !ai_failures);
                assert!(
                    message.contains("paused"),
                    "correct cross-capability proof not explicitly paused"
                );
                existing
                    .write_bytes(opened.device_id, b"pause-live", None)
                    .expect("existing I/O");
                assert!(
                    device.read_n(10, Duration::from_secs(3)) == b"pause-live",
                    "existing I/O changed"
                );
                let long =
                    RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(5))
                        .unwrap_or_else(|_| panic!("Long pairing during pause"));
                assert!(long.list_devices().is_ok(), "Long connection affected");
                drop(long);
                std::thread::sleep(Duration::from_secs(61).saturating_sub(paused_at.elapsed()));
                assert_eq!(
                    serial_nexus_core::share::refresh_test_hooks::compact_attempts(
                        &info.session_id
                    ),
                    1,
                    "paused adapter automatically retried"
                );
                // No good proof first: the first bad proof after lazy expiry must have a fresh budget.
                let message = attempt(&info, &wrong, !ai_failures);
                assert!(
                    message.contains("refused") && !message.contains("paused"),
                    "expiry did not start a fresh failure budget"
                );
                success(&info, !ai_failures);
                for index in 1..=5 {
                    assert!(
                        attempt(&info, &wrong, !ai_failures).contains(if index == 5 {
                            "paused"
                        } else {
                            "refused"
                        }),
                        "post-expiry budget is not fresh"
                    );
                }
                assert!(
                    paused_at.elapsed() < Duration::from_secs(70),
                    "late attempt extended the pause"
                );
                assert!(
                    existing.is_connected(),
                    "expiry disconnected the existing client"
                );
                assert_eq!(
                    owner
                        .status(local.device_id)
                        .expect("local anchor")
                        .client_count,
                    2
                );
                owner.stop_sharing().expect("stop");
            })
        })
        .collect();
    for run in runs {
        assert!(run.join().is_ok(), "pause direction failed");
    }
}

#[test]
fn successful_cross_capability_reset_between_prepare_and_commit_is_not_a_snapshot() {
    let _serial = SERIAL.lock().expect("serial");
    for ai_failures in [false, true] {
        let core = Core::new();
        let owner = core.owner();
        let info = owner.start_sharing(bind(), vec![]).expect("share");
        let wrong = CompactKey::generate().expect("random key");
        for _ in 0..4 {
            assert!(
                attempt(&info, &wrong, ai_failures).contains("refused"),
                "failure refused"
            );
        }
        let prepared = owner
            .prepare_share_rebind_expected(bind(), vec![], Default::default())
            .expect("prepare");
        success(&info, !ai_failures);
        let replacement = owner.commit_share_rebind(prepared.token).expect("commit");
        assert!(
            replacement.compact == info.compact,
            "handover changed compact identity"
        );
        for index in 1..=5 {
            assert!(
                attempt(&replacement, &wrong, ai_failures).contains(if index == 5 {
                    "paused"
                } else {
                    "refused"
                }),
                "handover lost successful reset"
            );
        }
        owner.stop_sharing().expect("stop");
    }
}

#[test]
fn failed_prepare_preserves_a_nonempty_failure_budget_and_live_clients() {
    let _serial = SERIAL.lock().expect("serial");
    let core = Core::new();
    let owner = core.owner();
    let info = owner.start_sharing(bind(), vec![]).expect("share");
    let existing = human(&info, &info.compact).unwrap_or_else(|_| panic!("existing"));
    let wrong = CompactKey::generate().expect("random key");
    for _ in 0..3 {
        assert!(
            attempt(&info, &wrong, false).contains("refused"),
            "failure refused"
        );
    }
    let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("occupied listener");
    let address = occupied.local_addr().expect("address");
    assert!(
        owner
            .prepare_share_rebind_expected(
                ShareBind::new(address.ip(), address.port()),
                vec![],
                Default::default()
            )
            .is_err(),
        "occupied bind accepted"
    );
    assert!(
        attempt(&info, &wrong, true).contains("refused"),
        "fourth not refused"
    );
    assert!(
        attempt(&info, &wrong, false).contains("paused"),
        "failed prepare reset budget"
    );
    assert!(
        existing.list_devices().is_ok(),
        "failed prepare harmed existing client"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn definite_handover_failures_preserve_all_original_pairing_authority() {
    let _serial = SERIAL.lock().expect("serial");
    for fail_commit in [false, true] {
        let core = Core::new();
        let owner = core.owner();
        let device = SimulatedDevice::new();
        let _anchor = owner
            .open(&device.path, None, false)
            .expect("local device anchor");
        let info = owner
            .start_sharing(bind(), vec![device.path.clone()])
            .expect("original share");
        let original = owner.sharing_status().expect("original snapshot");
        let occupied = std::net::TcpListener::bind("127.0.0.1:0").expect("occupied bind");
        let prepared = if fail_commit {
            let prepared = owner
                .prepare_share_rebind_expected(bind(), vec![], Default::default())
                .expect("prepared handover");
            assert!(
                matches!(owner.commit_share_rebind("invalid-prepared-token".into()),
                    Err(serial_nexus_client::ClientError::Server(error))
                        if error.code == ErrorCode::BadRequest),
                "invalid commit token did not yield a definite transaction refusal"
            );
            Some(prepared)
        } else {
            let address = occupied.local_addr().expect("occupied address");
            assert!(
                matches!(
                    owner.prepare_share_rebind_expected(
                        ShareBind::new(address.ip(), address.port()),
                        vec![],
                        Default::default()
                    ),
                    Err(serial_nexus_client::ClientError::Server(_))
                ),
                "occupied listener did not yield a definite preparation refusal"
            );
            None
        };
        let current = owner.sharing_status().expect("surviving share");
        assert!(
            current.active
                && current.session_id == original.session_id
                && current.bind == original.bind
                && current.checked == original.checked,
            "definite failure changed the original session or checked devices"
        );
        let compact = human(&info, &info.compact).unwrap_or_else(|_| {
            panic!("original compact Human proof failed after definite refusal")
        });
        assert!(
            compact.list_devices().is_ok(),
            "original compact Human session is unusable"
        );
        let enrolled = serial_nexus_client::enroll_compact_ai(
            endpoint(&info),
            &info.compact,
            Duration::from_secs(5),
        )
        .unwrap_or_else(|_| panic!("original compact AI enrollment failed after definite refusal"));
        assert!(
            enrolled.host == info.host && enrolled.secret == info.ai,
            "definite failure changed enrollment authority"
        );
        for secret in [&info.human, &info.ai] {
            let long = RemoteClient::connect(&info.host, secret, None, Duration::from_secs(5))
                .unwrap_or_else(|_| {
                    panic!("original Long authentication failed after definite refusal")
                });
            assert!(
                long.list_devices().is_ok(),
                "original Long session is unusable"
            );
        }
        if let Some(prepared) = prepared {
            owner
                .cancel_share_rebind(prepared.token)
                .expect("cancel unchanged preparation");
        }
        owner.stop_sharing().expect("stop original share");
    }
}

#[test]
fn every_material_failure_rolls_back_with_old_compact_and_long_clients_working() {
    use serial_nexus_core::share::refresh_test_hooks::{self, Material};
    let _serial = SERIAL.lock().expect("serial");
    let core = Core::new();
    let owner = core.owner();
    let device = SimulatedDevice::new();
    let local = owner
        .open(&device.path, Some(115200), false)
        .expect("anchor");
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share");
    let old = human(&info, &info.compact).unwrap_or_else(|_| panic!("old Human"));
    old.open(&device.path, None, false).expect("remote attach");
    let original = owner.sharing_status().expect("original snapshot");
    for material in [
        Material::Compact,
        Material::Human,
        Material::Ai,
        Material::Ca,
        Material::Tls,
    ] {
        refresh_test_hooks::fail_next(material);
        assert!(
            owner.rotate_share_keys().is_err(),
            "material failure published Refresh"
        );
        let status = owner.sharing_status().expect("status");
        assert!(status.active, "rollback stopped sharing");
        assert!(
            status.session_id == original.session_id
                && status.bind == original.bind
                && status.checked == original.checked,
            "rollback changed session, listener or allowlist"
        );
        assert!(
            old.list_devices().is_ok(),
            "rollback disconnected existing client"
        );
        assert_eq!(
            owner
                .status(local.device_id)
                .expect("anchor status")
                .client_count,
            2
        );
        let fresh = human(&info, &info.compact)
            .unwrap_or_else(|_| panic!("old compact no longer authenticates"));
        assert!(
            fresh.list_devices().is_ok(),
            "old compact unusable after rollback"
        );
        drop(fresh);
        for secret in [&info.human, &info.ai] {
            let long = RemoteClient::connect(&info.host, secret, None, Duration::from_secs(5))
                .unwrap_or_else(|_| panic!("old Long no longer authenticates"));
            assert!(long.list_devices().is_ok(), "old Long unusable");
        }
    }
    owner.stop_sharing().expect("stop");
}

fn persist(info: &ShareSessionInfo, path: &std::path::Path) {
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(info),
        &info.compact,
        Duration::from_secs(5),
    )
    .unwrap_or_else(|_| panic!("enroll"));
    assert!(
        serial_nexus_client::save_peer(path, endpoint(info), enrolled.host, enrolled.secret, true)
            .is_ok(),
        "save enrollment"
    );
    let peers = serial_nexus_client::Peers::load(path).expect("reload before lifetime boundary");
    let saved = peers
        .find(&endpoint(info))
        .expect("saved peer before boundary");
    let working = RemoteClient::connect_to(
        endpoint(info),
        &saved.paired,
        &saved.secret,
        None,
        Duration::from_secs(5),
    )
    .unwrap_or_else(|_| panic!("saved enrollment must work before revocation"));
    assert!(
        working.role() == serial_nexus_protocol::PairingRole::Ai && working.list_devices().is_ok(),
        "saved AI peer unusable before boundary"
    );
}
fn reject_reloaded(path: &std::path::Path, old: &ShareSessionInfo, current: &ShareSessionInfo) {
    let peers = serial_nexus_client::Peers::load(path).expect("reload saved peer");
    let saved = peers.find(&endpoint(old)).expect("saved endpoint");
    // Deliberately use CURRENT trust and LIVE listener: only the reloaded old secret is stale.
    let result = RemoteClient::connect_to(
        endpoint(current),
        &current.host,
        &saved.secret,
        None,
        Duration::from_secs(5),
    );
    assert!(
        matches!(result, Err(serial_nexus_client::ClientError::Authentication(ref message)) if message == "the host closed the connection during authentication"),
        "old saved credential was not closed during authentication by the live host"
    );
    assert!(
        matches!(human(current, &old.compact), Err(serial_nexus_client::ClientError::Authentication(ref message)) if message.contains("refused")),
        "old compact was not explicitly refused by the new live listener"
    );
    let fresh = human(current, &current.compact)
        .unwrap_or_else(|_| panic!("current compact positive control"));
    assert!(fresh.list_devices().is_ok(), "current listener unusable");
}

#[test]
fn reloaded_saved_peer_is_denied_after_refresh_handover_and_stop_restart() {
    let _serial = SERIAL.lock().expect("serial");
    for boundary in 0..3 {
        let core = Core::new();
        let owner = core.owner();
        let info = owner.start_sharing(bind(), vec![]).expect("share");
        let dir = TempDir::new().expect("peer directory");
        let path = dir.path().join("peers.json");
        persist(&info, &path);
        let current = match boundary {
            0 => owner.rotate_share_keys().expect("Refresh"),
            1 => {
                let p = owner
                    .prepare_share_rebind_expected(bind(), vec![], Default::default())
                    .expect("prepare");
                owner.commit_share_rebind(p.token).expect("commit")
            }
            _ => {
                owner.stop_sharing().expect("stop");
                owner.start_sharing(bind(), vec![]).expect("restart")
            }
        };
        // Handover deliberately retains compact identity; only Long credentials die.
        if boundary == 1 {
            let peers = serial_nexus_client::Peers::load(&path).expect("reload");
            let saved = peers.find(&endpoint(&info)).expect("saved");
            let result = RemoteClient::connect_to(
                endpoint(&current),
                &current.host,
                &saved.secret,
                None,
                Duration::from_secs(5),
            );
            assert!(
                matches!(result, Err(serial_nexus_client::ClientError::Authentication(ref message)) if message == "the host closed the connection during authentication"),
                "handover did not close saved old credential during authentication"
            );
            success(&current, false);
        } else {
            reject_reloaded(&path, &info, &current);
        }
        owner.stop_sharing().expect("stop");
    }
}

#[test]
fn owner_loss_revokes_reloaded_saved_and_compact_credentials_on_restart() {
    let _serial = SERIAL.lock().expect("serial");
    let core = Core::new();
    let owner = core.owner();
    let observer = core.owner();
    let old = owner.start_sharing(bind(), vec![]).expect("share");
    let directory = TempDir::new().expect("peer directory");
    let path = directory.path().join("peers.json");
    persist(&old, &path);
    let existing = human(&old, &old.compact).unwrap_or_else(|_| panic!("existing Human"));
    drop(owner);
    wait_until(Duration::from_secs(5), || {
        observer.sharing_status().is_ok_and(|status| !status.active)
    });
    wait_until(Duration::from_secs(5), || !existing.is_connected());
    let occupied = std::net::TcpListener::bind(old.bind).expect("owner loss closed old listener");
    let current = observer
        .start_sharing(bind(), vec![])
        .expect("new owner share");
    assert!(
        current.bind != old.bind,
        "positive control must use new endpoint"
    );
    reject_reloaded(&path, &old, &current);
    observer.stop_sharing().expect("stop");
    drop(occupied);
}

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn process(socket: &std::path::Path) -> Process {
    let child = Command::new(env!("CARGO_BIN_EXE_serial-nexus-core"))
        .arg("--socket")
        .arg(socket)
        .arg("--grace-secs")
        .arg("30")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn standalone core");
    wait_until(Duration::from_secs(5), || {
        std::os::unix::net::UnixStream::connect(socket).is_ok()
    });
    Process(child)
}
#[test]
fn standalone_core_crash_destroys_saved_and_compact_credentials_at_new_live_listener() {
    let _serial = SERIAL.lock().expect("serial");
    let dir = TempDir::new().expect("process directory");
    let socket = dir.path().join("core.sock");
    let path = dir.path().join("peers.json");
    let mut crashed = process(&socket);
    let owner = connect(&socket, ClientInfo::human("process owner"));
    let old = owner.start_sharing(bind(), vec![]).expect("share");
    persist(&old, &path);
    let existing = human(&old, &old.compact).unwrap_or_else(|_| panic!("old session"));
    crashed.0.kill().expect("SIGKILL");
    crashed.0.wait().expect("reap crash");
    wait_until(Duration::from_secs(5), || !existing.is_connected());
    // Keep old port occupied while restarting: the test cannot accidentally dial it.
    let occupied = std::net::TcpListener::bind(old.bind).expect("old listener closed on crash");
    let restarted = process(&socket);
    let owner2 = connect(&socket, ClientInfo::human("new process owner"));
    let current = owner2.start_sharing(bind(), vec![]).expect("new share");
    assert!(current.bind != old.bind, "test must use new endpoint");
    reject_reloaded(&path, &old, &current);
    owner2.stop_sharing().expect("stop");
    drop((occupied, restarted));
}

#[test]
fn unsupported_result_is_final_without_retry_or_fallback_on_the_real_listener() {
    use serial_nexus_core::share::refresh_test_hooks;
    let _serial = SERIAL.lock().expect("serial");
    let core = Core::new();
    let owner = core.owner();
    let info = owner.start_sharing(bind(), vec![]).expect("share");
    refresh_test_hooks::observe_compact_attempts(&info.session_id);
    refresh_test_hooks::refuse_next_compact_as_unsupported();
    let result = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact,
        Duration::from_secs(5),
    );
    assert!(
        matches!(result, Err(serial_nexus_client::ClientError::Authentication(ref message)) if message == "the host does not support compact pairing"),
        "Unsupported was not a final typed refusal"
    );
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(
        refresh_test_hooks::compact_attempts(&info.session_id),
        1,
        "Unsupported triggered retry"
    );
    success(&info, true);
    owner.stop_sharing().expect("stop");
}

#[test]
fn real_listener_faults_have_valid_host_proofs_but_invalid_enrollment_metadata() {
    use serial_nexus_core::share::refresh_test_hooks::{self, EnrollmentFault};
    let _serial = SERIAL.lock().expect("serial");
    let core = Core::new();
    let owner = core.owner();
    let info = owner.start_sharing(bind(), vec![]).expect("share");
    for fault in [
        EnrollmentFault::WrongRole,
        EnrollmentFault::EmptyCa,
        EnrollmentFault::InvalidCa,
        EnrollmentFault::BadPin,
    ] {
        refresh_test_hooks::corrupt_next_enrollment(fault);
        let result = serial_nexus_client::enroll_compact_ai(
            endpoint(&info),
            &info.compact,
            Duration::from_secs(5),
        );
        assert!(
            matches!(result, Err(serial_nexus_client::ClientError::Authentication(ref message)) if message == "the host sent an invalid compact enrollment"),
            "fault did not reach post-proof metadata validation"
        );
        success(&info, true);
    }
    owner.stop_sharing().expect("stop");
}

type TlsStream = rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>;
fn tls_stream(info: &ShareSessionInfo) -> TlsStream {
    let mut roots = rustls::RootCertStore::empty();
    let ca = serial_nexus_protocol::decode_bytes(&info.host.ca_cert_der_b64).expect("CA encoding");
    roots
        .add(rustls::pki_types::CertificateDer::from(ca))
        .expect("CA");
    let config = rustls::ClientConfig::builder_with_provider(std::sync::Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connection = rustls::ClientConnection::new(
        std::sync::Arc::new(config),
        rustls::pki_types::ServerName::IpAddress(info.bind.ip().into()),
    )
    .expect("TLS connection");
    let socket = std::net::TcpStream::connect_timeout(&info.bind, Duration::from_secs(3))
        .expect("live listener");
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("read deadline");
    socket
        .set_write_timeout(Some(Duration::from_secs(3)))
        .expect("write deadline");
    rustls::StreamOwned::new(connection, socket)
}
fn send<T: serde::Serialize>(stream: &mut TlsStream, value: &T) {
    let frame = serial_nexus_protocol::encode_frame(value).expect("frame");
    stream.write_all(&frame).expect("send frame");
    stream.flush().expect("flush");
}
fn receive(stream: &mut TlsStream) -> Vec<u8> {
    let mut length = [0; 4];
    stream
        .read_exact(&mut length)
        .expect("response header (not timeout)");
    let length = u32::from_be_bytes(length) as usize;
    assert!(
        length <= serial_nexus_protocol::MAX_REMOTE_FRAME_BYTES,
        "response too large"
    );
    let mut body = vec![0; length];
    stream.read_exact(&mut body).expect("response body");
    body
}

#[test]
fn refresh_refuses_off_nonowner_and_both_remote_roles_with_exact_codes() {
    let _serial = SERIAL.lock().expect("serial");
    let core = Core::new();
    let owner = core.owner();
    let other = core.owner();
    assert!(
        matches!(owner.rotate_share_keys(), Err(serial_nexus_client::ClientError::Server(ref body)) if body.code == ErrorCode::NotFound),
        "off Refresh wrong error code"
    );
    let info = owner.start_sharing(bind(), vec![]).expect("share");
    assert!(
        matches!(other.rotate_share_keys(), Err(serial_nexus_client::ClientError::Server(ref body)) if body.code == ErrorCode::PermissionDenied),
        "nonowner Refresh wrong error code"
    );
    for secret in [&info.human, &info.ai] {
        let mut stream = tls_stream(&info);
        send(
            &mut stream,
            &serial_nexus_protocol::RemoteAuth {
                credential: secret.credential.clone(),
                protocol: serial_nexus_protocol::SHARE_PROTOCOL_VERSION,
                client: None,
            },
        );
        let auth: serial_nexus_protocol::RemoteAuthResult =
            serde_json::from_slice(&receive(&mut stream)).expect("authenticated remote");
        assert!(auth.role == secret.role, "remote role changed");
        send(
            &mut stream,
            &serial_nexus_protocol::RequestMessage {
                id: 7,
                request: serial_nexus_protocol::Request::ShareRotateKeys,
            },
        );
        loop {
            let message: serial_nexus_protocol::ServerMessage =
                serde_json::from_slice(&receive(&mut stream)).expect("remote response");
            match message {
                serial_nexus_protocol::ServerMessage::Event { .. } => continue,
                serial_nexus_protocol::ServerMessage::Error { id: 7, error } => {
                    assert!(
                        error.code == ErrorCode::PermissionDenied,
                        "remote Refresh wrong code"
                    );
                    break;
                }
                _ => panic!("remote Refresh not denied"),
            }
        }
        // Explicit denial, not just socket failure: the same stream remains usable.
        send(
            &mut stream,
            &serial_nexus_protocol::RequestMessage {
                id: 8,
                request: serial_nexus_protocol::Request::ListDevices,
            },
        );
        loop {
            let message: serial_nexus_protocol::ServerMessage =
                serde_json::from_slice(&receive(&mut stream)).expect("post-denial response");
            match message {
                serial_nexus_protocol::ServerMessage::Event { .. } => continue,
                serial_nexus_protocol::ServerMessage::Response {
                    id: 8,
                    result: serial_nexus_protocol::ResponseData::Devices(_),
                } => break,
                _ => panic!("remote connection lost after permission denial"),
            }
        }
    }
    success(&info, false);
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_revokes_queued_ai_write_and_releases_control_while_local_anchor_stays_open() {
    let _serial = SERIAL.lock().expect("serial");
    let core = Core::new();
    let owner = core.owner();
    let mut device = SimulatedDevice::new();
    let local = owner
        .open(&device.path, Some(115200), false)
        .expect("local anchor");
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share");
    let ai = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("old AI"));
    let opened = ai.open(&device.path, None, true).expect("AI control");
    assert_eq!(
        owner
            .status(local.device_id)
            .expect("before status")
            .client_count,
        2
    );
    // PTY output capacity is smaller than this burst. Without reading the
    // master, at least one write must be executing/blocking before the marker.
    for _ in 0..8 {
        ai.write_bytes(opened.device_id, &[b'x'; 4096], None)
            .expect("admit backlog");
    }
    ai.write_bytes(opened.device_id, b"FORBIDDEN-QUEUED-AI", None)
        .expect("queue AI marker");
    let rotated = owner
        .rotate_share_keys()
        .expect("Refresh with blocked writer");
    let state = owner
        .status(local.device_id)
        .expect("local device remains open");
    assert_eq!(state.client_count, 1, "Refresh did not detach old AI");
    assert!(
        state.control.holder.is_none(),
        "Refresh retained old AI control"
    );
    wait_until(Duration::from_secs(5), || !ai.is_connected());
    let fresh = RemoteClient::connect(&rotated.host, &rotated.ai, None, Duration::from_secs(5))
        .unwrap_or_else(|_| panic!("new AI"));
    let fresh_open = fresh
        .open(&device.path, None, true)
        .expect("new AI control");
    let drained = device.read_available(Duration::from_millis(300));
    assert!(
        !drained.is_empty() && drained.len() < 8 * 4096,
        "fixture did not exercise an executing writer plus queued backlog"
    );
    assert!(
        drained.iter().all(|byte| *byte == b'x'),
        "unexpected pre-Refresh serial bytes"
    );
    assert!(
        !drained
            .windows(b"FORBIDDEN-QUEUED-AI".len())
            .any(|w| w == b"FORBIDDEN-QUEUED-AI"),
        "queued AI bytes survived Refresh"
    );
    fresh
        .write_bytes(fresh_open.device_id, b"fresh-ai", None)
        .expect("fresh AI write");
    let output = device.read_n(8, Duration::from_secs(5));
    assert!(output == b"fresh-ai", "fresh AI sink bytes changed");
    let state = owner.status(local.device_id).expect("final local anchor");
    assert_eq!(state.client_count, 2);
    assert!(
        state
            .control
            .holder
            .as_ref()
            .is_some_and(|holder| holder.client_id == fresh.auth().client_id),
        "new AI did not hold control"
    );
    owner.stop_sharing().expect("stop");
}
