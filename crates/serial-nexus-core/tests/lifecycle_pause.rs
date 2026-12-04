//! Deterministic lifecycle pauses for the claim-and-detach and connection-slot
//! windows (§9.6, §12.2 tests 20i/20k). These use the real engine, client and
//! listener; the test-only pause is consumed once and has no production effect.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{mpsc, Mutex};
use std::time::Duration;

use serial_nexus_client::{Client, ClientError, ClientInfo, RemoteClient, RemoteEndpoint};
use serial_nexus_core::engine::lifecycle_test_hooks;
use serial_nexus_protocol::{ShareBind, ShareSessionInfo, WaitSpec};
use support::{connect, wait_until, SimulatedDevice};
use tempfile::TempDir;

/// The test hooks are process-global, so the two fixtures must never overlap.
fn lifecycle_lock() -> &'static Mutex<()> {
    static LOCK: Mutex<()> = Mutex::new(());
    &LOCK
}

struct Core {
    _dir: TempDir,
    socket: PathBuf,
}

fn core() -> Core {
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
    Core {
        _dir: directory,
        socket,
    }
}

fn owner(core: &Core) -> Client {
    connect(&core.socket, ClientInfo::human("owner"))
}

fn started() -> (Core, Client, SimulatedDevice, ShareSessionInfo) {
    let core = core();
    let owner = owner(&core);
    let device = SimulatedDevice::new();
    owner
        .open(&device.path, Some(115_200), false)
        .expect("open");
    let info = owner
        .start_sharing(
            ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            vec![device.path.clone()],
        )
        .expect("start");
    (core, owner, device, info)
}

fn remote(info: &ShareSessionInfo) -> RemoteClient {
    RemoteClient::connect_compact(
        RemoteEndpoint::from_socket_addr(info.host.address).canonical(),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("compact remote")
}

#[derive(Clone, Copy)]
enum AuthPath {
    CompactHuman,
    CompactEnroll,
    LongHuman,
    LongAi,
}

/// A raw peer retains its transport even if Refresh wins the Result-write
/// race. Adapter errors therefore cannot skip the definitive closure proof.
struct LifecyclePeer {
    stream: rustls::StreamOwned<rustls::ClientConnection, std::net::TcpStream>,
}

impl LifecyclePeer {
    fn connect(info: &ShareSessionInfo) -> Self {
        use base64::Engine as _;
        use std::sync::Arc;
        let ca = base64::engine::general_purpose::STANDARD
            .decode(&info.host.ca_cert_der_b64)
            .unwrap_or_else(|_| panic!("test CA encoding"));
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(ca))
            .unwrap_or_else(|_| panic!("test CA"));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS version")
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = rustls::pki_types::ServerName::IpAddress(info.host.address.ip().into());
        let mut conn = rustls::ClientConnection::new(Arc::new(config), name).expect("TLS client");
        let mut socket =
            std::net::TcpStream::connect_timeout(&info.host.address, Duration::from_secs(3))
                .expect("raw TCP");
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read bound");
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .expect("write bound");
        while conn.is_handshaking() {
            conn.complete_io(&mut socket)
                .unwrap_or_else(|_| panic!("raw TLS handshake"));
        }
        Self {
            stream: rustls::StreamOwned::new(conn, socket),
        }
    }

    fn send(&mut self, frame: &impl serde::Serialize) {
        use std::io::Write;
        let body = serde_json::to_vec(frame).unwrap_or_else(|_| panic!("frame encoding"));
        self.stream
            .write_all(&(body.len() as u32).to_be_bytes())
            .and_then(|_| self.stream.write_all(&body))
            .and_then(|_| self.stream.flush())
            .unwrap_or_else(|_| panic!("raw auth send"));
    }

    fn start_auth(&mut self, info: &ShareSessionInfo, path: AuthPath) {
        use serial_nexus_protocol::{
            classify_remote_frame, compact_client_tag, compact_transcript, CompactConfirm,
            CompactFrame, CompactHello, CompactPurpose, CompactRole, RemoteAuth,
            SHARE_PROTOCOL_VERSION,
        };
        use std::io::Read;
        match path {
            AuthPath::LongHuman | AuthPath::LongAi => {
                let secret = match path {
                    AuthPath::LongHuman => &info.human,
                    _ => &info.ai,
                };
                self.send(&RemoteAuth {
                    credential: secret.credential.clone(),
                    protocol: SHARE_PROTOCOL_VERSION,
                    client: None,
                });
            }
            AuthPath::CompactHuman | AuthPath::CompactEnroll => {
                let (role, purpose) = match path {
                    AuthPath::CompactHuman => (CompactRole::Human, CompactPurpose::Session),
                    _ => (CompactRole::Ai, CompactPurpose::Enroll),
                };
                let nonce = [17; 16];
                let exporter = self
                    .stream
                    .conn
                    .export_keying_material([0u8; 32], b"EXPORTER-Channel-Binding", Some(b""))
                    .unwrap_or_else(|_| panic!("TLS exporter"));
                self.send(&CompactHello::new(nonce, role, purpose, None));
                let mut size = [0; 4];
                self.stream
                    .read_exact(&mut size)
                    .unwrap_or_else(|_| panic!("Challenge header"));
                let size = u32::from_be_bytes(size) as usize;
                assert!(size <= 4096, "Challenge exceeds test bound");
                let mut body = vec![0; size];
                self.stream
                    .read_exact(&mut body)
                    .unwrap_or_else(|_| panic!("Challenge body"));
                let challenge = match classify_remote_frame(&body) {
                    Ok(Some(CompactFrame::Challenge(challenge))) => challenge,
                    _ => panic!("expected Challenge"),
                };
                let ns = challenge
                    .nonce()
                    .unwrap_or_else(|| panic!("Challenge nonce"));
                let transcript = compact_transcript(role, purpose, &nonce, &ns, &exporter);
                self.send(&CompactConfirm::new(compact_client_tag(
                    &info.compact,
                    role,
                    purpose,
                    &transcript,
                )));
            }
        }
    }

    fn assert_host_closed(&mut self) {
        use std::io::{ErrorKind, Read};
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut discarded = [0u8; 4096];
        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "host never closed the old transport"
            );
            match self.stream.read(&mut discarded) {
                Ok(0) => return,
                Ok(_) => {} // A Result may have won the race; never print it.
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::UnexpectedEof
                            | ErrorKind::ConnectionReset
                            | ErrorKind::ConnectionAborted
                    ) =>
                {
                    return
                }
                Err(_) => panic!("expected EOF/reset, not timeout or unrelated TLS failure"),
            }
        }
    }
}

fn postverified_refresh_race(path: AuthPath) {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, device, info) = started();
    let local = owner.open(&device.path, None, false).expect("local anchor");
    let mut peer = LifecyclePeer::connect(&info);
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    match path {
        AuthPath::LongHuman | AuthPath::LongAi => {
            lifecycle_test_hooks::install_legacy_auth_pause(reached_tx, resume_rx)
        }
        _ => lifecycle_test_hooks::install_registration_pause(reached_tx, resume_rx),
    }
    let (registered_tx, registered_rx) = mpsc::channel();
    lifecycle_test_hooks::observe_next_auth_registration(registered_tx);
    peer.start_auth(&info, path);
    reached_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("proof already verified under gate");
    let (refresh_tx, refresh_rx) = mpsc::channel();
    let rotating = owner.clone();
    let refresh = std::thread::spawn(move || {
        let result = rotating.rotate_share_keys();
        refresh_tx.send(result.is_ok()).ok();
        result
    });
    let premature = refresh_rx.recv_timeout(Duration::from_millis(200));
    resume_tx.send(()).expect("release verified proof");
    let observed = registered_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("actual auth commit observed");
    assert!(
        matches!(premature, Err(mpsc::RecvTimeoutError::Timeout)),
        "Refresh crossed the verified proof snapshot guard"
    );
    let expected_registration = !matches!(path, AuthPath::CompactEnroll);
    assert!(
        observed == (expected_registration, true),
        "verified proof registered under a mismatched epoch or enrollment registered a session"
    );
    assert!(
        refresh_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("Refresh completion"),
        "Refresh failed"
    );
    let next = refresh
        .join()
        .expect("Refresh thread")
        .unwrap_or_else(|_| panic!("Refresh result"));
    peer.assert_host_closed();
    let counts = owner.sharing_status().expect("revoked reservations");
    assert!(
        counts.remote_clients == 0 && counts.pending_connections == 0,
        "old verified proof retained a reservation"
    );
    let status = owner.status(local.device_id).expect("occupancy");
    assert!(
        status.client_count == 1 && status.control.holder.is_none(),
        "old verified proof retained attachment/control"
    );
    assert!(
        RemoteClient::connect_compact(
            RemoteEndpoint::from_socket_addr(next.host.address).canonical(),
            &info.compact,
            Duration::from_secs(3)
        )
        .is_err(),
        "old compact key survived Refresh"
    );
    let secret = match path {
        AuthPath::LongAi => &next.ai,
        _ => &next.human,
    };
    let fresh = RemoteClient::connect(&next.host, secret, None, Duration::from_secs(3))
        .expect("fresh Long");
    let expected_role = match path {
        AuthPath::LongAi => serial_nexus_protocol::PairingRole::Ai,
        _ => serial_nexus_protocol::PairingRole::Human,
    };
    assert!(fresh.role() == expected_role, "fresh Long role changed");
    fresh.list_devices().expect("fresh Long request");
    let compact = remote(&next);
    compact.list_devices().expect("fresh compact request");
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_cannot_pass_claimed_but_still_live_occupancy() {
    claimed_occupancy_race(false);
}

#[test]
fn handover_cannot_pass_claimed_but_still_live_occupancy() {
    claimed_occupancy_race(true);
}

fn claimed_occupancy_race(handover: bool) {
    let _serial = lifecycle_lock()
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let (core, owner, mut device, info) = started();
    let observer = connect(&core.socket, ClientInfo::human("claim-observer"));
    observer
        .open(&device.path, None, false)
        .expect("claim observer attaches");
    let client = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3))
        .expect("AI remote");
    let opened = client.open(&device.path, None, true).expect("AI open");
    assert!(
        opened.role == serial_nexus_protocol::Role::Controller,
        "AI did not acquire control"
    );
    let prepared = owner
        .prepare_share_rebind_expected(
            ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare handover");
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_detach_pause(reached_tx, resume_rx);

    // Drop the remote so the ordinary close path claims the record and pauses
    // after the record is taken but before attachments/control are detached.
    drop(client);
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("detach pause reached");
    let (done_tx, done_rx) = mpsc::channel();
    let owner_thread = std::thread::spawn(move || {
        let result = if handover {
            owner.commit_share_rebind(prepared.token)
        } else {
            owner.rotate_share_keys()
        };
        let _ = done_tx.send(result.is_ok());
        (owner, result)
    });
    let premature = done_rx.recv_timeout(Duration::from_millis(300));
    let leaked_occupancy = if matches!(premature, Ok(true)) {
        let status = observer
            .status(opened.device_id)
            .expect("early-return occupancy observation");
        status.client_count == 3 && status.control.holder.is_some()
    } else {
        false
    };
    // Always release the hook, even in the deliberately early-unlocked control.
    resume_tx.send(()).expect("resume detach");
    let (owner, result) = owner_thread.join().expect("writer thread");
    let next = result.expect("writer transaction");
    assert!(
        !leaked_occupancy,
        "writer returned while claimed occupancy was still live"
    );
    assert!(
        matches!(premature, Err(mpsc::RecvTimeoutError::Timeout)),
        "writer crossed retained claim barrier"
    );
    let status = owner.status(opened.device_id).expect("local occupancy");
    assert!(
        status.client_count == 2 && status.control.holder.is_none(),
        "writer returned without releasing occupancy and control"
    );
    assert!(
        owner.sharing_status().expect("status").remote_clients == 0,
        "writer retained an old reservation"
    );
    let fresh = RemoteClient::connect(&next.host, &next.ai, None, Duration::from_secs(3))
        .expect("fresh AI");
    let taken = fresh.open(&device.path, None, true).expect("fresh control");
    assert!(
        taken.role == serial_nexus_protocol::Role::Controller,
        "released control was not reusable"
    );
    fresh
        .write_bytes(taken.device_id, b"claim-reused", None)
        .expect("fresh write");
    assert!(
        device.read_n(12, Duration::from_secs(2)) == b"claim-reused",
        "fresh controller did not reach serial sink"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn revocation_detaches_inside_the_gate_but_emits_only_after_release() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (core, owner, device, info) = started();
    let observer = connect(&core.socket, ClientInfo::human("observer"));
    observer
        .open(&device.path, None, false)
        .expect("observer attaches");
    let ai = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3)).expect("AI");
    let opened = ai.open(&device.path, None, true).expect("AI controls");
    assert!(
        opened.role == serial_nexus_protocol::Role::Controller,
        "AI lacks control"
    );
    let events = owner.subscribe();
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_client_left_emit_pause(opened.device_id, reached_tx, resume_rx);
    let rotating = owner.clone();
    let writer = std::thread::spawn(move || rotating.rotate_share_keys());
    let unlocked = reached_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("cleanup emit barrier");
    if !unlocked {
        resume_tx
            .send(())
            .expect("release negative-control emitter");
        let _ = writer.join();
        panic!("cleanup event attempted under the gate");
    }
    let status = observer
        .status(opened.device_id)
        .expect("detached engine status");
    let (again_tx, again_rx) = mpsc::channel();
    let path = device.path.clone();
    let second = std::thread::spawn(move || {
        let result = observer.open(&path, None, false);
        again_tx.send(result.is_ok()).ok();
        (observer, result)
    });
    let crossed = again_rx.recv_timeout(Duration::from_secs(3));
    // Resume before assertions so a failing control cannot orphan the emitter.
    resume_tx.send(()).expect("resume cleanup emit");
    assert!(unlocked, "cleanup event attempted under the gate");
    assert!(
        status.client_count == 2 && status.control.holder.is_none(),
        "cleanup event preceded engine detachment"
    );
    assert!(
        matches!(crossed, Ok(true)),
        "cleanup emission retained the gate"
    );
    assert!(
        writer.join().expect("first writer").is_ok(),
        "first Refresh failed"
    );
    let (_observer, joined) = second.join().expect("gate reader");
    assert!(joined.is_ok(), "post-detach gate reader failed");
    let mut left = false;
    let mut released = false;
    let until = std::time::Instant::now() + Duration::from_secs(3);
    while !(left && released) && std::time::Instant::now() < until {
        if let Ok(event) = events.recv_timeout(Duration::from_millis(100)) {
            match event {
                serial_nexus_protocol::Event::ClientLeft { device_id, .. }
                    if device_id == opened.device_id =>
                {
                    left = true
                }
                serial_nexus_protocol::Event::ControlReleased { device_id, .. }
                    if device_id == opened.device_id =>
                {
                    released = true
                }
                _ => {}
            }
        }
    }
    assert!(
        left && released,
        "post-gate cleanup events were not delivered"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_cannot_pass_connection_close_before_the_slot_is_decremented() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, _device, info) = started();
    let client = remote(&info);
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_connection_close_pause(reached_tx, resume_rx);
    drop(client);
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("connection close pause reached");
    // The slot decrement is serialized behind the pause: the authenticated
    // count still includes the closing connection.
    assert_eq!(owner.sharing_status().expect("status").remote_clients, 1);

    let (done_tx, done_rx) = mpsc::channel();
    let rotated = std::thread::scope(|scope| {
        let owner_thread = scope.spawn(|| {
            let result = owner.rotate_share_keys();
            let _ = done_tx.send(result.is_ok());
            result
        });
        assert!(
            done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "Refresh must wait for the serialized slot decrement"
        );
        // The connections lock is held across the pause, so a new compact
        // authentication cannot reserve a slot yet.
        let contender = RemoteClient::connect_compact(
            RemoteEndpoint::from_socket_addr(info.host.address).canonical(),
            &info.compact,
            Duration::from_secs(1),
        );
        assert!(
            contender.is_err(),
            "a new pairing reserved a slot while connection_closed was paused"
        );
        resume_tx.send(()).expect("resume close");
        assert!(done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("refresh done"));
        owner_thread
            .join()
            .expect("refresh thread")
            .expect("refresh")
    });
    // After resume and Refresh the slot is reusable with the new key.
    let after = remote(&rotated);
    drop(after);
}

#[test]
fn refresh_cannot_pass_pending_close_before_the_slot_is_decremented() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, _device, info) = started();
    let pending = std::net::TcpStream::connect(info.host.address).expect("pending TCP");
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .expect("pending admitted")
            .pending_connections
            == 1
    });
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_connection_close_pause(reached_tx, resume_rx);
    drop(pending);
    reached_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("pending close before decrement");
    let counts = owner
        .sharing_status()
        .expect("counted old pending reservation");
    assert!(
        counts.pending_connections == 1 && counts.remote_clients == 0,
        "closing pending reservation was decremented before barrier"
    );
    let (done_tx, done_rx) = mpsc::channel();
    let rotating = owner.clone();
    let refresh = std::thread::spawn(move || {
        let result = rotating.rotate_share_keys();
        done_tx.send(result.is_ok()).ok();
        result
    });
    let premature = done_rx.recv_timeout(Duration::from_millis(200));
    resume_tx.send(()).expect("release pending decrement");
    assert!(
        matches!(premature, Err(mpsc::RecvTimeoutError::Timeout)),
        "Refresh passed pending close with connections lock retained"
    );
    assert!(
        done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("Refresh completion"),
        "Refresh failed"
    );
    let next = refresh
        .join()
        .expect("Refresh thread")
        .unwrap_or_else(|_| panic!("Refresh result"));
    let counts = owner.sharing_status().expect("old reservation released");
    assert!(
        counts.pending_connections == 0 && counts.remote_clients == 0,
        "Refresh returned before pending decrement"
    );
    let fresh = remote(&next);
    fresh
        .list_devices()
        .expect("new pairing usable after serialized decrement");
    let counts = owner
        .sharing_status()
        .expect("fresh authenticated reservation");
    assert!(
        counts.pending_connections == 0 && counts.remote_clients == 1,
        "new pairing reservation incorrect"
    );
    owner.stop_sharing().expect("stop");
}

/// Finite lock-order campaign at the real listener: every round pins compact
/// authentication inside its gated commit, then queues Write, device emit,
/// request churn and a writer transaction together before releasing the proof.
#[test]
fn compact_auth_write_event_and_request_churn_survive_repeated_refresh_and_handover() {
    use std::sync::{Arc, Barrier};
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, mut device, mut info) = started();
    let local = owner.open(&device.path, None, false).expect("local anchor");
    let events = owner.subscribe();
    for round in 0..16 {
        let old = remote(&info);
        let opened = old
            .open(&device.path, None, false)
            .expect("round attachment");
        old.write_bytes(opened.device_id, b"before", None)
            .expect("pre-writer admission");
        assert!(
            device.read_n(6, Duration::from_secs(2)) == b"before",
            "pre-writer serial sink missing"
        );
        // A separate authenticated connection so the racing Write can reach
        // the gated commit path while the churn connection's first request
        // already blocks inside the gate.
        let writer_client = remote(&info);
        let prepared = owner
            .prepare_share_rebind_expected(
                ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                vec![device.path.clone()],
                Default::default(),
            )
            .expect("prepare");
        let (auth_tx, auth_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        lifecycle_test_hooks::install_registration_pause(auth_tx, resume_rx);
        let mut authenticating = LifecyclePeer::connect(&info);
        let (registered_tx, registered_rx) = mpsc::channel();
        lifecycle_test_hooks::observe_next_auth_registration(registered_tx);
        authenticating.start_auth(&info, AuthPath::CompactHuman);
        auth_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("compact auth holds read gate");
        // The racing Write must reach the gated commit path while the proof
        // holds the read gate; otherwise this round proves nothing about lock
        // order or outcome correlation. A churn request cannot satisfy it.
        let (write_entry_tx, write_entry_rx) = mpsc::channel();
        lifecycle_test_hooks::observe_next_remote_write_entry(write_entry_tx);
        let marker = format!("stress-event-{round}\n").into_bytes();
        let emitted_marker = marker.clone();
        let barrier = Arc::new(Barrier::new(5));
        let (entered_tx, entered_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        let (write_tx, write_rx) = mpsc::channel();
        let (churn_tx, churn_rx) = mpsc::channel();
        let next = std::thread::scope(|scope| {
            let b = barrier.clone();
            let entered = entered_tx.clone();
            let done = done_tx.clone();
            scope.spawn(move || {
                b.wait();
                entered.send(()).ok();
                let result = writer_client.write_bytes(opened.device_id, b"racing", None);
                write_tx
                    .send(matches!(result, Err(ClientError::Timeout(_))))
                    .ok();
                done.send(()).ok();
            });
            let b = barrier.clone();
            let entered = entered_tx.clone();
            let done = done_tx.clone();
            let churn = old.clone();
            let path = device.path.clone();
            scope.spawn(move || {
                b.wait();
                entered.send(()).ok();
                // Deliberately include all helper families each round, not a
                // name-only stress test or a single read/socket-close probe.
                let outcomes = [
                    churn.open(&path, None, false).map(|_| ()),
                    churn.read(opened.device_id, Some(10)).map(|_| ()),
                    churn.status(opened.device_id).map(|_| ()),
                    churn.list_devices().map(|_| ()),
                    churn.close(opened.device_id),
                ];
                churn_tx
                    .send(
                        outcomes
                            .iter()
                            .filter(|outcome| matches!(outcome, Err(ClientError::Timeout(_))))
                            .count(),
                    )
                    .ok();
                done.send(()).ok();
            });
            let b = barrier.clone();
            let entered = entered_tx.clone();
            let done = done_tx.clone();
            let emitting_device = &mut device;
            scope.spawn(move || {
                b.wait();
                entered.send(()).ok();
                emitting_device.write(&emitted_marker);
                done.send(()).ok();
            });
            let b = barrier.clone();
            let entered = entered_tx.clone();
            let done = done_tx.clone();
            let owner_ref = &owner;
            let rotating = scope.spawn(move || {
                b.wait();
                entered.send(()).ok();
                let result = if round % 2 == 0 {
                    owner_ref.rotate_share_keys()
                } else {
                    owner_ref.commit_share_rebind(prepared.token)
                };
                done.send(()).ok();
                result
            });
            barrier.wait();
            write_entry_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("the racing Write reached the gated commit path under the held gate");
            for _ in 0..4 {
                entered_rx
                    .recv_timeout(Duration::from_secs(3))
                    .expect("action start barrier");
            }
            resume_tx.send(()).expect("release authenticated commit");
            for _ in 0..4 {
                done_rx
                    .recv_timeout(Duration::from_secs(8))
                    .expect("bounded stress completion");
            }
            rotating
                .join()
                .expect("writer transaction thread")
                .expect("writer transaction")
        });
        assert!(
            registered_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("racing auth commit")
                == (true, true),
            "racing auth committed under a mismatched epoch"
        );
        authenticating.assert_host_closed();
        let status = owner
            .status(local.device_id)
            .expect("post-writer occupancy");
        assert!(
            status.client_count == 1 && status.control.holder.is_none(),
            "old churn retained engine occupancy"
        );
        assert!(
            owner
                .sharing_status()
                .expect("post-writer counters")
                .remote_clients
                == 0,
            "old authentication retained a reservation"
        );
        assert!(
            old.open(&device.path, None, false).is_err()
                && old
                    .write_bytes(local.device_id, b"forbidden", None)
                    .is_err(),
            "old connection mutated after writer completion"
        );
        // A successful pre-writer admission may execute; no other old bytes
        // are allowed. Drain before proving the new epoch's exact sink bytes.
        let write_timed_out = write_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("racing write outcome");
        let churn_timed_out = churn_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("racing churn outcomes");
        assert!(
            !write_timed_out && churn_timed_out == 0,
            "a racing request timed out instead of settling"
        );
        // A write admitted before the rotation may have written, even if the
        // closing connection hid its reply; no other old bytes are allowed.
        let drained = device.read_available(Duration::from_millis(40));
        assert!(
            drained.is_empty() || drained == b"racing",
            "unexpected old-epoch serial bytes"
        );
        let fresh = remote(&next);
        let fresh_open = fresh
            .open(&device.path, None, false)
            .expect("new epoch Open");
        fresh
            .write_bytes(fresh_open.device_id, b"fresh", None)
            .expect("new epoch Write");
        assert!(
            device.read_n(5, Duration::from_secs(2)) == b"fresh",
            "new epoch serial bytes missing"
        );
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut observed = Vec::new();
        while !observed.ends_with(&marker) && std::time::Instant::now() < deadline {
            if let Ok(event @ serial_nexus_protocol::Event::DeviceOutput { device_id, .. }) =
                events.recv_timeout(Duration::from_millis(100))
            {
                if device_id == local.device_id {
                    if let Some(Ok(bytes)) = event.bytes() {
                        observed.extend(bytes);
                    }
                }
            }
        }
        assert!(
            observed.ends_with(&marker),
            "this round's device emit lost during writer contention"
        );
        drop((old, fresh));
        wait_until(Duration::from_secs(3), || {
            owner
                .sharing_status()
                .expect("round cleanup")
                .remote_clients
                == 0
        });
        info = next;
    }
    owner.stop_sharing().expect("stop");
}

#[test]
fn each_delayed_mutation_is_denied_after_refresh_or_handover_without_engine_or_serial_effects() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, mut device, mut info) = started();
    let local = owner.open(&device.path, None, false).expect("local anchor");
    for handover in [false, true] {
        for action in 0..6 {
            let old = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3))
                .expect("old AI");
            let opened = old.open(&device.path, None, true).expect("old controller");
            assert!(
                opened.role == serial_nexus_protocol::Role::Controller,
                "old AI lacks control"
            );
            let prepared = owner
                .prepare_share_rebind_expected(
                    ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                    vec![device.path.clone()],
                    Default::default(),
                )
                .expect("prepare");
            let (reached_tx, reached_rx) = mpsc::channel();
            let (resume_tx, resume_rx) = mpsc::channel();
            lifecycle_test_hooks::install_dispatch_pause(reached_tx, resume_rx);
            let path = device.path.clone();
            let request = std::thread::spawn(move || match action {
                0 => old.open(&path, None, true).is_err(),
                1 => old
                    .write_bytes(opened.device_id, b"forbidden", None)
                    .is_err(),
                2 => old.close(opened.device_id).is_err(),
                3 => old.read(opened.device_id, Some(10)).is_err(),
                4 => old.status(opened.device_id).is_err(),
                5 => old.list_devices().is_err(),
                _ => unreachable!(),
            });
            reached_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("each action decoded before gate");
            info = if handover {
                owner.commit_share_rebind(prepared.token).expect("handover")
            } else {
                owner.rotate_share_keys().expect("Refresh")
            };
            let released = owner.status(local.device_id).expect("released occupancy");
            assert!(
                released.client_count == 1 && released.control.holder.is_none(),
                "writer retained old attachment or control"
            );
            assert!(
                owner
                    .sharing_status()
                    .expect("released slots")
                    .remote_clients
                    == 0,
                "writer retained old reservation"
            );
            let fresh = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3))
                .expect("new AI");
            let controlled = fresh
                .open(&device.path, None, true)
                .expect("new AI attachment");
            assert!(
                controlled.role == serial_nexus_protocol::Role::Controller,
                "new AI lacks released control"
            );
            let (engine_tx, engine_rx) = mpsc::channel();
            lifecycle_test_hooks::observe_next_request(engine_tx);
            resume_tx.send(()).expect("release old decoded action");
            let (_, denied) = engine_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("actual old engine dispatch result");
            assert!(denied, "old action was not denied by the engine");
            assert!(
                request.join().expect("old action thread"),
                "old decoded action succeeded after writer"
            );
            let after = owner.status(local.device_id).expect("late action effects");
            assert!(
                after.client_count == 2 && after.control.holder.is_some(),
                "late action changed fresh occupancy or control"
            );
            assert!(
                device.read_available(Duration::from_millis(30)).is_empty(),
                "denied action reached serial sink"
            );
            fresh
                .write_bytes(controlled.device_id, b"new", None)
                .expect("fresh control write");
            assert!(
                device.read_n(3, Duration::from_secs(2)) == b"new",
                "fresh control lost after late cleanup"
            );
            drop(fresh);
            wait_until(Duration::from_secs(3), || {
                owner.sharing_status().expect("cleanup").remote_clients == 0
            });
        }
    }
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_decoded_request_paused_before_dispatch_is_denied_after_refresh() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, _device, info) = started();
    let client = remote(&info);
    let opened = client
        .open(&_device.path, Some(115_200), false)
        .expect("open");
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_dispatch_pause(reached_tx, resume_rx);
    let reader = std::thread::spawn(move || client.read(opened.device_id, Some(10)));
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("dispatch pause reached");
    owner.rotate_share_keys().expect("refresh");
    resume_tx.send(()).expect("resume dispatch");
    let result = reader.join().expect("reader thread");
    assert!(
        result.is_err(),
        "a request decoded before Refresh must not read after it"
    );
}

#[test]
fn pending_post_decrement_cleanup_cannot_subtract_a_fresh_reservation() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    for handover in [false, true] {
        let (_core, owner, device, info) = started();
        let pending = std::net::TcpStream::connect(info.host.address).expect("pending TCP");
        wait_until(Duration::from_secs(3), || {
            owner
                .sharing_status()
                .expect("pending slot")
                .pending_connections
                == 1
        });
        let prepared = owner
            .prepare_share_rebind_expected(
                ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                vec![device.path.clone()],
                Default::default(),
            )
            .expect("prepare");
        let (tx, rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        lifecycle_test_hooks::install_after_connection_decrement_pause(tx, resume_rx);
        drop(pending);
        rx.recv_timeout(Duration::from_secs(3))
            .expect("pending post-decrement barrier");
        let snapshot = owner.sharing_status().expect("decremented pending");
        assert!(
            snapshot.pending_connections == 0 && snapshot.remote_clients == 0,
            "pending slot not released exactly once"
        );
        let next = if handover {
            owner.commit_share_rebind(prepared.token).expect("handover")
        } else {
            owner.rotate_share_keys().expect("Refresh")
        };
        // Keep the replacement reservation PENDING: an erroneous late second
        // pending decrement would otherwise saturate at zero and be invisible
        // once the replacement has already authenticated.
        let fresh_pending =
            std::net::TcpStream::connect(next.host.address).expect("fresh pending TCP");
        wait_until(Duration::from_secs(2), || {
            owner
                .sharing_status()
                .expect("fresh pending slot")
                .pending_connections
                == 1
        });
        let snapshot = owner.sharing_status().expect("fresh pending counts");
        assert!(
            snapshot.pending_connections == 1 && snapshot.remote_clients == 0,
            "fresh pending reservation missing"
        );
        let (done_tx, done_rx) = mpsc::channel();
        let (done_resume_tx, done_resume_rx) = mpsc::channel();
        lifecycle_test_hooks::install_connection_done_pause(done_tx, done_resume_rx);
        resume_tx
            .send(())
            .expect("old pending cleanup resumes with fresh reservation alive");
        done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("old pending cleanup actually completed");
        let snapshot = owner.sharing_status().expect("fresh counts");
        assert!(
            snapshot.pending_connections == 1 && snapshot.remote_clients == 0,
            "late pending cleanup subtracted fresh pending slot"
        );
        done_resume_tx
            .send(())
            .expect("release completed pending thread");
        drop(fresh_pending);
        wait_until(Duration::from_secs(3), || {
            owner
                .sharing_status()
                .expect("pending released")
                .pending_connections
                == 0
        });
        let fresh = remote(&next);
        fresh.list_devices().expect("fresh authenticated request");
        let snapshot = owner.sharing_status().expect("authenticated counts");
        assert!(
            snapshot.pending_connections == 0 && snapshot.remote_clients == 1,
            "fresh authenticated reservation missing"
        );
        owner.stop_sharing().expect("stop");
    }
}

#[test]
fn refresh_and_handover_scan_occupancy_after_socket_decrement_and_preserve_fresh_reservations() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    for handover in [false, true] {
        let (_core, owner, device, info) = started();
        let local = owner.open(&device.path, None, false).expect("anchor");
        let old = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3))
            .expect("old AI");
        old.open(&device.path, None, true).expect("old control");
        let prepared = owner
            .prepare_share_rebind_expected(
                ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
                vec![device.path.clone()],
                Default::default(),
            )
            .expect("prepare");
        let (tx, rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        lifecycle_test_hooks::install_after_connection_decrement_pause(tx, resume_rx);
        drop(old);
        rx.recv_timeout(Duration::from_secs(3))
            .expect("post-decrement pre-unregister");
        assert!(
            owner.sharing_status().expect("decremented").remote_clients == 0,
            "socket was not decremented"
        );
        let before = owner.status(local.device_id).expect("old occupancy");
        assert!(
            before.client_count == 2 && before.control.holder.is_some(),
            "hook missed live old engine record"
        );
        let next = if handover {
            owner.commit_share_rebind(prepared.token).expect("handover")
        } else {
            owner.rotate_share_keys().expect("Refresh")
        };
        let after = owner.status(local.device_id).expect("writer scan");
        assert!(
            after.client_count == 1 && after.control.holder.is_none(),
            "writer missed socketless engine occupancy"
        );
        let fresh = RemoteClient::connect(&next.host, &next.ai, None, Duration::from_secs(3))
            .expect("fresh AI");
        fresh.open(&device.path, None, true).expect("fresh control");
        assert!(
            owner
                .sharing_status()
                .expect("fresh reservation")
                .remote_clients
                == 1,
            "fresh reservation missing"
        );
        let (done_tx, done_rx) = mpsc::channel();
        let (finish_tx, finish_rx) = mpsc::channel();
        lifecycle_test_hooks::install_unregister_done_pause(done_tx, finish_rx);
        resume_tx
            .send(())
            .expect("resume old cleanup with fresh reservation alive");
        done_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("late unregister no-op");
        let status = owner.status(local.device_id).expect("late occupancy");
        let slots = owner
            .sharing_status()
            .expect("late reservations")
            .remote_clients;
        finish_tx.send(()).expect("finish cleanup");
        assert!(
            status.client_count == 2 && status.control.holder.is_some() && slots == 1,
            "late cleanup subtracted fresh occupancy or reservation"
        );
        owner.stop_sharing().expect("stop");
    }
}

#[test]
fn a_late_connection_close_after_refresh_does_not_leak_or_detach_the_new_session() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, _device, info) = started();
    let client = remote(&info);
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_connection_close_pause(reached_tx, resume_rx);
    drop(client);
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("connection close pause reached");
    let (refresh_tx, refresh_rx) = mpsc::channel();
    let rotated = std::thread::scope(|scope| {
        let refresh = scope.spawn(|| {
            let result = owner.rotate_share_keys();
            let _ = refresh_tx.send(result.is_ok());
            result
        });
        assert!(
            refresh_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "Refresh must wait for the paused close that holds the connections lock"
        );
        resume_tx.send(()).expect("resume close");
        refresh.join().expect("refresh thread").expect("refresh")
    });
    wait_until(Duration::from_secs(5), || {
        owner.sharing_status().expect("status").remote_clients == 0
    });
    let fresh = RemoteClient::connect_compact(
        RemoteEndpoint::from_socket_addr(rotated.host.address).canonical(),
        &rotated.compact,
        Duration::from_secs(5),
    )
    .expect("new key works after the late close");
    drop(fresh);
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_waits_for_a_proof_paused_before_registration_then_revokes_it() {
    postverified_refresh_race(AuthPath::CompactHuman);
}

#[test]
fn refresh_revokes_verified_compact_enrollment_without_device_registration() {
    postverified_refresh_race(AuthPath::CompactEnroll);
}

/// A forced drain removes the socket entry, so the old handler's later
/// `connection_closed` must be a no-op. A fresh reservation stays pending while
/// that late call runs: a second release would take it to zero.
/// The Compact pending arm of the same drained-entry rule: a pending peer that
/// sent no proof is drained by Refresh, and its later handler cleanup must not
/// take a fresh reservation with it.
#[test]
fn a_drained_pending_compact_peer_is_not_released_again_by_the_old_handler() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, _device, info) = started();
    let pending = std::net::TcpStream::connect(info.host.address).expect("pending compact TCP");
    wait_until(Duration::from_secs(3), || {
        owner
            .sharing_status()
            .is_ok_and(|status| status.pending_connections == 1)
    });
    let (paused_tx, paused_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_before_connection_closed_pause(paused_tx, resume_rx);
    let next = owner
        .rotate_share_keys()
        .expect("Refresh drains the pending entry");
    wait_until(Duration::from_secs(3), || {
        owner
            .sharing_status()
            .is_ok_and(|status| status.pending_connections == 0)
    });
    paused_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("drained pending handler paused before its own cleanup");
    let fresh_pending = std::net::TcpStream::connect(next.host.address).expect("fresh pending TCP");
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .is_ok_and(|status| status.pending_connections == 1)
    });
    let (done_tx, done_rx) = mpsc::channel();
    let (done_resume_tx, done_resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_connection_done_pause(done_tx, done_resume_rx);
    resume_tx
        .send(())
        .expect("late pending cleanup resumes with a fresh reservation alive");
    done_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("old pending handler completed its late cleanup");
    let counts = owner.sharing_status().expect("fresh pending survives");
    assert!(
        counts.pending_connections == 1 && counts.remote_clients == 0,
        "late pending cleanup released a fresh reservation"
    );
    done_resume_tx.send(()).expect("release old handler");
    drop(pending);
    drop(fresh_pending);
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .is_ok_and(|status| status.pending_connections == 0)
    });
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_drained_reservation_is_not_released_again_by_the_old_handler() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, _device, info) = started();
    let (paused_tx, paused_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_before_connection_closed_pause(paused_tx, resume_rx);
    let client = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(3))
        .expect("authenticated Human");
    drop(client);
    paused_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("old handler paused before its own connection_closed");
    let next = owner.rotate_share_keys().expect("Refresh drains the entry");
    wait_until(Duration::from_secs(3), || {
        owner
            .sharing_status()
            .is_ok_and(|status| status.remote_clients == 0 && status.pending_connections == 0)
    });
    let fresh_pending = std::net::TcpStream::connect(next.host.address).expect("fresh pending TCP");
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .is_ok_and(|status| status.pending_connections == 1)
    });
    let (done_tx, done_rx) = mpsc::channel();
    let (done_resume_tx, done_resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_connection_done_pause(done_tx, done_resume_rx);
    resume_tx
        .send(())
        .expect("late connection_closed resumes with a fresh reservation alive");
    done_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("old handler completed its late cleanup");
    let counts = owner.sharing_status().expect("fresh reservation survives");
    assert!(
        counts.pending_connections == 1 && counts.remote_clients == 0,
        "late cleanup of a drained entry released a fresh reservation"
    );
    done_resume_tx.send(()).expect("release old handler");
    drop(fresh_pending);
    wait_until(Duration::from_secs(2), || {
        owner
            .sharing_status()
            .is_ok_and(|status| status.pending_connections == 0)
    });
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_local_write_and_refresh_do_not_deadlock() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (core, owner, mut device, info) = started();
    let local = connect(&core.socket, ClientInfo::human("independent-writer"));
    let ai = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3))
        .expect("competing AI");
    ai.open(&device.path, None, true).expect("AI control");
    local
        .open(&device.path, None, false)
        .expect("independent local attachment");
    let events = local.subscribe();
    let (detached_tx, detached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_before_detach_finish_pause(detached_tx, resume_rx);
    drop(ai);
    detached_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("competing AI teardown detached");
    let local_id = owner
        .list_devices()
        .expect("devices")
        .devices
        .iter()
        .find(|entry| entry.open)
        .and_then(|entry| entry.device_id)
        .expect("local open");
    let written = local
        .write_bytes(local_id, b"local-through-gate", None)
        .expect("fresh local result during AI teardown");
    assert!(
        written.bytes_written == 18 && !written.timed_out,
        "local result changed during teardown"
    );
    assert!(
        device.read_n(18, Duration::from_secs(2)) == b"local-through-gate",
        "local write missed serial sink"
    );
    let status = local.status(local_id).expect("detached AI occupancy");
    assert!(
        status.client_count == 2 && status.control.holder.is_none(),
        "AI teardown still owns control"
    );
    resume_tx
        .send(())
        .expect("release competing teardown events");
    let mut written_event = false;
    let mut released = false;
    let until = std::time::Instant::now() + Duration::from_secs(3);
    while !released && std::time::Instant::now() < until {
        if let Ok(event) = events.recv_timeout(Duration::from_millis(100)) {
            if matches!(event, serial_nexus_protocol::Event::ControlReleased { device_id, .. } if device_id == local_id)
            {
                assert!(
                    written_event,
                    "teardown event overtook the completed local write event"
                );
                released = true;
            } else if event.device_id() == Some(local_id)
                && event
                    .bytes()
                    .is_some_and(|bytes| bytes.is_ok_and(|bytes| bytes == b"local-through-gate"))
            {
                written_event = true;
            }
        }
    }
    assert!(
        written_event && released,
        "local write or teardown event missing"
    );
    owner.rotate_share_keys().expect("gate remains reusable");
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_local_write_contends_with_forced_detach_and_emits_only_after_the_gate_releases() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (core, owner, mut device, info) = started();
    let local = connect(&core.socket, ClientInfo::human("forced-detach-writer"));
    let opened = local
        .open(&device.path, None, false)
        .expect("local attachment");
    let ai = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3)).expect("AI");
    ai.open(&device.path, None, true).expect("AI control");
    let events = local.subscribe();
    let (forced_tx, forced_rx) = mpsc::channel();
    let (detach_tx, detach_rx) = mpsc::channel();
    lifecycle_test_hooks::install_forced_detach_pause(forced_tx, detach_rx);
    let (emit_tx, emit_rx) = mpsc::channel();
    let (finish_emit_tx, finish_emit_rx) = mpsc::channel();
    lifecycle_test_hooks::install_client_left_emit_pause(opened.device_id, emit_tx, finish_emit_rx);
    let rotating = owner.clone();
    let refresh = std::thread::spawn(move || rotating.rotate_share_keys());
    forced_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("forced transaction holds engine locks");
    let (entry_tx, entry_rx) = mpsc::channel();
    lifecycle_test_hooks::install_local_write_entry_observer(entry_tx);
    let (done_tx, done_rx) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        let result = local.write_bytes(opened.device_id, b"local-through-gate", None);
        done_tx.send(result.is_ok()).ok();
        (local, result)
    });
    entry_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("local write actually entered shared path");
    let prematurely_written = done_rx.recv_timeout(Duration::from_millis(200));
    let premature_events: Vec<_> = events.try_iter().collect();
    detach_tx.send(()).expect("release forced claim-and-detach");
    let unlocked = emit_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("post-gate cleanup emit");
    let write_done = done_rx.recv_timeout(Duration::from_secs(3));
    finish_emit_tx
        .send(())
        .expect("finish post-gate cleanup events");
    assert!(
        matches!(prematurely_written, Err(mpsc::RecvTimeoutError::Timeout)),
        "local write did not contend with forced engine locks"
    );
    assert!(
        premature_events
            .iter()
            .all(|event| event.device_id() != Some(opened.device_id)),
        "forced teardown or local write emitted while gate and locks were held"
    );
    assert!(unlocked, "forced cleanup attempted emission under the gate");
    assert!(
        matches!(write_done, Ok(true)),
        "local write deadlocked with forced teardown"
    );
    let (local, written) = writer.join().expect("local writer");
    let written = written.expect("local write result");
    assert!(
        written.bytes_written == 18 && !written.timed_out,
        "local write result changed"
    );
    assert!(
        device.read_available(Duration::from_millis(150)) == b"local-through-gate",
        "local serial bytes changed during forced teardown"
    );
    assert!(
        refresh.join().expect("Refresh thread").is_ok(),
        "forced Refresh failed"
    );
    let status = local
        .status(opened.device_id)
        .expect("post-teardown occupancy");
    assert!(
        status.client_count == 2 && status.control.holder.is_none(),
        "forced teardown retained AI occupancy or control"
    );
    let mut writes = 0;
    let mut left = 0;
    let mut released = 0;
    let until = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < until {
        if let Ok(event) = events.recv_timeout(Duration::from_millis(100)) {
            match event {
                serial_nexus_protocol::Event::ClientLeft { device_id, .. }
                    if device_id == opened.device_id =>
                {
                    left += 1
                }
                serial_nexus_protocol::Event::ControlReleased { device_id, .. }
                    if device_id == opened.device_id =>
                {
                    released += 1
                }
                event
                    if event.device_id() == Some(opened.device_id)
                        && event.bytes().is_some_and(|bytes| {
                            bytes.is_ok_and(|bytes| bytes == b"local-through-gate")
                        }) =>
                {
                    writes += 1
                }
                _ => {}
            }
        } else if writes != 0 && left != 0 && released != 0 {
            // Observe a quiet interval after completion as well, so duplicate
            // events already queued behind the first three cannot be hidden.
            break;
        }
    }
    assert!(
        writes == 1 && left == 1 && released == 1,
        "expected exact local-write and forced-detach events"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_legacy_request_paused_before_dispatch_is_denied_after_refresh() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, device, info) = started();
    let client = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("legacy".into()),
        Duration::from_secs(5),
    )
    .expect("legacy remote");
    let opened = client
        .open(&device.path, Some(115_200), false)
        .expect("open");
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_dispatch_pause(reached_tx, resume_rx);
    let reader = std::thread::spawn(move || client.read(opened.device_id, Some(10)));
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("legacy dispatch pause");
    let _rotated = owner.rotate_share_keys().expect("Refresh");
    resume_tx.send(()).expect("resume dispatch");
    assert!(
        reader.join().expect("reader").is_err(),
        "a legacy request decoded before Refresh must not read after it"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_compact_request_paused_before_dispatch_is_denied_after_handover() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, device, info) = started();
    let client = remote(&info);
    let opened = client
        .open(&device.path, Some(115_200), false)
        .expect("open");
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_dispatch_pause(reached_tx, resume_rx);
    let reader = std::thread::spawn(move || client.read(opened.device_id, Some(10)));
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("dispatch pause");
    let prepared = owner
        .prepare_share_rebind_expected(
            ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare");
    let _handed = owner.commit_share_rebind(prepared.token).expect("handover");
    resume_tx.send(()).expect("resume dispatch");
    assert!(
        reader.join().expect("reader").is_err(),
        "a request decoded before handover must not read after it"
    );
    owner.stop_sharing().expect("stop");
}

fn assert_global_client_counts(owner: &Client, expected: usize) {
    let (tx, rx) = mpsc::channel();
    lifecycle_test_hooks::observe_client_counts(owner.hello().client_id, tx);
    owner.sharing_status().expect("observe global counts");
    let counts = rx
        .recv_timeout(Duration::from_secs(2))
        .expect("global engine counts");
    assert!(
        counts.0 == expected && counts.1 == expected,
        "global client atomic/records disagree with exact ownership"
    );
}

#[test]
fn refresh_fails_an_admitted_write_waiter_and_releases_it() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, mut device, info) = started();
    let remote = RemoteClient::connect_compact(
        RemoteEndpoint::from_socket_addr(info.host.address).canonical(),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("remote");
    let opened = remote.open(&device.path, None, false).expect("open");
    assert_global_client_counts(&owner, 2);
    // Keep the device silent so the write stays an admitted engine waiter.
    let (installed_tx, installed_rx) = mpsc::channel();
    let (outcome_tx, outcome_rx) = mpsc::channel();
    lifecycle_test_hooks::observe_next_waiter(installed_tx, outcome_tx);
    let writer = std::thread::spawn(move || {
        let started = std::time::Instant::now();
        let result = remote.write_bytes(
            opened.device_id,
            b"WAITING-FOR-OUTPUT",
            Some(WaitSpec {
                lines: 1,
                timeout_ms: Some(10_000),
            }),
        );
        (result, started.elapsed())
    });
    installed_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("engine waiter installed");
    let rotated = owner
        .rotate_share_keys()
        .expect("Refresh with an admitted waiter");
    let (result, elapsed) = writer.join().expect("writer");
    assert!(
        outcome_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("engine waiter outcome"),
        "waiter did not fail with revoked"
    );
    assert_global_client_counts(&owner, 1);
    let occupancy = owner
        .status(opened.device_id)
        .expect("local anchor occupancy");
    assert!(
        occupancy.client_count == 1 && occupancy.control.holder.is_none(),
        "waiter teardown leaked occupancy or control"
    );
    assert!(
        owner.sharing_status().is_ok_and(|snapshot|
            snapshot.remote_clients == 0 && snapshot.pending_connections == 0),
        "waiter teardown leaked reservation"
    );
    assert!(result.is_err(), "a Refresh-failed waiter must not succeed");
    assert!(
        elapsed < Duration::from_secs(5),
        "the waiter was not released by Refresh: {elapsed:?}"
    );
    let _ = device.read_available(Duration::from_millis(200));
    let fresh = RemoteClient::connect_compact(
        RemoteEndpoint::from_socket_addr(rotated.host.address).canonical(),
        &rotated.compact,
        Duration::from_secs(5),
    )
    .expect("new key");
    assert_global_client_counts(&owner, 2);
    drop(fresh);
    owner.stop_sharing().expect("stop");
    assert_global_client_counts(&owner, 1);
}

#[test]
fn refresh_material_generation_failure_preserves_listener_keys_control_and_cooldown() {
    use serial_nexus_core::share::refresh_test_hooks::{fail_next, Material};
    use serial_nexus_protocol::Role;
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, mut device, info) = started();
    let human = remote(&info);
    let ai = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(5))
        .expect("legacy AI");
    let opened = ai
        .open(&device.path, None, true)
        .expect("AI controls device");
    assert!(
        opened.role == Role::Controller,
        "AI did not acquire control"
    );
    human
        .open(&device.path, None, false)
        .expect("compact attachment");
    let wrong = serial_nexus_protocol::CompactKey::generate().expect("wrong key");
    let endpoint = RemoteEndpoint::from_socket_addr(info.bind);
    for _ in 0..4 {
        let failed = RemoteClient::connect_compact(endpoint, &wrong, Duration::from_secs(3));
        assert!(
            failed.is_err_and(|error| error.to_string().contains("refused")),
            "initial proof must count without pausing"
        );
    }
    for material in [
        Material::Compact,
        Material::Tls,
        Material::Human,
        Material::Ai,
    ] {
        fail_next(material);
        let failure = owner.rotate_share_keys();
        assert!(
            failure.is_err_and(|error| error
                .to_string()
                .contains("injected material generation failure")),
            "Refresh did not report the generation fault"
        );
        let current = owner.sharing_status().expect("sharing remains active");
        assert!(
            current.remote_clients == 2 && current.bind == Some(info.bind),
            "failed Refresh affected sessions or listener"
        );
        let owner_status = owner.status(opened.device_id).expect("device remains open");
        assert!(
            owner_status.client_count == 3 && owner_status.control.holder.is_some(),
            "failed Refresh dropped occupancy"
        );
        ai.write_bytes(opened.device_id, b"keep", None)
            .expect("old AI write");
        assert!(
            device.read_n(4, Duration::from_secs(2)) == b"keep",
            "old AI write did not reach device"
        );
        let long_human =
            RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(3))
                .expect("old Human CA/pin and credential remain valid");
        let long_ai = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3))
            .expect("old AI CA/pin and credential remain valid");
        drop((long_human, long_ai));
        wait_until(Duration::from_secs(3), || {
            owner.sharing_status().expect("status").remote_clients == 2
        });
    }
    let fifth = RemoteClient::connect_compact(endpoint, &wrong, Duration::from_secs(3));
    assert!(
        fifth.is_err_and(|error| error.to_string().contains("paused")),
        "failed Refresh reset the compact budget"
    );
    assert!(
        human.status(opened.device_id).is_ok(),
        "existing compact connection was revoked"
    );
    owner.stop_sharing().expect("stop");
}

#[test]
fn both_legacy_roles_verified_before_refresh_are_revoked_not_registered_under_new_keys() {
    postverified_refresh_race(AuthPath::LongHuman);
    postverified_refresh_race(AuthPath::LongAi);
}

#[test]
fn a_delayed_pre_gate_open_from_an_old_ai_is_refused_after_refresh() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, device, info) = started();
    let enrolled = serial_nexus_client::enroll_compact_ai(
        RemoteEndpoint::from_socket_addr(info.host.address).canonical(),
        &info.compact,
        Duration::from_secs(5),
    )
    .expect("enroll");
    let ai = RemoteClient::connect(
        &enrolled.host,
        &enrolled.secret,
        Some("ai-delayed".into()),
        Duration::from_secs(5),
    )
    .expect("AI connects");
    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    serial_nexus_core::engine::lifecycle_test_hooks::install_dispatch_pause(reached_tx, resume_rx);
    let path = device.path.clone();
    let open = std::thread::spawn(move || ai.open(&path, Some(115_200), true));
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("pre-gate open dispatch pause");
    let rotated = owner.rotate_share_keys().expect("Refresh");
    resume_tx.send(()).expect("resume open");
    let result = open.join().expect("open thread");
    assert!(
        result.is_err(),
        "a pre-gate Open from the old AI must be refused after Refresh"
    );
    let local = owner
        .list_devices()
        .expect("local devices")
        .devices
        .iter()
        .filter(|entry| entry.path == device.path)
        .count();
    assert_eq!(local, 1, "no second remote device instance was published");
    let fresh = RemoteClient::connect_compact(
        RemoteEndpoint::from_socket_addr(rotated.host.address).canonical(),
        &rotated.compact,
        Duration::from_secs(5),
    )
    .expect("new key");
    drop(fresh);
    owner.stop_sharing().expect("stop");
}
