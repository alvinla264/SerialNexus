//! Deterministic lifecycle pauses for the claim-and-detach and connection-slot
//! windows (§9.6, §12.2 tests 20i/20k). These use the real engine, client and
//! listener; the test-only pause is consumed once and has no production effect.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::{mpsc, Mutex};
use std::time::Duration;

use serial_nexus_client::{Client, ClientInfo, RemoteClient, RemoteEndpoint};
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

#[test]
fn refresh_cannot_pass_a_detach_pause_before_occupancy_is_released() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, _device, info) = started();
    let client = remote(&info);
    let opened = client
        .open(&_device.path, Some(115_200), true)
        .expect("remote open with control");
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_detach_pause(reached_tx, resume_rx);

    // Drop the remote so the ordinary close path claims the record and pauses
    // after the record is taken but before attachments/control are detached.
    drop(client);
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("detach pause reached");
    // The claim lock is retained through occupancy detachment, so a new
    // compact authentication cannot even be registered while the pause holds.
    let contender = RemoteClient::connect_compact(
        RemoteEndpoint::from_socket_addr(info.host.address).canonical(),
        &info.compact,
        Duration::from_secs(1),
    );
    assert!(
        contender.is_err(),
        "a new client registered while detachment was paused"
    );

    let (done_tx, done_rx) = mpsc::channel();
    let owner_thread = std::thread::spawn(move || {
        let result = owner.rotate_share_keys();
        let _ = done_tx.send(result.is_ok());
        result
    });
    assert!(
        done_rx.recv_timeout(Duration::from_millis(300)).is_err(),
        "Refresh must not return while occupancy detachment is paused"
    );
    resume_tx.send(()).expect("resume detach");
    assert!(done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("refresh done"));
    owner_thread
        .join()
        .expect("refresh thread")
        .expect("refresh");
    let _ = opened;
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
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, _device, info) = started();
    let (reached_tx, reached_rx) = mpsc::channel();
    let (resume_tx, resume_rx) = mpsc::channel();
    lifecycle_test_hooks::install_registration_pause(reached_tx, resume_rx);
    let endpoint = RemoteEndpoint::from_socket_addr(info.host.address).canonical();
    let key = info.compact.clone();
    let connector = std::thread::spawn(move || {
        RemoteClient::connect_compact(endpoint, &key, Duration::from_secs(5))
    });
    reached_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("registration pause reached");
    let (refresh_tx, refresh_rx) = mpsc::channel();
    let rotated = std::thread::scope(|scope| {
        let refresh = scope.spawn(|| {
            let result = owner.rotate_share_keys();
            let _ = refresh_tx.send(result.is_ok());
            result
        });
        assert!(
            refresh_rx.recv_timeout(Duration::from_millis(300)).is_err(),
            "Refresh must wait for a paused proof that still holds the gate"
        );
        resume_tx.send(()).expect("resume registration");
        let _connector = connector.join().expect("connector");
        refresh.join().expect("refresh thread").expect("refresh")
    });
    wait_until(Duration::from_secs(5), || {
        owner.sharing_status().expect("status").remote_clients == 0
    });
    assert!(
        RemoteClient::connect_compact(
            RemoteEndpoint::from_socket_addr(rotated.host.address).canonical(),
            &info.compact,
            Duration::from_secs(5)
        )
        .is_err(),
        "the pre-Refresh proof's key is dead"
    );
    let fresh = RemoteClient::connect_compact(
        RemoteEndpoint::from_socket_addr(rotated.host.address).canonical(),
        &rotated.compact,
        Duration::from_secs(5),
    )
    .expect("the new key works");
    drop(fresh);
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_local_write_and_refresh_do_not_deadlock() {
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, _device, _info) = started();
    let local_id = owner
        .list_devices()
        .expect("devices")
        .devices
        .iter()
        .find(|entry| entry.open)
        .and_then(|entry| entry.device_id)
        .expect("local open");
    std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            owner.write_bytes(
                local_id,
                b"local-through-gate",
                Some(serial_nexus_protocol::WaitSpec {
                    lines: 1,
                    timeout_ms: Some(2_000),
                }),
            )
        });
        let rotated = owner
            .rotate_share_keys()
            .expect("Refresh during local write");
        let written = writer.join().expect("writer");
        assert!(written.is_ok(), "the local write must complete");
        drop(rotated);
    });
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
    // Keep the device silent so the write stays an admitted engine waiter.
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
    // Let the request be admitted and install its engine waiter.
    std::thread::sleep(Duration::from_millis(300));
    let rotated = owner
        .rotate_share_keys()
        .expect("Refresh with an admitted waiter");
    let (result, elapsed) = writer.join().expect("writer");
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
    drop(fresh);
    owner.stop_sharing().expect("stop");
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
    let _serial = lifecycle_lock().lock().expect("lifecycle lock");
    let (_core, owner, device, mut info) = started();
    let local = owner.open(&device.path, None, false).expect("local device");
    for role in [
        serial_nexus_protocol::PairingRole::Human,
        serial_nexus_protocol::PairingRole::Ai,
    ] {
        let secret = match role {
            serial_nexus_protocol::PairingRole::Human => info.human.clone(),
            serial_nexus_protocol::PairingRole::Ai => info.ai.clone(),
        };
        let host = info.host.clone();
        let (reached_tx, reached_rx) = mpsc::channel();
        let (resume_tx, resume_rx) = mpsc::channel();
        lifecycle_test_hooks::install_legacy_auth_pause(reached_tx, resume_rx);
        let connecting = std::thread::spawn(move || {
            RemoteClient::connect(&host, &secret, None, Duration::from_secs(5))
        });
        reached_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("legacy credential already verified");
        let (rotated_tx, rotated_rx) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                rotated_tx.send(owner.rotate_share_keys()).ok();
            });
            let premature = rotated_rx.recv_timeout(Duration::from_millis(200));
            resume_tx.send(()).expect("resume snapshot commit");
            assert!(
                matches!(premature, Err(mpsc::RecvTimeoutError::Timeout)),
                "Refresh crossed the verification snapshot gate"
            );
            info = rotated_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("Refresh finished")
                .expect("Refresh");
        });
        if let Ok(stale) = connecting.join().expect("old Long thread") {
            assert!(
                stale.open(&device.path, None, true).is_err(),
                "old Long acquired authority after Refresh"
            );
        }
        assert!(
            owner.sharing_status().expect("status").remote_clients == 0,
            "old Long registration survived Refresh"
        );
        let status = owner.status(local.device_id).expect("local status");
        assert!(
            status.client_count == 1 && status.control.holder.is_none(),
            "stale legacy client attached or claimed control"
        );
        let fresh = match role {
            serial_nexus_protocol::PairingRole::Human => &info.human,
            serial_nexus_protocol::PairingRole::Ai => &info.ai,
        };
        let next = RemoteClient::connect(&info.host, fresh, None, Duration::from_secs(3))
            .expect("new Long credential");
        assert!(
            next.role() == role,
            "new Long authenticated with incorrect role"
        );
        drop(next);
        wait_until(Duration::from_secs(3), || {
            owner.sharing_status().expect("status").remote_clients == 0
        });
    }
    owner.stop_sharing().expect("stop");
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
