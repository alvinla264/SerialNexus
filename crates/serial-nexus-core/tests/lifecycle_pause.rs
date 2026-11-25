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
use serial_nexus_protocol::{ShareBind, ShareSessionInfo};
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
