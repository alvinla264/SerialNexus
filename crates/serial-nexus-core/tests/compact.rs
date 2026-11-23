//! Compact LAN pairing keys: real TLS listener, the real client adapter, the
//! strict exporter-bound proof, rotation and handover.

mod support;

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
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
    let key = info.compact_human.clone();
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
fn a_compact_ai_key_enrolls_the_normal_ai_credential_and_grants_no_device_session() {
    let (_core, owner, device, info) = started();
    let enrolled = serial_nexus_client::enroll_compact_ai(
        endpoint(&info),
        &info.compact_ai,
        Duration::from_secs(5),
    )
    .expect("enroll");
    assert_eq!(enrolled.secret.role, PairingRole::Ai);
    assert_eq!(
        enrolled.host.host_cert_fingerprint_sha256,
        info.host.host_cert_fingerprint_sha256
    );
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
    // The compact AI key itself never opens a human session.
    assert!(connect_compact(&info, &info.compact_ai).is_err());
    owner.stop_sharing().expect("stop");
}

#[test]
fn a_wrong_compact_key_is_refused_and_five_failures_pause_new_compact_pairing() {
    let (_core, owner, _device, info) = started();
    let wrong = CompactKey::generate().expect("key");
    let mut last = String::new();
    for _ in 0..5 {
        last = connect_compact(&info, &wrong).expect_err("wrong key must fail");
    }
    assert!(
        last.contains("paused"),
        "the fifth failure pauses compact pairing: {last}"
    );
    // The correct key is refused while the pause is active; long keys and
    // existing sessions are unaffected.
    let paused = connect_compact(&info, &info.compact_human).expect_err("paused");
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
fn the_compact_key_of_one_role_is_refused_for_the_other() {
    let (_core, owner, _device, info) = started();
    // `connect_compact` claims human; an AI key must fail the proof.
    assert!(connect_compact(&info, &info.compact_ai).is_err());
    owner.stop_sharing().expect("stop");
}

#[test]
fn refresh_rotates_both_compact_and_long_material_and_disconnects_clients() {
    let (_core, owner, _device, info) = started();
    let client = connect_compact(&info, &info.compact_human).expect("connect");
    let rotated = owner.rotate_share_keys().expect("refresh");
    wait_disconnected(&client);
    assert_ne!(rotated.compact_human.encode(), info.compact_human.encode());
    assert_ne!(rotated.compact_ai.encode(), info.compact_ai.encode());
    assert_ne!(rotated.human.credential, info.human.credential);
    assert_ne!(rotated.ai.credential, info.ai.credential);
    assert_eq!(rotated.bind, info.bind, "same listener and bind");
    assert_eq!(rotated.session_id, info.session_id, "same session identity");
    assert!(
        connect_compact(&info, &info.compact_human).is_err(),
        "an old compact key fails after refresh"
    );
    let fresh = connect_compact(&rotated, &rotated.compact_human).expect("new key works");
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
    let client = connect_compact(&info, &info.compact_human).expect("connect");
    let prepared = owner
        .prepare_share_rebind_expected(
            localhost_bind(),
            vec![device.path.clone()],
            Default::default(),
        )
        .expect("prepare");
    let handed = owner.commit_share_rebind(prepared.token).expect("commit");
    wait_disconnected(&client);
    assert_eq!(
        handed.compact_human.encode(),
        info.compact_human.encode(),
        "compact keys survive handover"
    );
    assert_eq!(handed.compact_ai.encode(), info.compact_ai.encode());
    assert_ne!(handed.human.credential, info.human.credential);
    assert_ne!(handed.host.address, info.host.address);
    let fresh = connect_compact(&handed, &handed.compact_human).expect("compact key still works");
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
    assert!(connect_compact(&info, &info.compact_human).is_err());
}

#[test]
fn compact_and_long_pairing_work_side_by_side() {
    let (_core, owner, _device, info) = started();
    let compact = connect_compact(&info, &info.compact_human).expect("compact");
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
    let paused = connect_compact(&handed, &handed.compact_human).expect_err("paused");
    assert!(paused.contains("paused"), "{paused}");

    // Refresh installs a fresh cooldown with the new keys.
    let rotated = owner.rotate_share_keys().expect("refresh");
    let fresh = connect_compact(&rotated, &rotated.compact_human).expect("fresh cooldown");
    drop(fresh);
    owner.stop_sharing().expect("stop");
}
