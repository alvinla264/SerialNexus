#![cfg(feature = "test-hooks")]

mod support;

use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serial_nexus_client::{ClientInfo, RemoteClient};
use serial_nexus_core::device::install_serial_factory;
use serial_nexus_core::enumerate::{install_port_lister, PortInfo};
use serial_nexus_protocol::ShareBind;
use support::{connect, wait_until, SimulatedDevice};
use tempfile::TempDir;

static LOCK: Mutex<()> = Mutex::new(());

struct Fixture {
    _dir: TempDir,
    socket: PathBuf,
    node: PathBuf,
    _serial: SimulatedDevice,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().expect("temporary directory");
        let socket = dir.path().join("core.sock");
        let node = dir.path().join("node");
        std::fs::write(&node, b"").expect("real identity node");
        let serial = SimulatedDevice::new();
        let serial_path = serial.path.clone();
        // Only serial I/O is adapted. Real O_PATH pins, fstat, link counts,
        // canonicalization and the production Open/commit all remain active.
        install_serial_factory(Some(Arc::new(move |_, baud| {
            serialport::new(&serial_path, baud)
                .timeout(Duration::from_millis(50))
                .open()
                .map_err(std::io::Error::from)
        })));
        let path = node.to_string_lossy().into_owned();
        install_port_lister(Some(Arc::new(move || {
            vec![PortInfo {
                path: path.clone(),
                description: None,
            }]
        })));
        let cfg = serial_nexus_core::CoreConfig {
            socket: socket.clone(),
            grace: Duration::from_secs(30),
            ..Default::default()
        };
        std::thread::spawn(move || {
            assert!(serial_nexus_core::server::run(cfg).is_ok(), "core failed");
        });
        wait_until(Duration::from_secs(5), || {
            std::os::unix::net::UnixStream::connect(&socket).is_ok()
        });
        Self {
            _dir: dir,
            socket,
            node,
            _serial: serial,
        }
    }

    fn path(&self) -> String {
        self.node.to_string_lossy().into_owned()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        install_serial_factory(None);
        install_port_lister(None);
    }
}

fn remote_client(info: &serial_nexus_protocol::ShareSessionInfo) -> RemoteClient {
    RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(3))
        .expect("remote authentication")
}

fn bind() -> ShareBind {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe");
    ShareBind::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        listener.local_addr().expect("address").port(),
    )
}

#[test]
fn observed_link_change_requires_owner_recheck_even_after_link_count_is_restored() {
    let _lock = LOCK.lock().expect("test lock");
    let fixture = Fixture::new();
    let owner = connect(&fixture.socket, ClientInfo::human("owner"));
    let info = owner
        .start_sharing(bind(), vec![fixture.path()])
        .expect("share");
    let remote = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(3))
        .expect("remote authentication");
    let link = fixture.node.with_extension("link");
    std::fs::hard_link(&fixture.node, &link).expect("change real node link count");
    assert!(
        remote.open(fixture.path(), None, false).is_err(),
        "changed node admitted"
    );
    std::fs::remove_file(link).expect("restore link count");
    assert!(
        remote.open(fixture.path(), None, false).is_err(),
        "restored link count revived expired check"
    );
    owner
        .check_shared_devices(vec![fixture.path()])
        .expect("explicit owner recheck");
    assert!(
        remote.open(fixture.path(), None, false).is_ok(),
        "owner recheck did not restore access"
    );
    owner.stop_sharing().expect("stop");
}

/// The serial preparation can be the first observer of a change. Its mismatch
/// must expire the checked entry too, not just refuse that one request.
#[test]
fn a_change_seen_only_by_serial_preparation_still_expires_the_checked_entry() {
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    let _lock = LOCK.lock().expect("test lock");
    let fixture = Fixture::new();
    let owner = connect(&fixture.socket, ClientInfo::human("owner"));
    let info = owner
        .start_sharing(bind(), vec![fixture.path()])
        .expect("share");
    let remote = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(3))
        .expect("remote authentication");
    let link = fixture.node.with_extension("prepare-link");
    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    hooks::install_open_path_wait_pause(reached_tx, resume_rx);
    let path = fixture.path();
    let opener = remote;
    let opening = std::thread::spawn(move || opener.open(&path, None, false));
    reached_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("preparation reached its path wait");
    // The early engine observation already matched; only the serial helper
    // sees the changed link count.
    std::fs::hard_link(&fixture.node, &link).expect("change link count");
    resume_tx.send(()).expect("resume preparation");
    let reopened = {
        // The client moved into the thread; reuse a second authenticated one.
        let error = opening.join().expect("Open thread");
        assert!(error.is_err(), "changed node prepared");
        remote_client(&info)
    };
    std::fs::remove_file(&link).expect("restore link count");
    assert!(
        reopened.open(&fixture.path(), None, false).is_err(),
        "a preparation-time change did not expire the checked entry"
    );
    owner
        .check_shared_devices(vec![fixture.path()])
        .expect("explicit owner recheck");
    assert!(
        reopened.open(&fixture.path(), None, false).is_ok(),
        "owner recheck did not restore access"
    );
    owner.stop_sharing().expect("stop");
}
