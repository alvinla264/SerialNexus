//! Deterministic tests for the two test seams:
//!
//! - an injected port enumeration that lets a **detected device be shared and
//!   opened remotely without ever being opened on the host first**, and
//! - an injected serial I/O implementation that writes a known prefix and then
//!   fails, proving uncertainty reporting and no automatic replay.
//!
//! The seams only replace *discovery* and *I/O*; every authorization check
//! (real node capture, identity comparison, allowlist, role, open-time
//! revalidation) still runs exactly as in production. The hooks are
//! process-wide, so these tests hold a lock while installing them.

mod support;

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serial_nexus_client::{ClientInfo, RemoteClient};
use serial_nexus_core::device::install_serial_factory;
use serial_nexus_core::enumerate::{install_port_lister, PortInfo};
use serial_nexus_protocol::{ShareBind, WaitSpec};
use serialport::{ClearBuffer, DataBits, FlowControl, Parity, SerialPort, StopBits};
use support::{connect, wait_until, SimulatedDevice};
use tempfile::TempDir;

fn seam_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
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
        ..serial_nexus_core::CoreConfig::default()
    };
    std::thread::spawn(move || {
        if let Err(error) = serial_nexus_core::server::run(config) {
            eprintln!("seam test core failed: {error}");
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

fn bind() -> ShareBind {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("probe");
    let port = listener.local_addr().expect("addr").port();
    drop(listener);
    ShareBind::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

#[test]
fn stalled_identity_lookup_cannot_hold_up_revocation() {
    let _guard = seam_lock().lock().expect("seam lock");
    for action in ["refresh", "stop", "uncheck", "handover", "recheck"] {
        let core = core();
        let device = SimulatedDevice::new();
        let owner = connect(&core.socket, ClientInfo::human("owner"));
        owner.open(&device.path, None, false).expect("local open");
        let info = owner
            .start_sharing(bind(), vec![device.path.clone()])
            .expect("share");
        let remote = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(5))
            .expect("remote");
        let opened = remote.open(&device.path, None, false).expect("remote open");
        let replacement = owner
            .prepare_share_rebind_expected(bind(), vec![device.path.clone()], Default::default())
            .expect("prepare endpoint");
        let (entered_tx, entered_rx) = crossbeam_channel::bounded(1);
        let (release_tx, release_rx) = crossbeam_channel::bounded(1);
        let armed = Arc::new(AtomicBool::new(true));
        let lookup_armed = Arc::clone(&armed);
        let path = device.path.clone();
        serial_nexus_core::device::install_identity_lookup_hook(Some(Arc::new(move |requested| {
            if requested == path && lookup_armed.swap(false, Ordering::SeqCst) {
                entered_tx.send(()).expect("lookup entered");
                release_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("release lookup");
            }
        })));
        let lookup = std::thread::spawn(move || remote.status(opened.device_id));
        entered_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("lookup stalled");
        let (done_tx, done_rx) = crossbeam_channel::bounded(1);
        let path = device.path.clone();
        let revoke = std::thread::spawn(move || {
            let ok = match action {
                "refresh" => owner.rotate_share_keys().is_ok(),
                "stop" => owner.stop_sharing().is_ok(),
                "uncheck" => owner.uncheck_shared_devices(vec![path]).is_ok(),
                "handover" => owner.commit_share_rebind(replacement.token).is_ok(),
                "recheck" => owner.check_shared_devices(vec![path]).is_ok(),
                _ => unreachable!(),
            };
            done_tx.send(ok).expect("revocation result");
            owner
        });
        let completed = done_rx.recv_timeout(Duration::from_secs(2));
        // Always release the stalled lookup before assertions or thread joins.
        release_tx.send(()).expect("release");
        serial_nexus_core::device::install_identity_lookup_hook(None);
        let denied = lookup.join().expect("lookup worker").is_err();
        let owner = revoke.join().expect("revocation worker");
        assert!(
            completed.is_ok_and(|ok| ok),
            "revocation must finish while identity lookup is stalled"
        );
        assert!(denied, "the delayed request must not use revoked authority");
        if action == "recheck" {
            assert_eq!(
                owner
                    .sharing_status()
                    .expect("new check remains live")
                    .checked
                    .len(),
                1,
                "a stale observation must not expire a newer checked generation"
            );
        }
        owner.stop_sharing().expect("stop");
    }
}

#[test]
fn an_enumerated_device_can_be_shared_and_opened_remotely_without_a_host_open() {
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let mut device = SimulatedDevice::new();
    let path = device.path.clone();

    // Enumerate the real PTY as a detected device. No local client opens it.
    let lister: Arc<serial_nexus_core::enumerate::PortLister> = Arc::new(move || {
        vec![PortInfo {
            path: path.clone(),
            description: Some("injected enumerated board".into()),
        }]
    });
    install_port_lister(Some(lister));

    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let before = owner.list_devices().expect("local list");
    let entry = before
        .devices
        .iter()
        .find(|entry| entry.path == device.path)
        .expect("the injected device is detected");
    assert!(!entry.open, "nothing may open it before sharing starts");

    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share a detected but unopened device");
    // Still not open on the host: checking never opens the device.
    let status = owner.list_devices().expect("local list");
    assert!(
        !status
            .devices
            .iter()
            .find(|entry| entry.path == device.path)
            .expect("detected")
            .open,
        "the host must not open the checked device"
    );

    let remote = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("seam-remote".into()),
        Duration::from_secs(5),
    )
    .expect("pair");
    let listed = remote.list_devices().expect("remote list");
    assert_eq!(listed.devices.len(), 1);
    assert_eq!(listed.devices[0].path, device.path);

    let opened = remote
        .open(&device.path, Some(115_200), false)
        .expect("remote opens the allowed enumerated device");
    remote
        .write_bytes(opened.device_id, b"remote-first", None)
        .expect("remote write");
    device.read_until(b"remote-first", Duration::from_secs(2));

    // The real device identity still governs the allowlist.
    let denied = {
        let other = SimulatedDevice::new();
        remote.open(&other.path, None, false).is_err()
    };
    assert!(denied, "an unshared device must not open");

    owner
        .uncheck_shared_devices(vec![device.path.clone()])
        .expect("uncheck");
    assert!(remote.read(opened.device_id, Some(5)).is_err());
    install_port_lister(None);
}

struct FakeState {
    /// FakePort clones still alive; zero means both I/O threads exited.
    live_ports: AtomicUsize,
    /// Every adapter ever created for this fixture, so a preparation that was
    /// aborted and joined is still visible.
    ports_opened: AtomicUsize,
    incoming: Mutex<VecDeque<u8>>,
    fail_reads: AtomicBool,
    reads: AtomicUsize,
    block_writes: AtomicBool,
    writes_started: AtomicUsize,
    written: Mutex<Vec<u8>>,
    /// Every buffer passed to `write`, including calls that then fail, so a
    /// replay attempt is visible even when it writes nothing.
    attempts: Mutex<Vec<Vec<u8>>>,
    writes: AtomicUsize,
    fail_after: usize,
    baud: u32,
}

struct FakePort {
    state: Arc<FakeState>,
}

impl FakePort {
    fn boxed(state: Arc<FakeState>) -> Box<dyn SerialPort> {
        state.live_ports.fetch_add(1, Ordering::SeqCst);
        state.ports_opened.fetch_add(1, Ordering::SeqCst);
        Box::new(FakePort { state })
    }
}

impl Drop for FakePort {
    fn drop(&mut self) {
        self.state.live_ports.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Read for FakePort {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.state.reads.fetch_add(1, Ordering::SeqCst);
        if self.state.fail_reads.load(Ordering::SeqCst) {
            return Err(io::Error::from(io::ErrorKind::BrokenPipe));
        }
        let mut incoming = self.state.incoming.lock().expect("incoming lock");
        if incoming.is_empty() {
            drop(incoming);
            std::thread::sleep(Duration::from_millis(10));
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        let take = buffer.len().min(incoming.len());
        for slot in &mut buffer[..take] {
            *slot = incoming.pop_front().expect("queued byte");
        }
        Ok(take)
    }
}

impl Write for FakePort {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.state.writes_started.fetch_add(1, Ordering::SeqCst);
        while self.state.block_writes.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.state
            .attempts
            .lock()
            .expect("attempts lock")
            .push(buffer.to_vec());
        let mut written = self.state.written.lock().expect("written lock");
        let room = self.state.fail_after.saturating_sub(written.len());
        if room == 0 {
            return Err(io::Error::other("injected serial write failure"));
        }
        let take = room.min(buffer.len());
        written.extend_from_slice(&buffer[..take]);
        self.state.writes.fetch_add(1, Ordering::SeqCst);
        Ok(take)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl SerialPort for FakePort {
    fn name(&self) -> Option<String> {
        Some("injected-fake-serial".into())
    }
    fn baud_rate(&self) -> serialport::Result<u32> {
        Ok(self.state.baud)
    }
    fn data_bits(&self) -> serialport::Result<DataBits> {
        Ok(DataBits::Eight)
    }
    fn flow_control(&self) -> serialport::Result<FlowControl> {
        Ok(FlowControl::None)
    }
    fn parity(&self) -> serialport::Result<Parity> {
        Ok(Parity::None)
    }
    fn stop_bits(&self) -> serialport::Result<StopBits> {
        Ok(StopBits::One)
    }
    fn timeout(&self) -> Duration {
        Duration::from_millis(50)
    }
    fn set_baud_rate(&mut self, _baud: u32) -> serialport::Result<()> {
        Ok(())
    }
    fn set_data_bits(&mut self, _bits: DataBits) -> serialport::Result<()> {
        Ok(())
    }
    fn set_flow_control(&mut self, _flow: FlowControl) -> serialport::Result<()> {
        Ok(())
    }
    fn set_parity(&mut self, _parity: Parity) -> serialport::Result<()> {
        Ok(())
    }
    fn set_stop_bits(&mut self, _bits: StopBits) -> serialport::Result<()> {
        Ok(())
    }
    fn set_timeout(&mut self, _timeout: Duration) -> serialport::Result<()> {
        Ok(())
    }
    fn write_request_to_send(&mut self, _level: bool) -> serialport::Result<()> {
        Ok(())
    }
    fn write_data_terminal_ready(&mut self, _level: bool) -> serialport::Result<()> {
        Ok(())
    }
    fn read_clear_to_send(&mut self) -> serialport::Result<bool> {
        Ok(false)
    }
    fn read_data_set_ready(&mut self) -> serialport::Result<bool> {
        Ok(false)
    }
    fn read_ring_indicator(&mut self) -> serialport::Result<bool> {
        Ok(false)
    }
    fn read_carrier_detect(&mut self) -> serialport::Result<bool> {
        Ok(false)
    }
    fn bytes_to_read(&self) -> serialport::Result<u32> {
        Ok(0)
    }
    fn bytes_to_write(&self) -> serialport::Result<u32> {
        Ok(0)
    }
    fn clear(&self, _buffer: ClearBuffer) -> serialport::Result<()> {
        Ok(())
    }
    fn try_clone(&self) -> serialport::Result<Box<dyn SerialPort>> {
        Ok(FakePort::boxed(Arc::clone(&self.state)))
    }
    fn set_break(&self) -> serialport::Result<()> {
        Ok(())
    }
    fn clear_break(&self) -> serialport::Result<()> {
        Ok(())
    }
}

#[test]
fn a_partial_serial_write_reports_uncertainty_and_is_never_replayed() {
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let device = SimulatedDevice::new();
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let state = Arc::new(FakeState {
        live_ports: AtomicUsize::new(0),
        ports_opened: AtomicUsize::new(0),
        incoming: Mutex::new(VecDeque::new()),
        fail_reads: AtomicBool::new(false),
        reads: AtomicUsize::new(0),
        block_writes: AtomicBool::new(false),
        writes_started: AtomicUsize::new(0),
        written: Mutex::new(Vec::new()),
        attempts: Mutex::new(Vec::new()),
        writes: AtomicUsize::new(0),
        fail_after: 4,
        baud: 115_200,
    });
    let factory_state = Arc::clone(&state);
    let factory: Arc<serial_nexus_core::device::SerialFactory> = Arc::new(move |_path, baud| {
        let _ = baud;
        Ok(FakePort::boxed(Arc::clone(&factory_state)))
    });
    install_serial_factory(Some(factory));

    // Opening validates the real PTY identity, then uses the injected I/O.
    owner
        .open(&device.path, Some(115_200), false)
        .expect("open real device through the injected I/O");

    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share");
    let remote = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("seam-remote".into()),
        Duration::from_secs(5),
    )
    .expect("pair");
    let opened = remote
        .open(&device.path, Some(115_200), false)
        .expect("remote open");

    let payload = b"PARTIAL-BYTES";
    let error = remote
        .write_bytes(
            opened.device_id,
            payload,
            Some(WaitSpec {
                lines: 1,
                timeout_ms: Some(3_000),
            }),
        )
        .expect_err("the injected partial write must fail");
    assert!(error.is_write_uncertain(), "{error:?}");
    assert!(
        error.to_string().contains("may already have reached"),
        "the failure must report uncertainty: {error}"
    );

    // Exactly the prefix left the client once; nothing was replayed. The
    // attempts list proves no second write attempt happened either.
    let written = state.written.lock().expect("written lock").clone();
    assert_eq!(written, b"PART", "written bytes: {written:?}");
    assert_eq!(state.writes.load(Ordering::SeqCst), 1);
    let attempts = state.attempts.lock().expect("attempts lock").clone();
    assert_eq!(
        attempts,
        vec![payload.to_vec(), payload[4..].to_vec()],
        "write_all's remainder call is the only other attempt"
    );

    // A non-waited write cannot claim success after the device failed.
    let late = remote.write_bytes(opened.device_id, b"late", None);
    assert!(late.is_err(), "a failed device must not accept more writes");
    let attempts_after = state.attempts.lock().expect("attempts lock").clone();
    assert_eq!(
        attempts_after, attempts,
        "a refused write must not reach the serial writer"
    );
    install_serial_factory(None);
}

#[test]
fn a_remote_write_cannot_be_admitted_after_stop_begins() {
    // A concurrent stop and remote write must not let the write execute after
    // stop returns. The engine holds its state lock while the serial factory
    // below sleeps, which widens the stop/enqueue window deterministically.
    let _guard = seam_lock().lock().expect("seam lock");

    struct SlowPort {
        writes: Arc<Mutex<Vec<u8>>>,
        baud: u32,
    }
    impl std::io::Read for SlowPort {
        fn read(&mut self, _buffer: &mut [u8]) -> std::io::Result<usize> {
            std::thread::sleep(Duration::from_millis(5));
            Err(std::io::Error::from(std::io::ErrorKind::TimedOut))
        }
    }
    impl std::io::Write for SlowPort {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.writes
                .lock()
                .expect("writes lock")
                .extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl SerialPort for SlowPort {
        fn name(&self) -> Option<String> {
            Some("slow".into())
        }
        fn baud_rate(&self) -> serialport::Result<u32> {
            Ok(self.baud)
        }
        fn data_bits(&self) -> serialport::Result<DataBits> {
            Ok(DataBits::Eight)
        }
        fn flow_control(&self) -> serialport::Result<FlowControl> {
            Ok(FlowControl::None)
        }
        fn parity(&self) -> serialport::Result<Parity> {
            Ok(Parity::None)
        }
        fn stop_bits(&self) -> serialport::Result<StopBits> {
            Ok(StopBits::One)
        }
        fn timeout(&self) -> Duration {
            Duration::from_millis(50)
        }
        fn set_baud_rate(&mut self, _baud: u32) -> serialport::Result<()> {
            Ok(())
        }
        fn set_data_bits(&mut self, _bits: DataBits) -> serialport::Result<()> {
            Ok(())
        }
        fn set_flow_control(&mut self, _flow: FlowControl) -> serialport::Result<()> {
            Ok(())
        }
        fn set_parity(&mut self, _parity: Parity) -> serialport::Result<()> {
            Ok(())
        }
        fn set_stop_bits(&mut self, _bits: StopBits) -> serialport::Result<()> {
            Ok(())
        }
        fn set_timeout(&mut self, _timeout: Duration) -> serialport::Result<()> {
            Ok(())
        }
        fn write_request_to_send(&mut self, _level: bool) -> serialport::Result<()> {
            Ok(())
        }
        fn write_data_terminal_ready(&mut self, _level: bool) -> serialport::Result<()> {
            Ok(())
        }
        fn read_clear_to_send(&mut self) -> serialport::Result<bool> {
            Ok(false)
        }
        fn read_data_set_ready(&mut self) -> serialport::Result<bool> {
            Ok(false)
        }
        fn read_ring_indicator(&mut self) -> serialport::Result<bool> {
            Ok(false)
        }
        fn read_carrier_detect(&mut self) -> serialport::Result<bool> {
            Ok(false)
        }
        fn bytes_to_read(&self) -> serialport::Result<u32> {
            Ok(0)
        }
        fn bytes_to_write(&self) -> serialport::Result<u32> {
            Ok(0)
        }
        fn clear(&self, _buffer: ClearBuffer) -> serialport::Result<()> {
            Ok(())
        }
        fn try_clone(&self) -> serialport::Result<Box<dyn SerialPort>> {
            Ok(Box::new(SlowPort {
                writes: Arc::clone(&self.writes),
                baud: self.baud,
            }))
        }
        fn set_break(&self) -> serialport::Result<()> {
            Ok(())
        }
        fn clear_break(&self) -> serialport::Result<()> {
            Ok(())
        }
    }

    let core = core();
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let shared = SimulatedDevice::new();
    let blocker = SimulatedDevice::new();
    let writes: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let writes_for_factory = Arc::clone(&writes);
    let block_path = blocker.path.clone();
    let factory: Arc<serial_nexus_core::device::SerialFactory> = Arc::new(move |path, baud| {
        if path == block_path {
            // Open holds the engine state lock; sleeping here widens the
            // window between stop's epoch bump and its session teardown.
            std::thread::sleep(Duration::from_millis(400));
        }
        Ok(Box::new(SlowPort {
            writes: Arc::clone(&writes_for_factory),
            baud,
        }))
    });
    install_serial_factory(Some(factory));

    owner
        .open(&shared.path, Some(115_200), false)
        .expect("open shared");
    let info = owner
        .start_sharing(bind(), vec![shared.path.clone()])
        .expect("start");
    let human = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("race-remote".into()),
        Duration::from_secs(5),
    )
    .expect("pair");
    let opened = human.open(&shared.path, None, false).expect("open");

    // Hold the engine state lock by opening the blocker device.
    let blocker_client = connect(&core.socket, ClientInfo::human("blocker"));
    let blocker_path = blocker.path.clone();
    let opening = std::thread::spawn(move || {
        blocker_client
            .open(&blocker_path, Some(115_200), false)
            .ok();
        blocker_client
    });
    std::thread::sleep(Duration::from_millis(60));

    let stop_thread = std::thread::spawn(move || owner.stop_sharing());
    std::thread::sleep(Duration::from_millis(60));
    let result = human.write_bytes(opened.device_id, b"AFTER-REVOKE", None);
    let stop_result = stop_thread.join().expect("stop thread");
    let _blocker_client = opening.join().expect("opening thread");
    assert!(
        stop_result.is_ok(),
        "stop itself must succeed: {stop_result:?}"
    );
    assert!(
        result.is_err(),
        "a write admitted after stop began must be refused"
    );
    assert!(
        !String::from_utf8_lossy(&writes.lock().expect("writes lock")).contains("AFTER-REVOKE"),
        "a revoked remote write reached the device"
    );
    install_serial_factory(None);
}

#[test]
fn discovery_and_events_revalidate_a_stale_shared_identity() {
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let directory = TempDir::new().expect("tempdir");
    let path = directory.path().join("device-node");
    std::fs::write(&path, b"").expect("node");
    let path_text = path.to_string_lossy().into_owned();
    let lister_path = path_text.clone();
    let lister: Arc<serial_nexus_core::enumerate::PortLister> = Arc::new(move || {
        vec![PortInfo {
            path: lister_path.clone(),
            description: Some("injected file node".into()),
        }]
    });
    install_port_lister(Some(lister));
    let state = Arc::new(FakeState {
        live_ports: AtomicUsize::new(0),
        ports_opened: AtomicUsize::new(0),
        incoming: Mutex::new(VecDeque::new()),
        fail_reads: AtomicBool::new(false),
        reads: AtomicUsize::new(0),
        block_writes: AtomicBool::new(false),
        writes_started: AtomicUsize::new(0),
        written: Mutex::new(Vec::new()),
        attempts: Mutex::new(Vec::new()),
        writes: AtomicUsize::new(0),
        fail_after: usize::MAX,
        baud: 115_200,
    });
    let factory_state = Arc::clone(&state);
    let factory: Arc<serial_nexus_core::device::SerialFactory> = Arc::new(move |_path, baud| {
        let _ = baud;
        Ok(FakePort::boxed(Arc::clone(&factory_state)))
    });
    install_serial_factory(Some(factory));

    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let info = owner
        .start_sharing(bind(), vec![path_text.clone()])
        .expect("share injected node");
    let remote = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("stale-identity".into()),
        Duration::from_secs(5),
    )
    .expect("pair");
    assert!(remote
        .list_devices()
        .expect("list")
        .devices
        .iter()
        .any(|entry| entry.path == path_text));
    let opened = remote
        .open(&path_text, Some(115_200), false)
        .expect("open injected node");
    let events = remote.subscribe();
    let waiting = remote.clone();
    let wait_id = opened.device_id;
    let waiting = std::thread::spawn(move || {
        waiting.write_bytes(
            wait_id,
            b"WAIT-FOR-EXPIRY\n",
            Some(serial_nexus_protocol::WaitSpec {
                lines: 1,
                timeout_ms: Some(3_000),
            }),
        )
    });
    std::thread::sleep(Duration::from_millis(100));

    // Replace the pinned node. Discovery and event delivery must notice.
    std::fs::remove_file(&path).expect("unlink");
    std::fs::write(&path, b"replacement").expect("replacement");
    // Event delivery must revalidate on its own, without a preceding
    // discovery request expiring the instance first.
    state
        .incoming
        .lock()
        .expect("incoming lock")
        .extend(b"POST-REPLACEMENT\n");
    std::thread::sleep(Duration::from_millis(250));
    let mut saw_closed = false;
    while let Ok(event) = events.try_recv() {
        if matches!(event, serial_nexus_protocol::Event::DeviceClosed { .. }) {
            saw_closed = true;
        }
        assert!(
            !matches!(event, serial_nexus_protocol::Event::DeviceOutput { .. }),
            "event delivery must not expose data after identity expiry: {event:?}"
        );
    }
    assert!(saw_closed, "expiry must announce DeviceClosed");
    assert!(
        !remote
            .list_devices()
            .expect("list after replacement")
            .devices
            .iter()
            .any(|entry| entry.path == path_text),
        "discovery must expire a stale identity"
    );
    let started = Instant::now();
    let wait_result = waiting.join().expect("wait thread");
    assert!(
        wait_result.is_err(),
        "expiry must cancel the pending waiter"
    );
    assert!(
        started.elapsed() < Duration::from_millis(1_500),
        "the waiter was not cancelled by expiry: {wait_result:?}"
    );
    assert!(remote.write_bytes(opened.device_id, b"late", None).is_err());
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn a_failed_devices_stalled_writer_does_not_block_healthy_output() {
    use std::collections::HashMap;

    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let first = SimulatedDevice::new();
    let second = SimulatedDevice::new();
    let paths = vec![first.path.clone(), second.path.clone()];
    let lister_paths = paths.clone();
    let lister: Arc<serial_nexus_core::enumerate::PortLister> = Arc::new(move || {
        lister_paths
            .iter()
            .map(|path| PortInfo {
                path: path.clone(),
                description: Some("injected isolation node".into()),
            })
            .collect()
    });
    install_port_lister(Some(lister));

    let make_state = || {
        Arc::new(FakeState {
            live_ports: AtomicUsize::new(0),
            ports_opened: AtomicUsize::new(0),
            incoming: Mutex::new(VecDeque::new()),
            fail_reads: AtomicBool::new(false),
            reads: AtomicUsize::new(0),
            block_writes: AtomicBool::new(false),
            writes_started: AtomicUsize::new(0),
            written: Mutex::new(Vec::new()),
            attempts: Mutex::new(Vec::new()),
            writes: AtomicUsize::new(0),
            fail_after: usize::MAX,
            baud: 115_200,
        })
    };
    let first_state = make_state();
    let second_state = make_state();
    let mut states: HashMap<String, Arc<FakeState>> = HashMap::new();
    states.insert(first.path.clone(), Arc::clone(&first_state));
    states.insert(second.path.clone(), Arc::clone(&second_state));
    let factory: Arc<serial_nexus_core::device::SerialFactory> = Arc::new(move |path, baud| {
        let _ = baud;
        let state = states.get(path).expect("known test device");
        Ok(FakePort::boxed(Arc::clone(state)))
    });
    install_serial_factory(Some(factory));

    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let info = owner
        .start_sharing(bind(), paths.clone())
        .expect("share two devices");
    let remote = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("isolation".into()),
        Duration::from_secs(5),
    )
    .expect("pair");
    let first_open = remote
        .open(&first.path, Some(115_200), false)
        .expect("first");
    let second_open = remote
        .open(&second.path, Some(115_200), false)
        .expect("second");

    second_state
        .incoming
        .lock()
        .expect("incoming lock")
        .extend(b"BEFORE\n");
    wait_until(Duration::from_secs(2), || {
        remote
            .read(second_open.device_id, Some(10))
            .map(|read| read.lines.iter().any(|line| line.text.contains("BEFORE")))
            .unwrap_or(false)
    });

    // Stall the first writer, then fail its reader. The dispatcher must not
    // wait for that writer before processing the healthy device.
    first_state.block_writes.store(true, Ordering::SeqCst);
    remote
        .write_bytes(first_open.device_id, b"stalled", None)
        .expect("queue stalled write");
    remote
        .write_bytes(first_open.device_id, b"QUEUED-MUST-DROP", None)
        .expect("queue write behind the stalled one");
    first_state.fail_reads.store(true, Ordering::SeqCst);
    // Wait until the failed device has been removed; the dispatcher may still
    // be joining its stalled writer.
    wait_until(Duration::from_secs(2), || {
        owner
            .list_devices()
            .map(|devices| {
                devices
                    .devices
                    .iter()
                    .all(|device| !(device.path == first.path && device.open))
            })
            .unwrap_or(false)
    });
    second_state
        .incoming
        .lock()
        .expect("incoming lock")
        .extend(b"AFTER\n");
    wait_until(Duration::from_secs(3), || {
        remote
            .read(second_open.device_id, Some(10))
            .map(|read| read.lines.iter().any(|line| line.text.contains("AFTER")))
            .unwrap_or(false)
    });
    first_state.block_writes.store(false, Ordering::SeqCst);
    // Both I/O threads drop their FakePort clones only after the cleanup
    // thread joins the writer, i.e. after it has processed the whole queue.
    wait_until(Duration::from_secs(3), || {
        first_state.live_ports.load(Ordering::SeqCst) == 0
    });
    let written =
        String::from_utf8_lossy(&first_state.written.lock().expect("written lock")).into_owned();
    assert!(
        !written.contains("QUEUED-MUST-DROP"),
        "a queued remote write ran after reader failure: {written}"
    );
    install_serial_factory(None);
    install_port_lister(None);
}

fn watched_serial() -> Arc<FakeState> {
    Arc::new(FakeState {
        live_ports: AtomicUsize::new(0),
        ports_opened: AtomicUsize::new(0),
        incoming: Mutex::new(VecDeque::from(b"unread marker\n".to_vec())),
        fail_reads: AtomicBool::new(false),
        reads: AtomicUsize::new(0),
        block_writes: AtomicBool::new(false),
        writes_started: AtomicUsize::new(0),
        written: Mutex::new(Vec::new()),
        attempts: Mutex::new(Vec::new()),
        writes: AtomicUsize::new(0),
        fail_after: usize::MAX,
        baud: 115_200,
    })
}

fn discover(path: &str) {
    let path = path.to_owned();
    install_port_lister(Some(Arc::new(move || {
        vec![PortInfo {
            path: path.clone(),
            description: None,
        }]
    })));
}

#[test]
fn an_unstopped_matching_epoch_client_record_is_denied_when_its_session_is_not_active() {
    use serial_nexus_core::{
        engine::Engine,
        share::{self, ShareLimits},
    };
    use serial_nexus_protocol::{
        ClientKind, CompactAuth, CompactKey, ErrorCode, Request, ShareStartParams,
    };
    let _guard = seam_lock().lock().expect("seam lock");
    let dir = TempDir::new().expect("tempdir");
    let (shutdown, _) = crossbeam_channel::unbounded();
    let engine = Engine::new(Default::default(), dir.path().join("unused.sock"), shutdown);
    let prepared = share::prepare(
        1,
        &ShareStartParams {
            bind: bind(),
            devices: Vec::new(),
            expected: Default::default(),
        },
        Vec::new(),
        ShareLimits::default(),
        CompactKey::generate().expect("key"),
        Arc::new(Mutex::new(CompactAuth::new())),
        1,
    )
    .expect("real prepared live session");
    let session = prepared.session;
    let (tx, _) = crossbeam_channel::unbounded();
    let id = engine.register_remote_client(
        tx,
        Arc::clone(&session),
        ClientKind::Human,
        None,
        Some(session.epoch()),
    );
    assert!(
        !session.is_stopped(),
        "inactive-session test accidentally used stopped session"
    );
    let result = engine.handle_remote(id, Request::ListDevices);
    assert!(
        result
            .as_ref()
            .err()
            .is_some_and(|error| error.code == ErrorCode::PermissionDenied),
        "matching epoch and live record bypassed active session identity"
    );
    assert!(
        !session.is_stopped(),
        "request stopped session instead of testing identity"
    );
    // A merely-present active session is not enough: exercise two distinct
    // simultaneously unstopped objects with MATCHING epochs and a live record.
    let (owner_tx, _owner_rx) = crossbeam_channel::unbounded();
    let owner_id = engine.register_client(owner_tx);
    assert!(
        engine
            .handle(
                owner_id,
                Request::Hello(serial_nexus_protocol::HelloParams {
                    client: serial_nexus_protocol::ClientInfo::human("active-owner"),
                    protocol: serial_nexus_protocol::PROTOCOL_VERSION,
                })
            )
            .is_ok(),
        "local owner setup"
    );
    let active = engine
        .handle(
            owner_id,
            Request::ShareStart(ShareStartParams {
                bind: bind(),
                devices: Vec::new(),
                expected: Default::default(),
            }),
        )
        .unwrap_or_else(|_| panic!("active session setup"));
    assert!(
        matches!(active, serial_nexus_protocol::ResponseData::ShareStarted(ref info) if info.session_id != session.id()),
        "test needs a different active session object"
    );
    assert!(
        !session.is_stopped() && session.epoch() == 1,
        "stale object must remain unstopped at matching epoch"
    );
    assert!(
        engine
            .handle_remote(id, Request::ListDevices)
            .is_err_and(|error| error.code == ErrorCode::PermissionDenied),
        "different active session was mistaken for captured object"
    );
    engine.unregister_client(id);
    engine.unregister_client(owner_id);
}

#[test]
fn a_live_active_session_record_with_a_mismatched_epoch_cannot_mutate_devices() {
    use serial_nexus_core::engine::Engine;
    use serial_nexus_protocol::{
        ClientKind, DeviceRef, ErrorCode, HelloParams, OpenParams, ReadParams, Request,
        ResponseData, ShareStartParams, WriteParams, PROTOCOL_VERSION,
    };
    let _guard = seam_lock().lock().expect("seam lock");
    let directory = TempDir::new().expect("tempdir");
    let device = SimulatedDevice::new();
    discover(&device.path);
    let serial = watched_serial();
    let factory = Arc::clone(&serial);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory)))
    })));
    let (shutdown, _) = crossbeam_channel::unbounded();
    let engine = Engine::new(
        Default::default(),
        directory.path().join("unused.sock"),
        shutdown,
    );
    let (owner_tx, _owner_rx) = crossbeam_channel::unbounded();
    let owner = engine.register_client(owner_tx);
    engine
        .handle(
            owner,
            Request::Hello(HelloParams {
                client: ClientInfo::human("epoch-owner"),
                protocol: PROTOCOL_VERSION,
            }),
        )
        .unwrap_or_else(|_| panic!("owner Hello"));
    engine
        .handle(
            owner,
            Request::ShareStart(ShareStartParams {
                bind: bind(),
                devices: vec![device.path.clone()],
                expected: Default::default(),
            }),
        )
        .unwrap_or_else(|_| panic!("start active session"));
    let session = engine.sharing_session().expect("active session");
    let (remote_tx, _remote_rx) = crossbeam_channel::unbounded();
    let remote = engine.register_remote_client(
        remote_tx,
        Arc::clone(&session),
        ClientKind::Ai,
        None,
        Some(session.epoch()),
    );
    let open = OpenParams {
        port: device.path.clone(),
        baud: Some(115_200),
        request_control: true,
    };
    engine
        .handle(owner, Request::Open(open.clone()))
        .unwrap_or_else(|_| panic!("local anchor Open"));
    let opened = match engine
        .handle_remote(remote, Request::Open(open.clone()))
        .unwrap_or_else(|_| panic!("matching epoch Open"))
    {
        ResponseData::Opened(opened) => opened,
        _ => panic!("Open response kind"),
    };
    let reference = DeviceRef {
        device_id: opened.device_id,
    };
    let before = match engine
        .handle(owner, Request::Status(reference.clone()))
        .unwrap_or_else(|_| panic!("baseline occupancy"))
    {
        ResponseData::Status(status) => status,
        _ => panic!("Status response kind"),
    };
    assert!(
        before.client_count == 2 && before.control.holder.is_some(),
        "live controller missing"
    );
    let writes = serial.writes_started.load(Ordering::SeqCst);
    engine.set_remote_client_epoch_for_test(remote, session.epoch() + 1);
    for request in [
        Request::ListDevices,
        Request::Open(open),
        Request::Close(reference.clone()),
        Request::Read(ReadParams {
            device_id: opened.device_id,
            lines: Some(10),
        }),
        Request::Status(reference.clone()),
        Request::Write(WriteParams {
            device_id: opened.device_id,
            data_b64: "Zm9yYmlkZGVu".into(),
            wait: None,
        }),
    ] {
        assert!(
            Arc::ptr_eq(&engine.sharing_session().expect("still active"), &session)
                && !session.is_stopped()
                && session.epoch() == 1,
            "epoch test lost its active unstopped session"
        );
        assert!(
            engine
                .handle_remote(remote, request)
                .is_err_and(|error| error.code == ErrorCode::PermissionDenied),
            "live active record bypassed epoch denial"
        );
        let after = match engine
            .handle(owner, Request::Status(reference.clone()))
            .unwrap_or_else(|_| panic!("occupancy after denial"))
        {
            ResponseData::Status(status) => status,
            _ => panic!("Status response kind"),
        };
        assert!(
            after.client_count == 2 && after.control.holder == before.control.holder,
            "denied stale epoch changed occupancy or control"
        );
        assert!(
            serial.writes_started.load(Ordering::SeqCst) == writes
                && serial.written.lock().expect("written").is_empty(),
            "stale epoch reached serial writer"
        );
    }
    // Restoring ONLY the epoch admits the same record: absence/identity checks
    // cannot explain the denials above. It still owns its original attachment.
    engine.set_remote_client_epoch_for_test(remote, session.epoch());
    assert!(
        engine
            .handle_remote(remote, Request::Status(reference))
            .is_ok(),
        "the same live record did not recover with its matching epoch"
    );
    engine.unregister_client(remote);
    engine.unregister_client(owner);
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn identity_replacement_after_preparation_aborts_quiescent_workers_without_io_or_events() {
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let directory = TempDir::new().expect("tempdir");
    let path = directory.path().join("node");
    std::fs::write(&path, b"").expect("node");
    let text = path.to_string_lossy().into_owned();
    discover(&text);
    let state = watched_serial();
    let factory = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory)))
    })));
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let info = owner
        .start_sharing(bind(), vec![text.clone()])
        .expect("share");
    let remote = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(3))
        .expect("remote");
    let events = owner.subscribe();
    let before = serial_nexus_core::device::activation_attempts_for_test();
    let (tx, rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    hooks::install_open_prepared_pause(tx, resume_rx);
    let opening = std::thread::spawn(move || remote.open(&text, None, false));
    rx.recv_timeout(Duration::from_secs(3))
        .expect("prepared before commit");
    assert!(
        state.live_ports.load(Ordering::SeqCst) == 2,
        "quiescent descriptors missing"
    );
    std::fs::remove_file(&path).expect("unlink checked identity");
    std::fs::write(&path, b"replacement").expect("replacement");
    resume_tx.send(()).expect("resume");
    assert!(
        opening.join().expect("opening").is_err(),
        "changed identity preparation committed"
    );
    assert!(
        serial_nexus_core::device::activation_attempts_for_test() == before,
        "changed identity activated workers"
    );
    assert!(
        state.live_ports.load(Ordering::SeqCst) == 0
            && state.reads.load(Ordering::SeqCst) == 0
            && state.writes_started.load(Ordering::SeqCst) == 0,
        "changed identity leaked workers or performed I/O"
    );
    assert!(
        state.incoming.lock().expect("input").len() == b"unread marker\n".len(),
        "changed identity consumed input"
    );
    assert!(
        events.try_iter().all(|event| event.device_id().is_none()),
        "aborted preparation emitted a device event"
    );
    owner.stop_sharing().expect("stop");
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn a_test_only_postpreparation_limit_refusal_aborts_without_activation_or_device_events() {
    use serial_nexus_client::ClientError;
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    use serial_nexus_protocol::ErrorCode;
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let device = SimulatedDevice::new();
    discover(&device.path);
    let state = watched_serial();
    let factory = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory)))
    })));
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share");
    let remote = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(3))
        .expect("remote");
    let events = owner.subscribe();
    let activations = serial_nexus_core::device::activation_attempts_for_test();
    let (prepared_tx, prepared_rx) = std::sync::mpsc::channel();
    let (commit_tx, commit_rx) = std::sync::mpsc::channel();
    hooks::install_open_prepared_pause(prepared_tx, commit_rx);
    let (aborted_tx, aborted_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    hooks::install_open_abort_done_pause(aborted_tx, finish_rx);
    let path = device.path.clone();
    let opening = std::thread::spawn(move || remote.open(&path, Some(115_200), false));
    prepared_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("real preparation reached");
    assert!(
        state.live_ports.load(Ordering::SeqCst) == 2,
        "prepared descriptors absent"
    );
    hooks::refuse_next_prepared_open_with_limit();
    commit_tx.send(()).expect("attempt limit-refused commit");
    aborted_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("abort cleanup completed");
    assert!(
        serial_nexus_core::device::activation_attempts_for_test() == activations,
        "limit refusal activated quiescent workers"
    );
    assert!(
        state.live_ports.load(Ordering::SeqCst) == 0
            && state.reads.load(Ordering::SeqCst) == 0
            && state.writes_started.load(Ordering::SeqCst) == 0,
        "limit refusal leaked a descriptor or performed I/O"
    );
    assert!(
        state.incoming.lock().expect("incoming").len() == b"unread marker\n".len(),
        "limit refusal consumed serial input"
    );
    assert!(
        events.try_iter().all(|event| event.device_id().is_none()),
        "limit-aborted preparation emitted device events"
    );
    // A second authentication and gated request must complete while abort
    // cleanup is paused. This observes cleanup outside the share gate.
    let observer = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(2))
        .expect("gate remains available during abort");
    assert!(
        observer
            .list_devices()
            .expect("gated observer request")
            .devices
            .iter()
            .all(|entry| !entry.open && entry.client_count == 0),
        "aborted device was published"
    );
    let checking = owner.clone();
    let checked_path = device.path.clone();
    let (checked_tx, checked_rx) = std::sync::mpsc::channel();
    let gate_writer = std::thread::spawn(move || {
        let result = checking.check_shared_devices(vec![checked_path]);
        checked_tx.send(result.is_ok()).ok();
        result
    });
    let writer_done_during_abort = checked_rx.recv_timeout(Duration::from_secs(2));
    finish_tx.send(()).expect("finish abort response");
    assert!(
        matches!(writer_done_during_abort, Ok(true)),
        "abort cleanup retained a read gate and blocked a sharing writer"
    );
    assert!(
        gate_writer.join().expect("gate writer").is_ok(),
        "check failed"
    );
    assert!(
        matches!(opening.join().expect("Open thread"),
        Err(ClientError::Server(error)) if error.code == ErrorCode::LimitExceeded),
        "test-only postpreparation limit did not return LimitExceeded"
    );
    // The response path flushes deferred events after the abort pause, so the
    // absence of a device event must be observed again through completion, not
    // only while the abort cleanup was still paused.
    // The abort's deferred flush runs before the remote reply, but the local
    // Unix handler and its reader deliver on other threads. A local gated
    // request fences those threads, then a bounded drain covers the delivery
    // window: a leaked device event must surface here.
    owner.list_devices().expect("local delivery fence");
    let deadline = Instant::now() + Duration::from_millis(750);
    loop {
        match events.try_recv() {
            Ok(event) => assert!(
                event.device_id().is_none(),
                "a limit-aborted preparation delivered a device event after its reply"
            ),
            Err(crossbeam_channel::TryRecvError::Empty) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(crossbeam_channel::TryRecvError::Empty) => break,
            Err(crossbeam_channel::TryRecvError::Disconnected) => break,
        }
    }
    owner.stop_sharing().expect("stop");
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn stalled_last_remote_detach_allows_refresh_and_stop_before_drain_finishes() {
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    let _guard = seam_lock().lock().expect("seam lock");
    for stop in [false, true] {
        let core = core();
        let owner = connect(&core.socket, ClientInfo::human("owner"));
        let device = SimulatedDevice::new();
        discover(&device.path);
        let state = watched_serial();
        state.incoming.lock().expect("incoming").clear();
        state.block_writes.store(true, Ordering::SeqCst);
        let factory = Arc::clone(&state);
        install_serial_factory(Some(Arc::new(move |_, _| {
            Ok(FakePort::boxed(Arc::clone(&factory)))
        })));
        let info = owner
            .start_sharing(bind(), vec![device.path.clone()])
            .expect("share");
        let remote =
            RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3)).expect("AI");
        let opened = remote
            .open(&device.path, None, true)
            .expect("remote-only control");
        remote
            .write_bytes(opened.device_id, b"executing", None)
            .expect("admitted write");
        wait_until(Duration::from_secs(3), || {
            state.writes_started.load(Ordering::SeqCst) == 1
        });
        let (detached_tx, detached_rx) = std::sync::mpsc::channel();
        let (drain_tx, drain_rx) = std::sync::mpsc::channel();
        hooks::install_before_detach_finish_pause(detached_tx, drain_rx);
        drop(remote);
        detached_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("last remote detached before drain");
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let transaction = std::thread::spawn(move || {
            let result = if stop {
                owner.stop_sharing().map(|_| ())
            } else {
                owner.rotate_share_keys().map(|_| ())
            };
            done_tx.send(result.is_ok()).ok();
            owner
        });
        drain_tx.send(()).expect("allow stalled drain concurrently");
        let done = done_rx.recv_timeout(Duration::from_secs(3));
        let retained = state.live_ports.load(Ordering::SeqCst) != 0;
        state.block_writes.store(false, Ordering::SeqCst);
        assert!(
            matches!(done, Ok(true)),
            "writer transaction blocked behind last-remote drain"
        );
        assert!(retained, "stalled executing write was not still draining");
        let owner = transaction.join().expect("transaction");
        wait_until(Duration::from_secs(3), || {
            state.live_ports.load(Ordering::SeqCst) == 0
        });
        assert!(
            owner.sharing_status().expect("reservations").remote_clients == 0,
            "last detach retained reservations"
        );
        if !stop {
            owner.stop_sharing().expect("stop");
        }
        install_serial_factory(None);
        install_port_lister(None);
    }
}

#[test]
fn owner_loss_revokes_before_the_stalled_last_remote_drain_finishes() {
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let device = SimulatedDevice::new();
    discover(&device.path);
    let state = watched_serial();
    state.incoming.lock().expect("incoming").clear();
    state.block_writes.store(true, Ordering::SeqCst);
    let factory = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory)))
    })));
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share");
    let remote = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3))
        .expect("AI control holder");
    let opened = remote
        .open(&device.path, None, true)
        .expect("remote-only control");
    remote
        .write_bytes(opened.device_id, b"executing", None)
        .expect("admitted write");
    wait_until(Duration::from_secs(3), || {
        state.writes_started.load(Ordering::SeqCst) == 1
    });
    let (detached_tx, detached_rx) = std::sync::mpsc::channel();
    let (drain_tx, drain_rx) = std::sync::mpsc::channel();
    hooks::install_before_detach_finish_pause(detached_tx, drain_rx);
    drop(remote);
    detached_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("last remote detached before drain");
    // Owner EOF, not an explicit ShareStop: the listener must close and the
    // session must be revoked while the last attachment's drain is stalled.
    drop(owner);
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut refused = false;
    while Instant::now() < deadline && !refused {
        refused = std::net::TcpStream::connect_timeout(&info.bind, Duration::from_millis(200))
            .is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionRefused);
        if !refused {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let retained = state.live_ports.load(Ordering::SeqCst) != 0;
    drain_tx.send(()).expect("allow stalled drain to finish");
    state.block_writes.store(false, Ordering::SeqCst);
    assert!(
        refused,
        "owner loss did not close the listener before the drain"
    );
    assert!(
        retained,
        "the stalled write had already finished; race not exercised"
    );
    wait_until(Duration::from_secs(3), || {
        state.live_ports.load(Ordering::SeqCst) == 0
    });
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn queued_ai_writes_are_revoked_while_local_attachment_keeps_writer_open() {
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let device = SimulatedDevice::new();
    let state = watched_serial();
    state.incoming.lock().expect("incoming").clear();
    state.block_writes.store(true, Ordering::SeqCst);
    let factory = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory)))
    })));
    let anchor = owner.open(&device.path, None, false).expect("local anchor");
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share");
    let ai = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3)).expect("AI");
    ai.open(&device.path, None, true).expect("AI control");
    ai.write_bytes(anchor.device_id, b"executing", None)
        .expect("first admitted");
    wait_until(Duration::from_secs(3), || {
        state.writes_started.load(Ordering::SeqCst) == 1
    });
    ai.write_bytes(anchor.device_id, b"forbidden queued", None)
        .expect("second admitted behind blocked writer");
    let next = owner.rotate_share_keys().expect("Refresh blocked writer");
    let status = owner.status(anchor.device_id).expect("local remains");
    assert!(
        status.client_count == 1 && status.control.holder.is_none(),
        "Refresh retained AI occupancy/control"
    );
    assert!(
        state.writes_started.load(Ordering::SeqCst) == 1,
        "queued remote write started while blocked"
    );
    state.block_writes.store(false, Ordering::SeqCst);
    let fresh = RemoteClient::connect(&next.host, &next.ai, None, Duration::from_secs(3))
        .expect("fresh AI");
    fresh.open(&device.path, None, true).expect("fresh control");
    fresh
        .write_bytes(anchor.device_id, b"fresh", None)
        .expect("fresh admitted");
    wait_until(Duration::from_secs(3), || {
        state.written.lock().expect("sink").ends_with(b"fresh")
    });
    assert!(
        *state.written.lock().expect("sink") == b"executingfresh",
        "revoked queued bytes reached serial sink"
    );
    owner.stop_sharing().expect("stop");
    owner.close(anchor.device_id).expect("close local");
    install_serial_factory(None);
}

#[test]
fn real_remote_commits_acquire_the_gate_once() {
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let device = SimulatedDevice::new();
    discover(&device.path);
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share unopened device");
    let remote = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(5))
        .expect("remote");
    let (tx, rx) = std::sync::mpsc::channel();
    hooks::observe_next_request(tx);
    let opened = remote.open(&device.path, None, false).expect("fresh Open");
    assert!(
        rx.recv_timeout(Duration::from_secs(3))
            .expect("fresh commit count")
            == (1, false),
        "fresh Open did not use one commit guard"
    );
    for action in 0..3 {
        let (tx, rx) = std::sync::mpsc::channel();
        hooks::observe_next_request(tx);
        match action {
            0 => {
                remote
                    .open(&device.path, None, false)
                    .expect("event-emitting join");
            }
            1 => {
                remote.list_devices().expect("ListDevices");
            }
            _ => {
                remote
                    .write_bytes(opened.device_id, b"once", None)
                    .expect("Write");
            }
        }
        assert!(
            rx.recv_timeout(Duration::from_secs(3))
                .expect("commit count")
                == (1, false),
            "helper did not use one commit guard"
        );
    }
    owner.stop_sharing().expect("stop");
    install_port_lister(None);
}

#[test]
fn concurrent_first_local_remote_and_alias_preparations_publish_one_instance() {
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    let _guard = seam_lock().lock().expect("seam lock");
    for local_first in [false, true] {
        for alias in [false, true] {
            let core = core();
            let dir = TempDir::new().expect("tempdir");
            let node = dir.path().join("node");
            std::fs::write(&node, b"").expect("node");
            let canonical = node.to_string_lossy().into_owned();
            let link = dir.path().join("alias");
            std::os::unix::fs::symlink(&node, &link).expect("alias");
            let alternate = if alias {
                link.to_string_lossy().into_owned()
            } else {
                canonical.clone()
            };
            discover(&canonical);
            let state = watched_serial();
            state.incoming.lock().expect("incoming").clear();
            let factory = Arc::clone(&state);
            let opens = Arc::new(AtomicUsize::new(0));
            let seen = Arc::clone(&opens);
            install_serial_factory(Some(Arc::new(move |_, _| {
                seen.fetch_add(1, Ordering::SeqCst);
                Ok(FakePort::boxed(Arc::clone(&factory)))
            })));
            let owner = connect(&core.socket, ClientInfo::human("owner"));
            let local = connect(&core.socket, ClientInfo::human("local"));
            let info = owner
                .start_sharing(bind(), vec![canonical.clone()])
                .expect("share unopened");
            let remote =
                RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(5))
                    .expect("remote");
            let (reached_tx, reached_rx) = std::sync::mpsc::channel();
            let (resume_tx, resume_rx) = std::sync::mpsc::channel();
            hooks::install_open_prepared_pause(reached_tx, resume_rx);
            let first_local = local.clone();
            let first_remote = remote.clone();
            let first = std::thread::spawn(move || {
                if local_first {
                    first_local.open(&canonical, None, false)
                } else {
                    first_remote.open(&canonical, None, false)
                }
            });
            reached_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("first real serial preparation");
            let (entered_tx, entered_rx) = std::sync::mpsc::channel();
            let (contend_tx, contend_rx) = std::sync::mpsc::channel();
            hooks::install_open_path_wait_pause(entered_tx, contend_rx);
            let second = std::thread::spawn(move || {
                if local_first {
                    remote.open(&alternate, None, false)
                } else {
                    local.open(&alternate, None, false)
                }
            });
            entered_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("second engine path preparation contends");
            contend_tx
                .send(())
                .expect("second attempts retained path lock");
            resume_tx.send(()).expect("release preparation");
            let first = first.join().expect("first caller").expect("first open");
            let second = second.join().expect("second caller").expect("second join");
            assert!(
                first.device_id == second.device_id,
                "competing preparations published different instances"
            );
            assert!(
                opens.load(Ordering::SeqCst) == 1,
                "competing preparation opened a second descriptor"
            );
            let status = owner
                .open(node.to_string_lossy().into_owned(), None, false)
                .expect("inspect instance");
            wait_until(Duration::from_secs(3), || {
                owner
                    .status(status.device_id)
                    .expect("occupancy")
                    .client_count
                    == 1
            });
            owner.stop_sharing().expect("stop");
            install_serial_factory(None);
            install_port_lister(None);
        }
    }
}

#[test]
fn expiry_work_cannot_be_drained_by_an_unrelated_connection_before_guard_release() {
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("node");
    std::fs::write(&path, b"").expect("node");
    let path_text = path.to_string_lossy().into_owned();
    discover(&path_text);
    let state = watched_serial();
    state.incoming.lock().expect("incoming").clear();
    let factory = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory)))
    })));
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let unrelated = connect(&core.socket, ClientInfo::human("unrelated"));
    let info = owner
        .start_sharing(bind(), vec![path_text.clone()])
        .expect("share");
    let remote =
        RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(5)).expect("AI");
    let opened = remote
        .open(&path_text, None, true)
        .expect("remote-only open");
    let events = owner.subscribe();
    std::fs::remove_file(&path).expect("unlink");
    std::fs::write(&path, b"new node").expect("replace");
    let (reached_tx, reached_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    hooks::install_expiry_queued_pause(reached_tx, release_rx);
    let expiring = std::thread::spawn(move || remote.status(opened.device_id));
    reached_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("expiry queued while gated");
    let (spawn_tx, spawn_rx) = std::sync::mpsc::channel();
    hooks::fail_next_cleanup_spawn(spawn_tx);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let (finish_tx, finish_rx) = std::sync::mpsc::channel();
    hooks::install_unregister_done_pause(done_tx, finish_rx);
    drop(unrelated);
    done_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("unrelated cleanup attempted both flushes");
    let premature_spawn = spawn_rx.try_recv().is_ok();
    let premature_event = events.try_iter().any(|event| matches!(event,
        serial_nexus_protocol::Event::ClientLeft { device_id, .. }
        | serial_nexus_protocol::Event::DeviceClosed { device_id, .. } if device_id == opened.device_id));
    finish_tx.send(()).expect("finish unrelated cleanup");
    release_tx.send(()).expect("release originating guard");
    assert!(
        expiring.join().expect("expiry request").is_err(),
        "changed node was authorized"
    );
    assert!(
        !premature_spawn,
        "another thread started gated expiry joins"
    );
    assert!(
        !premature_event,
        "another thread emitted gated expiry events"
    );
    spawn_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("post-release cleanup attempted");
    // The intentional one-shot spawn refusal preserves ownership for retry.
    let retry = connect(&core.socket, ClientInfo::human("retry"));
    drop(retry);
    wait_until(Duration::from_secs(3), || {
        state.live_ports.load(Ordering::SeqCst) == 0
    });
    owner.stop_sharing().expect("stop");
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn refresh_or_uncheck_during_serial_preparation_leaves_no_read_or_attachment() {
    use serial_nexus_core::device::{activation_attempts_for_test, observe_real_serial_for_test};
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    use serial_nexus_protocol::Role;
    let _guard = seam_lock().lock().expect("seam lock");
    for action in ["refresh", "uncheck", "handover"] {
        let core = core();
        let owner = connect(&core.socket, ClientInfo::human("owner"));
        let mut a = SimulatedDevice::new();
        let mut b = SimulatedDevice::new();
        discover(&b.path);
        // An independent descriptor observes actual PTY settings and retained input.
        let mut probe = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&b.path)
            .expect("PTY observer");
        let before = nix::sys::termios::tcgetattr(&probe).expect("original termios");
        let local_a = owner.open(&a.path, None, false).expect("local A");
        let info = owner
            .start_sharing(bind(), vec![a.path.clone(), b.path.clone()])
            .expect("share A and B");
        let old = RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(5))
            .expect("old AI");
        let controlled = old.open(&a.path, None, true).expect("old AI takes A");
        assert!(
            controlled.role == Role::Controller,
            "old AI did not hold control of A"
        );

        let events = owner.subscribe();
        install_serial_factory(None);
        let state = observe_real_serial_for_test(b.path.clone());
        let activations = activation_attempts_for_test();
        let (prep_tx, prep_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        let (abort_tx, abort_rx) = std::sync::mpsc::channel();
        let (finish_tx, finish_rx) = std::sync::mpsc::channel();
        let (prepared_tx, prepared_rx) = std::sync::mpsc::channel();
        let (commit_tx, commit_rx) = std::sync::mpsc::channel();
        hooks::install_open_prepared_pause(prepared_tx, commit_rx);
        hooks::install_open_preparation_pause(prep_tx, resume_rx);
        hooks::install_open_abort_done_pause(abort_tx, finish_rx);
        let path = b.path.clone();
        let opening = std::thread::spawn(move || old.open(&path, None, false));
        prep_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("real preparation barrier");
        if action == "handover" {
            resume_tx
                .send(())
                .expect("finish serial preparation before handover");
            prepared_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("fully prepared before handover");
        }
        let fresh = if action != "uncheck" {
            let refreshed = if action == "refresh" {
                owner.rotate_share_keys().expect("Refresh during prepare")
            } else {
                let prepared = owner
                    .prepare_share_rebind_expected(
                        bind(),
                        vec![a.path.clone(), b.path.clone()],
                        Default::default(),
                    )
                    .expect("prepare handover during serial prepare");
                owner
                    .commit_share_rebind(prepared.token)
                    .expect("handover during prepare")
            };
            let released = owner
                .status(local_a.device_id)
                .expect("A remains locally open");
            assert!(
                released.client_count == 1 && released.control.holder.is_none(),
                "old AI retained occupancy after Refresh"
            );
            let ai =
                RemoteClient::connect(&refreshed.host, &refreshed.ai, None, Duration::from_secs(5))
                    .expect("new AI");
            let reacquired = ai.open(&a.path, None, true).expect("new AI takes A");
            assert!(
                reacquired.role == Role::Controller,
                "new AI cannot take A before stale Open is released"
            );
            ai.write_bytes(reacquired.device_id, b"new controller", None)
                .expect("fresh write");
            assert!(
                a.read_n(14, Duration::from_secs(2)) == b"new controller",
                "fresh write did not reach A"
            );
            Some(ai)
        } else {
            owner
                .uncheck_shared_devices(vec![b.path.clone()])
                .expect("uncheck during prepare");
            None
        };
        if action != "handover" {
            resume_tx.send(()).expect("release preparation");
            prepared_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("quiescent preparation complete");
        }
        assert!(
            activation_attempts_for_test() == activations,
            "preparation activated workers before commit"
        );
        let configured = nix::sys::termios::tcgetattr(&probe).expect("configured termios");
        assert!(configured != before, "real PTY termios was not configured");
        assert!(
            !configured
                .local_flags
                .contains(nix::sys::termios::LocalFlags::ICANON)
                && !configured
                    .local_flags
                    .contains(nix::sys::termios::LocalFlags::ECHO),
            "real PTY was not made raw"
        );
        use std::os::fd::AsRawFd;
        // SAFETY: ioctl writes one integer for this live independent PTY fd.
        let mut exclusive: libc::c_int = 0;
        assert!(
            unsafe { libc::ioctl(probe.as_raw_fd(), libc::TIOCGEXCL, &mut exclusive) } == 0
                && exclusive == 1,
            "real PTY exclusivity missing"
        );
        assert!(
            unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0,
            "real preparation did not retain flock"
        );
        b.write(b"unread marker\n");
        assert!(
            state.reads.load(Ordering::SeqCst) == 0 && state.writes.load(Ordering::SeqCst) == 0,
            "quiescent preparation performed serial I/O"
        );
        assert!(
            !owner
                .list_devices()
                .expect("prepared list")
                .devices
                .iter()
                .any(|entry| entry.path == b.path && (entry.open || entry.client_count != 0)),
            "preparation published occupancy before commit"
        );
        commit_tx.send(()).expect("release stale commit");
        abort_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("prepared workers joined on commit refusal");
        assert!(
            activation_attempts_for_test() == activations,
            "stale preparation attempted activation"
        );
        assert!(
            state.reads.load(Ordering::SeqCst) == 0,
            "stale preparation read serial bytes"
        );
        assert!(
            state.writes.load(Ordering::SeqCst) == 0,
            "stale preparation wrote serial bytes"
        );
        // The actual queued input survives abort, not merely a fake queue.
        let mut retained = [0u8; 14];
        nix::fcntl::fcntl(
            probe.as_raw_fd(),
            nix::fcntl::FcntlArg::F_SETFL(nix::fcntl::OFlag::O_NONBLOCK),
        )
        .expect("nonblocking probe");
        let count = probe.read(&mut retained).expect("retained PTY input");
        assert!(
            count == 14 && &retained == b"unread marker\n",
            "prepared input was consumed"
        );
        assert!(
            unsafe { libc::ioctl(probe.as_raw_fd(), libc::TIOCGEXCL, &mut exclusive) } == 0
                && exclusive == 0,
            "aborted preparation retained exclusivity"
        );
        assert!(
            unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
            "aborted preparation retained flock"
        );
        assert!(
            unsafe { libc::flock(probe.as_raw_fd(), libc::LOCK_UN) } == 0,
            "unlock probe"
        );
        assert!(
            !owner
                .list_devices()
                .expect("list")
                .devices
                .iter()
                .any(|entry| entry.path == b.path && (entry.open || entry.client_count != 0)),
            "stale preparation published engine occupancy"
        );
        assert!(
            owner.sharing_status().expect("status").remote_clients == 1,
            "revocation or late cleanup changed unexpected reservations"
        );
        owner
            .check_shared_devices(vec![b.path.clone()])
            .expect("writer gate available after abort joins");
        assert!(
            events
                .try_iter()
                .all(|event| event.device_id().is_none_or(|id| id == local_a.device_id)),
            "aborted preparation emitted an event for another device"
        );
        finish_tx.send(()).expect("release failed open response");
        assert!(
            opening.join().expect("open request thread").is_err(),
            "stale open succeeded"
        );
        if let Some(fresh) = fresh {
            assert!(
                fresh.status(local_a.device_id).is_ok(),
                "late old client cleanup detached fresh AI"
            );
        }
        owner.stop_sharing().expect("stop");
        install_serial_factory(None);
        install_port_lister(None);
    }
}

#[test]
fn commit_fresh_removes_the_device_and_joins_workers_after_either_activation_failure() {
    use serial_nexus_client::ClientError;
    use serial_nexus_core::device::{
        activation_attempts_for_test, fail_worker_before_activation_for_test, ActivationFault,
    };
    use serial_nexus_protocol::ErrorCode;
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let device = SimulatedDevice::new();
    discover(&device.path);
    let state = watched_serial();
    let factory_state = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory_state)))
    })));
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share unopened device");
    let remote = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(5))
        .expect("remote");
    for fault in [ActivationFault::Reader, ActivationFault::Writer] {
        let before = activation_attempts_for_test();
        let (cleanup_tx, cleanup_rx) = std::sync::mpsc::channel();
        let (resume_tx, resume_rx) = std::sync::mpsc::channel();
        serial_nexus_core::engine::lifecycle_test_hooks::install_activation_cleanup_pause(
            cleanup_tx, resume_rx,
        );
        fail_worker_before_activation_for_test(fault);
        let opening_client = remote.clone();
        let path = device.path.clone();
        let opening = std::thread::spawn(move || opening_client.open(&path, None, false));
        cleanup_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("activation rollback before worker join");
        let retained = state.live_ports.load(Ordering::SeqCst) > 0;
        let (checked_tx, checked_rx) = std::sync::mpsc::channel();
        let checking_owner = owner.clone();
        let path = device.path.clone();
        let checking = std::thread::spawn(move || {
            let result = checking_owner.check_shared_devices(vec![path]);
            checked_tx.send(result.is_ok()).ok();
        });
        let gate_reused = checked_rx.recv_timeout(Duration::from_secs(3));
        resume_tx.send(()).expect("release activation rollback");
        checking.join().expect("writer gate reuse thread");
        let result = opening.join().expect("failed Open thread");
        assert!(
            retained,
            "rollback did not own the surviving worker before join"
        );
        assert!(
            matches!(gate_reused, Ok(true)),
            "activation rollback retained gate across worker join"
        );
        assert!(
            matches!(result, Err(ClientError::Server(error)) if error.code == ErrorCode::Internal && error.message == "an I/O worker exited before activation"),
            "real engine activation failure did not refuse Open"
        );
        assert!(
            activation_attempts_for_test() == before + 1,
            "commit never attempted activation"
        );
        assert!(
            state.live_ports.load(Ordering::SeqCst) == 0,
            "failed activation leaked the surviving worker"
        );
        assert!(
            !owner
                .list_devices()
                .expect("list")
                .devices
                .iter()
                .any(|entry| entry.path == device.path && (entry.open || entry.client_count != 0)),
            "failed activation published a device"
        );
    }
    state
        .incoming
        .lock()
        .expect("healthy input")
        .extend(b"healthy activation\n");
    serial_nexus_core::engine::lifecycle_test_hooks::clear_commit_order();
    let events = remote.subscribe();
    let opened = remote
        .open(&device.path, None, false)
        .expect("healthy retry can open");
    remote
        .write_bytes(opened.device_id, b"healthy writer", None)
        .expect("write");
    wait_until(Duration::from_secs(2), || {
        state.writes.load(Ordering::SeqCst) > 0
    });
    wait_until(Duration::from_secs(2), || {
        remote.read(opened.device_id, Some(10)).is_ok_and(|read| {
            read.lines
                .iter()
                .any(|line| line.text.contains("healthy activation"))
        })
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut output = false;
    while !output && Instant::now() < deadline {
        if let Ok(serial_nexus_protocol::Event::DeviceOutput { device_id, .. }) =
            events.recv_timeout(Duration::from_millis(100))
        {
            output = device_id == opened.device_id;
        }
    }
    assert!(
        output,
        "healthy activated reader event was lost before publication"
    );
    // Activation must follow publication inside the commit: a worker that ran
    // before its device was inserted would show Activated before Published.
    let order = serial_nexus_core::engine::lifecycle_test_hooks::commit_order_for(opened.device_id);
    assert!(
        order == ["published", "activated"],
        "activation did not follow publication: {order:?}"
    );
    assert!(
        state.written.lock().expect("healthy sink").as_slice() == b"healthy writer",
        "healthy activated writer did not deliver exact bytes"
    );
    owner.stop_sharing().expect("stop");
    wait_until(Duration::from_secs(3), || {
        state.live_ports.load(Ordering::SeqCst) == 0
    });
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn cleanup_spawn_failure_does_not_join_a_blocked_writer_or_retain_the_revocation_gate() {
    use serial_nexus_core::engine::lifecycle_test_hooks;
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let device = SimulatedDevice::new();
    discover(&device.path);
    let state = watched_serial();
    state.block_writes.store(true, Ordering::SeqCst);
    let factory_state = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory_state)))
    })));
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share");
    let remote = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(3))
        .expect("remote");
    let opened = remote
        .open(&device.path, None, false)
        .expect("remote-only device");
    remote
        .write_bytes(opened.device_id, b"in flight", None)
        .expect("queue write");
    wait_until(Duration::from_secs(3), || {
        state.writes_started.load(Ordering::SeqCst) == 1
    });
    let (fault_tx, fault_rx) = std::sync::mpsc::channel::<()>();
    lifecycle_test_hooks::fail_next_cleanup_spawn(fault_tx);
    let (report_tx, report_rx) = std::sync::mpsc::channel::<String>();
    lifecycle_test_hooks::observe_cleanup_report(report_tx);
    // Hold the remote's ordinary teardown after its socket reservation is
    // released and before it can claim the engine record. The forced
    // transaction must own the last detach, so the fault arm is deterministic
    // rather than a race with ordinary unregister.
    let (decremented_tx, decremented_rx) = std::sync::mpsc::channel();
    let (decrement_resume_tx, decrement_resume_rx) = std::sync::mpsc::channel();
    lifecycle_test_hooks::install_after_connection_decrement_pause(
        decremented_tx,
        decrement_resume_rx,
    );
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let refreshing = std::thread::spawn(move || {
        let result = owner.rotate_share_keys();
        done_tx.send(result.is_ok()).ok();
        (owner, result)
    });
    let decremented = decremented_rx.recv_timeout(Duration::from_secs(3));
    let report = report_rx.recv_timeout(Duration::from_secs(3));
    assert!(
        report.is_ok_and(|note| note.contains("could not schedule device cleanup")
            && note.contains("remains queued")),
        "the production cleanup diagnostic was not reported"
    );
    let fault = fault_rx.recv_timeout(Duration::from_secs(3));
    let done = done_rx.recv_timeout(Duration::from_secs(3));
    // Release the held handler only after the fault arm has been observed; its
    // late unregister must be a no-op.
    let _ = decrement_resume_tx.send(());
    assert!(
        decremented.is_ok(),
        "the ordinary handler never reached its post-decrement barrier"
    );
    // Always release the physical-I/O stand-in, including on a negative run.
    let still_owned = state.live_ports.load(Ordering::SeqCst) != 0;
    state.block_writes.store(false, Ordering::SeqCst);
    assert!(fault.is_ok(), "the cleanup spawn fault was not exercised");
    assert!(
        matches!(done, Ok(true)),
        "Refresh joined the blocked writer or failed after the spawn fault"
    );
    assert!(
        still_owned,
        "cleanup dropped ownership of an executing serial worker"
    );
    let (owner, rotated) = refreshing.join().expect("Refresh thread");
    let rotated = rotated.expect("Refresh succeeded");
    wait_until(Duration::from_secs(3), || {
        state.live_ports.load(Ordering::SeqCst) == 0
    });
    assert!(
        owner.sharing_status().expect("status").remote_clients == 0,
        "failed cleanup retained engine occupancy"
    );
    assert!(
        !owner
            .list_devices()
            .expect("list")
            .devices
            .iter()
            .any(|entry| entry.path == device.path && (entry.open || entry.client_count != 0)),
        "failed cleanup retained a published device"
    );
    // A second writer transaction and fresh authentication prove gate and slot reuse.
    let next = owner
        .rotate_share_keys()
        .expect("second Refresh acquires gate");
    assert!(
        next.bind == rotated.bind,
        "cleanup fault changed the listener"
    );
    let fresh = RemoteClient::connect(&next.host, &next.ai, None, Duration::from_secs(3))
        .expect("fresh reservation");
    let reopened = fresh.open(&device.path, None, true).expect("fresh Open");
    assert!(
        reopened.role == serial_nexus_protocol::Role::Controller,
        "fresh AI cannot acquire released control"
    );
    owner.stop_sharing().expect("stop");
    wait_until(Duration::from_secs(3), || {
        state.live_ports.load(Ordering::SeqCst) == 0
    });
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn remote_close_spawn_failure_retains_a_stalled_writer_without_stalling_the_reply() {
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let device = SimulatedDevice::new();
    discover(&device.path);
    let state = watched_serial();
    state.block_writes.store(true, Ordering::SeqCst);
    let factory = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory)))
    })));
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share");
    let remote =
        RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3)).expect("AI");
    let opened = remote
        .open(&device.path, None, true)
        .expect("remote-only Open");
    let events = owner.subscribe();
    remote
        .write_bytes(opened.device_id, b"in flight", None)
        .expect("write admitted");
    wait_until(Duration::from_secs(3), || {
        state.writes_started.load(Ordering::SeqCst) == 1
    });
    remote
        .write_bytes(opened.device_id, b"must drop", None)
        .expect("queued write admitted");
    let (fault_tx, fault_rx) = std::sync::mpsc::channel();
    hooks::fail_next_cleanup_spawn(fault_tx);
    let (report_tx, report_rx) = std::sync::mpsc::channel::<String>();
    hooks::observe_cleanup_report(report_tx);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let closing = std::thread::spawn(move || {
        let result = remote.close(opened.device_id);
        done_tx.send(result.is_ok()).ok();
        (remote, result)
    });
    let report = report_rx.recv_timeout(Duration::from_secs(3));
    assert!(
        report.is_ok_and(|note| note.contains("could not schedule device cleanup")
            && note.contains("remains queued")),
        "the production cleanup diagnostic was not reported for remote Close"
    );
    let fault = fault_rx.recv_timeout(Duration::from_secs(3));
    let reply = done_rx.recv_timeout(Duration::from_secs(2));
    // Close stops the reader immediately; the executing writer must retain
    // its own descriptor until its blocked operation can finish.
    wait_until(Duration::from_secs(2), || {
        state.live_ports.load(Ordering::SeqCst) == 1
    });
    let retained = state.live_ports.load(Ordering::SeqCst) == 1;
    // Capture gate reuse while the serial writer remains stalled, not after
    // releasing the stand-in. Refresh must not join this detached resource.
    let (refresh_tx, refresh_rx) = std::sync::mpsc::channel();
    let rotating = owner.clone();
    let refresh = std::thread::spawn(move || {
        let result = rotating.rotate_share_keys();
        refresh_tx.send(result.is_ok()).ok();
        result
    });
    let gate_reused = refresh_rx.recv_timeout(Duration::from_secs(2));
    state.block_writes.store(false, Ordering::SeqCst);
    assert!(
        fault.is_ok(),
        "remote Close did not exercise cleanup spawn failure"
    );
    assert!(
        matches!(reply, Ok(true)),
        "remote Close joined stalled writer before replying"
    );
    assert!(
        retained,
        "spawn failure discarded ownership of stalled serial workers"
    );
    assert!(
        matches!(gate_reused, Ok(true)),
        "remote Close cleanup blocked Refresh"
    );
    let (_remote, result) = closing.join().expect("Close thread");
    assert!(result.is_ok(), "Close failed");
    assert!(
        refresh.join().expect("Refresh thread").is_ok(),
        "Refresh failed"
    );
    wait_until(Duration::from_secs(3), || {
        state.live_ports.load(Ordering::SeqCst) == 0
    });
    assert!(
        *state.written.lock().expect("serial bytes") == b"in flight",
        "Close emitted a queued write after detachment"
    );
    assert!(
        state.writes_started.load(Ordering::SeqCst) == 1,
        "Close started the revoked queued write"
    );
    let closed = events.try_iter().filter(|event| matches!(event,
        serial_nexus_protocol::Event::DeviceClosed { device_id, .. } if *device_id == opened.device_id)).count();
    assert!(
        closed == 1,
        "last remote Close did not publish exactly one DeviceClosed"
    );
    assert!(
        !owner
            .list_devices()
            .expect("list")
            .devices
            .iter()
            .any(|entry| entry.path == device.path && (entry.open || entry.client_count != 0)),
        "Close retained published device occupancy"
    );
    owner.stop_sharing().expect("stop");
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn discovery_revalidation_expires_without_any_event() {
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let directory = TempDir::new().expect("tempdir");
    let path = directory.path().join("device-node");
    std::fs::write(&path, b"").expect("node");
    let path_text = path.to_string_lossy().into_owned();
    let lister_path = path_text.clone();
    let lister: Arc<serial_nexus_core::enumerate::PortLister> = Arc::new(move || {
        vec![PortInfo {
            path: lister_path.clone(),
            description: Some("injected discovery node".into()),
        }]
    });
    install_port_lister(Some(lister));
    let state = Arc::new(FakeState {
        live_ports: AtomicUsize::new(0),
        ports_opened: AtomicUsize::new(0),
        incoming: Mutex::new(VecDeque::new()),
        fail_reads: AtomicBool::new(false),
        reads: AtomicUsize::new(0),
        block_writes: AtomicBool::new(false),
        writes_started: AtomicUsize::new(0),
        written: Mutex::new(Vec::new()),
        attempts: Mutex::new(Vec::new()),
        writes: AtomicUsize::new(0),
        fail_after: usize::MAX,
        baud: 115_200,
    });
    let factory_state = Arc::clone(&state);
    let factory: Arc<serial_nexus_core::device::SerialFactory> = Arc::new(move |_path, baud| {
        let _ = baud;
        Ok(FakePort::boxed(Arc::clone(&factory_state)))
    });
    install_serial_factory(Some(factory));

    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let info = owner
        .start_sharing(bind(), vec![path_text.clone()])
        .expect("share injected node");
    let remote = RemoteClient::connect(
        &info.host,
        &info.human,
        Some("discovery-only".into()),
        Duration::from_secs(5),
    )
    .expect("pair");
    remote
        .open(&path_text, Some(115_200), false)
        .expect("open injected node");
    assert!(remote
        .list_devices()
        .expect("before")
        .devices
        .iter()
        .any(|entry| entry.path == path_text));

    std::fs::remove_file(&path).expect("unlink");
    std::fs::write(&path, b"replacement").expect("replacement");
    // No device output or event is delivered before this discovery call.
    assert!(
        !remote
            .list_devices()
            .expect("after")
            .devices
            .iter()
            .any(|entry| entry.path == path_text),
        "discovery itself must expire the stale identity"
    );
    install_serial_factory(None);
    install_port_lister(None);
}

#[test]
fn an_unscheduled_cleanup_is_reported_on_the_operator_diagnostic_stream() {
    let executable = std::env::current_exe().expect("test executable");
    let output = std::process::Command::new(executable)
        .args([
            "--exact",
            "cleanup_diagnostic_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("SER26_CLEANUP_DIAGNOSTIC_CHILD", "1")
        .output()
        .expect("diagnostic worker process");
    assert!(
        output.status.success(),
        "the diagnostic worker did not complete: {}",
        String::from_utf8_lossy(&output.stderr)
            .lines()
            .filter(|line| !line.contains("?VERBOSE"))
            .take(20)
            .collect::<Vec<_>>()
            .join(" | ")
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("could not schedule device cleanup") && stderr.contains("remains queued"),
        "the operator diagnostic was not emitted on stderr"
    );
}

/// Triggers one real cleanup-spawn failure in a child process and lets the
/// production fallback write the operator diagnostic to stderr. No report
/// observer is installed, so removing that emission fails the parent test.
#[test]
#[ignore = "invoked by the diagnostic parent, never run directly"]
fn cleanup_diagnostic_worker() {
    use serial_nexus_core::engine::lifecycle_test_hooks;
    if std::env::var_os("SER26_CLEANUP_DIAGNOSTIC_CHILD").is_none() {
        return;
    }
    let core = core();
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let device = SimulatedDevice::new();
    discover(&device.path);
    let state = watched_serial();
    state.block_writes.store(true, Ordering::SeqCst);
    let factory_state = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory_state)))
    })));
    let info = owner
        .start_sharing(bind(), vec![device.path.clone()])
        .expect("share");
    let remote = RemoteClient::connect(&info.host, &info.human, None, Duration::from_secs(3))
        .expect("remote");
    let opened = remote
        .open(&device.path, None, false)
        .expect("remote-only device");
    remote
        .write_bytes(opened.device_id, b"in flight", None)
        .expect("queue write");
    wait_until(Duration::from_secs(3), || {
        state.writes_started.load(Ordering::SeqCst) == 1
    });
    let (fault_tx, fault_rx) = std::sync::mpsc::channel::<()>();
    lifecycle_test_hooks::fail_next_cleanup_spawn(fault_tx);
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let refreshing = std::thread::spawn(move || {
        let result = owner.rotate_share_keys();
        done_tx.send(result.is_ok()).ok();
        (owner, result)
    });
    let fault = fault_rx.recv_timeout(Duration::from_secs(3));
    let done = done_rx.recv_timeout(Duration::from_secs(3));
    state.block_writes.store(false, Ordering::SeqCst);
    let (owner, rotated) = refreshing.join().expect("Refresh thread");
    assert!(fault.is_ok(), "the spawn fault was not exercised");
    assert!(matches!(done, Ok(true)), "Refresh failed");
    assert!(rotated.is_ok(), "Refresh did not succeed");
    wait_until(Duration::from_secs(3), || {
        state.live_ports.load(Ordering::SeqCst) == 0
    });
    owner.stop_sharing().expect("stop");
}

/// A remote Open that lost its client record across Refresh must not prepare a
/// device the owner checks only afterwards: the admission check runs before
/// any identity snapshot or serial preparation, so no exclusivity/termios
/// effect happens for a revoked client.
#[test]
fn a_stale_remote_open_cannot_prepare_a_device_checked_after_refresh() {
    use serial_nexus_client::ClientError;
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    use serial_nexus_protocol::ErrorCode;
    let _guard = seam_lock().lock().expect("seam lock");
    let core = core();
    let owner = connect(&core.socket, ClientInfo::human("owner"));
    let device = SimulatedDevice::new();
    discover(&device.path);
    let state = watched_serial();
    let factory = Arc::clone(&state);
    install_serial_factory(Some(Arc::new(move |_, _| {
        Ok(FakePort::boxed(Arc::clone(&factory)))
    })));
    // Start with the device unchecked: it is detected but not shared.
    let info = owner.start_sharing(bind(), vec![]).expect("share");
    let remote =
        RemoteClient::connect(&info.host, &info.ai, None, Duration::from_secs(3)).expect("remote");
    let (admitted_tx, admitted_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    hooks::install_before_remote_open_admission_pause(admitted_tx, resume_rx);
    let path = device.path.clone();
    let opening = std::thread::spawn(move || remote.open(&path, Some(115_200), false));
    admitted_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("stale Open reached its admission point");
    let next = owner
        .rotate_share_keys()
        .expect("Refresh revokes the record");
    owner
        .check_shared_devices(vec![device.path.clone()])
        .expect("owner checks the device after Refresh");
    // The adapter may see the closed socket before the paused handler resumes,
    // so wait for that handler to finish before judging its effects.
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let (done_resume_tx, done_resume_rx) = std::sync::mpsc::channel();
    hooks::install_connection_done_pause(done_tx, done_resume_rx);
    resume_tx.send(()).expect("resume stale Open");
    let denied = opening.join().expect("Open thread");
    done_rx
        .recv_timeout(Duration::from_secs(3))
        .expect("stale Open handler finished");
    assert!(
        matches!(
            denied,
            Err(ClientError::Server(ref error)) if error.code == ErrorCode::PermissionDenied
        ) || matches!(denied, Err(ClientError::Disconnected(_))),
        "a revoked client was admitted to a device checked after Refresh"
    );
    assert!(
        state.ports_opened.load(Ordering::SeqCst) == 0
            && state.live_ports.load(Ordering::SeqCst) == 0
            && state.reads.load(Ordering::SeqCst) == 0
            && state.writes_started.load(Ordering::SeqCst) == 0,
        "the stale Open prepared or activated serial work"
    );
    done_resume_tx.send(()).expect("release stale handler");
    // The check itself is valid: a fresh client opens the same device.
    let fresh = RemoteClient::connect(&next.host, &next.ai, None, Duration::from_secs(3))
        .expect("fresh client");
    fresh
        .open(&device.path, Some(115_200), false)
        .expect("fresh client can open the newly checked device");
    owner.stop_sharing().expect("stop");
    install_serial_factory(None);
    install_port_lister(None);
}
