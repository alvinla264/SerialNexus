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
fn refresh_or_uncheck_during_serial_preparation_leaves_no_read_or_attachment() {
    use serial_nexus_core::device::activation_attempts_for_test;
    use serial_nexus_core::engine::lifecycle_test_hooks as hooks;
    use serial_nexus_protocol::Role;
    let _guard = seam_lock().lock().expect("seam lock");
    for refresh in [true, false] {
        let core = core();
        let owner = connect(&core.socket, ClientInfo::human("owner"));
        let mut a = SimulatedDevice::new();
        let b = SimulatedDevice::new();
        discover(&b.path);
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
        let state = watched_serial();
        let factory_state = Arc::clone(&state);
        install_serial_factory(Some(Arc::new(move |_, _| {
            Ok(FakePort::boxed(Arc::clone(&factory_state)))
        })));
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
        let fresh = if refresh {
            let refreshed = owner.rotate_share_keys().expect("Refresh during prepare");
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
        resume_tx.send(()).expect("release preparation");
        prepared_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("quiescent preparation complete");
        assert!(
            activation_attempts_for_test() == activations,
            "preparation activated workers before commit"
        );
        assert!(
            state.live_ports.load(Ordering::SeqCst) == 2,
            "preparation did not retain both serial descriptors"
        );
        assert!(
            state.reads.load(Ordering::SeqCst) == 0
                && state.writes_started.load(Ordering::SeqCst) == 0,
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
            state.live_ports.load(Ordering::SeqCst) == 0,
            "stale prepare leaked workers"
        );
        assert!(
            state.incoming.lock().expect("incoming").len() == b"unread marker\n".len(),
            "prepared input was consumed"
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
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    let refreshing = std::thread::spawn(move || {
        let result = owner.rotate_share_keys();
        done_tx.send(result.is_ok()).ok();
        (owner, result)
    });
    let fault = fault_rx.recv_timeout(Duration::from_secs(3));
    let done = done_rx.recv_timeout(Duration::from_secs(3));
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
