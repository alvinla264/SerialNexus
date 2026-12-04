use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, LockResult, Mutex, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak};
use std::time::{Duration, Instant};

use crossbeam_channel::{unbounded, Receiver, Sender};
use serial_nexus_protocol::{
    compact_client_tag_with_key, compact_direction_keys, compact_host_tag_with_key,
    compact_transcript, decode_bytes, tags_equal, ClientKind, CompactEnrolled, CompactHello,
    CompactKey, CompactPurpose, CompactRole, ControlReleaseReason, ControlState, DeviceStatus,
    DeviceSummary, ErrorBody, ErrorCode, Event, HelloParams, HelloResult, HistoryLine, Holder,
    OpenParams, OpenResult, PairingRole, ReadParams, ReadResult, RemoteAuthResult, Request,
    ResponseData, Role, ServerMessage, ShareCommitParams, ShareDevicesParams, SharePrepared,
    ShareRebindParams, ShareStartParams, Source, WriteParams, WriteResult, MAX_REMOTE_FRAME_BYTES,
    MAX_SHARED_DEVICES, PROTOCOL_VERSION, SHARE_PROTOCOL_VERSION,
};

use crate::config::CoreConfig;
use crate::device::{self, DeviceEvent, DeviceIdentity};
use crate::enumerate;
use crate::history::History;
use crate::share::{self, ShareLimits, SharingSession};

/// Outcome of the fresh-open gated commit.
enum CommitOpen {
    Done(Box<(ResponseData, Vec<Event>)>),
    Failed(ErrorBody),
}

fn abort_prepared_open(mut device: Device, quiescent: device::QuiescentIo) {
    // Drop the write sender so the writer can exit, then stop both workers and
    // join them here, outside every shared lock.
    device.write_tx = None;
    device.stop.store(true, Ordering::SeqCst);
    drop(device);
    drop(quiescent);
    #[cfg(feature = "test-hooks")]
    lifecycle_test_hooks::pause_open_abort_done();
}

/// Result of the compact authentication gated commit.
pub enum CompactAuthOutcome {
    /// A human compact proof authorized a session, already registered.
    Session {
        client_id: u64,
        host_tag: [u8; 32],
        payload: Vec<u8>,
    },
    /// An AI compact proof authorized enrollment (no engine client).
    Enroll {
        host_tag: [u8; 32],
        payload: Vec<u8>,
    },
    /// New compact pairing is paused; send this bounded hint and close.
    Paused { retry_after_seconds: u64 },
    /// The proof did not verify, or the role/purpose matrix refused it.
    Refused,
}

/// Result of preparing a write: either complete, or waiting off-thread.
pub enum WriteStart {
    Done(WriteResult),
    Pending(PendingWrite),
}

/// Remote writes queued per device. Local clients keep the historical
/// unbounded queue for compatibility.
const MAX_REMOTE_SERIAL_QUEUE: usize = 64;

/// A write already enqueued in arrival order, waiting for device response
/// lines. Safe to move to another thread.
pub struct PendingWrite {
    device_id: u64,
    client_id: u64,
    waiter_id: u64,
    rx: Receiver<WaitOutcome>,
    timeout: Duration,
    bytes_written: usize,
}

/// What a waiting write receives from the engine.
pub struct WaitOutcome {
    pub lines: Vec<HistoryLine>,
    pub timed_out: bool,
    pub failed: Option<String>,
}

struct ClientRecord {
    tx: Sender<ServerMessage>,
    kind: ClientKind,
    name: Option<String>,
    hello_done: bool,
    /// Set for remote sharing clients; never for local Unix-socket clients.
    remote: Option<Arc<SharingSession>>,
    /// The `SessionKeys` epoch this remote verified against. Every gated
    /// mutation requires it to equal the session's current epoch.
    session_epoch: Option<u64>,
}

/// Immutable pre-gate evidence. Keep the checked generation as well as the
/// observed node: a delayed lookup may deny access, but must never expire a
/// newer check. `MemoryOnly` is reserved for an already-revoked cleanup path.
enum Freshness {
    Observed {
        checked: Option<DeviceIdentity>,
        current: Option<DeviceIdentity>,
    },
    MemoryOnly,
}

impl Freshness {
    /// None means the observation is stale, not that the new entry is invalid.
    fn matches_checked(&self, allowed: Option<&DeviceIdentity>) -> Option<bool> {
        match self {
            Self::MemoryOnly => Some(true),
            Self::Observed { checked, current } => {
                if checked.as_ref().map(DeviceIdentity::token) != allowed.map(DeviceIdentity::token)
                {
                    return None;
                }
                Some(allowed.is_some() && current.as_ref() == allowed)
            }
        }
    }
}

/// Cleanup produced by one atomic client detach. Resources are drained and
/// events emitted by the caller, after any `share_gate` is released.
struct ClientParts {
    pub events: Vec<Event>,
    pub(crate) removed_devices: Vec<Device>,
    vacated_session: Option<Arc<SharingSession>>,
}

impl ClientParts {
    /// SessionState is deliberately outside claim-and-detach and outside its
    /// originating gate; the instance generation suppresses late old closes.
    fn finish_visibility(&self) {
        if let Some(session) = &self.vacated_session {
            for device in &self.removed_devices {
                session.mark_vacated_instance(&device.path, device.id);
            }
        }
    }
}

struct Attached {
    kind: ClientKind,
    name: Option<String>,
}

struct Control {
    client_id: u64,
    last_activity: Instant,
}

struct Waiter {
    id: u64,
    client_id: u64,
    after_seq: u64,
    wanted: usize,
    lines: Vec<HistoryLine>,
    tx: Sender<WaitOutcome>,
}

struct Device {
    id: u64,
    path: String,
    baud: u32,
    history: History,
    /// Bytes since the last newline (a prompt or an incomplete line).
    tail: Vec<u8>,
    /// Sequence reserved when the current tail began, for chronological reads.
    tail_seq: Option<u64>,
    clients: BTreeMap<u64, Attached>,
    control: Option<Control>,
    write_tx: Option<Sender<device::WriteCommand>>,
    write_epoch: device::WriteEpoch,
    /// Remote commands accepted but not yet dequeued by the writer.
    remote_queued: Arc<AtomicUsize>,
    /// The node identity of this actual open descriptor.
    identity: DeviceIdentity,
    /// Identity authorized for sharing when this instance was opened, if any.
    shared: Option<DeviceIdentity>,
    stop: Arc<AtomicBool>,
    waiters: Vec<Waiter>,
    io: Option<device::IoThreads>,
}

struct State {
    devices: HashMap<u64, Device>,
    next_device_id: u64,
    grace_since: Option<Instant>,
    shutting_down: bool,
}

/// Resolve a device path to one identity: aliases and `..` must name the same
/// open device. Falls back to the original string if resolution fails.
fn identity_path(path: &str) -> String {
    std::fs::canonicalize(path)
        .map(|resolved| resolved.to_string_lossy().into_owned())
        .unwrap_or_else(|_| path.to_string())
}

/// Worst-case text kept in one response. JSON escapes a control byte as six
/// bytes, so this stays comfortably under `MAX_MESSAGE_BYTES`.
const MAX_RESPONSE_TEXT_BYTES: usize = 96 * 1024;

/// Keep the newest lines that fit the response budget, truncating a single
/// oversized line, and report whether anything was dropped.
fn fit_lines(lines: Vec<HistoryLine>) -> (Vec<HistoryLine>, bool) {
    let mut kept: Vec<HistoryLine> = Vec::new();
    let mut total = 0usize;
    let mut truncated = false;
    for mut line in lines.into_iter().rev() {
        if line.text.len() > MAX_RESPONSE_TEXT_BYTES {
            let mut cut = MAX_RESPONSE_TEXT_BYTES;
            while cut > 0 && !line.text.is_char_boundary(cut) {
                cut -= 1;
            }
            line.text.truncate(cut);
            truncated = true;
        }
        if !kept.is_empty() && total + line.text.len() > MAX_RESPONSE_TEXT_BYTES {
            truncated = true;
            break;
        }
        total += line.text.len();
        kept.push(line);
    }
    kept.reverse();
    (kept, truncated)
}

/// The core's shared engine: owns devices, clients, control and history.
///
/// One instance serves every connection on one socket. All serial I/O threads
/// feed [`DeviceEvent`]s here; one dispatcher thread serializes them, expires
/// idle control and enforces the exit grace period.
/// The sharing gate, with a debug-only same-thread re-entrancy assertion. A
/// recursive read is never relied on to succeed (a waiting writer can make the
/// platform lock deadlock); the panic names the required `_under_gate` fix.
struct ShareGate {
    inner: RwLock<()>,
}

thread_local! {
    static GATE_DEPTH: Cell<u32> = const { Cell::new(0) };
    static GATE_RELEASED: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

struct GateRead<'a>(Option<RwLockReadGuard<'a, ()>>);
struct GateWrite<'a>(Option<RwLockWriteGuard<'a, ()>>);

/// Work is visible to flushers only after the originating guard is released.
/// An unrelated connection cleanup must not drain another thread's commit.
struct Deferred<T> {
    released: Option<Arc<AtomicBool>>,
    value: T,
}

impl<T> Deferred<T> {
    fn new(value: T) -> Self {
        Self {
            released: GATE_RELEASED.with(|token| token.borrow().clone()),
            value,
        }
    }
    fn ready(&self) -> bool {
        self.released
            .as_ref()
            .is_none_or(|released| released.load(Ordering::Acquire))
    }
}

fn enter_gate() {
    GATE_DEPTH.with(|depth| depth.set(depth.get() + 1));
    GATE_RELEASED.with(|token| *token.borrow_mut() = Some(Arc::new(AtomicBool::new(false))));
}

fn leave_gate() {
    GATE_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    GATE_RELEASED.with(|token| {
        if let Some(released) = token.borrow_mut().take() {
            released.store(true, Ordering::Release);
        }
    });
}

fn take_ready<T>(queue: &mut Vec<Deferred<T>>) -> Vec<T> {
    let mut ready = Vec::new();
    let mut held = Vec::new();
    for deferred in std::mem::take(queue) {
        if deferred.ready() {
            ready.push(deferred.value);
        } else {
            held.push(deferred);
        }
    }
    *queue = held;
    ready
}

impl Deref for GateRead<'_> {
    type Target = ();
    fn deref(&self) -> &Self::Target {
        self.0.as_deref().expect("live guard")
    }
}
impl Deref for GateWrite<'_> {
    type Target = ();
    fn deref(&self) -> &Self::Target {
        self.0.as_deref().expect("live guard")
    }
}
impl Drop for GateRead<'_> {
    fn drop(&mut self) {
        drop(self.0.take());
        leave_gate();
    }
}
impl Drop for GateWrite<'_> {
    fn drop(&mut self) {
        drop(self.0.take());
        leave_gate();
    }
}

impl ShareGate {
    fn new() -> Self {
        Self {
            inner: RwLock::new(()),
        }
    }

    fn read(&self) -> LockResult<GateRead<'_>> {
        // Check before waiting on the lock: a recursive read could otherwise
        // block behind a writer and never reach the assertion.
        #[cfg(debug_assertions)]
        assert!(
            GATE_DEPTH.with(|depth| depth.get()) == 0,
            "recursive share_gate acquisition: use the _under_gate path"
        );
        let guard = match self.inner.read() {
            Ok(guard) => guard,
            Err(error) => {
                enter_gate();
                return Err(std::sync::PoisonError::new(GateRead(Some(
                    error.into_inner(),
                ))));
            }
        };
        enter_gate();
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::acquisition();
        Ok(GateRead(Some(guard)))
    }

    fn read_until(&self, deadline: Instant) -> Option<GateRead<'_>> {
        #[cfg(debug_assertions)]
        assert!(
            GATE_DEPTH.with(|depth| depth.get()) == 0,
            "recursive share_gate acquisition: use the _under_gate path"
        );
        let guard = lock_until(deadline, || self.inner.try_read())?;
        enter_gate();
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::acquisition();
        Some(GateRead(Some(guard)))
    }

    fn write(&self) -> LockResult<GateWrite<'_>> {
        #[cfg(debug_assertions)]
        assert!(
            GATE_DEPTH.with(|depth| depth.get()) == 0,
            "recursive share_gate acquisition: use the _under_gate path"
        );
        let guard = match self.inner.write() {
            Ok(guard) => guard,
            Err(error) => {
                enter_gate();
                return Err(std::sync::PoisonError::new(GateWrite(Some(
                    error.into_inner(),
                ))));
            }
        };
        enter_gate();
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::acquisition();
        Ok(GateWrite(Some(guard)))
    }
}

/// Bounded admission to an exchange-critical lock. Never wait on an
/// uninterruptible `lock()` past the absolute compact deadline.
fn lock_until<T>(
    deadline: Instant,
    mut attempt: impl FnMut() -> std::sync::TryLockResult<T>,
) -> Option<T> {
    loop {
        let remaining = deadline.checked_duration_since(Instant::now())?;
        match attempt() {
            Ok(guard) => return Some(guard),
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("exchange lock poisoned"),
            Err(std::sync::TryLockError::WouldBlock) => {
                std::thread::sleep(remaining.min(Duration::from_millis(1)));
            }
        }
    }
}

/// Test-only deterministic lifecycle pauses. Production never installs them;
/// they exist so tests can prove the claim lock/state serialization windows and
/// have no effect otherwise. The hook is consumed once.
#[doc(hidden)]
#[cfg(feature = "test-hooks")]
pub mod lifecycle_test_hooks {
    use std::sync::mpsc::{Receiver, Sender};
    use std::sync::{Mutex, OnceLock};

    pub struct Pause {
        pub reached: Sender<()>,
        pub resume: Receiver<()>,
    }

    fn detach() -> &'static Mutex<Option<Pause>> {
        static HOOK: OnceLock<Mutex<Option<Pause>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    fn connection_close() -> &'static Mutex<Option<Pause>> {
        static HOOK: OnceLock<Mutex<Option<Pause>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    fn dispatch() -> &'static Mutex<Option<Pause>> {
        static HOOK: OnceLock<Mutex<Option<Pause>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    fn registration() -> &'static Mutex<Option<Pause>> {
        static HOOK: OnceLock<Mutex<Option<Pause>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    fn legacy_auth() -> &'static Mutex<Option<Pause>> {
        static HOOK: OnceLock<Mutex<Option<Pause>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    fn compact_auth() -> &'static Mutex<Option<Pause>> {
        static HOOK: OnceLock<Mutex<Option<Pause>>> = OnceLock::new();
        HOOK.get_or_init(|| Mutex::new(None))
    }

    macro_rules! pause_point {
        ($install:ident, $reach:ident) => {
            pub fn $install(reached: Sender<()>, resume: Receiver<()>) {
                *$reach::HOOK.lock().expect("lifecycle hook") = Some(Pause { reached, resume });
            }

            mod $reach {
                pub(super) static HOOK: super::Mutex<Option<super::Pause>> =
                    super::Mutex::new(None);
            }

            pub fn $reach() {
                let pause = $reach::HOOK.lock().expect("lifecycle hook").take();
                if let Some(pause) = pause {
                    let _ = pause.reached.send(());
                    let _ = pause.resume.recv();
                }
            }
        };
    }

    pause_point!(install_forced_detach_pause, pause_forced_detach);
    pause_point!(install_compact_auth_done_pause, pause_compact_auth_done);
    pause_point!(
        install_before_connection_closed_pause,
        pause_before_connection_closed
    );

    static LOCAL_WRITE_ENTRY: Mutex<Option<Sender<()>>> = Mutex::new(None);
    static AUTH_REGISTRATION: Mutex<Option<Sender<(bool, bool)>>> = Mutex::new(None);
    static OPEN_LIMIT_REFUSAL: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);

    /// Publication and activation order for one fresh Open. A worker that runs
    /// before its device is published would be caught by a Published-after-
    /// Activated sequence in these observations.
    static COMMIT_ORDER: Mutex<Vec<(u64, &'static str)>> = Mutex::new(Vec::new());

    pub fn note_commit_order(device_id: u64, event: &'static str) {
        COMMIT_ORDER
            .lock()
            .expect("commit order hook")
            .push((device_id, event));
    }

    pub fn commit_order_for(device_id: u64) -> Vec<&'static str> {
        COMMIT_ORDER
            .lock()
            .expect("commit order hook")
            .iter()
            .filter(|(id, _)| *id == device_id)
            .map(|(_, event)| *event)
            .collect()
    }

    pub fn clear_commit_order() {
        COMMIT_ORDER.lock().expect("commit order hook").clear();
    }

    static CLEANUP_REPORT: Mutex<Option<Sender<String>>> = Mutex::new(None);

    /// Observe the exact operator diagnostic for an unscheduled cleanup, so a
    /// removed report is a test failure rather than a silent regression.
    pub fn observe_cleanup_report(sender: Sender<String>) {
        *CLEANUP_REPORT.lock().expect("cleanup report hook") = Some(sender);
    }

    pub(crate) fn report_cleanup_failure(note: &str) {
        if let Some(sender) = CLEANUP_REPORT.lock().expect("cleanup report hook").take() {
            let _ = sender.send(note.to_string());
        }
    }

    static REMOTE_WRITE_ENTRY: Mutex<Option<Sender<()>>> = Mutex::new(None);

    /// Observe a remote `Write` that reached the gated commit path, before it
    /// can acquire the share gate. A churn request cannot satisfy this.
    pub fn observe_next_remote_write_entry(sender: Sender<()>) {
        *REMOTE_WRITE_ENTRY.lock().expect("remote write entry hook") = Some(sender);
    }

    pub(crate) fn note_remote_write_entry() {
        if let Some(sender) = REMOTE_WRITE_ENTRY
            .lock()
            .expect("remote write entry hook")
            .take()
        {
            let _ = sender.send(());
        }
    }

    pub fn install_local_write_entry_observer(sender: Sender<()>) {
        *LOCAL_WRITE_ENTRY.lock().expect("write entry hook") = Some(sender);
    }

    pub(crate) fn local_write_entry() {
        if let Some(sender) = LOCAL_WRITE_ENTRY.lock().expect("write entry hook").take() {
            let _ = sender.send(());
        }
    }

    pub fn observe_next_auth_registration(sender: Sender<(bool, bool)>) {
        *AUTH_REGISTRATION.lock().expect("auth registration hook") = Some(sender);
    }

    pub(crate) fn auth_registration(registered: bool, epoch_matches: bool) {
        if let Some(sender) = AUTH_REGISTRATION
            .lock()
            .expect("auth registration hook")
            .take()
        {
            let _ = sender.send((registered, epoch_matches));
        }
    }

    pub fn refuse_next_prepared_open_with_limit() {
        OPEN_LIMIT_REFUSAL.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn take_open_limit_refusal() -> bool {
        OPEN_LIMIT_REFUSAL.swap(false, std::sync::atomic::Ordering::SeqCst)
    }
    pause_point!(install_refresh_gate_pause, pause_refresh_gate);
    pause_point!(install_compact_mutex_pause, pause_compact_mutex);
    pause_point!(install_open_preparation_pause, pause_open_preparation);
    pause_point!(install_open_abort_done_pause, pause_open_abort_done);
    pause_point!(install_open_prepared_pause, pause_open_prepared);
    pause_point!(install_open_path_wait_pause, pause_open_path_wait);
    pause_point!(
        install_before_remote_open_admission_pause,
        pause_before_remote_open_admission
    );
    pause_point!(install_activation_cleanup_pause, pause_activation_cleanup);
    pause_point!(
        install_before_detach_finish_pause,
        pause_before_detach_finish
    );
    pause_point!(install_expiry_queued_pause, pause_expiry_queued);
    pause_point!(install_unregister_done_pause, pause_unregister_done);
    pause_point!(install_connection_done_pause, pause_connection_done);
    pause_point!(
        install_after_connection_decrement_pause,
        pause_after_connection_decrement
    );

    thread_local! {
        static ACQUISITIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        static REQUEST_START: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    }
    static REQUEST_OBSERVATION: Mutex<Option<Sender<(usize, bool)>>> = Mutex::new(None);
    type ClientCountsObserver = (u64, Sender<(usize, usize)>);
    static CLIENT_COUNTS: Mutex<Option<ClientCountsObserver>> = Mutex::new(None);

    pub fn observe_client_counts(client_id: u64, sender: Sender<(usize, usize)>) {
        *CLIENT_COUNTS.lock().expect("client count hook") = Some((client_id, sender));
    }

    pub(crate) fn client_counts(client_id: u64, atomic: usize, records: usize) {
        let mut hook = CLIENT_COUNTS.lock().expect("client count hook");
        if hook
            .as_ref()
            .is_some_and(|(expected, _)| *expected == client_id)
        {
            if let Some((_, sender)) = hook.take() {
                let _ = sender.send((atomic, records));
            }
        }
    }

    static WAITER_INSTALLED: Mutex<Option<Sender<()>>> = Mutex::new(None);
    static WAITER_RESULT: Mutex<Option<Sender<bool>>> = Mutex::new(None);

    pub fn observe_next_waiter(installed: Sender<()>, result: Sender<bool>) {
        *WAITER_INSTALLED.lock().expect("waiter hook") = Some(installed);
        *WAITER_RESULT.lock().expect("waiter hook") = Some(result);
    }

    pub(crate) fn waiter_installed() {
        if let Some(tx) = WAITER_INSTALLED.lock().expect("waiter hook").take() {
            let _ = tx.send(());
        }
    }
    pub(crate) fn waiter_finished(revoked: bool) {
        if let Some(tx) = WAITER_RESULT.lock().expect("waiter hook").take() {
            let _ = tx.send(revoked);
        }
    }

    /// Observe the actual engine result and acquisitions, never response data.
    pub fn observe_next_request(tx: Sender<(usize, bool)>) {
        *REQUEST_OBSERVATION.lock().expect("request observation") = Some(tx);
    }

    pub(crate) fn acquisition() {
        ACQUISITIONS.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn acquisition_count() -> usize {
        ACQUISITIONS.with(|count| count.get())
    }

    pub(crate) fn request_started() {
        REQUEST_START.with(|start| start.set(Some(acquisition_count())));
    }

    // Called at post-gate finish entry, before event visibility takes its own
    // independent gate. Counts every real acquisition in the request commit.
    pub(crate) fn request_finished(denied: bool) {
        let before = REQUEST_START.with(|start| start.take());
        if let Some(before) = before {
            if let Some(tx) = REQUEST_OBSERVATION
                .lock()
                .expect("request observation")
                .take()
            {
                let _ = tx.send((acquisition_count() - before, denied));
            }
        }
    }

    static COMPACT_VERIFICATIONS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// Count actual proof derivations, not reservations, Challenges, or pauses.
    pub fn compact_verifications() -> usize {
        COMPACT_VERIFICATIONS.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub(crate) fn record_compact_verification() {
        COMPACT_VERIFICATIONS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    struct EmitPause {
        device_id: u64,
        reached: Sender<bool>,
        resume: Receiver<()>,
    }

    static CLIENT_LEFT_EMIT: Mutex<Option<EmitPause>> = Mutex::new(None);

    /// Observe only the selected cleanup event, without carrying event payloads.
    pub fn install_client_left_emit_pause(
        device_id: u64,
        reached: Sender<bool>,
        resume: Receiver<()>,
    ) {
        *CLIENT_LEFT_EMIT.lock().expect("emit hook") = Some(EmitPause {
            device_id,
            reached,
            resume,
        });
    }

    pub(crate) fn observe_cleanup_emit(events: &[super::Event]) {
        let pause = {
            let mut hook = CLIENT_LEFT_EMIT.lock().expect("emit hook");
            if hook.as_ref().is_some_and(|pause| events.iter().any(|event|
                matches!(event, super::Event::ClientLeft { device_id, .. } if *device_id == pause.device_id))) {
                hook.take()
            } else { None }
        };
        if let Some(pause) = pause {
            // Observe this emitter's guard ownership, not unrelated readers
            // (a try_write probe would spuriously fail under legitimate emit
            // contention on another thread). No lock is acquired by the probe.
            let unlocked = super::GATE_DEPTH.with(|depth| depth.get() == 0);
            let _ = pause.reached.send(unlocked);
            let _ = pause.resume.recv();
        }
    }

    static CLEANUP_SPAWN_FAULT: Mutex<Option<Sender<()>>> = Mutex::new(None);

    /// Fail exactly the next cleanup-worker spawn, reporting that the fault ran.
    pub fn fail_next_cleanup_spawn(reached: Sender<()>) {
        *CLEANUP_SPAWN_FAULT.lock().expect("cleanup hook") = Some(reached);
    }

    pub(crate) fn spawn_cleanup_fault() -> std::io::Result<()> {
        if let Some(reached) = CLEANUP_SPAWN_FAULT.lock().expect("cleanup hook").take() {
            let _ = reached.send(());
            return Err(std::io::Error::other(
                "injected cleanup worker spawn failure",
            ));
        }
        Ok(())
    }

    pub fn install_detach_pause(reached: Sender<()>, resume: Receiver<()>) {
        *detach().lock().expect("detach hook") = Some(Pause { reached, resume });
    }

    pub fn install_connection_close_pause(reached: Sender<()>, resume: Receiver<()>) {
        *connection_close().lock().expect("close hook") = Some(Pause { reached, resume });
    }

    pub(crate) fn pause_detach() {
        let pause = detach().lock().expect("detach hook").take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.recv();
        }
    }

    pub fn install_dispatch_pause(reached: Sender<()>, resume: Receiver<()>) {
        *dispatch().lock().expect("dispatch hook") = Some(Pause { reached, resume });
    }

    pub fn install_registration_pause(reached: Sender<()>, resume: Receiver<()>) {
        *registration().lock().expect("registration hook") = Some(Pause { reached, resume });
    }

    pub fn install_legacy_auth_pause(reached: Sender<()>, resume: Receiver<()>) {
        *legacy_auth().lock().expect("legacy auth hook") = Some(Pause { reached, resume });
    }

    pub(crate) fn pause_before_legacy_registration() {
        let pause = legacy_auth().lock().expect("legacy auth hook").take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.recv();
        }
    }

    pub fn install_compact_auth_pause(reached: Sender<()>, resume: Receiver<()>) {
        *compact_auth().lock().expect("compact auth hook") = Some(Pause { reached, resume });
    }

    pub(crate) fn pause_before_compact_auth() {
        let pause = compact_auth().lock().expect("compact auth hook").take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.recv();
        }
    }

    pub(crate) fn pause_before_dispatch() {
        let pause = dispatch().lock().expect("dispatch hook").take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.recv();
        }
    }

    pub(crate) fn pause_before_registration() {
        let pause = registration().lock().expect("registration hook").take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.recv();
        }
    }

    pub(crate) fn pause_connection_close() {
        let pause = connection_close().lock().expect("close hook").take();
        if let Some(pause) = pause {
            let _ = pause.reached.send(());
            let _ = pause.resume.recv();
        }
    }
}

pub struct Engine {
    cfg: CoreConfig,
    socket: PathBuf,
    state: Mutex<State>,
    clients: Mutex<HashMap<u64, ClientRecord>>,
    /// Local connections whose reader has observed EOF. Persisted so a queued
    /// request cannot act after its connection ended.
    dead_connections: Mutex<HashSet<u64>>,
    client_count: AtomicUsize,
    next_client_id: AtomicU64,
    next_waiter_id: AtomicU64,
    events_tx: Sender<DeviceEvent>,
    events_rx: Receiver<DeviceEvent>,
    shutdown_tx: Sender<String>,
    shutting_down: AtomicBool,
    sharing: Mutex<Option<Arc<SharingSession>>>,
    /// Serializes sharing stop/revocation with remote write admission, so no
    /// remote write can obtain a post-revocation epoch and execute after stop.
    share_gate: ShareGate,
    /// Write generations of every device whose writer is still draining,
    /// keyed by device id with its canonical path. Kept until the I/O threads
    /// exit so revocation also reaches a device that already left the state.
    live_writes: Arc<Mutex<HashMap<u64, (String, device::WriteEpoch)>>>,
    /// The pinned node behind each currently listed device, keyed by path and
    /// carrying the opaque token the terminal selected. Holding the identity
    /// keeps the kernel from recycling its inode before a later ShareStart.
    detected_tokens: Mutex<HashMap<String, (String, DeviceIdentity)>>,
    next_engine_token: AtomicU64,
    /// A checklist validated by SharePrepare, waiting for the owner to publish
    /// its preferences and then commit it.
    prepared_share: Mutex<Option<PreparedShare>>,
    /// A bound replacement listener waiting for the owner's durable settings
    /// publication and explicit commit. The old session remains live meanwhile.
    prepared_rebind: Mutex<Option<PreparedRebind>>,
    /// One preparation lock per canonical device path, so a local and a remote
    /// open of one path cannot both create an instance.
    open_prepare: Mutex<HashMap<String, Weak<Mutex<()>>>>,
    /// Device cleanup that could not be scheduled without blocking; joined
    /// outside the gate by [`Engine::flush_pending_cleanup`].
    pending_cleanup: Mutex<Vec<Deferred<Device>>>,
    /// Remote-only events produced inside a gated commit; delivered to the
    /// members of that session after the gate drops (never local clients).
    pending_remote_events: Mutex<Vec<Deferred<(String, bool, Event)>>>,
}

struct PreparedShare {
    owner: u64,
    token: String,
    identities: Vec<DeviceIdentity>,
    source: Arc<SharingSession>,
    source_epoch: u64,
}

struct PreparedRebind {
    owner: u64,
    token: String,
    prepared: share::Prepared,
    /// The source session and its epoch at prepare time; commit is refused
    /// unless that exact session object is still active at that epoch.
    source: Arc<SharingSession>,
    source_epoch: u64,
}

impl Engine {
    pub fn new(cfg: CoreConfig, socket: PathBuf, shutdown_tx: Sender<String>) -> Arc<Self> {
        let (events_tx, events_rx) = unbounded();
        Arc::new(Self {
            cfg,
            socket,
            state: Mutex::new(State {
                devices: HashMap::new(),
                next_device_id: 1,
                grace_since: None,
                shutting_down: false,
            }),
            clients: Mutex::new(HashMap::new()),
            dead_connections: Mutex::new(HashSet::new()),
            client_count: AtomicUsize::new(0),
            next_client_id: AtomicU64::new(1),
            next_waiter_id: AtomicU64::new(1),
            events_tx,
            events_rx,
            shutdown_tx,
            shutting_down: AtomicBool::new(false),
            sharing: Mutex::new(None),
            share_gate: ShareGate::new(),
            live_writes: Arc::new(Mutex::new(HashMap::new())),
            detected_tokens: Mutex::new(HashMap::new()),
            next_engine_token: AtomicU64::new(1),
            prepared_share: Mutex::new(None),
            prepared_rebind: Mutex::new(None),
            open_prepare: Mutex::new(HashMap::new()),
            pending_cleanup: Mutex::new(Vec::new()),
            pending_remote_events: Mutex::new(Vec::new()),
        })
    }

    /// Start the dispatcher that handles device I/O, timers and shutdown.
    pub fn start(self: &Arc<Self>) {
        let engine = Arc::clone(self);
        std::thread::Builder::new()
            .name("serial-nexus-core-engine".into())
            .spawn(move || engine.dispatch_loop())
            .expect("could not start engine thread");
    }

    pub fn config(&self) -> &CoreConfig {
        &self.cfg
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    fn dispatch_loop(self: Arc<Self>) {
        let ticker = crossbeam_channel::tick(Duration::from_millis(50));
        loop {
            crossbeam_channel::select! {
                recv(self.events_rx) -> message => match message {
                    Ok(event) => self.on_device_event(event),
                    Err(_) => return,
                },
                recv(ticker) -> _ => {
                    if self.tick() {
                        return;
                    }
                }
            }
        }
    }

    fn on_device_event(self: &Arc<Self>, event: DeviceEvent) {
        match event {
            DeviceEvent::Data { device_id, bytes } => self.on_device_data(device_id, bytes),
            DeviceEvent::Written { .. } => {}
            DeviceEvent::Failed { device_id, reason } => self.on_device_failed(device_id, reason),
        }
    }

    // ---- client lifecycle -------------------------------------------------

    /// Register a connection and return its client id. Every connection gets a
    /// sender for events until it unregisters.
    pub fn register_client(&self, tx: Sender<ServerMessage>) -> u64 {
        let id = self.next_client_id.fetch_add(1, Ordering::SeqCst);
        self.clients.lock().expect("clients lock").insert(
            id,
            ClientRecord {
                tx,
                kind: ClientKind::Other,
                name: None,
                hello_done: false,
                remote: None,
                session_epoch: None,
            },
        );
        self.client_count.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut state) = self.state.lock() {
            state.grace_since = None;
        }
        id
    }

    /// Remove a connection: detach it from every device, release control it
    /// held, and close devices it was the last client of.
    pub fn unregister_client(&self, client_id: u64) {
        // The owning local terminal is the only reason sharing exists: when
        // its connection goes away, close the listener and every remote
        // session before anything else is torn down.
        if self
            .sharing
            .lock()
            .expect("sharing lock")
            .as_ref()
            .is_some_and(|session| session.owner_client_id() == client_id)
        {
            self.stop_sharing();
        }
        self.dead_connections
            .lock()
            .expect("dead connections lock")
            .remove(&client_id);
        // A local client can be the last attachment of a checked device while
        // remotes still watch it; the active session supplies their visibility.
        let visibility = self.sharing_session();
        if let Some(parts) = self.detach_client_parts(client_id, visibility) {
            parts.finish_visibility();
            #[cfg(feature = "test-hooks")]
            lifecycle_test_hooks::pause_before_detach_finish();
            self.finish_devices(parts.removed_devices);
            self.emit(parts.events);
        }
        self.flush_pending_events();
        self.flush_pending_cleanup();
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::pause_unregister_done();
    }

    /// The one atomic claim-and-detach operation. Takes the client record and
    /// releases its engine occupancy in one operation (`clients -> state`),
    /// without `share_gate`, `sharing` or `dead_connections`. Returns the
    /// events and device resources for the caller to finish after any gate.
    fn detach_client_parts(
        &self,
        client_id: u64,
        visibility: Option<Arc<SharingSession>>,
    ) -> Option<ClientParts> {
        let mut clients = self.clients.lock().expect("clients lock");
        let record = clients.remove(&client_id)?;
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::pause_detach();
        // A remote record carries its own session. A local client uses the
        // caller-supplied active session, so a remote observer still learns
        // that the shared device closed. Never lock `sharing` here: handover
        // already holds it and it is non-reentrant.
        let session = record.remote.clone().or(visibility);
        let mut events = Vec::new();
        let mut removed = Vec::new();
        let mut state = self.state.lock().expect("state lock");
        #[cfg(feature = "test-hooks")]
        if GATE_DEPTH.with(|depth| depth.get() != 0) {
            lifecycle_test_hooks::pause_forced_detach();
        }
        let device_ids: Vec<u64> = state
            .devices
            .iter()
            .filter(|(_, device)| device.clients.contains_key(&client_id))
            .map(|(id, _)| *id)
            .collect();
        for device_id in device_ids {
            let empty = {
                let Some(device) = state.devices.get_mut(&device_id) else {
                    continue;
                };
                if let Some(attached) = device.clients.remove(&client_id) {
                    events.push(Event::ClientLeft {
                        device_id,
                        client: Holder {
                            client_id,
                            name: attached.name,
                            kind: attached.kind,
                        },
                    });
                }
                if device
                    .control
                    .as_ref()
                    .is_some_and(|c| c.client_id == client_id)
                {
                    if let Some(holder) = take_control(device) {
                        events.push(Event::ControlReleased {
                            device_id,
                            holder,
                            reason: ControlReleaseReason::Disconnected,
                        });
                    }
                }
                let mut kept = Vec::new();
                for waiter in std::mem::take(&mut device.waiters) {
                    if waiter.client_id == client_id {
                        let _ = waiter.tx.send(WaitOutcome {
                            lines: waiter.lines,
                            timed_out: false,
                            failed: Some("revoked".into()),
                        });
                    } else {
                        kept.push(waiter);
                    }
                }
                device.waiters = kept;
                device.clients.is_empty()
            };
            if empty {
                if let Some(device) = take_device_locked(
                    &mut state,
                    device_id,
                    "last client disconnected",
                    &mut events,
                ) {
                    removed.push(device);
                }
            }
        }
        let previous = self.client_count.fetch_sub(1, Ordering::SeqCst);
        if previous.saturating_sub(1) == 0 {
            state.grace_since = Some(Instant::now());
        }
        // The claim lock is retained through occupancy detachment, so a
        // concurrent Refresh cannot return while attachments are still live.
        drop(state);
        drop(clients);
        Some(ClientParts {
            events,
            removed_devices: removed,
            vacated_session: session,
        })
    }

    /// The whole-session revocation transaction (§9.6), called with
    /// `share_gate.write()` held. Drains connections and claims every
    /// authenticated client of this session (including records whose socket
    /// entry is already gone), returning cleanup for after the gate.
    fn revoke_session_clients(&self, session: &Arc<SharingSession>) -> Vec<ClientParts> {
        let drained = session.shutdown_connections();
        let mut targets: HashSet<u64> = drained.into_iter().collect();
        {
            let clients = self.clients.lock().expect("clients lock");
            for (id, record) in clients.iter() {
                if record
                    .remote
                    .as_ref()
                    .is_some_and(|remote| Arc::ptr_eq(remote, session))
                {
                    targets.insert(*id);
                }
            }
        }
        let mut parts = Vec::new();
        for id in targets {
            if let Some(part) = self.detach_client_parts(id, Some(Arc::clone(session))) {
                parts.push(part);
            }
        }
        parts
    }

    // ---- requests ---------------------------------------------------------

    pub fn handle(
        self: &Arc<Self>,
        client_id: u64,
        request: Request,
    ) -> Result<ResponseData, ErrorBody> {
        if self.is_shutting_down() && !matches!(request, Request::Ping) {
            return Err(ErrorBody::new(
                ErrorCode::ShuttingDown,
                "core is shutting down",
            ));
        }
        let hello_done = {
            let clients = self.clients.lock().expect("clients lock");
            clients
                .get(&client_id)
                .map(|record| record.hello_done)
                .unwrap_or(false)
        };
        if !hello_done && !matches!(request, Request::Hello(_) | Request::Ping) {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "hello must be the first request on a connection",
            ));
        }
        match request {
            Request::Hello(params) => self.hello(client_id, params),
            Request::Ping => Ok(ResponseData::Pong),
            Request::ListDevices => Ok(ResponseData::Devices(self.list_devices())),
            Request::Open(params) => self.open(client_id, params),
            Request::Close(device) => self.close(client_id, device.device_id),
            Request::Read(params) => self.read(client_id, params),
            Request::Write(params) => self.write(client_id, params),
            Request::Status(device) => self.status(client_id, device.device_id),
            Request::ShareStart(params) => self.start_sharing(client_id, params),
            Request::ShareStop => self.stop_sharing_from_owner(client_id),
            Request::ShareRotateKeys => self.rotate_shared_keys(client_id),
            Request::ShareCheck(params) => self.check_shared_devices(client_id, params),
            Request::ShareReplace(params) => self.replace_shared_devices(client_id, params),
            Request::SharePrepare(params) => self.prepare_shared_devices(client_id, params),
            Request::ShareCommit(params) => self.commit_shared_devices(client_id, params),
            Request::ShareRebindPrepare(params) => self.prepare_share_rebind(client_id, params),
            Request::ShareRebindCommit(params) => self.commit_share_rebind(client_id, params),
            Request::ShareRebindCancel(params) => self.cancel_share_rebind(client_id, params),
            Request::ShareUncheck(params) => self.uncheck_shared_devices(client_id, params),
            Request::ShareStatus => {
                #[cfg(feature = "test-hooks")]
                lifecycle_test_hooks::client_counts(
                    client_id,
                    self.client_count.load(Ordering::SeqCst),
                    self.clients.lock().expect("clients lock").len(),
                );
                self.sharing_status(client_id)
            }
        }
    }

    fn hello(&self, client_id: u64, params: HelloParams) -> Result<ResponseData, ErrorBody> {
        if params.protocol != PROTOCOL_VERSION {
            return Err(ErrorBody::new(
                ErrorCode::Unsupported,
                format!(
                    "core speaks protocol {PROTOCOL_VERSION}, client speaks {}",
                    params.protocol
                ),
            ));
        }
        {
            let mut clients = self.clients.lock().expect("clients lock");
            let record = clients
                .get_mut(&client_id)
                .ok_or_else(|| ErrorBody::new(ErrorCode::Internal, "unknown client"))?;
            record.kind = params.client.kind;
            record.name = params.client.name;
            record.hello_done = true;
        }
        Ok(ResponseData::Hello(HelloResult {
            compact_sharing: true,
            client_id,
            protocol: PROTOCOL_VERSION,
            core_version: env!("CARGO_PKG_VERSION").to_string(),
            socket: self.socket.display().to_string(),
            limits: self.cfg.limits(),
        }))
    }

    fn list_devices(&self) -> serial_nexus_protocol::DevicesResult {
        self.list_devices_with_identities().0
    }

    fn list_devices_with_identities(
        &self,
    ) -> (
        serial_nexus_protocol::DevicesResult,
        HashMap<String, DeviceIdentity>,
    ) {
        // Snapshot open paths without resolving them. All following filesystem
        // observations happen after releasing state and before the commit lock.
        let open_paths: Vec<_> = self
            .state
            .lock()
            .expect("state lock")
            .devices
            .values()
            .map(|device| device.path.clone())
            .collect();
        let open_identities: HashMap<_, _> = open_paths
            .into_iter()
            .filter_map(|path| {
                DeviceIdentity::capture(&path)
                    .ok()
                    .map(|identity| (path, identity))
            })
            .collect();
        let ports: Vec<_> = enumerate::list_ports()
            .into_iter()
            .map(|port| {
                let captured = DeviceIdentity::capture(&port.path).ok();
                (port, captured)
            })
            .collect();
        // Keep the last published cache available until the replacement is
        // complete. Owner validation may run concurrently with discovery and
        // must not observe a transiently empty map for unchanged devices.
        // The liveness fstats of the previous tokens run here, outside the
        // engine state lock; the locked loop below is memory-only.
        let previous = self
            .detected_tokens
            .lock()
            .expect("detected tokens lock")
            .clone();
        let previous_live: HashMap<String, bool> = previous
            .iter()
            .map(|(path, (_, identity))| (path.clone(), identity.still_valid()))
            .collect();
        let state = self.state.lock().expect("state lock");
        let mut devices: Vec<DeviceSummary> = Vec::new();
        let mut identities = open_identities;
        let mut seen = HashSet::new();
        let mut tokens: HashMap<String, (String, DeviceIdentity)> = HashMap::new();
        for (port, captured) in ports {
            seen.insert(port.path.clone());
            match state
                .devices
                .values()
                .find(|device| device.path == port.path)
            {
                Some(device) => {
                    if let Some(captured) = captured {
                        identities.insert(port.path.clone(), captured);
                    }
                    let mut entry = summary(device);
                    entry.description = port.description;
                    entry.identity = Some(self.detected_token(
                        &port.path,
                        device.identity.clone(),
                        &previous,
                        &previous_live,
                        &mut tokens,
                    ));
                    devices.push(entry);
                }
                None => {
                    if let Some(identity) = captured.clone() {
                        identities.insert(port.path.clone(), identity);
                    }
                    let token = captured.as_ref().map(|identity| {
                        self.detected_token(
                            &port.path,
                            identity.clone(),
                            &previous,
                            &previous_live,
                            &mut tokens,
                        )
                    });
                    devices.push(DeviceSummary {
                        path: port.path.clone(),
                        description: port.description,
                        identity: token,
                        open: false,
                        device_id: None,
                        baud: None,
                        client_count: 0,
                        control_holder: None,
                    });
                }
            }
        }
        for device in state.devices.values() {
            if !seen.contains(&device.path) {
                let mut entry = summary(device);
                entry.identity = Some(self.detected_token(
                    &device.path,
                    device.identity.clone(),
                    &previous,
                    &previous_live,
                    &mut tokens,
                ));
                devices.push(entry);
            }
        }
        drop(state);
        let mut token_cache = self.detected_tokens.lock().expect("detected tokens lock");
        *token_cache = tokens;
        devices.sort_by(|a, b| a.path.cmp(&b.path));
        (serial_nexus_protocol::DevicesResult { devices }, identities)
    }

    /// Reuse a live node's token so a device the terminal checked keeps the
    /// same identity across discovery; a different node gets a fresh token.
    fn detected_token(
        &self,
        path: &str,
        identity: DeviceIdentity,
        previous: &HashMap<String, (String, DeviceIdentity)>,
        previous_live: &HashMap<String, bool>,
        tokens: &mut HashMap<String, (String, DeviceIdentity)>,
    ) -> String {
        // Pure memory: the liveness of the previous token was checked
        // outside every lock, and node identity is compared by value.
        let token = previous
            .get(path)
            .filter(|(_, cached)| {
                previous_live.get(path).copied().unwrap_or(false) && *cached == identity
            })
            .map(|(token, _)| token.clone())
            .unwrap_or_else(|| {
                format!(
                    "snx-{}",
                    self.next_engine_token.fetch_add(1, Ordering::SeqCst)
                )
            });
        tokens.insert(path.to_string(), (token.clone(), identity));
        token
    }

    fn open(&self, client_id: u64, params: OpenParams) -> Result<ResponseData, ErrorBody> {
        self.open_with_identity(client_id, params, None, None, false)
    }

    fn path_prepare_lock(&self, port: &str) -> Arc<Mutex<()>> {
        let mut locks = self.open_prepare.lock().expect("open prepare lock");
        // Upgrade and insert under the same lock: concurrent canonical/alias
        // preparations must retain exactly one mutex while either holds it.
        locks.retain(|_, lock| lock.strong_count() != 0);
        if let Some(lock) = locks.get(port).and_then(Weak::upgrade) {
            return lock;
        }
        let lock = Arc::new(Mutex::new(()));
        locks.insert(port.to_string(), Arc::downgrade(&lock));
        lock
    }

    /// Open or join a device: blocking preparation outside every shared lock,
    /// then one short gated commit that publishes it and activates the
    /// quiescent I/O workers.
    fn open_with_identity(
        &self,
        client_id: u64,
        params: OpenParams,
        expected: Option<&DeviceIdentity>,
        session: Option<&Arc<SharingSession>>,
        remote: bool,
    ) -> Result<ResponseData, ErrorBody> {
        let (kind, name) = self.identity(client_id);
        // A local open also clears a previous instance's closure mark; the
        // session is needed for that even when no identity check is involved.
        let session = session.cloned().or_else(|| self.sharing_session());
        // Resolve aliases (symlinks, `..`) so two paths to one device join the
        // same open device instead of colliding at the OS level.
        let port = identity_path(&params.port);
        let path_lock = self.path_prepare_lock(&port);
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::pause_open_path_wait();
        let _path_guard = path_lock.lock();

        // The per-path preparation lock excludes competing opens. Inspect
        // existence without taking the sharing gate; only the chosen commit
        // acquires it. A concurrent last-close may still remove the instance,
        // in which case this call refuses rather than starting a second commit.
        let existing = self
            .state
            .lock()
            .expect("state lock")
            .devices
            .values()
            .any(|device| device.path == port);
        if existing {
            let identity_valid = expected.is_none_or(DeviceIdentity::still_valid);
            let joined = self.commit_join(
                client_id,
                &port,
                &params,
                expected,
                session.as_ref(),
                remote,
                identity_valid,
                kind,
                name,
            )?;
            let Some((result, events)) = joined else {
                return Err(ErrorBody::new(
                    ErrorCode::DeviceFailed,
                    "device closed while joining; try again",
                ));
            };
            self.emit(events);
            return Ok(result);
        }

        let baud = params.baud.unwrap_or(self.cfg.default_baud);
        if baud == 0 || baud > 10_000_000 {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                format!("baud rate {baud} is out of range"),
            ));
        }
        // PRE-GATE PREPARATION: open the port and create quiescent workers that
        // perform no serial I/O until the commit activates them.
        let opened = match device::open_serial_checked(&port, baud, expected) {
            Ok(opened) => opened,
            Err(error) => {
                if device::is_identity_change(&error) {
                    if let Some(session) = session.as_ref() {
                        // The preparation was the first observer of the change:
                        // expire the checked entry under the gate only while the
                        // session, epoch and checked token are still current.
                        let gate = self.share_gate.read().expect("share gate");
                        if self.remote_session_ok(client_id, session) {
                            let _ =
                                self.check_open_observation_under_gate(session, expected, false);
                        }
                        drop(gate);
                        self.flush_pending_events();
                        self.flush_pending_cleanup();
                    }
                    return Err(Self::open_error(port.as_str(), &error));
                }
                return Err(Self::open_error(port.as_str(), &error));
            }
        };
        let identity = opened.identity.clone();
        let read_port = opened.port;
        let write_port = read_port.try_clone().map_err(|error| {
            ErrorBody::new(
                ErrorCode::Internal,
                format!("could not clone {port}: {error}"),
            )
        })?;
        let device_id = {
            let mut state = self.state.lock().expect("state lock");
            let id = state.next_device_id;
            state.next_device_id += 1;
            id
        };
        // Local clients retain their historical unbounded queue; remote work is
        // bounded by `remote_queued` before enqueue.
        let (write_tx, write_rx) = crossbeam_channel::unbounded();
        let write_epoch: device::WriteEpoch = Arc::new(AtomicU64::new(0));
        let remote_queued = Arc::new(AtomicUsize::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let quiescent = device::spawn_io_quiescent(
            device_id,
            &port,
            read_port,
            write_port,
            write_rx,
            Arc::clone(&write_epoch),
            Arc::clone(&remote_queued),
            Arc::clone(&stop),
            self.events_tx.clone(),
        )
        .map_err(|error| {
            ErrorBody::new(
                ErrorCode::Internal,
                format!("could not start I/O for {port}: {error}"),
            )
        })?;
        let device = Device {
            id: device_id,
            path: port.clone(),
            baud,
            history: History::new(self.cfg.history_max_lines, self.cfg.history_max_bytes),
            tail: Vec::new(),
            tail_seq: None,
            clients: BTreeMap::new(),
            control: None,
            write_tx: Some(write_tx),
            write_epoch,
            remote_queued,
            identity,
            shared: None,
            stop,
            waiters: Vec::new(),
            io: None,
        };
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::pause_open_prepared();
        // Re-observe the pinned node after blocking preparation, outside the
        // gate. A replacement/unlink while workers were quiescent must never
        // activate them against an obsolete checked identity.
        let identity_valid = !remote || device.identity.still_valid();
        match self.commit_fresh(
            client_id,
            device,
            quiescent,
            expected,
            session.as_ref(),
            remote,
            identity_valid,
            kind,
            name,
            params.request_control,
        ) {
            CommitOpen::Done(done) => {
                let (result, events) = *done;
                self.emit(events);
                Ok(result)
            }
            CommitOpen::Failed(error) => Err(error),
        }
    }

    /// Gated join of an existing instance. Returns `None` when that instance
    /// closed before the join commit; the caller then refuses the Open rather
    /// than preparing a second instance, keeping exactly one gated commit.
    #[allow(clippy::too_many_arguments)]
    fn commit_join(
        &self,
        client_id: u64,
        port: &str,
        params: &OpenParams,
        expected: Option<&DeviceIdentity>,
        session: Option<&Arc<SharingSession>>,
        remote: bool,
        identity_valid: bool,
        kind: ClientKind,
        name: Option<String>,
    ) -> Result<Option<(ResponseData, Vec<Event>)>, ErrorBody> {
        let gate = self.share_gate.read().expect("share gate");
        let active_session;
        let session = if remote {
            session
        } else {
            active_session = self.sharing_session();
            active_session.as_ref()
        };
        if remote {
            let Some(session) = session else {
                return Err(Self::remote_denied());
            };
            if !self.remote_session_ok(client_id, session)
                || !self.check_open_observation_under_gate(session, expected, identity_valid)
            {
                return Err(Self::remote_denied());
            }
        }
        let mut state = self.state.lock().expect("state lock");
        let Some(device_id) = state
            .devices
            .values()
            .find(|device| device.path == port)
            .map(|device| device.id)
        else {
            return Ok(None);
        };
        let mut events = Vec::new();
        {
            let device = state.devices.get_mut(&device_id).expect("device exists");
            if let Some(expected) = expected {
                if device.identity != *expected {
                    return Err(ErrorBody::new(
                        ErrorCode::DeviceFailed,
                        "device changed since it was checked; check it again",
                    ));
                }
            }
            if let Some(requested) = params.baud {
                if requested != device.baud {
                    return Err(ErrorBody::new(
                        ErrorCode::BaudConflict,
                        format!(
                            "{} is already open at {} baud, not {requested}",
                            device.path, device.baud
                        ),
                    )
                    .with_details(serde_json::json!({ "active_baud": device.baud })));
                }
            }
            if let Some(session) = session {
                // The gated commit performs only in-memory allowlist and
                // identity comparisons; canonicalize/capture happened during
                // preparation, so a stalled filesystem cannot delay revoke.
                let authorized = session
                    .allowed_identity(&device.path)
                    .filter(|identity| device_matches_identity(device, identity));
                if remote && authorized.is_none() {
                    return Err(ErrorBody::new(
                        ErrorCode::DeviceFailed,
                        "device is no longer shared; check it again",
                    ));
                }
                device.shared = authorized;
            }
            attach(
                device,
                client_id,
                kind,
                name,
                params.request_control,
                &mut events,
            );
        }
        let device = state.devices.get(&device_id).expect("device exists");
        let result = self.open_result(device, client_id, kind);
        drop(state);
        drop(gate);
        Ok(Some((result, events)))
    }

    /// The short gated commit for a freshly opened, quiescent device.
    #[allow(clippy::too_many_arguments)]
    fn commit_fresh(
        &self,
        client_id: u64,
        mut device: Device,
        mut quiescent: device::QuiescentIo,
        expected: Option<&DeviceIdentity>,
        session: Option<&Arc<SharingSession>>,
        remote: bool,
        identity_valid: bool,
        kind: ClientKind,
        name: Option<String>,
        request_control: bool,
    ) -> CommitOpen {
        let gate = self.share_gate.read().expect("share gate");
        // A local Open resolved sharing before the blocking preparation. At
        // commit, resolve the active session again under the gate so a
        // concurrent handover cannot publish against the stopped predecessor.
        let active_session;
        let session = if remote {
            session
        } else {
            active_session = self.sharing_session();
            active_session.as_ref()
        };
        if remote {
            let Some(session) = session else {
                drop(gate);
                abort_prepared_open(device, quiescent);
                return CommitOpen::Failed(Self::remote_denied());
            };
            if !self.remote_session_ok(client_id, session)
                || !self.check_open_observation_under_gate(session, expected, identity_valid)
            {
                // Joins happen outside the gate.
                drop(gate);
                abort_prepared_open(device, quiescent);
                return CommitOpen::Failed(Self::remote_denied());
            }
        }
        let mut state = self.state.lock().expect("state lock");
        if state.devices.values().any(|open| open.path == device.path) {
            // Every opener holds the canonical per-path preparation lock.
            // Refuse an unexpected publication without a second gated commit.
            drop(state);
            drop(gate);
            abort_prepared_open(device, quiescent);
            return CommitOpen::Failed(ErrorBody::new(
                ErrorCode::DeviceFailed,
                "device changed while opening; try again",
            ));
        }
        if let Some(expected) = expected {
            if device.identity != *expected {
                drop(state);
                drop(gate);
                abort_prepared_open(device, quiescent);
                return CommitOpen::Failed(ErrorBody::new(
                    ErrorCode::DeviceFailed,
                    "device changed since it was checked; check it again",
                ));
            }
        }
        let authorized = match session {
            Some(session) => session
                .allowed_identity(&device.path)
                .filter(|identity| device_matches_identity(&device, identity)),
            None => None,
        };
        if session.is_some() && remote && authorized.is_none() {
            drop(state);
            drop(gate);
            abort_prepared_open(device, quiescent);
            return CommitOpen::Failed(ErrorBody::new(
                ErrorCode::DeviceFailed,
                "device is no longer shared; check it again",
            ));
        }
        #[cfg(feature = "test-hooks")]
        if lifecycle_test_hooks::take_open_limit_refusal() {
            drop(state);
            drop(gate);
            abort_prepared_open(device, quiescent);
            return CommitOpen::Failed(ErrorBody::new(
                ErrorCode::LimitExceeded,
                "injected post-preparation refusal",
            ));
        }
        device.shared = authorized;
        if let Some(session) = session {
            session.opened_instance(&device.path, device.id);
        }
        self.live_writes.lock().expect("live writes lock").insert(
            device.id,
            (device.path.clone(), Arc::clone(&device.write_epoch)),
        );
        let device_id = device.id;
        let mut events = Vec::new();
        state.devices.insert(device_id, device);
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::note_commit_order(device_id, "published");
        // Attach before activation, so a reader event finds the device and the
        // client that may receive it.
        let device = state.devices.get_mut(&device_id).expect("just inserted");
        attach(device, client_id, kind, name, request_control, &mut events);
        // Activate both workers (a broadcast on one bounded(1) channel each).
        match quiescent.activate() {
            Ok(io) => {
                if let Some(device) = state.devices.get_mut(&device_id) {
                    device.io = Some(io);
                }
            }
            Err(_) => {
                let mut removed = state.devices.remove(&device_id);
                self.live_writes
                    .lock()
                    .expect("live writes lock")
                    .remove(&device_id);
                drop(state);
                drop(gate);
                #[cfg(feature = "test-hooks")]
                lifecycle_test_hooks::pause_activation_cleanup();
                // Close the write channel and stop the workers before joining:
                // the surviving writer may be waiting on this channel.
                if let Some(device) = removed.as_mut() {
                    device.write_tx = None;
                    device.stop.store(true, Ordering::SeqCst);
                }
                // Explicitly stop and join the quiescent workers only after
                // the share gate is released; Drop performs the join.
                drop(quiescent);
                drop(removed);
                return CommitOpen::Failed(ErrorBody::new(
                    ErrorCode::Internal,
                    "an I/O worker exited before activation",
                ));
            }
        }
        let device = state.devices.get(&device_id).expect("just inserted");
        let result = self.open_result(device, client_id, kind);
        drop(state);
        drop(gate);
        CommitOpen::Done(Box::new((result, events)))
    }

    fn open_result(&self, device: &Device, client_id: u64, kind: ClientKind) -> ResponseData {
        let role = match kind {
            ClientKind::Human => Role::Human,
            _ if device
                .control
                .as_ref()
                .is_some_and(|c| c.client_id == client_id) =>
            {
                Role::Controller
            }
            _ => Role::Reader,
        };
        ResponseData::Opened(OpenResult {
            device_id: device.id,
            port: device.path.clone(),
            baud: device.baud,
            role,
            control: self.control_state(device),
        })
    }

    fn close(&self, client_id: u64, device_id: u64) -> Result<ResponseData, ErrorBody> {
        let (events, removed) = self.close_parts(client_id, device_id, None)?;
        if let Some(device) = removed {
            self.finish_devices(vec![device]);
        }
        self.emit(events);
        Ok(ResponseData::Closed)
    }

    /// Remote close reports before draining: a disconnected peer must release
    /// its connection slot even if the last-detach writer is stalled.
    fn close_parts(
        &self,
        client_id: u64,
        device_id: u64,
        session: Option<&Arc<SharingSession>>,
    ) -> Result<(Vec<Event>, Option<Device>), ErrorBody> {
        // Re-check at the mutation point. The caller holds share_gate.read(),
        // so a Refresh/handover writer cannot interleave with this check.
        if let Some(session) = session {
            if !self.remote_session_ok(client_id, session) {
                return Err(Self::remote_denied());
            }
        }
        let (kind, name) = self.identity(client_id);
        let session = self.sharing_session();
        let mut state = self.state.lock().expect("state lock");
        let mut events = Vec::new();
        let mut removed = None;
        let empty = {
            let Some(device) = state.devices.get_mut(&device_id) else {
                return Err(ErrorBody::new(
                    ErrorCode::NotFound,
                    format!("device {device_id} is not open"),
                ));
            };
            if !device.clients.contains_key(&client_id) {
                return Err(ErrorBody::new(
                    ErrorCode::NotAttached,
                    format!("client {client_id} is not attached to device {device_id}"),
                ));
            }
            device.clients.remove(&client_id);
            let mut kept = Vec::new();
            for waiter in std::mem::take(&mut device.waiters) {
                if waiter.client_id == client_id {
                    let _ = waiter.tx.send(WaitOutcome {
                        lines: waiter.lines,
                        timed_out: false,
                        failed: Some("client detached from the device".into()),
                    });
                } else {
                    kept.push(waiter);
                }
            }
            device.waiters = kept;
            events.push(Event::ClientLeft {
                device_id,
                client: Holder {
                    client_id,
                    name,
                    kind,
                },
            });
            if device
                .control
                .as_ref()
                .is_some_and(|control| control.client_id == client_id)
            {
                if let Some(holder) = take_control(device) {
                    events.push(Event::ControlReleased {
                        device_id,
                        holder,
                        reason: ControlReleaseReason::Disconnected,
                    });
                }
            }
            device.clients.is_empty()
        };
        if empty {
            removed = take_device_locked(
                &mut state,
                device_id,
                "last client disconnected",
                &mut events,
            );
        }
        drop(state);
        if let (Some(session), Some(device)) = (session, removed.as_ref()) {
            session.mark_vacated_instance(&device.path, device.id);
        }
        Ok((events, removed))
    }

    fn read(&self, client_id: u64, params: ReadParams) -> Result<ResponseData, ErrorBody> {
        let mut state = self.state.lock().expect("state lock");
        let device = state.devices.get_mut(&params.device_id).ok_or_else(|| {
            ErrorBody::new(
                ErrorCode::NotFound,
                format!("device {} is not open", params.device_id),
            )
        })?;
        if !device.clients.contains_key(&client_id) {
            return Err(ErrorBody::new(
                ErrorCode::NotAttached,
                "open the device before reading from it",
            ));
        }
        let wanted = params
            .lines
            .unwrap_or(self.cfg.read_default_lines)
            .clamp(1, self.cfg.read_max_lines);
        refresh_control(device, client_id);
        // Merge the open tail into the chronological order of complete lines
        // and keep the newest `wanted` entries. An old prompt must not
        // displace newer writes just because it is still unfinished.
        let mut entries: Vec<(u64, HistoryLine)> = device
            .history
            .recent(wanted)
            .iter()
            .map(|line| (line.seq, line.to_wire()))
            .collect();
        if let (false, Some(seq)) = (device.tail.is_empty(), device.tail_seq) {
            entries.push((
                seq,
                HistoryLine {
                    source: Source::Device,
                    text: String::from_utf8_lossy(&device.tail).into_owned(),
                    partial: true,
                },
            ));
        }
        entries.sort_by_key(|(seq, _)| *seq);
        let lines: Vec<HistoryLine> = entries
            .into_iter()
            .map(|(_, line)| line)
            .rev()
            .take(wanted)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let (lines, truncated) = fit_lines(lines);
        Ok(ResponseData::Read(ReadResult {
            lines,
            dropped_lines: device.history.dropped(),
            truncated,
        }))
    }

    fn write(&self, client_id: u64, params: WriteParams) -> Result<ResponseData, ErrorBody> {
        match self.begin_write(client_id, params)? {
            WriteStart::Done(result) => Ok(ResponseData::Written(result)),
            WriteStart::Pending(pending) => Ok(ResponseData::Written(self.finish_write(pending)?)),
        }
    }

    /// Validate and enqueue a write in request-arrival order. When the caller
    /// asked to wait for response lines, the wait is returned unresolved so a
    /// server can offload it without delaying later writes.
    pub fn begin_write(
        &self,
        client_id: u64,
        params: WriteParams,
    ) -> Result<WriteStart, ErrorBody> {
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::local_write_entry();
        let freshness = self
            .remote_scope(client_id)
            .map(|session| self.capture_freshness(params.device_id, &session))
            .unwrap_or(Freshness::MemoryOnly);
        self.begin_write_with_share_gate(client_id, params, &freshness, None)
    }

    fn begin_write_with_share_gate(
        &self,
        client_id: u64,
        params: WriteParams,
        freshness: &Freshness,
        required_remote: Option<&Arc<SharingSession>>,
    ) -> Result<WriteStart, ErrorBody> {
        let gate = self.share_gate.read().expect("share gate");
        let (kind, _name) = self.identity(client_id);
        let session = required_remote
            .cloned()
            .or_else(|| self.remote_scope(client_id));
        let remote = session.is_some();
        if let Some(session) = &session {
            if !self.remote_session_ok(client_id, session) {
                return Err(Self::remote_denied());
            }
            if self
                .authorize_remote_device_only(session, params.device_id, freshness)
                .is_err()
            {
                // Revoke under the SAME gate/epoch transaction that refused
                // admission; never release the gate and detach later.
                self.revalidate_shared_instance_under_gate(params.device_id, session, freshness);
                return Err(Self::remote_denied());
            }
        }
        let data = decode_bytes(&params.data_b64)
            .map_err(|error| ErrorBody::new(ErrorCode::BadRequest, error.to_string()))?;
        let bytes_written = data.len();

        let mut state = self.state.lock().expect("state lock");
        let device = state.devices.get_mut(&params.device_id).ok_or_else(|| {
            ErrorBody::new(
                ErrorCode::NotFound,
                format!("device {} is not open", params.device_id),
            )
        })?;
        if !device.clients.contains_key(&client_id) {
            return Err(ErrorBody::new(
                ErrorCode::NotAttached,
                "open the device before writing to it",
            ));
        }
        let source = match kind {
            ClientKind::Ai => Source::Ai,
            ClientKind::Human => Source::Human,
            ClientKind::Other => {
                return Err(ErrorBody::new(
                    ErrorCode::PermissionDenied,
                    "only AI and human clients may write to a serial device",
                ))
            }
        };
        if kind == ClientKind::Ai
            && device
                .control
                .as_ref()
                .is_none_or(|control| control.client_id != client_id)
        {
            let holder = device
                .control
                .as_ref()
                .map(|control| holder_of(device, control.client_id).label())
                .unwrap_or_else(|| "nobody".to_string());
            return Err(ErrorBody::new(
                ErrorCode::ControlHeld,
                format!(
                    "write control of {} is held by {holder}; call open with request_control",
                    device.path
                ),
            ));
        }
        refresh_control(device, client_id);
        if remote && device.shared.is_none() {
            return Err(ErrorBody::new(
                ErrorCode::DeviceFailed,
                "device is no longer shared; check it again",
            ));
        }
        let epoch = device.write_epoch.load(Ordering::SeqCst);
        if remote {
            let queued = device.remote_queued.fetch_add(1, Ordering::SeqCst) + 1;
            if queued > MAX_REMOTE_SERIAL_QUEUE {
                device.remote_queued.fetch_sub(1, Ordering::SeqCst);
                return Err(ErrorBody::new(
                    ErrorCode::LimitExceeded,
                    format!(
                        "device {} has too much queued remote work; retry shortly",
                        params.device_id
                    ),
                ));
            }
        }
        let sent = device
            .write_tx
            .as_ref()
            .ok_or_else(|| {
                ErrorBody::new(
                    ErrorCode::DeviceClosed,
                    format!("device {} was closed", params.device_id),
                )
            })?
            .send(device::WriteCommand {
                device_id: params.device_id,
                remote,
                epoch,
                bytes: data.clone(),
            });
        if sent.is_err() {
            if remote {
                device.remote_queued.fetch_sub(1, Ordering::SeqCst);
            }
            return Err(ErrorBody::new(
                ErrorCode::DeviceClosed,
                format!("device {} was closed", params.device_id),
            ));
        }
        record_written_lines(device, source, &data);

        let pending = params.wait.and_then(|spec| {
            if spec.lines == 0 {
                return None;
            }
            let waiter_id = self.next_waiter_id.fetch_add(1, Ordering::SeqCst);
            let wanted = spec.lines.min(self.cfg.read_max_lines);
            let timeout = Duration::from_millis(
                spec.timeout_ms
                    .unwrap_or(self.cfg.write_default_timeout.as_millis() as u64)
                    .min(self.cfg.write_max_timeout.as_millis() as u64),
            );
            let (tx, rx) = crossbeam_channel::bounded(1);
            let after_seq = device.history.next_seq();
            device.waiters.push(Waiter {
                id: waiter_id,
                client_id,
                after_seq,
                wanted,
                lines: Vec::new(),
                tx,
            });
            #[cfg(feature = "test-hooks")]
            lifecycle_test_hooks::waiter_installed();
            Some((waiter_id, rx, timeout, after_seq))
        });
        let device_id = params.device_id;
        let event = Event::write(device_id, source, &data);
        drop(state);
        drop(gate);
        // Never emit while holding the gate: a slow local client could block
        // a queued Refresh/stop.
        self.emit(vec![event]);

        match pending {
            None => Ok(WriteStart::Done(WriteResult {
                bytes_written,
                lines: Vec::new(),
                timed_out: false,
                truncated: false,
            })),
            Some((waiter_id, rx, timeout, _after_seq)) => Ok(WriteStart::Pending(PendingWrite {
                device_id,
                client_id,
                waiter_id,
                rx,
                timeout,
                bytes_written,
            })),
        }
    }

    /// Wait for the response lines of a write prepared by [`Self::begin_write`].
    pub fn finish_write(&self, pending: PendingWrite) -> Result<WriteResult, ErrorBody> {
        let PendingWrite {
            device_id,
            client_id,
            waiter_id,
            rx,
            timeout,
            bytes_written,
        } = pending;
        let outcome = rx.recv_timeout(timeout + Duration::from_millis(50));
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::waiter_finished(
            outcome
                .as_ref()
                .ok()
                .is_some_and(|outcome| outcome.failed.as_deref() == Some("revoked")),
        );
        match outcome {
            Ok(outcome) if outcome.failed.is_none() => {
                if !self.remote_write_still_authorized(client_id, device_id) {
                    return Err(ErrorBody::new(
                        ErrorCode::DeviceFailed,
                        format!(
                            "device {device_id} is no longer shared; the bytes may already have reached it and were not replayed"
                        ),
                    )
                    .with_details(serde_json::json!({ "may_have_reached_device": true })));
                }
                let (lines, truncated) = fit_lines(outcome.lines);
                Ok(WriteResult {
                    bytes_written,
                    lines,
                    timed_out: outcome.timed_out,
                    truncated,
                })
            }
            Ok(outcome) => Err(ErrorBody::new(
                ErrorCode::DeviceFailed,
                format!(
                    "device {device_id} failed during the write: {}; the bytes may already have reached the device and are not replayed",
                    outcome.failed.unwrap_or_default()
                ),
            )
            .with_details(serde_json::json!({ "may_have_reached_device": true }))),
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                // The client must still be authorized before any output is
                // returned; revocation may have happened while this wait was
                // finishing.
                if !self.remote_write_still_authorized(client_id, device_id) {
                    return Err(ErrorBody::new(
                        ErrorCode::DeviceFailed,
                        format!(
                            "device {device_id} is no longer shared; the bytes may already have reached it and were not replayed"
                        ),
                    )
                    .with_details(serde_json::json!({ "may_have_reached_device": true })));
                }
                // A waiter may have completed in the gap before the timeout;
                // keep its lines rather than losing them, but honor a failure.
                let mut lines = match rx.try_recv() {
                    Ok(outcome) if outcome.failed.is_none() => outcome.lines,
                    Ok(outcome) => {
                        return Err(ErrorBody::new(
                            ErrorCode::DeviceFailed,
                            format!(
                                "the write wait failed: {}; the bytes may already have reached the device and are not replayed",
                                outcome.failed.unwrap_or_default()
                            ),
                        )
                        .with_details(serde_json::json!({ "may_have_reached_device": true })));
                    }
                    _ => self.remove_waiter(device_id, waiter_id),
                };
                if let Some(tail) = self.snapshot_tail(device_id) {
                    lines.push(HistoryLine {
                        source: Source::Device,
                        text: tail,
                        partial: true,
                    });
                }
                let (lines, truncated) = fit_lines(lines);
                Ok(WriteResult {
                    bytes_written,
                    lines,
                    timed_out: true,
                    truncated,
                })
            }
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                let (lines, truncated) = fit_lines(self.remove_waiter(device_id, waiter_id));
                Ok(WriteResult {
                    bytes_written,
                    lines,
                    timed_out: true,
                    truncated,
                })
            }
        }
    }

    /// True only for an authenticated remote client whose device is still
    /// checked and whose instance identity is valid.
    fn remote_write_still_authorized(&self, client_id: u64, device_id: u64) -> bool {
        let Some(session) = self.remote_scope(client_id) else {
            // Local writes have no session scope and are not revoked this way.
            return true;
        };
        if session.is_stopped() {
            return false;
        }
        self.revalidate_shared_instance(device_id, &session)
    }

    fn status(&self, client_id: u64, device_id: u64) -> Result<ResponseData, ErrorBody> {
        let mut state = self.state.lock().expect("state lock");
        let device = state.devices.get_mut(&device_id).ok_or_else(|| {
            ErrorBody::new(
                ErrorCode::NotFound,
                format!("device {device_id} is not open"),
            )
        })?;
        if !device.clients.contains_key(&client_id) {
            return Err(ErrorBody::new(
                ErrorCode::NotAttached,
                "open the device first",
            ));
        }
        refresh_control(device, client_id);
        Ok(ResponseData::Status(DeviceStatus {
            device_id,
            path: device.path.clone(),
            baud: device.baud,
            client_count: device.clients.len(),
            control: self.control_state(device),
            history_lines: device.history.len(),
            dropped_lines: device.history.dropped(),
        }))
    }

    // ---- device events ----------------------------------------------------

    fn on_device_data(&self, device_id: u64, bytes: Vec<u8>) {
        let mut completed: Vec<(Sender<WaitOutcome>, WaitOutcome)> = Vec::new();
        let event = Event::device_output(device_id, &bytes);
        {
            let mut state = self.state.lock().expect("state lock");
            let Some(device) = state.devices.get_mut(&device_id) else {
                return;
            };
            // Parse the continuous stream: the previous partial line is the
            // head of this chunk, so chunk boundaries never corrupt a line.
            let mut data = std::mem::take(&mut device.tail);
            data.extend_from_slice(&bytes);
            let mut start = 0usize;
            for index in 0..data.len() {
                if data[index] != b'\n' {
                    continue;
                }
                let mut line = data[start..index].to_vec();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                start = index + 1;
                let wire = HistoryLine {
                    source: Source::Device,
                    text: String::from_utf8_lossy(&line).into_owned(),
                    partial: false,
                };
                let seq = device.history.push(Source::Device, line, false);
                for waiter in &mut device.waiters {
                    if seq >= waiter.after_seq {
                        waiter.lines.push(wire.clone());
                    }
                }
            }
            let leftover = &data[start..];
            if leftover.is_empty() {
                device.tail.clear();
                device.tail_seq = None;
            } else {
                if device.tail_seq.is_none() {
                    device.tail_seq = Some(device.history.reserve_seq());
                }
                if leftover.len() > self.cfg.history_max_bytes {
                    let tail = leftover.to_vec();
                    device.history.push(Source::Device, tail, true);
                    device.tail.clear();
                    device.tail_seq = None;
                } else {
                    device.tail = leftover.to_vec();
                }
            }

            let tail_line = match (device.tail.is_empty(), device.tail_seq) {
                (false, Some(seq)) => Some((
                    seq,
                    HistoryLine {
                        source: Source::Device,
                        text: String::from_utf8_lossy(&device.tail).into_owned(),
                        partial: true,
                    },
                )),
                _ => None,
            };
            let mut index = device.waiters.len();
            while index > 0 {
                index -= 1;
                if device.waiters[index].lines.len() >= device.waiters[index].wanted {
                    let mut waiter = device.waiters.remove(index);
                    // "What arrived": include a partial tail only when it
                    // started after this write, not an older prompt.
                    if let Some((seq, line)) = &tail_line {
                        if *seq >= waiter.after_seq {
                            waiter.lines.push(line.clone());
                        }
                    }
                    completed.push((
                        waiter.tx,
                        WaitOutcome {
                            lines: waiter.lines,
                            timed_out: false,
                            failed: None,
                        },
                    ));
                }
            }
        }
        for (tx, outcome) in completed {
            let _ = tx.send(outcome);
        }
        self.emit(vec![event]);
    }

    fn on_device_failed(self: &Arc<Self>, device_id: u64, reason: String) {
        let session = self.sharing_session();
        let mut events = Vec::new();
        let reason_text = format!("device failed: {reason}");
        let removed = {
            let mut state = self.state.lock().expect("state lock");
            take_device_locked(&mut state, device_id, &reason_text, &mut events)
        };
        if let (Some(session), Some(device)) = (session.as_ref(), removed.as_ref()) {
            session.mark_vacated_instance(&device.path, device.id);
        }
        let path = removed.as_ref().map(|device| device.path.clone());
        if let Some(device) = removed.as_ref() {
            // Drop every queued remote command, not just the one in progress.
            device.write_epoch.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(device) = removed {
            // Retain ownership on spawn failure; never stall the dispatcher
            // by dropping a join-owning closure inline.
            self.cleanup_devices_async(vec![device]);
            self.flush_pending_cleanup();
        }
        // Tell clients (including remote ones) first: the vacated mark still
        // names the path, so a shared device's failure is reported rather than
        // silently disappearing.
        self.emit(events);
        if let (Some(session), Some(path)) = (session.as_ref(), path) {
            session.revoke_path(&path);
        }
    }

    fn remove_waiter(&self, device_id: u64, waiter_id: u64) -> Vec<HistoryLine> {
        let mut state = self.state.lock().expect("state lock");
        let Some(device) = state.devices.get_mut(&device_id) else {
            return Vec::new();
        };
        if let Some(position) = device
            .waiters
            .iter()
            .position(|waiter| waiter.id == waiter_id)
        {
            return device.waiters.remove(position).lines;
        }
        Vec::new()
    }

    /// Copy the current partial tail without consuming it. A timed-out send
    /// returns it (marked partial), but must not remove it from shared history.
    fn snapshot_tail(&self, device_id: u64) -> Option<String> {
        let state = self.state.lock().expect("state lock");
        let device = state.devices.get(&device_id)?;
        if device.tail.is_empty() {
            return None;
        }
        Some(String::from_utf8_lossy(&device.tail).into_owned())
    }

    // ---- timers and shutdown ---------------------------------------------

    fn tick(&self) -> bool {
        let now = Instant::now();
        let mut events = Vec::new();
        let graceful_exit;
        {
            let mut state = self.state.lock().expect("state lock");
            if state.shutting_down {
                return true;
            }
            let expire: Vec<u64> = state
                .devices
                .iter()
                .filter(|(_, device)| {
                    device.control.as_ref().is_some_and(|control| {
                        now.duration_since(control.last_activity) >= self.cfg.control_idle
                    })
                })
                .map(|(id, _)| *id)
                .collect();
            for device_id in expire {
                if let Some(device) = state.devices.get_mut(&device_id) {
                    if let Some(holder) = take_control(device) {
                        events.push(Event::ControlReleased {
                            device_id,
                            holder,
                            reason: ControlReleaseReason::Idle,
                        });
                    }
                }
            }
            if self.client_count.load(Ordering::SeqCst) == 0 {
                match state.grace_since {
                    None => {
                        state.grace_since = Some(now);
                        graceful_exit = false;
                    }
                    Some(since) if now.duration_since(since) >= self.cfg.grace => {
                        state.shutting_down = true;
                        graceful_exit = true;
                    }
                    Some(_) => graceful_exit = false,
                }
            } else {
                state.grace_since = None;
                graceful_exit = false;
            }
        }
        self.emit(events);
        // Retry ownership retained after a transient thread-creation failure
        // even if no later client request arrives. Deferred entries remain
        // ineligible until their own originating gate has released.
        self.flush_pending_cleanup();
        if graceful_exit {
            self.shutting_down.store(true, Ordering::SeqCst);
            let _ = self.shutdown_tx.send("no clients left".to_string());
            return true;
        }
        false
    }

    /// Close every device and tell clients the core is going away.
    pub fn shutdown_all(&self, reason: &str) {
        let session = self.sharing_session();
        self.shutting_down.store(true, Ordering::SeqCst);
        // Close the sharing listener first: no new remote work can start, and
        // every remote session is disconnected before devices close.
        self.stop_sharing();
        let mut events = Vec::new();
        let mut removed = Vec::new();
        {
            let mut state = self.state.lock().expect("state lock");
            let ids: Vec<u64> = state.devices.keys().copied().collect();
            for device_id in ids {
                if let Some(device) = take_device_locked(&mut state, device_id, reason, &mut events)
                {
                    removed.push(device);
                }
            }
        }
        if let Some(session) = session {
            for device in &removed {
                session.mark_vacated_instance(&device.path, device.id);
            }
        }
        self.finish_devices(removed);
        events.push(Event::CoreShutdown {
            reason: reason.to_string(),
        });
        self.emit(events);
    }

    // ---- LAN sharing ------------------------------------------------------

    /// Forget every share authorization marker; a device must be authorized by
    /// the current session before remote clients can see or use it.
    fn clear_shared_instances(&self) {
        let mut state = self.state.lock().expect("state lock");
        for device in state.devices.values_mut() {
            device.shared = None;
        }
    }

    /// Recompute every open device's sharing marker from the session in one
    /// state-lock hold. Remote discovery never sees a half-updated list while
    /// an allowlist replacement keeps most devices checked.
    fn refresh_shared_instances(&self, session: &SharingSession) {
        let checked: Vec<String> = session
            .snapshot()
            .checked
            .into_iter()
            .map(|device| device.path)
            .collect();
        let authorized: HashMap<String, DeviceIdentity> = checked
            .iter()
            .filter_map(|path| session.allowed_identity(path).map(|id| (path.clone(), id)))
            .collect();
        let mut state = self.state.lock().expect("state lock");
        for device in state.devices.values_mut() {
            let allowed = authorized
                .get(&device.path)
                .cloned()
                .filter(|identity| device_matches_identity(device, identity));
            device.shared = allowed;
            if device.shared.is_none() && checked.contains(&device.path) {
                // The open instance is not the checked node; never authorize
                // it for sharing.
                session.revoke_path(&device.path);
            }
        }
    }

    fn share_limits(&self) -> ShareLimits {
        ShareLimits {
            handshake_timeout: self.cfg.share_handshake_timeout,
            auth_timeout: self.cfg.share_auth_timeout,
            max_connections: self.cfg.share_max_connections,
            max_pending_writes: self.cfg.share_max_pending_writes,
        }
    }

    pub fn sharing_session(&self) -> Option<Arc<SharingSession>> {
        self.sharing.lock().expect("sharing lock").clone()
    }

    /// The local owner of the active session, or an error that never reveals
    /// session details.
    fn owner_session(&self, client_id: u64) -> Result<Arc<SharingSession>, ErrorBody> {
        let session = self
            .sharing_session()
            .ok_or_else(|| ErrorBody::new(ErrorCode::NotFound, "sharing is not active"))?;
        if session.owner_client_id() != client_id {
            return Err(ErrorBody::new(
                ErrorCode::PermissionDenied,
                "only the local terminal that started sharing may control it",
            ));
        }
        Ok(session)
    }

    fn active_owner_session(&self, client_id: u64) -> Result<Arc<SharingSession>, ErrorBody> {
        let session = self.owner_session(client_id)?;
        if session.is_stopped() {
            return Err(ErrorBody::new(
                ErrorCode::ShuttingDown,
                "sharing is stopping",
            ));
        }
        Ok(session)
    }

    /// Capture a detected device's identity. Checking never opens the device.
    fn detected_device(&self, path: &str) -> Result<DeviceIdentity, ErrorBody> {
        let identity = DeviceIdentity::capture(path).map_err(|error| {
            ErrorBody::new(
                ErrorCode::NotFound,
                format!("{path} is not a usable device: {error}"),
            )
        })?;
        let detected = enumerate::list_ports()
            .iter()
            .any(|port| port.path == identity.canonical)
            || self
                .state
                .lock()
                .expect("state lock")
                .devices
                .values()
                .any(|device| device.path == identity.canonical);
        if !detected {
            return Err(ErrorBody::new(
                ErrorCode::NotFound,
                format!("{} is not a detected serial device", identity.canonical),
            ));
        }
        Ok(identity)
    }

    /// Validate and resolve a selected device set: every path must still be
    /// the node the owner selected, an open instance must be the same node,
    /// and duplicates collapse to one canonical path.
    fn validated_shared_identities(
        &self,
        paths: &[String],
        expected: &BTreeMap<String, String>,
    ) -> Result<Vec<DeviceIdentity>, ErrorBody> {
        let mut identities = Vec::new();
        let mut seen = HashSet::new();
        for path in paths {
            // Detection is required even with a cached token: a device that
            // vanished from enumeration must not be shared from stale state.
            let detected = self.detected_device(path)?;
            let expected_token = expected.get(path);
            let identity = if let Some(expected_token) = expected_token {
                // Resolve both discovery tokens and snapshot identity tokens
                // through the current pinned discovery cache. A stale pin is
                // rejected even if the kernel reuses its stat tuple.
                let cached = self
                    .detected_tokens
                    .lock()
                    .expect("detected tokens lock")
                    .get(path)
                    .filter(|(token, identity)| {
                        token == expected_token || identity.token() == *expected_token
                    })
                    .map(|(_, identity)| identity.clone());
                let cached =
                    cached.filter(|identity| identity.still_valid() && *identity == detected);
                match cached {
                    Some(identity) => identity,
                    None => {
                        return Err(ErrorBody::new(
                            ErrorCode::DeviceFailed,
                            format!("the device at {path} changed; check it again"),
                        ))
                    }
                }
            } else {
                detected
            };
            let canonical = identity.canonical.clone();
            let stale_open = {
                let state = self.state.lock().expect("state lock");
                state
                    .devices
                    .values()
                    .find(|device| device.path == canonical)
                    .map(|device| !device_matches_identity(device, &identity))
            };
            if stale_open == Some(true) {
                return Err(ErrorBody::new(
                    ErrorCode::DeviceFailed,
                    "an open instance at this path is a different device; close it first",
                ));
            }
            if seen.insert(canonical) {
                identities.push(identity);
            }
        }
        Ok(identities)
    }

    fn start_sharing(
        self: &Arc<Self>,
        client_id: u64,
        params: ShareStartParams,
    ) -> Result<ResponseData, ErrorBody> {
        // Hold the liveness guard until the session is registered: an EOF
        // notification either arrives before this check or waits and then
        // stops the newly registered session.
        let dead = self.dead_connections.lock().expect("dead connections lock");
        if dead.contains(&client_id) {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "the enabling terminal connection has closed",
            ));
        }
        let (kind, _) = self.identity(client_id);
        if kind != ClientKind::Human {
            return Err(ErrorBody::new(
                ErrorCode::PermissionDenied,
                "only a local human terminal may enable sharing",
            ));
        }
        let mut guard = self.sharing.lock().expect("sharing lock");
        if guard.is_some() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "sharing is already active; stop it before starting again",
            ));
        }
        params
            .bind
            .validate()
            .map_err(|message| ErrorBody::new(ErrorCode::BadRequest, message))?;
        if params.devices.len() > MAX_SHARED_DEVICES {
            return Err(ErrorBody::new(
                ErrorCode::LimitExceeded,
                format!("at most {MAX_SHARED_DEVICES} devices may be shared"),
            ));
        }
        let identities = self.validated_shared_identities(&params.devices, &params.expected)?;
        // Binding is synchronous: a failure here leaves sharing off.
        let compact = CompactKey::generate().map_err(|_| {
            ErrorBody::new(
                ErrorCode::Internal,
                "could not generate a compact sharing key",
            )
        })?;
        let prepared = share::prepare(
            client_id,
            &params,
            identities,
            self.share_limits(),
            compact,
            SharingSession::fresh_auth(),
            1,
        )
        .map_err(|message| ErrorBody::new(ErrorCode::DeviceFailed, message))?;
        *guard = Some(Arc::clone(&prepared.session));
        if let Err(error) = share::spawn_listener(Arc::clone(self), Arc::clone(&prepared.session)) {
            guard.take();
            prepared.session.stop();
            return Err(ErrorBody::new(
                ErrorCode::Internal,
                format!("could not start the sharing listener: {error}"),
            ));
        }
        drop(guard);
        drop(dead);
        // Only the new session's checked devices may be visible.
        self.refresh_shared_instances(&prepared.session);
        Ok(ResponseData::ShareStarted(prepared.info))
    }

    /// The local reader thread saw this connection end. If it owned a sharing
    /// session, revoke immediately instead of waiting for the request handler
    /// (which may be blocked draining a device).
    pub fn owner_connection_lost(&self, client_id: u64) {
        self.dead_connections
            .lock()
            .expect("dead connections lock")
            .insert(client_id);
        let owns = self
            .sharing
            .lock()
            .expect("sharing lock")
            .as_ref()
            .is_some_and(|session| session.owner_client_id() == client_id);
        if owns {
            self.stop_sharing();
        }
    }

    /// Whether this local connection's reader has ended. Queued requests are
    /// refused so they cannot mutate state after the client is gone.
    pub fn connection_is_dead(&self, client_id: u64) -> bool {
        self.dead_connections
            .lock()
            .expect("dead connections lock")
            .contains(&client_id)
    }

    /// Stop sharing: close the listener, disconnect every remote client,
    /// release their engine occupancy and revoke the session's credentials.
    pub fn stop_sharing(&self) {
        // Hold the gate while revoking and stopping: a remote write admitted
        // concurrently either queued before the bump (and is dropped) or waits
        // here and then sees the stopped session.
        let gate = self.share_gate.write().expect("share gate");
        *self.prepared_share.lock().expect("prepared share lock") = None;
        *self.prepared_rebind.lock().expect("prepared rebind lock") = None;
        // Queued, not-yet-started remote writes must not run after sharing
        // stops; bump every device's remote generation before disconnecting.
        self.revoke_remote_writes();
        let session = self.sharing.lock().expect("sharing lock").take();
        let parts = match &session {
            Some(session) => self.revoke_session_clients(session),
            None => Vec::new(),
        };
        if let Some(session) = session {
            session.stop();
        }
        self.clear_shared_instances();
        drop(gate);
        self.finish_client_parts(parts);
        self.flush_pending_events();
        self.flush_pending_cleanup();
    }

    fn finish_client_parts(&self, parts: Vec<ClientParts>) {
        for part in parts {
            part.finish_visibility();
            // Keep draining write epochs registered until the worker exits,
            // including when a failed spawn leaves ownership queued.
            self.cleanup_devices_async(part.removed_devices);
            self.flush_pending_cleanup();
            self.emit(part.events);
        }
    }

    /// Manual Refresh: rotate the compact sharing key, both long credentials and the
    /// TLS material, reset the cooldown, and revoke every remote client, all
    /// while keeping the same listener, session identity, bind, allowlist and
    /// owner. All fallible generation happens before the write gate.
    fn rotate_shared_keys(&self, client_id: u64) -> Result<ResponseData, ErrorBody> {
        let session = self.active_owner_session(client_id)?;
        let expected_epoch = session.epoch();
        #[cfg(feature = "test-hooks")]
        share::refresh_test_hooks::check_fault(share::refresh_test_hooks::Material::Compact)
            .map_err(|message| ErrorBody::new(ErrorCode::Internal, message))?;
        let compact = CompactKey::generate().map_err(|_| {
            ErrorBody::new(
                ErrorCode::Internal,
                "could not generate a compact sharing key",
            )
        })?;
        let mut keys = share::build_session_keys(
            session.id(),
            session.bind(),
            0,
            compact,
            SharingSession::fresh_auth(),
        )
        .map_err(|message| {
            ErrorBody::new(
                ErrorCode::DeviceFailed,
                format!("could not rotate keys: {message}"),
            )
        })?;
        let gate = self.share_gate.write().expect("share gate");
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::pause_refresh_gate();
        // The session must still be the active one at commit; a handover or a
        // concurrent rotate during generation invalidates this request.
        if !self.is_active_session(&session) || session.epoch() != expected_epoch {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "the sharing session changed; refresh again",
            ));
        }
        // Read the current epoch and bump it in the same critical section that
        // installs the new material.
        keys.epoch = session.epoch() + 1;
        // A handover prepared before the rotate must never be committed after.
        *self.prepared_share.lock().expect("prepared share lock") = None;
        *self.prepared_rebind.lock().expect("prepared rebind lock") = None;
        self.revoke_remote_writes();
        // Swap all material (and a fresh cooldown) and bump the epoch in one
        // critical section; no reader can see new keys with the old epoch.
        session.replace_keys(keys);
        let parts = self.revoke_session_clients(&session);
        let info = session.session_info();
        drop(gate);
        self.finish_client_parts(parts);
        self.flush_pending_events();
        self.flush_pending_cleanup();
        Ok(ResponseData::ShareStarted(info))
    }

    fn revoke_remote_writes(&self) {
        // Lock order is state then live_writes, matching device creation.
        let state = self.state.lock().expect("state lock");
        // Includes devices whose last client detached and whose writer is
        // still draining accepted commands.
        let live = self.live_writes.lock().expect("live writes lock");
        for (_, epoch) in live.values().map(|(_, epoch)| ((), epoch)) {
            epoch.fetch_add(1, Ordering::SeqCst);
        }
        for device in state.devices.values() {
            device.write_epoch.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn stop_sharing_from_owner(&self, client_id: u64) -> Result<ResponseData, ErrorBody> {
        if self.sharing_session().is_none() {
            return Ok(ResponseData::ShareStopped(
                serial_nexus_protocol::ShareStopped { was_active: false },
            ));
        }
        self.owner_session(client_id)?;
        self.stop_sharing();
        Ok(ResponseData::ShareStopped(
            serial_nexus_protocol::ShareStopped { was_active: true },
        ))
    }

    fn check_shared_devices(
        &self,
        client_id: u64,
        params: ShareDevicesParams,
    ) -> Result<ResponseData, ErrorBody> {
        // Prepare all identity observations before the gate. Revalidate the
        // session and epoch before applying any expiry or checked entries.
        let source = self.active_owner_session(client_id)?;
        let epoch = source.epoch();
        let identities = self.validated_shared_identities(&params.devices, &params.expected)?;
        let invalid = source.invalid_identities();
        let _gate = self.share_gate.write().expect("share gate");
        let session = self.active_owner_session(client_id)?;
        if !Arc::ptr_eq(&source, &session) || session.epoch() != epoch {
            return Err(Self::remote_denied());
        }
        session.expire_observed(&invalid);
        let expired = session.check_many(identities.clone())?;
        {
            let mut state = self.state.lock().expect("state lock");
            for identity in &identities {
                if let Some(device) = state
                    .devices
                    .values_mut()
                    .find(|device| device.path == identity.canonical)
                {
                    if device_matches_identity(device, identity) {
                        device.shared = Some(identity.clone());
                    }
                }
            }
        }
        for path in expired {
            let _ = self.revoke_path_everywhere(&path, &session, true, true);
        }
        drop(_gate);
        self.flush_pending_events();
        self.flush_pending_cleanup();
        Ok(ResponseData::Sharing(session.snapshot()))
    }

    fn prepare_shared_devices(
        &self,
        client_id: u64,
        params: ShareDevicesParams,
    ) -> Result<ResponseData, ErrorBody> {
        let source = self.active_owner_session(client_id)?;
        let source_epoch = source.epoch();
        let identities = self.validated_shared_identities(&params.devices, &params.expected)?;
        if identities.len() > MAX_SHARED_DEVICES {
            return Err(ErrorBody::new(
                ErrorCode::LimitExceeded,
                format!("at most {MAX_SHARED_DEVICES} devices may be shared"),
            ));
        }
        let token = format!(
            "rep-{}",
            self.next_engine_token.fetch_add(1, Ordering::SeqCst)
        );
        *self.prepared_share.lock().expect("prepared share lock") = Some(PreparedShare {
            owner: client_id,
            token: token.clone(),
            identities,
            source,
            source_epoch,
        });
        Ok(ResponseData::SharePrepared(SharePrepared {
            token,
            bound: None,
        }))
    }

    fn commit_shared_devices(
        &self,
        client_id: u64,
        params: ShareCommitParams,
    ) -> Result<ResponseData, ErrorBody> {
        let session = self.active_owner_session(client_id)?;
        let prepared = self
            .prepared_share
            .lock()
            .expect("prepared share lock")
            .take()
            .filter(|prepared| prepared.owner == client_id && prepared.token == params.token);
        let Some(prepared) = prepared else {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "the prepared checklist is no longer available; save again",
            ));
        };
        if !Arc::ptr_eq(&session, &prepared.source) {
            return Err(Self::remote_denied());
        }
        self.apply_shared_identities(&session, prepared.source_epoch, prepared.identities)
    }

    fn prepare_share_rebind(
        &self,
        client_id: u64,
        params: ShareRebindParams,
    ) -> Result<ResponseData, ErrorBody> {
        // Preparation (canonicalize/O_PATH/stat, then TLS/credential
        // generation) happens outside the gate; the commit under the gate
        // re-resolves the owner and rechecks the session identity and epoch
        // before installing anything.
        let identities = self.validated_shared_identities(&params.devices, &params.expected)?;
        let gate = self.share_gate.read().expect("share gate");
        let active = self.active_owner_session(client_id)?;
        if params.bind.socket_addr() == active.bind() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "the replacement endpoint is unchanged",
            ));
        }
        if identities.len() > MAX_SHARED_DEVICES {
            return Err(ErrorBody::new(
                ErrorCode::LimitExceeded,
                format!("at most {MAX_SHARED_DEVICES} devices may be shared in one session"),
            ));
        }
        // Binding and fresh key/certificate creation happen before settings
        // publication or any mutation of the current session.
        let share_params = ShareStartParams {
            bind: params.bind,
            devices: params.devices,
            expected: params.expected,
        };
        // The replacement keeps the active session's compact keys and the
        // SAME cooldown object; only the long credentials and TLS material are
        // fresh.
        let (compact, auth, source_epoch) = {
            let keys = active.read_keys();
            (
                keys.compact_key().clone(),
                keys.compact_auth(),
                keys.epoch(),
            )
        };
        drop(gate);
        let prepared = share::prepare(
            client_id,
            &share_params,
            identities,
            self.share_limits(),
            compact,
            auth,
            source_epoch + 1,
        )
        .map_err(|message| ErrorBody::new(ErrorCode::DeviceFailed, message))?;
        let gate = self.share_gate.read().expect("share gate");
        let current = self.active_owner_session(client_id)?;
        if !Arc::ptr_eq(&active, &current) || current.epoch() != source_epoch {
            drop(gate);
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "the sharing session changed while preparing the endpoint",
            ));
        }
        let token = format!(
            "rebind-{}",
            self.next_engine_token.fetch_add(1, Ordering::SeqCst)
        );
        let bound = prepared.info.bind;
        *self.prepared_rebind.lock().expect("prepared rebind lock") = Some(PreparedRebind {
            owner: client_id,
            token: token.clone(),
            prepared,
            source: Arc::clone(&active),
            source_epoch,
        });
        Ok(ResponseData::SharePrepared(SharePrepared {
            token,
            bound: Some(bound),
        }))
    }

    fn commit_share_rebind(
        self: &Arc<Self>,
        client_id: u64,
        params: ShareCommitParams,
    ) -> Result<ResponseData, ErrorBody> {
        let dead = self.dead_connections.lock().expect("dead connections lock");
        if dead.contains(&client_id) {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "the enabling terminal connection has closed",
            ));
        }
        let kind = self.identity(client_id).0;
        if kind != ClientKind::Human {
            return Err(ErrorBody::new(
                ErrorCode::PermissionDenied,
                "only a local human terminal may change the sharing endpoint",
            ));
        }
        let _gate = self.share_gate.write().expect("share gate");
        let mut current = self.sharing.lock().expect("sharing lock");
        let Some(old) = current.as_ref().cloned() else {
            return Err(ErrorBody::new(ErrorCode::NotFound, "sharing is not active"));
        };
        if old.owner_client_id() != client_id || old.is_stopped() {
            return Err(ErrorBody::new(
                ErrorCode::PermissionDenied,
                "only the local terminal owning the active share may replace it",
            ));
        }
        let prepared = {
            let mut slot = self.prepared_rebind.lock().expect("prepared rebind lock");
            if !slot.as_ref().is_some_and(|prepared| {
                prepared.owner == client_id && prepared.token == params.token
            }) {
                return Err(ErrorBody::new(
                    ErrorCode::BadRequest,
                    "the prepared replacement is no longer available; save again",
                ));
            }
            slot.take().expect("checked prepared replacement")
        };
        // The prepared replacement is bound to the source session identity and
        // its epoch; a rotate or another handover in between invalidates it.
        if !Arc::ptr_eq(&prepared.source, &old) || prepared.source_epoch != old.epoch() {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "the prepared replacement is stale; save again",
            ));
        }
        // Ensure the listener worker exists before the old session is touched.
        // It cannot accept until after the engine has switched sessions.
        let activate =
            share::spawn_listener_gated(Arc::clone(self), Arc::clone(&prepared.prepared.session))
                .map_err(|error| {
                ErrorBody::new(
                    ErrorCode::Internal,
                    format!("could not prepare the replacement listener: {error}"),
                )
            })?;

        // From here there are no fallible preparation steps. Revoke queued old
        // writes, shut down old remote clients, publish the new session, then
        // release its accept loop so no peer can observe a half-installed ACL.
        self.revoke_remote_writes();
        let parts = self.revoke_session_clients(&old);
        old.stop();
        self.clear_shared_instances();
        let new_session = Arc::clone(&prepared.prepared.session);
        *current = Some(Arc::clone(&new_session));
        drop(current);
        drop(_gate);
        self.refresh_shared_instances(&new_session);
        let _ = activate.send(());
        drop(dead);
        self.finish_client_parts(parts);
        self.flush_pending_events();
        self.flush_pending_cleanup();
        Ok(ResponseData::ShareStarted(prepared.prepared.info))
    }

    fn cancel_share_rebind(
        &self,
        client_id: u64,
        params: ShareCommitParams,
    ) -> Result<ResponseData, ErrorBody> {
        self.owner_session(client_id)?;
        let mut slot = self.prepared_rebind.lock().expect("prepared rebind lock");
        if !slot
            .as_ref()
            .is_some_and(|prepared| prepared.owner == client_id && prepared.token == params.token)
        {
            return Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "the prepared replacement is no longer available",
            ));
        }
        slot.take();
        Ok(ResponseData::Pong)
    }

    fn apply_shared_identities(
        &self,
        session: &SharingSession,
        source_epoch: u64,
        identities: Vec<DeviceIdentity>,
    ) -> Result<ResponseData, ErrorBody> {
        // Serialize authorization removal and write-epoch invalidation against
        // remote admission. A command is either queued before the bump (then
        // dropped by the writer) or admitted after the revoked ACL (denied).
        let _gate = self.share_gate.write().expect("share gate");
        if session.is_stopped()
            || session.epoch() != source_epoch
            || !self
                .sharing_session()
                .is_some_and(|active| std::ptr::eq(active.as_ref(), session))
        {
            return Err(Self::remote_denied());
        }
        let (expired, removed) = session.replace(identities)?;
        for path in expired.into_iter().chain(removed) {
            let _ = self.revoke_path_everywhere(&path, session, true, true);
        }
        self.refresh_shared_instances(session);
        drop(_gate);
        self.flush_pending_events();
        self.flush_pending_cleanup();
        Ok(ResponseData::Sharing(session.snapshot()))
    }

    fn replace_shared_devices(
        &self,
        client_id: u64,
        params: ShareDevicesParams,
    ) -> Result<ResponseData, ErrorBody> {
        let session = self.active_owner_session(client_id)?;
        let epoch = session.epoch();
        let identities = self.validated_shared_identities(&params.devices, &params.expected)?;
        // Revoke while the removed instances still carry their shared marker;
        // revalidation needs it to detach remote clients and cancel waits.
        self.apply_shared_identities(&session, epoch, identities)
    }

    fn uncheck_shared_devices(
        &self,
        client_id: u64,
        params: ShareDevicesParams,
    ) -> Result<ResponseData, ErrorBody> {
        let session = self.owner_session(client_id)?;
        // Resolve aliases before the gate; retain vanished canonical paths.
        let paths: Vec<_> = params
            .devices
            .iter()
            .map(|path| identity_path(path))
            .collect();
        let gate = self.share_gate.write().expect("share gate");
        let mut revoked = Vec::new();
        for path in &paths {
            if let Some(identity) = session.uncheck(path) {
                // Share replacement and individual unchecks use the same
                // authorization, attached-instance, and queued-write revoke.
                revoked.extend(self.revoke_path_everywhere(
                    &identity.canonical,
                    &session,
                    false,
                    true,
                ));
            }
        }
        // Authorization and epochs are now revoked atomically with write
        // admission. Drop the gate before queue notifications or serial cleanup.
        drop(gate);
        // Revoke every requested device before any blocking serial cleanup, so
        // a stalled first device cannot delay authorization removal for later
        // ones. Local clients and other devices are untouched.
        self.detach_remote_clients(&revoked, &session, "device was unshared");
        self.flush_pending_events();
        self.flush_pending_cleanup();
        Ok(ResponseData::Sharing(session.snapshot()))
    }

    fn sharing_status(&self, client_id: u64) -> Result<ResponseData, ErrorBody> {
        match self.sharing_session() {
            Some(session) if session.owner_client_id() == client_id => {
                let epoch = session.epoch();
                let invalid = session.invalid_identities();
                let gate = self.share_gate.write().expect("share gate");
                let current = self.active_owner_session(client_id)?;
                if !Arc::ptr_eq(&session, &current) || session.epoch() != epoch {
                    return Err(Self::remote_denied());
                }
                for path in session.expire_observed(&invalid) {
                    let _ = self.revoke_path_everywhere_under_gate(&path, &session, true);
                }
                let snapshot = session.snapshot();
                drop(gate);
                self.flush_pending_events();
                self.flush_pending_cleanup();
                Ok(ResponseData::Sharing(snapshot))
            }
            Some(_) => Err(ErrorBody::new(
                ErrorCode::PermissionDenied,
                "only the local terminal that started sharing may control it",
            )),
            None => Ok(ResponseData::Sharing(share::inactive_snapshot())),
        }
    }

    /// Register an authenticated remote connection. The role came from the
    /// credential; it is never read from the request.
    pub fn register_remote_client(
        &self,
        tx: Sender<ServerMessage>,
        session: Arc<SharingSession>,
        kind: ClientKind,
        name: Option<String>,
        session_epoch: Option<u64>,
    ) -> u64 {
        let id = self.next_client_id.fetch_add(1, Ordering::SeqCst);
        self.clients.lock().expect("clients lock").insert(
            id,
            ClientRecord {
                tx,
                kind,
                name,
                hello_done: true,
                remote: Some(session),
                session_epoch,
            },
        );
        self.client_count.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut state) = self.state.lock() {
            state.grace_since = None;
        }
        id
    }

    /// True when this session object is still the engine's active session.
    fn is_active_session(&self, session: &Arc<SharingSession>) -> bool {
        self.sharing
            .lock()
            .expect("sharing lock")
            .as_ref()
            .is_some_and(|active| Arc::ptr_eq(active, session))
    }

    /// Test-only corruption of a live record, isolating epoch admission from
    /// active-session identity and record-presence checks.
    #[cfg(feature = "test-hooks")]
    pub fn set_remote_client_epoch_for_test(&self, client_id: u64, epoch: u64) {
        self.clients
            .lock()
            .expect("clients lock")
            .get_mut(&client_id)
            .expect("live remote record")
            .session_epoch = Some(epoch);
    }

    /// The §9.5 admission checks for a remote request, under `share_gate.read()`:
    /// active session identity, not stopped, and captured epoch equality.
    fn remote_session_ok(&self, client_id: u64, session: &Arc<SharingSession>) -> bool {
        if !self.is_active_session(session) || session.is_stopped() {
            return false;
        }
        let captured = self
            .clients
            .lock()
            .expect("clients lock")
            .get(&client_id)
            .and_then(|record| record.session_epoch);
        captured == Some(session.epoch())
    }

    /// Verify a legacy `RemoteAuth` credential and register the client in one
    /// gated commit against one `SessionKeys` snapshot.
    pub fn authenticate_legacy(
        &self,
        session: &Arc<SharingSession>,
        connection_id: u64,
        credential: &str,
        events: Sender<ServerMessage>,
        name: Option<String>,
    ) -> Option<(u64, PairingRole)> {
        let _gate = self.share_gate.read().expect("share gate");
        if !self.is_active_session(session) || session.is_stopped() {
            return None;
        }
        if !session.reservation_live(connection_id) {
            return None;
        }
        let keys = session.read_keys();
        let role = keys.credential_role(credential)?;
        let kind = match role {
            PairingRole::Human => ClientKind::Human,
            PairingRole::Ai => ClientKind::Ai,
        };
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::pause_before_legacy_registration();
        if !session.reservation_live(connection_id) {
            return None;
        }
        let id = self.register_remote_client(
            events,
            Arc::clone(session),
            kind,
            name,
            Some(keys.epoch()),
        );
        session.mark_authenticated(connection_id, id);
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::auth_registration(
            true,
            self.clients
                .lock()
                .expect("clients lock")
                .get(&id)
                .and_then(|record| record.session_epoch)
                == Some(keys.epoch()),
        );
        Some((id, role))
    }

    /// The compact authentication gated commit (§6.5/§9.5): the capability
    /// matrix first, then one `SessionKeys` snapshot, the dedicated
    /// `CompactAuth` critical section, and registration before the gate is
    /// released.
    #[allow(clippy::too_many_arguments)]
    pub fn authenticate_compact(
        &self,
        session: &Arc<SharingSession>,
        connection_id: u64,
        hello: &CompactHello,
        ns: &[u8; 16],
        ekm: &[u8; 32],
        client_tag: &[u8; 32],
        deadline: Instant,
        events: Sender<ServerMessage>,
        name: Option<String>,
    ) -> CompactAuthOutcome {
        // The matrix is protocol shape, not privilege. Refuse a pair the
        // product does not have before any key work or counter change.
        if !matches!(
            (hello.role, hello.purpose),
            (CompactRole::Human, CompactPurpose::Session)
                | (CompactRole::Ai, CompactPurpose::Enroll)
        ) {
            return CompactAuthOutcome::Refused;
        }
        let Some(_gate) = self.share_gate.read_until(deadline) else {
            return CompactAuthOutcome::Refused;
        };
        if !self.is_active_session(session) || session.is_stopped() {
            return CompactAuthOutcome::Refused;
        }
        if !session.reservation_live(connection_id) {
            return CompactAuthOutcome::Refused;
        }
        let Some(nc) = hello.nonce() else {
            return CompactAuthOutcome::Refused;
        };
        let keys = session.read_keys();
        let auth = keys.compact_auth();
        let role = hello.role;
        let purpose = hello.purpose;
        let Some(mut auth) = lock_until(deadline, || auth.try_lock()) else {
            return CompactAuthOutcome::Refused;
        };
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::pause_compact_mutex();
        // Sample the clock inside the dedicated critical section, so a thread
        // suspended before acquisition cannot install an already-expired pause.
        let now = Instant::now();
        if now >= deadline {
            return CompactAuthOutcome::Refused;
        }
        if let Some(retry_after_seconds) = auth.pause_remaining(now) {
            return CompactAuthOutcome::Paused {
                retry_after_seconds,
            };
        }
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::record_compact_verification();
        let transcript = compact_transcript(role, purpose, &nc, ns, ekm);
        let key = keys.compact_key();
        let (client_direction, host_direction) = compact_direction_keys(key, role, purpose);
        let candidate = compact_client_tag_with_key(&client_direction, &transcript);
        if !tags_equal(&candidate, client_tag) {
            let paused = auth.record_failure(now);
            if paused {
                return CompactAuthOutcome::Paused {
                    retry_after_seconds: serial_nexus_protocol::COMPACT_PAUSE_SECS,
                };
            }
            return CompactAuthOutcome::Refused;
        }
        auth.record_success();
        drop(auth);
        match purpose {
            CompactPurpose::Session => {
                #[cfg(feature = "test-hooks")]
                lifecycle_test_hooks::pause_before_registration();
                let kind = ClientKind::Human;
                let id = self.register_remote_client(
                    events,
                    Arc::clone(session),
                    kind,
                    name,
                    Some(keys.epoch()),
                );
                session.mark_authenticated(connection_id, id);
                #[cfg(feature = "test-hooks")]
                lifecycle_test_hooks::auth_registration(
                    true,
                    self.clients
                        .lock()
                        .expect("clients lock")
                        .get(&id)
                        .and_then(|record| record.session_epoch)
                        == Some(keys.epoch()),
                );
                let result = RemoteAuthResult {
                    client_id: id,
                    protocol: SHARE_PROTOCOL_VERSION,
                    core_version: env!("CARGO_PKG_VERSION").to_string(),
                    role: PairingRole::Human,
                    limits: self.cfg.limits(),
                    max_frame_bytes: MAX_REMOTE_FRAME_BYTES,
                    max_pending_writes: session.max_pending_writes(),
                };
                let payload = serde_json::to_vec(&result).expect("auth result serializes");
                let host_tag =
                    compact_host_tag_with_key(&host_direction, &transcript, client_tag, &payload);
                CompactAuthOutcome::Session {
                    client_id: id,
                    host_tag,
                    payload,
                }
            }
            CompactPurpose::Enroll => {
                #[cfg(feature = "test-hooks")]
                lifecycle_test_hooks::pause_before_registration();
                #[cfg(feature = "test-hooks")]
                lifecycle_test_hooks::auth_registration(false, keys.epoch() == session.epoch());
                let enrolled = CompactEnrolled {
                    host: keys.paired_host(session.bind()),
                    secret: keys.ai_secret().clone(),
                };
                let payload = serde_json::to_vec(&enrolled).expect("enrollment serializes");
                let host_tag =
                    compact_host_tag_with_key(&host_direction, &transcript, client_tag, &payload);
                CompactAuthOutcome::Enroll { host_tag, payload }
            }
        }
    }

    /// Capture the device's current node identity outside every lock, then
    /// revalidate under the gate. This is the pre-gate preparation step for
    /// every caller that has no dedicated preparation phase.
    fn capture_freshness(&self, device_id: u64, session: &SharingSession) -> Freshness {
        let identity = {
            let state = self.state.lock().expect("state lock");
            state
                .devices
                .get(&device_id)
                .map(|device| device.identity.clone())
        };
        let checked = identity
            .as_ref()
            .and_then(|identity| session.allowed_identity(&identity.canonical));
        // Both the pinned fstat and current path lookup happen after state is
        // released. Keep the stored pin, not an unrelated generation token.
        let current = identity.filter(DeviceIdentity::still_valid);
        Freshness::Observed { checked, current }
    }

    /// Revalidate an open instance against the current session and expire it
    /// if its node is no longer the authorized one.
    fn revalidate_shared_instance(&self, device_id: u64, session: &SharingSession) -> bool {
        let freshness = self.capture_freshness(device_id, session);
        let gate = self.share_gate.read().expect("share gate");
        let result = self.revalidate_shared_instance_under_gate(device_id, session, &freshness);
        drop(gate);
        self.flush_pending_events();
        self.flush_pending_cleanup();
        result
    }

    /// Revalidate while the caller already holds `share_gate` (read or write).
    /// The gate makes a stale remote request linearize before handover, or
    /// observe the stopped old session after handover; it cannot revoke markers
    /// installed by the replacement session.
    fn revalidate_shared_instance_under_gate(
        &self,
        device_id: u64,
        session: &SharingSession,
        freshness: &Freshness,
    ) -> bool {
        if session.is_stopped() {
            return false;
        }
        // Collect first to preserve the clients -> state lock order.
        let remote_ids: HashSet<u64> = self
            .clients
            .lock()
            .expect("clients lock")
            .iter()
            .filter(|(_, record)| record.remote.is_some())
            .map(|(id, _)| *id)
            .collect();
        let expired = {
            let mut state = self.state.lock().expect("state lock");
            let Some(device) = state.devices.get_mut(&device_id) else {
                return false;
            };
            let Some(shared) = device.shared.clone() else {
                return false;
            };
            // Memory-only visibility: the open instance is unchanged, the
            // allowlist still pins the same node, and (when the caller
            // captured it outside the locks) the live node matches. No
            // fstat, canonicalize or path resolution happens here.
            let allowed = session.allowed_identity(&device.path);
            let Some(fresh_ok) = freshness.matches_checked(allowed.as_ref()) else {
                return false;
            };
            let visible = shared == device.identity
                && allowed.as_ref() == Some(&shared)
                && fresh_ok
                && session.allows_path(&device.path);
            if visible {
                None
            } else {
                let had_remote = device
                    .clients
                    .keys()
                    .any(|client| remote_ids.contains(client));
                let path = device.path.clone();
                if had_remote {
                    session.mark_vacated_attached(&path);
                }
                device.shared = None;
                device.write_epoch.fetch_add(1, Ordering::SeqCst);
                session.revoke_path(&path);
                // Expiry cancels pending remote work, matching uncheck.
                let mut kept = Vec::new();
                for waiter in std::mem::take(&mut device.waiters) {
                    if remote_ids.contains(&waiter.client_id) {
                        let _ = waiter.tx.send(WaitOutcome {
                            lines: waiter.lines,
                            timed_out: false,
                            failed: Some("device is no longer shared".into()),
                        });
                    } else {
                        kept.push(waiter);
                    }
                }
                device.waiters = kept;
                Some((path, had_remote))
            }
        };
        let Some((path, had_remote)) = expired else {
            return true;
        };
        if had_remote {
            // Detach remotes and release their control before announcing the
            // expired instance, so no stale controller remains attached.
            let removed = self.begin_detach_remote_clients(
                &[device_id],
                session,
                "device is no longer shared",
                true,
            );
            let removed_device = !removed.is_empty();
            self.cleanup_devices_async(removed);
            if !removed_device {
                // The device stays open for local clients, so only the remote
                // clients that were attached get the closure. Sending it to
                // everyone would look like an unplug locally.
                // Queue the closure; the gated caller delivers it after
                // releasing the gate.
                self.queue_remote_events(
                    session,
                    vec![Event::DeviceClosed {
                        device_id,
                        path: path.clone(),
                        reason: "device is no longer shared".into(),
                    }],
                );
            }
            // Keep the vacated mark until the device is reopened: the
            // deferred DeviceClosed event is filtered by it after the gate.
        }
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::pause_expiry_queued();
        false
    }

    fn remote_scope(&self, client_id: u64) -> Option<Arc<SharingSession>> {
        self.clients
            .lock()
            .expect("clients lock")
            .get(&client_id)
            .and_then(|record| record.remote.clone())
    }

    /// Every remote operation goes through here: ACL, role and lifecycle are
    /// enforced on the request, not on a UI.
    pub fn handle_remote(
        self: &Arc<Self>,
        client_id: u64,
        request: Request,
    ) -> Result<ResponseData, ErrorBody> {
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::request_started();
        let result = self.handle_remote_inner(client_id, request);
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::request_finished(
            result
                .as_ref()
                .err()
                .is_some_and(|error| error.code == ErrorCode::PermissionDenied),
        );
        result
    }

    fn handle_remote_inner(
        self: &Arc<Self>,
        client_id: u64,
        request: Request,
    ) -> Result<ResponseData, ErrorBody> {
        let Some(session) = self.remote_scope(client_id) else {
            return Err(ErrorBody::new(
                ErrorCode::PermissionDenied,
                "not an authenticated remote client",
            ));
        };
        if self.is_shutting_down() && !matches!(request, Request::Ping) {
            return Err(ErrorBody::new(
                ErrorCode::ShuttingDown,
                "core is shutting down",
            ));
        }
        // Preparation: capture the referenced device's live node identity
        // outside the revocation gate, so the gated checks below compare
        // stored identities in memory and never touch the filesystem.
        let freshness = match &request {
            Request::Read(params) => self.capture_freshness(params.device_id, &session),
            Request::Status(device) | Request::Close(device) => {
                self.capture_freshness(device.device_id, &session)
            }
            _ => Freshness::MemoryOnly,
        };
        // A remote Open must still belong to a live session before it captures
        // any authorization material. Refresh revokes the client record but
        // keeps the session object, so a stale handler could otherwise prepare
        // a device the owner checked only after that Refresh.
        if let Request::Open(_) = request {
            #[cfg(feature = "test-hooks")]
            lifecycle_test_hooks::pause_before_remote_open_admission();
            // Memory-only admission: no share-gate acquisition, no filesystem.
            // The caller is only deciding whether to start costly preparation;
            // the single gated commit rechecks everything before mutating.
            if !self.remote_session_ok(client_id, &session) {
                self.flush_pending_events();
                self.flush_pending_cleanup();
                return Err(Self::remote_denied());
            }
        }
        let checked_before = session.checked_identities();
        // `Open` may block on the serial port, so it authorizes under the gate
        // and commits later; every other request completes its gated mutation
        // here and performs no blocking I/O.
        if let Request::Open(params) = request {
            // Path canonicalization and identity capture can block on a mount;
            // do it before the revocation gate without mutating the allowlist.
            // The gated commit rechecks the session, epoch and current allowlist.
            let requested = identity_path(&params.port);
            let prepared = DeviceIdentity::capture(&requested).ok();
            let freshness = Freshness::Observed {
                checked: checked_before.get(&requested).cloned(),
                current: prepared,
            };
            // Non-authoritative preparation only. Authorization and epoch/
            // active-session checks happen together in the one chosen commit.
            let allowed = checked_before.get(&requested);
            let identity = match freshness.matches_checked(allowed) {
                Some(true) => allowed.expect("verified checked identity").clone(),
                _ => {
                    let gate = self.share_gate.read().expect("share gate");
                    if self.remote_session_ok(client_id, &session) {
                        self.check_open_observation_under_gate(&session, allowed, false);
                    }
                    drop(gate);
                    self.flush_pending_events();
                    self.flush_pending_cleanup();
                    return Err(Self::remote_denied());
                }
            };
            // Memory-only re-check immediately before the blocking
            // preparation: a Refresh completing between the snapshot and here
            // must not let this handler configure a device for a revoked
            // client. No extra gate acquisition, so one commit stays one.
            if !self.remote_session_ok(client_id, &session) {
                self.flush_pending_events();
                self.flush_pending_cleanup();
                return Err(Self::remote_denied());
            }
            let result = self.open_with_identity(
                client_id,
                OpenParams {
                    port: identity.canonical.clone(),
                    ..params
                },
                Some(&identity),
                Some(&session),
                true,
            );
            self.flush_pending_events();
            self.flush_pending_cleanup();
            return result;
        }

        // Device discovery is preparation: do it before taking the gate, so a
        // filesystem walk cannot delay a queued Refresh/stop.
        let mut discovered = if matches!(&request, Request::ListDevices) {
            Some(self.list_devices_with_identities())
        } else {
            None
        };
        let gate = self.share_gate.read().expect("share gate");
        if !self.remote_session_ok(client_id, &session) {
            drop(gate);
            self.flush_pending_events();
            self.flush_pending_cleanup();
            return Err(Self::remote_denied());
        }
        let result = match request {
            Request::Ping => Ok(ResponseData::Pong),
            Request::ListDevices => {
                let (mut devices, discovered_identities) =
                    discovered.take().expect("discovery prepared");
                let mut expired_paths = Vec::new();
                let device_paths: HashMap<u64, String> = {
                    let state = self.state.lock().expect("state lock");
                    state
                        .devices
                        .iter()
                        .map(|(id, device)| (*id, device.path.clone()))
                        .collect()
                };
                devices.devices.retain(|device| match device.device_id {
                    // An open instance is visible only if it was authorized
                    // for sharing when it opened. The frozen node identity
                    // comes from discovery's pre-gate capture.
                    Some(device_id) => {
                        let path = device_paths.get(&device_id);
                        let freshness = Freshness::Observed {
                            checked: path.and_then(|path| checked_before.get(path)).cloned(),
                            current: path
                                .and_then(|path| discovered_identities.get(path))
                                .cloned(),
                        };
                        self.revalidate_shared_instance_under_gate(device_id, &session, &freshness)
                    }
                    None => {
                        let allowed = session.allowed_identity(&device.path);
                        let freshness = Freshness::Observed {
                            checked: checked_before.get(&device.path).cloned(),
                            current: discovered_identities.get(&device.path).cloned(),
                        };
                        match freshness.matches_checked(allowed.as_ref()) {
                            Some(true) => true,
                            Some(false) => {
                                if allowed.is_some() {
                                    expired_paths.push(device.path.clone());
                                }
                                false
                            }
                            None => false, // a newer check must not be expired
                        }
                    }
                });
                for path in expired_paths {
                    session.revoke_path(&path);
                    let _ = self.revoke_path_everywhere_under_gate(&path, &session, true);
                }
                // Identity tokens are owner-only pinning data.
                for device in &mut devices.devices {
                    device.identity = None;
                }
                Ok(ResponseData::Devices(devices))
            }
            Request::Close(device) => {
                if self
                    .authorize_remote_device_only(&session, device.device_id, &freshness)
                    .is_err()
                {
                    self.revalidate_shared_instance_under_gate(
                        device.device_id,
                        &session,
                        &freshness,
                    );
                    Err(Self::remote_denied())
                } else {
                    match self.close_parts(client_id, device.device_id, Some(&session)) {
                        Ok((events, removed)) => {
                            drop(gate);
                            if let Some(device) = removed {
                                // Remote close returns before the serial drain,
                                // so the peer's slot is reusable at once. Keep
                                // the write-generation registration until the
                                // drain actually finishes, so a concurrent
                                // Refresh/stop can still revoke queued work.
                                self.cleanup_devices_async(vec![device]);
                                self.flush_pending_cleanup();
                            }
                            self.emit(events);
                            return Ok(ResponseData::Closed);
                        }
                        Err(error) => Err(error),
                    }
                }
            }
            Request::Read(params) => {
                if self
                    .authorize_remote_device_only(&session, params.device_id, &freshness)
                    .is_err()
                {
                    self.revalidate_shared_instance_under_gate(
                        params.device_id,
                        &session,
                        &freshness,
                    );
                    Err(Self::remote_denied())
                } else {
                    if !self.remote_session_ok(client_id, &session) {
                        Err(Self::remote_denied())
                    } else {
                        self.handle(client_id, Request::Read(params))
                    }
                }
            }
            Request::Status(device) => {
                if self
                    .authorize_remote_device_only(&session, device.device_id, &freshness)
                    .is_err()
                {
                    self.revalidate_shared_instance_under_gate(
                        device.device_id,
                        &session,
                        &freshness,
                    );
                    Err(Self::remote_denied())
                } else {
                    if !self.remote_session_ok(client_id, &session) {
                        Err(Self::remote_denied())
                    } else {
                        self.handle(client_id, Request::Status(device))
                    }
                }
            }
            Request::Open(_) => unreachable!("handled above"),
            Request::Write(_) => Err(ErrorBody::new(
                ErrorCode::Internal,
                "writes are authorized separately",
            )),
            Request::Hello(_) => Err(ErrorBody::new(
                ErrorCode::BadRequest,
                "the connection is already authenticated",
            )),
            Request::ShareStart(_)
            | Request::ShareStop
            | Request::ShareRotateKeys
            | Request::ShareCheck(_)
            | Request::ShareReplace(_)
            | Request::SharePrepare(_)
            | Request::ShareCommit(_)
            | Request::ShareRebindPrepare(_)
            | Request::ShareRebindCommit(_)
            | Request::ShareRebindCancel(_)
            | Request::ShareUncheck(_)
            | Request::ShareStatus => Err(ErrorBody::new(
                ErrorCode::PermissionDenied,
                "sharing is controlled only by the local owner",
            )),
        };
        drop(gate);
        self.flush_pending_events();
        self.flush_pending_cleanup();
        result
    }

    /// Validate a remote write's device and admit it in one gated commit.
    pub fn handle_remote_write(
        &self,
        client_id: u64,
        params: WriteParams,
    ) -> Result<WriteStart, ErrorBody> {
        #[cfg(feature = "test-hooks")]
        {
            // Before the gate: a paused proof can then prove that a racing
            // Write really reached the commit path under contention.
            lifecycle_test_hooks::note_remote_write_entry();
            lifecycle_test_hooks::request_started();
        }
        // Capture the live node identity outside every lock; the gated commit
        // compares it against the allowlist in memory.
        let freshness = self
            .remote_scope(client_id)
            .map(|session| self.capture_freshness(params.device_id, &session))
            .unwrap_or(Freshness::MemoryOnly);
        let result = match self.remote_scope(client_id) {
            None => Err(Self::remote_denied()),
            Some(session) => {
                self.begin_write_with_share_gate(client_id, params, &freshness, Some(&session))
            }
        };
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::request_finished(
            result
                .as_ref()
                .err()
                .is_some_and(|error| error.code == ErrorCode::PermissionDenied),
        );
        // A refused write can have queued identity expiration cleanup while
        // holding the gate; deliver/finish it after the gate is released.
        self.flush_pending_events();
        self.flush_pending_cleanup();
        result
    }

    fn revoke_path_everywhere(
        &self,
        path: &str,
        session: &SharingSession,
        revalidate_instances: bool,
        share_gate_held: bool,
    ) -> Vec<u64> {
        if share_gate_held {
            self.revoke_path_everywhere_under_gate(path, session, revalidate_instances)
        } else {
            let gate = self.share_gate.read().expect("share gate");
            let result =
                self.revoke_path_everywhere_under_gate(path, session, revalidate_instances);
            drop(gate);
            self.flush_pending_events();
            self.flush_pending_cleanup();
            result
        }
    }

    fn revoke_path_everywhere_under_gate(
        &self,
        path: &str,
        session: &SharingSession,
        revalidate_instances: bool,
    ) -> Vec<u64> {
        if session.is_stopped() {
            return Vec::new();
        }
        let ids: Vec<u64> = self
            .state
            .lock()
            .expect("state lock")
            .devices
            .iter()
            .filter(|(_, device)| device.path == path)
            .map(|(id, _)| *id)
            .collect();
        if revalidate_instances {
            for id in &ids {
                self.revalidate_shared_instance_under_gate(*id, session, &Freshness::MemoryOnly);
            }
        } else {
            let mut state = self.state.lock().expect("state lock");
            for id in &ids {
                if let Some(device) = state.devices.get_mut(id) {
                    device.shared = None;
                    device.write_epoch.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        let live = self.live_writes.lock().expect("live writes lock");
        for (registered, epoch) in live.values() {
            if *registered == path {
                epoch.fetch_add(1, Ordering::SeqCst);
            }
        }
        ids
    }

    /// Memory-only Open authorization. The caller checks active session and
    /// epoch first. A stale observation cannot expire an owner's newer pin.
    fn check_open_observation_under_gate(
        &self,
        session: &SharingSession,
        expected: Option<&DeviceIdentity>,
        identity_valid: bool,
    ) -> bool {
        let Some(expected) = expected else {
            return false;
        };
        let allowed = session.allowed_identity(&expected.canonical);
        if allowed.as_ref().map(DeviceIdentity::token) != Some(expected.token()) {
            return false;
        }
        if !identity_valid {
            for path in session.expire_observed(std::slice::from_ref(expected)) {
                self.revoke_path_everywhere_under_gate(&path, session, true);
            }
            return false;
        }
        true
    }

    /// The error an Open reports for a failed preparation.
    fn open_error(port: &str, error: &std::io::Error) -> ErrorBody {
        let code = match error.kind() {
            std::io::ErrorKind::NotFound => ErrorCode::NotFound,
            std::io::ErrorKind::PermissionDenied => ErrorCode::PermissionDenied,
            _ => ErrorCode::DeviceFailed,
        };
        ErrorBody::new(code, format!("could not open {port}: {error}"))
    }

    fn remote_denied() -> ErrorBody {
        ErrorBody::new(
            ErrorCode::PermissionDenied,
            "device is not open or not shared",
        )
    }

    fn authorize_remote_device_only(
        &self,
        session: &SharingSession,
        device_id: u64,
        freshness: &Freshness,
    ) -> Result<(), ErrorBody> {
        // Pure memory comparison: the allowlist entry must pin the node this
        // instance opened, and (when captured outside the locks) the live
        // node must still match it.
        let state = self.state.lock().expect("state lock");
        let Some(device) = state.devices.get(&device_id) else {
            return Err(Self::remote_denied());
        };
        let allowed = session.allowed_identity(&device.path);
        let fresh_ok = freshness.matches_checked(allowed.as_ref()).unwrap_or(false);
        let matched = allowed.is_some_and(|identity| device_matches_identity(device, &identity));
        if matched && fresh_ok {
            Ok(())
        } else {
            Err(Self::remote_denied())
        }
    }

    /// Detach remote clients from these devices and fail their pending waits,
    /// leaving local clients and other shared devices alone.
    fn detach_remote_clients(&self, device_ids: &[u64], session: &SharingSession, reason: &str) {
        let gate = self.share_gate.read().expect("share gate");
        if session.is_stopped() {
            return;
        }
        let removed = self.begin_detach_remote_clients(device_ids, session, reason, true);
        drop(gate);
        self.finish_devices(removed);
        self.flush_pending_events();
        self.flush_pending_cleanup();
    }

    /// Revoke and detach remote clients without waiting for serial I/O
    /// threads. Callers that batch devices must do all authorization changes
    /// first, then call `finish_devices` once.
    fn begin_detach_remote_clients(
        &self,
        device_ids: &[u64],
        session: &SharingSession,
        reason: &str,
        _share_gate_held: bool,
    ) -> Vec<Device> {
        let remote_ids: HashSet<u64> = self
            .clients
            .lock()
            .expect("clients lock")
            .iter()
            .filter(|(_, record)| {
                record
                    .remote
                    .as_ref()
                    .is_some_and(|active| std::ptr::eq(active.as_ref(), session))
            })
            .map(|(id, _)| *id)
            .collect();
        if device_ids.is_empty() || remote_ids.is_empty() {
            return Vec::new();
        }
        let mut events = Vec::new();
        let mut removed = Vec::new();
        {
            let mut state = self.state.lock().expect("state lock");
            for device_id in device_ids {
                let Some(device) = state.devices.get_mut(device_id) else {
                    continue;
                };
                let detach: Vec<u64> = device
                    .clients
                    .keys()
                    .filter(|client| remote_ids.contains(client))
                    .copied()
                    .collect();
                for client in detach {
                    if let Some(attached) = device.clients.remove(&client) {
                        events.push(Event::ClientLeft {
                            device_id: *device_id,
                            client: Holder {
                                client_id: client,
                                name: attached.name,
                                kind: attached.kind,
                            },
                        });
                    }
                    // Drop every queued, not-yet-started remote write for this
                    // device. The write already in the writer finishes.
                    device.write_epoch.fetch_add(1, Ordering::SeqCst);
                    if device
                        .control
                        .as_ref()
                        .is_some_and(|control| control.client_id == client)
                    {
                        if let Some(holder) = take_control(device) {
                            events.push(Event::ControlReleased {
                                device_id: *device_id,
                                holder,
                                reason: ControlReleaseReason::Disconnected,
                            });
                        }
                    }
                    let mut kept = Vec::new();
                    for waiter in std::mem::take(&mut device.waiters) {
                        if waiter.client_id == client {
                            let _ = waiter.tx.send(WaitOutcome {
                                lines: waiter.lines,
                                timed_out: false,
                                failed: Some(format!("device is no longer shared: {reason}")),
                            });
                        } else {
                            kept.push(waiter);
                        }
                    }
                    device.waiters = kept;
                }
                if device.clients.is_empty() {
                    if let Some(device) =
                        take_device_locked(&mut state, *device_id, reason, &mut events)
                    {
                        removed.push(device);
                    }
                }
            }
        }
        for device in &removed {
            session.mark_vacated_instance(&device.path, device.id);
        }
        self.queue_detach_events(session, events);
        removed
    }

    // ---- helpers ----------------------------------------------------------

    fn identity(&self, client_id: u64) -> (ClientKind, Option<String>) {
        let clients = self.clients.lock().expect("clients lock");
        match clients.get(&client_id) {
            Some(record) => (record.kind, record.name.clone()),
            None => (ClientKind::Other, None),
        }
    }

    fn control_state(&self, device: &Device) -> ControlState {
        match &device.control {
            Some(control) => {
                let elapsed = Instant::now().duration_since(control.last_activity);
                let remaining = self.cfg.control_idle.saturating_sub(elapsed);
                ControlState {
                    holder: Some(holder_of(device, control.client_id)),
                    expires_in_ms: Some(remaining.as_millis() as u64),
                }
            }
            None => ControlState {
                holder: None,
                expires_in_ms: None,
            },
        }
    }

    fn emit(&self, events: Vec<Event>) {
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::request_finished(false);
        #[cfg(feature = "test-hooks")]
        lifecycle_test_hooks::observe_cleanup_emit(&events);
        if events.is_empty() {
            return;
        }
        // Copy senders out so the event path never holds the client lock while
        // looking up a device or a sharing allowlist.
        let clients: Vec<(Sender<ServerMessage>, Option<Arc<SharingSession>>)> = self
            .clients
            .lock()
            .expect("clients lock")
            .values()
            .map(|record| (record.tx.clone(), record.remote.clone()))
            .collect();
        for event in events {
            let message = ServerMessage::Event {
                event: event.clone(),
            };
            for (tx, remote) in &clients {
                match remote {
                    Some(session) => {
                        let visible = self.remote_may_see(session, &event);
                        if !visible {
                            continue;
                        }
                        // A slow remote peer loses events (it can re-read
                        // history); it must never grow core memory or block
                        // local clients.
                        let _ = tx.try_send(message.clone());
                    }
                    None => {
                        let _ = tx.send(message.clone());
                    }
                }
            }
        }
    }

    /// Remote clients see events only for checked devices. A closed device is
    /// matched by its path, because its engine entry is already gone.
    fn remote_may_see(&self, session: &SharingSession, event: &Event) -> bool {
        if let Event::DeviceClosed { path, .. } = event {
            return session.is_vacated(path);
        }
        match event.device_id() {
            Some(device_id) => self.revalidate_shared_instance(device_id, session),
            None => true,
        }
    }
}

fn attach(
    device: &mut Device,
    client_id: u64,
    kind: ClientKind,
    name: Option<String>,
    request_control: bool,
    events: &mut Vec<Event>,
) {
    let mut granted = false;
    let mut denied = None;

    if request_control && kind == ClientKind::Ai {
        match device.control.as_ref().map(|control| control.client_id) {
            Some(holder_id) if holder_id == client_id => {
                if let Some(control) = device.control.as_mut() {
                    control.last_activity = Instant::now();
                }
                granted = true;
            }
            Some(holder_id) => denied = Some(holder_of(device, holder_id)),
            None => {
                device.control = Some(Control {
                    client_id,
                    last_activity: Instant::now(),
                });
                granted = true;
            }
        }
    }
    if let Some(control) = device.control.as_mut() {
        if control.client_id == client_id {
            control.last_activity = Instant::now();
        }
    }
    device.clients.insert(
        client_id,
        Attached {
            kind,
            name: name.clone(),
        },
    );
    let controller = device
        .control
        .as_ref()
        .is_some_and(|control| control.client_id == client_id);
    events.push(Event::ClientJoined {
        device_id: device.id,
        client: Holder {
            client_id,
            name: name.clone(),
            kind,
        },
        role: if kind == ClientKind::Human {
            Role::Human
        } else if controller {
            Role::Controller
        } else {
            Role::Reader
        },
    });
    if granted {
        events.push(Event::ControlGranted {
            device_id: device.id,
            holder: holder_of(device, client_id),
        });
    } else if let Some(holder) = denied {
        events.push(Event::ControlDenied {
            device_id: device.id,
            requester: Holder {
                client_id,
                name,
                kind,
            },
            holder,
        });
    }
}

fn refresh_control(device: &mut Device, client_id: u64) {
    if let Some(control) = device.control.as_mut() {
        if control.client_id == client_id {
            control.last_activity = Instant::now();
        }
    }
}

fn take_control(device: &mut Device) -> Option<Holder> {
    let control = device.control.take()?;
    Some(holder_of(device, control.client_id))
}

fn holder_of(device: &Device, client_id: u64) -> Holder {
    match device.clients.get(&client_id) {
        Some(attached) => Holder {
            client_id,
            name: attached.name.clone(),
            kind: attached.kind,
        },
        None => Holder {
            client_id,
            name: None,
            kind: ClientKind::Other,
        },
    }
}

/// True when this open instance is exactly the authorized node.
fn device_matches_identity(device: &Device, identity: &DeviceIdentity) -> bool {
    instance_is_expected(&device.path, &device.identity, identity)
}

/// An open instance matches an authorization only when its path and captured
/// node identity are the same live node.
fn instance_is_expected(
    device_path: &str,
    device_identity: &DeviceIdentity,
    expected: &DeviceIdentity,
) -> bool {
    // Memory-only comparison of the stored captured identities. Node
    // freshness is established by a pre-gate capture at the call sites
    // (see `Freshness`); no fstat or path resolution here.
    device_path == expected.canonical && *device_identity == *expected
}

fn summary(device: &Device) -> DeviceSummary {
    DeviceSummary {
        path: device.path.clone(),
        description: None,
        identity: Some(device.identity.token()),
        open: true,
        device_id: Some(device.id),
        baud: Some(device.baud),
        client_count: device.clients.len(),
        control_holder: device
            .control
            .as_ref()
            .map(|control| holder_of(device, control.client_id)),
    }
}

fn take_device_locked(
    state: &mut State,
    device_id: u64,
    reason: &str,
    events: &mut Vec<Event>,
) -> Option<Device> {
    let mut device = state.devices.remove(&device_id)?;
    // Callers update session visibility only after releasing engine locks.
    device.stop.store(true, Ordering::SeqCst);
    // End the writer thread. The caller joins both I/O threads after the
    // engine lock is released, so a closed device's serial file is released.
    device.write_tx = None;
    let control_holder = device.control.take().map(|control| Holder {
        client_id: control.client_id,
        name: device
            .clients
            .get(&control.client_id)
            .and_then(|attached| attached.name.clone()),
        kind: device
            .clients
            .get(&control.client_id)
            .map(|attached| attached.kind)
            .unwrap_or(ClientKind::Other),
    });
    // Dropping the write sender ends the writer thread.
    for waiter in std::mem::take(&mut device.waiters) {
        let _ = waiter.tx.send(WaitOutcome {
            lines: waiter.lines,
            timed_out: false,
            failed: Some(reason.to_string()),
        });
    }
    if let Some(holder) = control_holder {
        events.push(Event::ControlReleased {
            device_id,
            holder,
            reason: ControlReleaseReason::DeviceClosed,
        });
    }
    events.push(Event::DeviceClosed {
        device_id,
        path: device.path.clone(),
        reason: reason.to_string(),
    });
    Some(device)
}

impl Engine {
    /// Join I/O threads outside the engine lock, then drop their write
    /// generations from the revocation registry.
    fn cleanup_devices_async(&self, devices: Vec<Device>) {
        if devices.is_empty() {
            return;
        }
        // Registry ownership outlives state removal: a later Refresh must
        // still revoke queued commands while the old writer drains.
        self.pending_cleanup
            .lock()
            .expect("pending cleanup")
            .extend(devices.into_iter().map(Deferred::new));
    }

    /// Schedule queued device cleanup off the gate. A spawn failure leaves
    /// ownership queued for a later attempt; it never joins inline.
    fn flush_pending_cleanup(&self) {
        let devices = take_ready(&mut self.pending_cleanup.lock().expect("pending cleanup"));
        if devices.is_empty() {
            return;
        }
        let (tx, rx) = crossbeam_channel::bounded::<Vec<Device>>(1);
        let live_writes = Arc::clone(&self.live_writes);
        let spawn = || {
            std::thread::Builder::new()
                .name("serial-expiry-cleanup".into())
                .spawn(move || {
                    if let Ok(devices) = rx.recv() {
                        let ids: Vec<u64> = devices.iter().map(|device| device.id).collect();
                        join_devices(devices);
                        let mut live = live_writes.lock().expect("live writes lock");
                        for id in ids {
                            live.remove(&id);
                        }
                    }
                })
        };
        #[cfg(not(feature = "test-hooks"))]
        let spawned = spawn();
        #[cfg(feature = "test-hooks")]
        let spawned = lifecycle_test_hooks::spawn_cleanup_fault().and_then(|()| spawn());
        match spawned {
            Ok(_) => {
                if let Err(crossbeam_channel::SendError(devices)) = tx.send(devices) {
                    self.pending_cleanup
                        .lock()
                        .expect("pending cleanup")
                        .extend(devices.into_iter().map(Deferred::new));
                }
            }
            Err(error) => {
                // Keep ownership in the queue and retry on the next post-gate
                // flush rather than joining or silently dropping it.
                let note = format!(
                    "serial-nexus-core: could not schedule device cleanup ({error}); it remains queued"
                );
                #[cfg(feature = "test-hooks")]
                lifecycle_test_hooks::report_cleanup_failure(&note);
                eprintln!("{note}");
                self.pending_cleanup
                    .lock()
                    .expect("pending cleanup")
                    .extend(devices.into_iter().map(Deferred::new));
            }
        }
    }

    /// Deliver events queued by a gated commit, outside the gate.
    fn queue_remote_events(&self, session: &SharingSession, events: Vec<Event>) {
        if events.is_empty() {
            return;
        }
        let id = session.id().to_string();
        self.pending_remote_events
            .lock()
            .expect("pending remote events")
            .extend(
                events
                    .into_iter()
                    .map(|event| Deferred::new((id.clone(), false, event))),
            );
    }

    /// Queue detach lifecycle events: remote members of this session, and the
    /// local clients that would have received them from a direct emit.
    fn queue_detach_events(&self, session: &SharingSession, events: Vec<Event>) {
        if events.is_empty() {
            return;
        }
        let id = session.id().to_string();
        self.pending_remote_events
            .lock()
            .expect("pending remote events")
            .extend(
                events
                    .into_iter()
                    .map(|event| Deferred::new((id.clone(), true, event))),
            );
    }

    /// Deliver remote-only queued events, outside the gate. Local clients never
    /// see a remote-only device closure.
    fn flush_pending_events(&self) {
        let queued = take_ready(
            &mut *self
                .pending_remote_events
                .lock()
                .expect("pending remote events"),
        );
        for (session_id, notify_local, event) in queued {
            if notify_local {
                let local: Vec<Sender<ServerMessage>> = self
                    .clients
                    .lock()
                    .expect("clients lock")
                    .values()
                    .filter(|record| record.remote.is_none())
                    .map(|record| record.tx.clone())
                    .collect();
                let message = ServerMessage::Event {
                    event: event.clone(),
                };
                for tx in local {
                    let _ = tx.send(message.clone());
                }
            }
            let targets: Vec<(Arc<SharingSession>, Sender<ServerMessage>)> = self
                .clients
                .lock()
                .expect("clients lock")
                .values()
                .filter_map(|record| {
                    record
                        .remote
                        .as_ref()
                        .filter(|remote| remote.id() == session_id)
                        .map(|remote| (Arc::clone(remote), record.tx.clone()))
                })
                .collect();
            for (session, tx) in targets {
                // Apply the same visibility filter as a direct emit; a device
                // that is no longer shared never leaks its closure to remote
                // peers or, especially, to local clients.
                if !self.remote_may_see(&session, &event) {
                    continue;
                }
                let _ = tx.try_send(ServerMessage::Event {
                    event: event.clone(),
                });
            }
        }
    }

    fn finish_devices(&self, devices: Vec<Device>) {
        let ids: Vec<u64> = devices.iter().map(|device| device.id).collect();
        join_devices(devices);
        let mut live = self.live_writes.lock().expect("live writes lock");
        for id in ids {
            live.remove(&id);
        }
    }
}

/// Join I/O threads outside the engine lock.
fn join_devices(devices: Vec<Device>) {
    for mut device in devices {
        device.write_tx = None;
        device.stop.store(true, Ordering::SeqCst);
        if let Some(io) = device.io.take() {
            io.join();
        }
    }
}

fn record_written_lines(device: &mut Device, source: Source, data: &[u8]) {
    let mut start = 0usize;
    for index in 0..data.len() {
        if data[index] != b'\n' {
            continue;
        }
        let mut line = data[start..index].to_vec();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        device.history.push(source, line, false);
        start = index + 1;
    }
    let rest = &data[start..];
    if !rest.is_empty() {
        let mut line = rest.to_vec();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if !line.is_empty() {
            device.history.push(source, line, true);
        }
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    #[test]
    fn retired_session_cleanup_cannot_detach_replacement_clients() {
        let (shutdown_tx, _shutdown_rx) = unbounded();
        let engine = Engine::new(CoreConfig::default(), PathBuf::new(), shutdown_tx);
        let bind = serial_nexus_protocol::ShareBind::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0,
        );
        let params = ShareStartParams {
            bind,
            devices: Vec::new(),
            expected: Default::default(),
        };
        let old = share::prepare(
            1,
            &params,
            Vec::new(),
            ShareLimits::default(),
            CompactKey::generate().expect("compact"),
            SharingSession::fresh_auth(),
            1,
        )
        .expect("old session")
        .session;
        let replacement = share::prepare(
            1,
            &params,
            Vec::new(),
            ShareLimits::default(),
            CompactKey::generate().expect("compact"),
            SharingSession::fresh_auth(),
            1,
        )
        .expect("replacement session")
        .session;
        *engine.sharing.lock().expect("sharing lock") = Some(Arc::clone(&replacement));

        let old_id = engine.register_remote_client(
            unbounded().0,
            Arc::clone(&old),
            ClientKind::Human,
            Some("old".into()),
            Some(1),
        );
        let replacement_id = engine.register_remote_client(
            unbounded().0,
            Arc::clone(&replacement),
            ClientKind::Human,
            Some("replacement".into()),
            Some(1),
        );
        let identity = DeviceIdentity::capture("/dev/null").expect("device identity");
        let mut clients = BTreeMap::new();
        clients.insert(
            old_id,
            Attached {
                kind: ClientKind::Human,
                name: Some("old".into()),
            },
        );
        clients.insert(
            replacement_id,
            Attached {
                kind: ClientKind::Human,
                name: Some("replacement".into()),
            },
        );
        engine.state.lock().expect("state lock").devices.insert(
            1,
            Device {
                id: 1,
                path: identity.canonical.clone(),
                baud: 115_200,
                history: History::new(10, 1024),
                tail: Vec::new(),
                tail_seq: None,
                clients,
                control: None,
                write_tx: None,
                write_epoch: Arc::new(AtomicU64::new(0)),
                remote_queued: Arc::new(AtomicUsize::new(0)),
                identity: identity.clone(),
                shared: Some(identity),
                stop: Arc::new(AtomicBool::new(false)),
                waiters: Vec::new(),
                io: None,
            },
        );

        old.stop();
        let path = engine.state.lock().expect("state lock").devices[&1]
            .path
            .clone();
        let epoch = Arc::new(AtomicU64::new(7));
        engine
            .live_writes
            .lock()
            .expect("live writes lock")
            .insert(1, (path.clone(), Arc::clone(&epoch)));
        engine.revoke_path_everywhere(&path, &old, true, false);
        engine.detach_remote_clients(&[1], &old, "stale request");
        assert_eq!(epoch.load(Ordering::SeqCst), 7);

        let state = engine.state.lock().expect("state lock");
        assert!(
            state.devices[&1].clients.contains_key(&replacement_id),
            "a retired session's cleanup must not detach replacement-session clients"
        );
        drop(state);
        replacement.stop();
    }

    #[test]
    fn an_expected_identity_rejects_a_replacement_node() {
        let directory = tempfile::TempDir::new().expect("tempdir");
        let path = directory.path().join("node");
        std::fs::write(&path, b"a").expect("node");
        let path_text = path.to_string_lossy().into_owned();
        let old = DeviceIdentity::capture(&path_text).expect("old");
        let expected = old.token();
        assert_eq!(expected, old.clone().token());

        std::fs::remove_file(&path).expect("unlink old node");
        std::fs::write(&path, b"b").expect("replacement node");
        let new = DeviceIdentity::capture(&path_text).expect("new");
        assert_ne!(
            new.token(),
            expected,
            "a replacement must not inherit the selected identity"
        );
    }

    #[test]
    fn an_open_instance_only_matches_its_own_live_node() {
        let directory = tempfile::TempDir::new().expect("tempdir");
        let path = directory.path().join("node");
        std::fs::write(&path, b"a").expect("node");
        let path_text = path.to_string_lossy().into_owned();
        let first = DeviceIdentity::capture(&path_text).expect("first");
        let current = DeviceIdentity::capture(&path_text).expect("observe live node");
        assert!(first.still_valid() && instance_is_expected(&path_text, &first, &current));

        std::fs::remove_file(&path).expect("unlink old node");
        std::fs::write(&path, b"b").expect("replacement node");
        let current = DeviceIdentity::capture(&path_text).expect("observe replacement");
        assert!(
            !first.still_valid() && !instance_is_expected(&path_text, &first, &current),
            "a replacement at the same path must not match"
        );

        std::fs::remove_file(&path).expect("unlink");
        assert!(
            !first.still_valid() && DeviceIdentity::capture(&path_text).is_err(),
            "an unlinked node must not match"
        );
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    #[test]
    #[should_panic(expected = "recursive share_gate acquisition")]
    fn recursive_share_gate_acquisition_is_refused() {
        let (shutdown_tx, _shutdown_rx) = crossbeam_channel::unbounded();
        let engine = Engine::new(CoreConfig::default(), PathBuf::new(), shutdown_tx);
        let _outer = engine.share_gate.read().expect("outer");
        let _inner = engine.share_gate.read().expect("inner must not be reached");
    }
}
