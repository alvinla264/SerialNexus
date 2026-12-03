//! The remote half of the terminal against real cores and TLS: connecting
//! with pairing information, opening an allowed unopened port, two hosts
//! coexisting, and a disconnect that leaves the other sessions alone.

mod support;

use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serial_nexus_client::{Client, ClientInfo, RemoteClient, ShareBind};

use serial_nexus_protocol::{ShareSessionInfo, SharingKey};
use serial_nexus_terminal::app::App;
use serial_nexus_terminal::input::Key;
use serial_nexus_terminal::settings::SettingsStore;
use serial_nexus_terminal::state::{EndpointId, Focus, View};
use support::{connect, start_core, wait_until, PortListerGuard, SimulatedDevice};
use tempfile::TempDir;

static REMOTE_TESTS: Mutex<()> = Mutex::new(());

fn human_key(host: &ShareSessionInfo) -> String {
    SharingKey::encode(&host.host, &host.human).expect("the host issues a human key")
}

fn serial_test() -> MutexGuard<'static, ()> {
    REMOTE_TESTS
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// A second core on its own socket, sharing the given PTY paths.
struct Host {
    _core: TempDir,
    _xdg: TempDir,
    owner: Client,
    info: ShareSessionInfo,
    _lister: PortListerGuard,
}

fn start_host(devices: &[&str], lister_paths: Arc<Mutex<Vec<PathBuf>>>) -> Host {
    let (core, socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let lister = PortListerGuard::from_paths(lister_paths);
    let owner = connect(&socket, ClientInfo::human("host-terminal"));
    let info = owner
        .start_sharing(
            ShareBind::new("127.0.0.1".parse().unwrap(), 0),
            devices.iter().map(|path| (*path).to_string()).collect(),
        )
        .expect("sharing starts");
    Host {
        _core: core,
        _xdg: TempDir::new().expect("xdg"),
        owner,
        info,
        _lister: lister,
    }
}

struct Terminal {
    _xdg: TempDir,
    settings_path: PathBuf,
    app: App,
}

impl Terminal {
    fn new(socket: &PathBuf) -> Self {
        let xdg = TempDir::new().expect("xdg");
        let settings_path = xdg.path().join("serial-nexus/terminal.json");
        let settings = SettingsStore::at(&settings_path)
            .load_or_create()
            .expect("settings");
        let client = connect(socket, ClientInfo::human("remote-terminal"));
        let app = App::with_preferences(
            client,
            40,
            100,
            settings,
            Some(SettingsStore::at(&settings_path)),
        );
        Self {
            _xdg: xdg,
            settings_path,
            app,
        }
    }

    fn settings_text(&self) -> String {
        std::fs::read_to_string(&self.settings_path).unwrap_or_default()
    }

    fn connect(&mut self, host: &ShareSessionInfo) {
        self.app.start_connect();
        let form = self.app.state.connect.as_mut().expect("form");
        form.address = host.host.address.ip().to_string();
        form.port = host.host.address.port().to_string();
        form.key = human_key(host);
        self.app.submit_connect();
    }

    /// The remote endpoint that shows `path`. The test port lister is
    /// process-wide, so the local core also lists the path as a detected
    /// (closed) device; only the non-local row is the paired host's.
    fn endpoint_of(&self, path: &str) -> EndpointId {
        self.app
            .state
            .devices
            .iter()
            .find(|device| {
                device.path == path
                    && device.endpoint != serial_nexus_terminal::state::LOCAL_ENDPOINT
            })
            .unwrap_or_else(|| panic!("{path} is not a remote device"))
            .endpoint
    }
}

#[test]
fn reopening_connect_keeps_the_in_progress_pairing_form() {
    let _guard = serial_test();
    let (_local, socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    terminal.app.start_connect();
    let form = terminal.app.state.connect.as_mut().expect("connect form");
    form.address = "192.0.2.45".into();
    form.port = "7331".into();
    form.key = "snx1.human.pinned-key".into();
    form.ca = "pinned-ca".into();
    form.fingerprint = "pinned-fingerprint".into();
    form.credential = "in-progress-secret".into();
    form.error = Some("old connection error".into());

    terminal.app.start_connect();

    let form = terminal.app.state.connect.as_ref().expect("connect form");
    assert_eq!(form.address, "192.0.2.45");
    assert_eq!(form.port, "7331");
    assert_eq!(form.key, "snx1.human.pinned-key");
    assert_eq!(form.ca, "pinned-ca");
    assert_eq!(form.fingerprint, "pinned-fingerprint");
    assert!(
        form.credential == "in-progress-secret",
        "the form lost its in-progress text"
    );
    assert!(
        form.error.is_none(),
        "reopened form must not show a stale error"
    );
}

#[test]
fn reconnecting_with_the_same_pairing_reuses_a_link_at_the_host_connection_limit() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(
        &[&device.path],
        Arc::new(Mutex::new(vec![PathBuf::from(&device.path)])),
    );
    let (_local, socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    terminal.connect(&host.info);
    let additional_clients: Vec<_> = (0..7)
        .map(|_| {
            RemoteClient::connect(
                &host.info.host,
                &host.info.human,
                Some("connection-limit-test".into()),
                Duration::from_secs(5),
            )
            .expect("fill remaining host connection slots")
        })
        .collect();

    terminal.connect(&host.info);

    assert!(terminal.app.state.connect.is_none());
    assert_eq!(terminal.app.state.remote_labels.len(), 1);
    assert!(terminal
        .app
        .state
        .notice
        .as_ref()
        .is_some_and(|notice| notice.text.contains("connected to")));
    drop(additional_clients);
}

#[test]
fn a_rotated_pairing_replaces_the_existing_endpoint_connection() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(
        &[&device.path],
        Arc::new(Mutex::new(vec![PathBuf::from(&device.path)])),
    );
    let (_local, socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    terminal.connect(&host.info);
    assert_eq!(terminal.app.state.remote_labels.len(), 1);

    let bind = ShareBind::new(host.info.host.address.ip(), host.info.host.address.port());
    host.owner.stop_sharing().expect("stop old session");
    let new_info = host
        .owner
        .start_sharing(bind, vec![device.path.clone()])
        .expect("start rotated session");
    terminal.connect(&new_info);

    assert!(terminal.app.state.connect.is_none());
    assert_eq!(terminal.app.state.remote_labels.len(), 1);
    assert!(terminal.app.state.notice.as_ref().is_some_and(|notice| {
        notice.severity == serial_nexus_terminal::state::Severity::Info
            && notice.text.contains("connected to")
    }));
    terminal.app.refresh_devices();
    assert!(terminal.app.state.devices.iter().any(|entry| entry.endpoint
        != serial_nexus_terminal::state::LOCAL_ENDPOINT
        && entry.path == device.path));
    terminal.app.shutdown();
}

#[test]
fn reconnecting_to_an_already_connected_endpoint_does_not_duplicate_the_group() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(
        &[&device.path],
        Arc::new(Mutex::new(vec![PathBuf::from(&device.path)])),
    );
    let (_local, socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);

    terminal.connect(&host.info);
    let first_ids: Vec<_> = terminal.app.state.remote_labels.keys().copied().collect();
    assert_eq!(first_ids.len(), 1);
    terminal.connect(&host.info);

    assert_eq!(
        terminal
            .app
            .state
            .remote_labels
            .keys()
            .copied()
            .collect::<Vec<_>>(),
        first_ids,
        "the same live endpoint should reuse its existing group"
    );
}

#[test]
fn reconnecting_to_a_live_endpoint_still_validates_the_submitted_pairing() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(
        &[&device.path],
        Arc::new(Mutex::new(vec![PathBuf::from(&device.path)])),
    );
    let (_local, socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    terminal.connect(&host.info);
    assert_eq!(terminal.app.state.remote_labels.len(), 1);

    let mut invalid_pairing = host.info.clone();
    invalid_pairing.human.credential = "invalid-credential".into();
    terminal.connect(&invalid_pairing);

    assert_eq!(terminal.app.state.remote_labels.len(), 1);
    let form = terminal
        .app
        .state
        .connect
        .as_ref()
        .expect("failed pairing remains in the form");
    assert!(
        form.error
            .as_deref()
            .is_some_and(|error| error.contains("not connected")),
        "a live endpoint must not make invalid pairing data appear successful"
    );
}

#[test]
fn a_new_connection_does_not_hide_existing_host_disconnects() {
    let _guard = serial_test();
    let (_local, local_socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);

    let paths = Arc::new(Mutex::new(Vec::new()));
    let first = start_host(&[], Arc::clone(&paths));
    let second = start_host(&[], Arc::clone(&paths));
    let third = start_host(&[], paths);
    let mut terminal = Terminal::new(&local_socket);
    terminal.connect(&first.info);
    terminal.connect(&second.info);
    first.owner.stop_sharing().expect("stop first host");
    second.owner.stop_sharing().expect("stop second host");

    terminal.connect(&third.info);

    let notice = terminal
        .app
        .state
        .notice
        .as_ref()
        .expect("disconnect notice");
    assert_eq!(
        notice.severity,
        serial_nexus_terminal::state::Severity::Error
    );
    assert_eq!(
        notice.text.matches("remote host unreachable").count(),
        2,
        "every dropped host remains visible: {notice:?}"
    );
}

#[test]
fn a_paired_terminal_opens_an_allowed_unopened_port_and_keeps_the_secret_out_of_the_settings_file()
{
    let _guard = serial_test();
    let (_local, local_socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);

    let mut device = SimulatedDevice::new();
    let path = device.path.clone();
    let paths = Arc::new(Mutex::new(vec![PathBuf::from(&path)]));
    let host = start_host(&[&path], paths);

    let mut terminal = Terminal::new(&local_socket);
    terminal.connect(&host.info);
    assert_eq!(
        terminal.app.state.view,
        View::Stream,
        "a successful connect returns to the stream"
    );
    let endpoint = terminal.endpoint_of(&path);
    assert_eq!(
        terminal.app.state.endpoint_label(endpoint),
        format!("Remote {}", host.info.bind)
    );
    let groups: Vec<String> = terminal
        .app
        .state
        .sidebar_rows()
        .iter()
        .filter_map(|row| match row {
            serial_nexus_terminal::state::SidebarRow::Group(endpoint) => {
                Some(terminal.app.state.endpoint_label(*endpoint))
            }
            _ => None,
        })
        .collect();
    assert!(
        groups.contains(&format!("Remote {}", host.info.bind)),
        "{groups:?}"
    );

    // Opening the allowed but never-opened port asks for (and uses) a baud.
    let key = terminal
        .app
        .open_endpoint(endpoint, &path, Some(9_600))
        .expect("open the remote device");
    assert_eq!(terminal.app.state.shown_key(), Some(key));
    terminal.app.write_shown(b"hello", Key::Char('h'));
    device.read_until(b"hello", Duration::from_secs(5));

    // The pairing values never reach the settings file.
    let saved = terminal.settings_text();
    assert!(
        !saved.contains(&host.info.human.credential),
        "the settings file contains the human credential"
    );
    assert!(!saved.contains("credential"));
    assert!(!saved.contains(&host.info.host.ca_cert_der_b64));

    terminal.app.shutdown();
}

#[test]
fn a_wrong_host_certificate_is_refused_and_leaves_no_endpoint() {
    let _guard = serial_test();
    let (local, local_socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let device = SimulatedDevice::new();
    let paths = Arc::new(Mutex::new(vec![PathBuf::from(&device.path)]));
    let host = start_host(&[&device.path], paths);

    let mut terminal = Terminal::new(&local_socket);
    terminal.app.start_connect();
    let form = terminal.app.state.connect.as_mut().expect("form");
    form.address = host.info.host.address.ip().to_string();
    form.port = host.info.host.address.port().to_string();
    form.key = SharingKey::encode(
        &serial_nexus_protocol::PairedHost {
            host_cert_fingerprint_sha256: "00".repeat(32),
            ..host.info.host.clone()
        },
        &host.info.human,
    )
    .expect("a key with the wrong pin still encodes");
    terminal.app.submit_connect();

    assert_eq!(
        terminal.app.state.view,
        View::Connect,
        "the form stays open after a rejected host"
    );
    let error = terminal
        .app
        .state
        .connect
        .as_ref()
        .and_then(|form| form.error.clone())
        .expect("the refusal is shown");
    assert!(error.contains("not connected"), "{error}");
    assert!(
        !error.contains(&host.info.human.credential),
        "the connect error contains the human credential"
    );
    assert!(
        !terminal
            .app
            .state
            .devices
            .iter()
            .any(|device| device.endpoint != serial_nexus_terminal::state::LOCAL_ENDPOINT),
        "no remote device was added"
    );
    drop(local);
    terminal.app.shutdown();
}

#[test]
fn two_hosts_and_the_local_core_coexist_even_with_equal_device_ids() {
    let _guard = serial_test();
    let (_local_core, local_socket) =
        start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let mut local_device = SimulatedDevice::new();
    let local_seed = connect(&local_socket, ClientInfo::human("local-seed"));
    local_seed
        .open(&local_device.path, Some(9_600), false)
        .expect("open local device");

    let mut remote_one = SimulatedDevice::new();
    let mut remote_two = SimulatedDevice::new();
    let first_path = remote_one.path.clone();
    let second_path = remote_two.path.clone();

    let paths = Arc::new(Mutex::new(vec![
        PathBuf::from(&first_path),
        PathBuf::from(&second_path),
    ]));
    let first_host = start_host(&[&first_path], Arc::clone(&paths));
    let second_host = start_host(&[&second_path], Arc::clone(&paths));
    let mut terminal = Terminal::new(&local_socket);
    terminal.connect(&first_host.info);
    terminal.connect(&second_host.info);
    let first_endpoint = terminal.endpoint_of(&first_path);
    let second_endpoint = terminal.endpoint_of(&second_path);
    assert_ne!(first_endpoint, second_endpoint, "two different hosts");

    let first_key = terminal
        .app
        .open_endpoint(first_endpoint, &first_path, Some(9_600))
        .expect("open first remote");
    let second_key = terminal
        .app
        .open_endpoint(second_endpoint, &second_path, Some(19_200))
        .expect("open second remote");
    assert_eq!(
        first_key.device_id, second_key.device_id,
        "both cores number devices from one"
    );
    assert_ne!(first_key, second_key, "the endpoint keeps them apart");
    assert_eq!(terminal.app.state.shown_key(), Some(second_key));

    // Typing goes only to the shown remote device, even when the highlight is
    // moved to another endpoint's row.
    // The process-wide test lister also lists the remote PTYs for the local
    // core, so the first Local row is not necessarily this test's local
    // device. Choose it by path.
    let local_index = terminal
        .app
        .state
        .devices
        .iter()
        .position(|device| {
            device.endpoint == serial_nexus_terminal::state::LOCAL_ENDPOINT
                && device.path == local_device.path
        })
        .expect("local row");
    terminal.app.state.select_index(local_index);
    terminal.app.write_shown(b"R", Key::Char('R'));
    remote_two.read_until(b"R", Duration::from_secs(5));
    assert!(
        remote_one.try_read().is_empty(),
        "the other remote device got nothing"
    );

    // The local stream still works.
    let local_key = local_device.path.clone();
    let local_open = terminal
        .app
        .state
        .devices
        .iter()
        .find(|device| {
            device.endpoint == serial_nexus_terminal::state::LOCAL_ENDPOINT
                && device.path == local_key
        })
        .expect("local path");
    assert!(local_open.open, "the local device is already open");
    assert_eq!(local_open.baud, Some(9_600));
    let key = terminal
        .app
        .open_endpoint(
            serial_nexus_terminal::state::LOCAL_ENDPOINT,
            &local_key,
            None,
        )
        .expect("join local");
    terminal.app.write_shown(b"L", Key::Char('L'));
    local_device.read_until(b"L", Duration::from_secs(5));

    assert_eq!(terminal.app.state.shown_key(), Some(key));

    terminal.app.shutdown();
}

#[test]
fn unchecking_one_remote_device_keeps_the_other_and_the_local_core() {
    let _guard = serial_test();
    let (_local_core, local_socket) =
        start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let local_device = SimulatedDevice::new();
    let local_seed = connect(&local_socket, ClientInfo::human("local-seed"));
    local_seed
        .open(&local_device.path, Some(9_600), false)
        .expect("open local");

    let mut first = SimulatedDevice::new();
    let mut second = SimulatedDevice::new();
    let first_path = first.path.clone();
    let second_path = second.path.clone();
    let paths = Arc::new(Mutex::new(vec![
        PathBuf::from(&first_path),
        PathBuf::from(&second_path),
    ]));
    let host = start_host(&[&first_path, &second_path], paths);
    let mut terminal = Terminal::new(&local_socket);
    terminal.connect(&host.info);
    let first_endpoint = terminal.endpoint_of(&first_path);
    let second_endpoint = terminal.endpoint_of(&second_path);
    let first_key = terminal
        .app
        .open_endpoint(first_endpoint, &first_path, Some(9_600))
        .expect("open first");
    let second_key = terminal
        .app
        .open_endpoint(second_endpoint, &second_path, Some(9_600))
        .expect("open second");

    // The host revokes the first device. Before the next refresh the terminal
    // still shows that session; a write to it fails visibly, reaches neither
    // device and is not retried.
    host.owner
        .uncheck_shared_devices(vec![first_path.clone()])
        .expect("uncheck");
    terminal.app.show_session_now(first_key);
    terminal.app.write_shown(b"never", Key::Char('n'));
    let notice = terminal.app.state.notice.as_ref().expect("notice");
    assert!(
        notice.text.contains("write to"),
        "the write failure is visible: {}",
        notice.text
    );
    assert!(
        first.try_read().is_empty(),
        "the failed write was not replayed"
    );
    assert!(
        second.try_read().is_empty(),
        "the failed write did not fall through to the healthy device"
    );

    // At the next refresh the revoked session is detached and said so; the
    // second stays usable.
    terminal.app.refresh_devices();
    assert!(
        !terminal.app.state.sessions.contains_key(&first_key),
        "the revoked remote session is detached"
    );
    let notice = terminal.app.state.notice.as_ref().expect("notice");
    assert!(
        notice.text.contains("no longer shared"),
        "the revocation is visible: {}",
        notice.text
    );

    terminal.app.show_session_now(second_key);
    terminal.app.write_shown(b"still", Key::Char('s'));
    second.read_until(b"still", Duration::from_secs(5));

    terminal.app.shutdown();
}

#[test]
fn terminal_shutdown_disconnects_its_outgoing_remote_connection() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(
        &[&device.path],
        Arc::new(Mutex::new(vec![PathBuf::from(&device.path)])),
    );
    let (_local, socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    terminal.connect(&host.info);
    wait_until(Duration::from_secs(2), || {
        host.owner
            .sharing_status()
            .is_ok_and(|snapshot| snapshot.remote_clients == 1)
    });

    terminal.app.shutdown();

    wait_until(Duration::from_secs(2), || {
        host.owner
            .sharing_status()
            .is_ok_and(|snapshot| snapshot.remote_clients == 0)
    });
}

#[test]
fn a_remote_host_stopping_sharing_removes_only_its_own_sessions() {
    let _guard = serial_test();
    let (_local_core, local_socket) =
        start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let local_device = SimulatedDevice::new();
    let local_seed = connect(&local_socket, ClientInfo::human("local-seed"));
    local_seed
        .open(&local_device.path, Some(9_600), false)
        .expect("open local");

    let remote_device = SimulatedDevice::new();
    let remote_path = remote_device.path.clone();
    let paths = Arc::new(Mutex::new(vec![PathBuf::from(&remote_path)]));
    let host = start_host(&[&remote_path], paths);
    let mut terminal = Terminal::new(&local_socket);
    terminal.connect(&host.info);
    let endpoint = terminal.endpoint_of(&remote_path);
    terminal
        .app
        .open_endpoint(endpoint, &remote_path, Some(9_600))
        .expect("open remote");

    host.owner.stop_sharing().expect("stop sharing");
    terminal.app.refresh_devices();

    assert!(
        terminal.app.state.remote_labels.is_empty(),
        "the remote group is gone"
    );
    assert!(
        terminal
            .app
            .state
            .devices
            .iter()
            .all(|device| device.endpoint == serial_nexus_terminal::state::LOCAL_ENDPOINT),
        "only local rows remain"
    );
    assert!(
        terminal.app.state.sessions.is_empty(),
        "only the remote session existed, and it is gone"
    );
    // The local core still works from this terminal.
    let local_path = local_device.path.clone();
    terminal
        .app
        .open_endpoint(
            serial_nexus_terminal::state::LOCAL_ENDPOINT,
            &local_path,
            None,
        )
        .expect("the local device still opens");
    assert!(terminal
        .app
        .state
        .sessions
        .values()
        .all(|session| session.endpoint == serial_nexus_terminal::state::LOCAL_ENDPOINT));

    terminal.app.shutdown();
}

#[test]
fn two_connected_hosts_with_the_same_path_stay_separate_in_the_sidebar() {
    let _guard = serial_test();
    let (_local_core, local_socket) =
        start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let shared = TempDir::new().expect("shared device");
    let shared_path = shared.path().join("ttySHARED0");
    std::fs::write(&shared_path, b"simulated").expect("shared node");
    let shared_text = shared_path.to_string_lossy().into_owned();
    let paths = Arc::new(Mutex::new(vec![shared_path.clone()]));

    let first_host = start_host(&[&shared_text], Arc::clone(&paths));
    let second_host = start_host(&[&shared_text], Arc::clone(&paths));
    let mut terminal = Terminal::new(&local_socket);
    terminal.connect(&first_host.info);
    terminal.connect(&second_host.info);

    let mut endpoints: Vec<EndpointId> = terminal
        .app
        .state
        .devices
        .iter()
        .filter(|device| {
            device.path == shared_text
                && device.endpoint != serial_nexus_terminal::state::LOCAL_ENDPOINT
        })
        .map(|device| device.endpoint)
        .collect();
    endpoints.sort();
    endpoints.dedup();
    assert_eq!(endpoints.len(), 2, "both hosts list the same path");

    let rows = terminal.app.state.sidebar_rows();
    let second_row = rows
        .iter()
        .position(|row| {
            matches!(
                row,
                serial_nexus_terminal::state::SidebarRow::Device(index)
                    if terminal.app.state.devices[*index].endpoint == endpoints[1]
                        && terminal.app.state.devices[*index].path == shared_text
            )
        })
        .expect("the second host's row");
    let area = ratatui::layout::Rect::new(0, 0, 100, 20);
    let sidebar =
        serial_nexus_terminal::render::sidebar(serial_nexus_terminal::render::panes(area).sidebar)
            .expect("sidebar");
    terminal
        .app
        .handle_double_click(area, sidebar.list.x + 2, sidebar.list.y + second_row as u16);
    let selected = terminal.app.state.selected_device().expect("a device");
    assert_eq!(
        selected.endpoint, endpoints[1],
        "the equal path resolved to the clicked host, not the first match"
    );

    // The header says which endpoint the shown row belongs to.
    let shown = terminal.app.state.shown_device().map(|d| d.endpoint);
    if let Some(endpoint) = shown {
        assert!(!terminal.app.state.endpoint_tag(endpoint).is_empty());
    }
    terminal.app.shutdown();
}

fn remote_stream_text(app: &App) -> String {
    app.state
        .shown_session()
        .map(|session| session.screen.lines().join("\n"))
        .unwrap_or_default()
}

fn remote_view_text(app: &App) -> String {
    let Some(session) = app.state.shown_session() else {
        return String::new();
    };
    let screen = &session.screen;
    (0..screen.rows())
        .map(|row| {
            (0..screen.cols())
                .map(|col| screen.view_cell(row, col).ch)
                .collect::<String>()
                .trim_end()
                .to_string()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn a_remote_stream_keeps_scrollback_and_scroll_keys_stay_out_of_the_device() {
    let _guard = serial_test();
    let mut device = SimulatedDevice::new();
    let path = device.path.clone();
    let host = start_host(&[&path], Arc::new(Mutex::new(vec![PathBuf::from(&path)])));
    let (_local, socket) = start_core(Duration::from_secs(5), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    terminal.connect(&host.info);
    let endpoint = terminal.endpoint_of(&path);
    let key = terminal
        .app
        .open_endpoint(endpoint, &path, Some(9_600))
        .expect("open the remote device");
    terminal.app.resize_stream(6, 40);

    let lines: String = (0..12).map(|index| format!("remote{index}\r\n")).collect();
    device.write(lines.as_bytes());
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline
        && !remote_stream_text(&terminal.app).contains("remote11")
    {
        terminal.app.pump();
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        remote_stream_text(&terminal.app).contains("remote11"),
        "the remote stream never showed its newest line: {}",
        remote_stream_text(&terminal.app)
    );

    // The narrow resize keeps the remote session and its kept rows.
    terminal.app.resize_stream(5, 30);
    assert_eq!(terminal.app.state.shown_key(), Some(key));
    terminal.app.resize_stream(6, 40);

    // `b` from the sidebar views the remote session's kept rows; scrolling is
    // navigation, not device input.
    terminal.app.state.focus = Focus::Sidebar;
    terminal.app.handle_key(Key::Char('b'));
    assert_eq!(terminal.app.state.view, View::Scrollback);
    for _ in 0..12 {
        terminal.app.handle_key(Key::Up);
    }
    let scrolled = remote_view_text(&terminal.app);
    assert!(
        scrolled.contains("remote0"),
        "the scrollback view reaches the remote session's oldest kept line: {scrolled}"
    );
    assert!(
        device.try_read().is_empty(),
        "scroll keys never reach the remote device"
    );
    terminal.app.handle_key(Key::Esc);
    assert_eq!(terminal.app.state.view, View::Stream);

    // Typing in the stream still reaches only the remote device. The exact
    // body (not just the presence of `Q`) proves the scroll keys never queued
    // escape sequences behind the notice.
    terminal.app.handle_key(Key::Char('Q'));
    let typed = device.read_until(b"Q", Duration::from_secs(5));
    assert_eq!(typed, b"Q", "only the typed byte reaches the remote device");
    terminal.app.shutdown();
}
