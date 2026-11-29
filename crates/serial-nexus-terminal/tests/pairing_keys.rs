//! The normal pairing experience against real cores: one compact key for
//! Human Connect and AI enrollment, distinct Long roles, host checks, rotation,
//! and the safe save of the owner-only MCP pairing file.
//!
//! Nothing here writes a secret to the settings file, a log or a device, and a
//! failed key check never dials the host.

mod support;

use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use serial_nexus_client::{Client, ClientInfo, ShareBind};
use serial_nexus_protocol::{PairingRole, ShareSessionInfo, SharingKey};
use serial_nexus_terminal::app::App;
use serial_nexus_terminal::input::Key;
use serial_nexus_terminal::settings::SettingsStore;
use serial_nexus_terminal::state::{FormMode, McpField, View};
use support::{connect, start_core, PortListerGuard, SimulatedDevice};
use tempfile::TempDir;

static KEY_TESTS: Mutex<()> = Mutex::new(());

fn serial_test() -> MutexGuard<'static, ()> {
    KEY_TESTS
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

struct Host {
    _core: TempDir,
    owner: Client,
    info: ShareSessionInfo,
    _lister: PortListerGuard,
}

fn start_host(device: &SimulatedDevice) -> Host {
    let (core, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let lister = PortListerGuard::from_path(device.path.clone());
    let owner = connect(&socket, ClientInfo::human("host-terminal"));
    let info = owner
        .start_sharing(
            ShareBind::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            vec![device.path.clone()],
        )
        .expect("sharing starts");
    Host {
        _core: core,
        owner,
        info,
        _lister: lister,
    }
}

struct Terminal {
    app: App,
    peers: PathBuf,
    _xdg: TempDir,
    _peers_dir: TempDir,
}

impl Terminal {
    fn new(socket: &PathBuf) -> Self {
        let xdg = TempDir::new().expect("xdg");
        let settings_path = xdg.path().join("serial-nexus/terminal.json");
        let settings = SettingsStore::at(&settings_path)
            .load_or_create()
            .expect("settings");
        let client = connect(socket, ClientInfo::human("key-terminal"));
        let mut app = App::with_preferences(
            client,
            40,
            110,
            settings,
            Some(SettingsStore::at(&settings_path)),
        );
        let peers_dir = TempDir::new().expect("peers dir");
        let peers = peers_dir.path().join("mcp-peers.json");
        app.set_peers_path(&peers);
        Self {
            app,
            peers,
            _xdg: xdg,
            _peers_dir: peers_dir,
        }
    }

    fn open_connect(&mut self) {
        self.app.start_connect();
        assert_eq!(self.app.state.view, View::Connect);
        assert_eq!(
            self.app.state.connect.as_ref().expect("form").mode,
            FormMode::Key
        );
    }

    fn fill_connect(&mut self, address: &str, port: u16, key: &str) {
        let form = self.app.state.connect.as_mut().expect("connect form");
        form.address = address.to_string();
        form.port = port.to_string();
        form.key = key.to_string();
    }

    fn fill_mcp(&mut self, address: &str, port: u16, key: &str) {
        self.app.start_mcp_pair();
        let form = self.app.state.mcp_pair.as_mut().expect("MCP form");
        form.address = address.to_string();
        form.port = port.to_string();
        form.key = key.to_string();
    }

    fn form_error(&self) -> String {
        let form = self.app.state.connect.as_ref().expect("form stays open");
        form.error.clone().expect("an error is shown")
    }

    fn mcp_error(&self) -> String {
        self.app
            .state
            .mcp_pair
            .as_ref()
            .and_then(|form| form.error.clone())
            .expect("the MCP form shows the reason")
    }

    /// The open Connect form, after a failure, for a second attempt.
    fn edit_connect(&mut self, edit: impl FnOnce(&mut serial_nexus_terminal::state::ConnectForm)) {
        let form = self.app.state.connect.as_mut().expect("connect form");
        edit(form);
    }
}

fn human_key(info: &ShareSessionInfo) -> String {
    SharingKey::encode(&info.host, &info.human).expect("human key")
}

fn ai_key(info: &ShareSessionInfo) -> String {
    SharingKey::encode(&info.host, &info.ai).expect("AI key")
}

fn address_of(info: &ShareSessionInfo) -> String {
    info.host.address.ip().to_string()
}

fn assert_no_secret_in(text: &str, info: &ShareSessionInfo) {
    // Never print the inspected text on failure: it is the secret-bearing
    // screen or error string this check exists to protect.
    assert!(
        !text.contains(&info.human.credential),
        "the human credential leaked"
    );
    assert!(
        !text.contains(&info.ai.credential),
        "the AI credential leaked"
    );
    assert!(!text.contains(&human_key(info)), "the human key leaked");
    assert!(!text.contains(&ai_key(info)), "the AI key leaked");
    assert!(
        !text.contains(&info.compact.encode()),
        "the compact sharing key leaked"
    );
}

#[test]
fn a_human_key_pairs_and_wrong_role_host_or_format_is_refused_without_dialling() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(&device);
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);

    // An AI key is refused where a human key belongs, before any connection.
    terminal.open_connect();
    terminal.fill_connect(
        &address_of(&host.info),
        host.info.host.address.port(),
        &ai_key(&host.info),
    );
    terminal.app.submit_connect();
    let error = terminal.form_error();
    assert!(error.contains("MCP/AI"), "{error}");
    assert_no_secret_in(&error, &host.info);
    assert!(terminal.app.state.remote_labels.is_empty());
    assert!(!terminal
        .app
        .state
        .devices
        .iter()
        .any(|entry| entry.endpoint != serial_nexus_terminal::state::LOCAL_ENDPOINT));

    // A key for another host is refused with both addresses, not dialled.
    terminal.edit_connect(|form| {
        form.address = "127.0.0.2".into();
        form.key = human_key(&host.info);
    });
    terminal.app.submit_connect();
    let error = terminal.form_error();
    assert!(error.contains("127.0.0.1"), "{error}");
    assert!(error.contains("127.0.0.2"), "{error}");
    assert_no_secret_in(&error, &host.info);

    // Malformed and oversized pastes fail clearly and never print the value.
    for bad in [
        "not-a-key".to_string(),
        format!("snx1.human.{}", "A".repeat(8_000)),
        format!("{}.", human_key(&host.info)),
    ] {
        terminal.edit_connect(|form| form.key = bad.clone());
        terminal.app.submit_connect();
        let error = terminal.form_error();
        assert!(!error.is_empty());
        assert!(!error.contains(&bad), "{error}");
        assert_no_secret_in(&error, &host.info);
    }

    // A paste is validated as pasted: an inner space or an oversized value is
    // refused whole, never silently repaired into an accepted key.
    terminal.open_connect();
    terminal.fill_connect(&address_of(&host.info), host.info.host.address.port(), "");
    terminal.app.state.connect.as_mut().expect("form").field =
        serial_nexus_terminal::state::ConnectField::Key;
    let human = human_key(&host.info);
    terminal
        .app
        .handle_paste(&format!("{} {}", &human[..40], &human[40..]));
    let form = terminal.app.state.connect.as_ref().expect("form");
    assert!(form.key.is_empty(), "nothing was inserted");
    assert!(
        form.error.as_deref().unwrap_or("").contains("paste"),
        "{:?}",
        form.error
    );
    terminal
        .app
        .handle_paste(&format!("snx1.human.{}", "A".repeat(5_000)));
    let form = terminal.app.state.connect.as_ref().expect("form");
    assert!(form.key.is_empty(), "nothing was inserted");
    assert!(
        form.error.as_deref().unwrap_or("").contains("too long"),
        "{:?}",
        form.error
    );
    assert!(
        terminal.app.state.remote_labels.is_empty(),
        "nothing dialled"
    );

    // Clearing the bad field starts over, and the right key, address and port
    // connect and show the host's devices.
    terminal.edit_connect(|form| {
        form.address = address_of(&host.info);
        form.key.clear();
        form.key_invalid = false;
        form.key = human_key(&host.info);
    });
    terminal.app.submit_connect();
    assert!(
        terminal.app.state.connect.is_none(),
        "a successful pair closes the form"
    );
    assert_eq!(terminal.app.state.remote_labels.len(), 1);
    assert!(terminal.app.state.devices.iter().any(|entry| entry.endpoint
        != serial_nexus_terminal::state::LOCAL_ENDPOINT
        && entry.path == device.path));
    terminal.app.shutdown();
}

#[test]
fn an_unbracketed_invalid_mcp_key_blocks_the_save() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(&device);
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    let peers = terminal.peers.clone();

    terminal.app.start_mcp_pair();
    let key = ai_key(&host.info);
    let form = terminal.app.state.mcp_pair.as_mut().expect("form");
    form.address = address_of(&host.info);
    form.port = host.info.host.address.port().to_string();
    form.field = McpField::Key;
    terminal.app.handle_paste(&key[..20]);
    for invalid in [' ', '\u{00a0}'] {
        terminal.app.handle_key(Key::Char(invalid));
    }
    let form = terminal.app.state.mcp_pair.as_ref().expect("form");
    assert!(form.key_invalid, "an invalid character is remembered");
    assert_eq!(
        form.key,
        key[..20],
        "the invalid characters are not dropped"
    );

    terminal.app.submit_mcp_pair();
    let form = terminal.app.state.mcp_pair.as_ref().expect("form stays");
    assert!(
        form.error
            .as_deref()
            .unwrap_or("")
            .contains("invalid character"),
        "{:?}",
        form.error
    );
    assert!(!peers.exists(), "nothing was saved");
    terminal.app.shutdown();
}

#[test]
fn a_rotated_session_makes_the_previous_key_fail_without_leaking_it() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(&device);
    let old = host.info.clone();
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);

    terminal.open_connect();
    terminal.fill_connect(&address_of(&old), old.host.address.port(), &human_key(&old));
    terminal.app.submit_connect();
    assert!(terminal.app.state.connect.is_none(), "the first key pairs");

    // Stop sharing and start again on the same address: fresh CA and secrets.
    host.owner.stop_sharing().expect("stop sharing");
    let rotated = host
        .owner
        .start_sharing(
            ShareBind::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            vec![device.path.clone()],
        )
        .expect("sharing restarts");
    assert_ne!(rotated.session_id, old.session_id);
    assert_ne!(rotated.human.credential, old.human.credential);

    terminal.open_connect();
    let port = rotated.host.address.port();
    terminal.fill_connect(&address_of(&rotated), port, &human_key(&old));
    // The old key names the old session's certificate.
    terminal.app.submit_connect();
    let error = terminal.form_error();
    assert!(error.contains("not connected"), "{error}");
    assert_no_secret_in(&error, &rotated);
    assert_no_secret_in(&error, &old);

    terminal.edit_connect(|form| form.key = human_key(&rotated));
    terminal.app.submit_connect();
    assert!(
        terminal.app.state.connect.is_none(),
        "the new session's key works"
    );
    terminal.app.shutdown();
}

#[test]
fn an_older_host_still_connects_through_the_advanced_fields() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(&device);
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);

    terminal.open_connect();
    terminal.app.connect_toggle_mode();
    let form = terminal.app.state.connect.as_ref().expect("form");
    assert_eq!(form.mode, FormMode::Advanced);
    let form = terminal.app.state.connect.as_mut().expect("form");
    form.address = address_of(&host.info);
    form.port = host.info.host.address.port().to_string();
    form.ca = host.info.host.ca_cert_der_b64.clone();
    form.fingerprint = host.info.host.host_cert_fingerprint_sha256.clone();
    form.credential = host.info.human.credential.clone();
    terminal.app.submit_connect();

    assert!(
        terminal.app.state.connect.is_none(),
        "the older fields still pair"
    );
    assert_eq!(terminal.app.state.remote_labels.len(), 1);
    terminal.app.shutdown();
}

#[test]
fn the_mcp_pairing_form_adds_replaces_and_preserves_entries_and_never_connects() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(&device);
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    let peers = terminal.peers.clone();

    // A human key is refused where the MCP/AI key belongs; nothing is written.
    terminal.fill_mcp(
        &address_of(&host.info),
        host.info.host.address.port(),
        &human_key(&host.info),
    );
    terminal.app.submit_mcp_pair();
    let error = terminal.mcp_error();
    assert!(error.contains("human"), "{error}");
    assert_no_secret_in(&error, &host.info);
    assert!(!peers.exists(), "a wrong role writes nothing");

    // A valid AI key saves to the owner-only file, without connecting or
    // starting sharing.
    terminal.app.state.mcp_pair.as_mut().expect("form").key = ai_key(&host.info);
    terminal.app.submit_mcp_pair();
    assert!(
        terminal.app.state.mcp_pair.is_some(),
        "the first Enter asks before adding"
    );
    for _ in 0..20 {
        terminal.app.handle_key(Key::Enter);
    }
    assert!(
        !peers.exists(),
        "held or queued Enter must not consent to saving"
    );
    terminal.app.handle_key(Key::Ctrl('s'));
    assert!(
        terminal.app.state.mcp_pair.is_none(),
        "a distinct save action closes the form"
    );
    assert!(!terminal.app.state.sharing.active, "sharing stays off");
    assert!(
        terminal.app.state.remote_labels.is_empty(),
        "nothing dialled"
    );
    assert_eq!(
        std::fs::metadata(&peers)
            .expect("file")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    let loaded = serial_nexus_client::Peers::load(&peers).expect("load");
    assert_eq!(loaded.len(), 1);
    let endpoint = serial_nexus_client::RemoteEndpoint::from_socket_addr(host.info.host.address);
    assert_eq!(
        loaded.find(&endpoint).expect("entry").secret.role,
        PairingRole::Ai
    );

    // Saving the same endpoint needs one confirmation; Esc keeps the file.
    let before = std::fs::read(&peers).expect("read");
    terminal.fill_mcp(
        &address_of(&host.info),
        host.info.host.address.port(),
        &ai_key(&host.info),
    );
    terminal.app.submit_mcp_pair();
    let error = terminal.mcp_error();
    assert!(error.contains("replaces the existing entry"), "{error}");
    assert_no_secret_in(&error, &host.info);
    assert_eq!(std::fs::read(&peers).expect("read"), before);
    terminal.app.handle_key(Key::Esc);
    assert!(terminal.app.state.mcp_pair.is_none(), "Esc leaves the form");
    assert_eq!(std::fs::read(&peers).expect("read"), before);

    // Confirming replaces the entry and keeps every other endpoint.
    let other_dir = TempDir::new().expect("other");
    let other_path = other_dir.path().join("mcp-peers.json");
    let other_endpoint =
        serial_nexus_client::RemoteEndpoint::new("192.0.2.44".parse().unwrap(), 7000);
    serial_nexus_client::save_peer(
        &other_path,
        other_endpoint,
        serial_nexus_protocol::PairedHost {
            address: "192.0.2.44:7000".parse().unwrap(),
            host_name: "192.0.2.44".into(),
            ca_cert_der_b64: "Y2E=".into(),
            host_cert_fingerprint_sha256: "ab".repeat(32),
        },
        serial_nexus_protocol::PairingSecret {
            role: PairingRole::Ai,
            credential: "b3RoZXItY3JlZGVudGlhbA".into(),
        },
        false,
    )
    .expect("the other entry saves");
    serial_nexus_client::save_peer(
        &other_path,
        endpoint,
        host.info.host.clone(),
        host.info.ai.clone(),
        false,
    )
    .expect("the host entry is seeded");
    std::fs::copy(&other_path, &peers).expect("seed both entries");
    std::fs::set_permissions(&peers, std::fs::Permissions::from_mode(0o600)).expect("chmod");

    terminal.fill_mcp(
        &address_of(&host.info),
        host.info.host.address.port(),
        &ai_key(&host.info),
    );
    terminal.app.submit_mcp_pair();
    assert!(terminal.app.state.mcp_pair.is_some(), "first Enter asks");
    assert!(
        terminal
            .app
            .state
            .mcp_pair
            .as_ref()
            .expect("form")
            .confirm_replace
    );
    terminal.app.handle_key(Key::Ctrl('s'));
    assert!(
        terminal.app.state.mcp_pair.is_none(),
        "the distinct confirmation replaces"
    );
    let loaded = serial_nexus_client::Peers::load(&peers).expect("load");
    assert_eq!(loaded.len(), 2, "the other endpoint is preserved");
    assert!(loaded.find(&other_endpoint).is_ok());
    assert!(loaded.find(&endpoint).is_ok());
    terminal.app.shutdown();
}

#[test]
fn a_failed_mcp_save_reports_clearly_and_changes_nothing() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(&device);
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);

    // An unwritable directory leaves the (absent) file alone and reports a
    // secret-free reason.
    let locked = TempDir::new().expect("dir");
    std::fs::set_permissions(locked.path(), std::fs::Permissions::from_mode(0o500)).expect("lock");
    terminal
        .app
        .set_peers_path(locked.path().join("mcp-peers.json"));
    terminal.fill_mcp(
        &address_of(&host.info),
        host.info.host.address.port(),
        &ai_key(&host.info),
    );
    terminal.app.submit_mcp_pair();
    terminal.app.handle_key(Key::Ctrl('s'));
    let error = terminal.mcp_error();
    assert!(!error.is_empty());
    assert_no_secret_in(&error, &host.info);
    assert!(!locked.path().join("mcp-peers.json").exists());
    std::fs::set_permissions(locked.path(), std::fs::Permissions::from_mode(0o700))
        .expect("unlock");

    // Cancelling keeps an existing file byte-for-byte.
    let peers = terminal.peers.clone();
    terminal.app.set_peers_path(locked.path().join("kept.json"));
    terminal.fill_mcp(
        &address_of(&host.info),
        host.info.host.address.port(),
        &ai_key(&host.info),
    );
    terminal.app.submit_mcp_pair();
    terminal.app.handle_key(Key::Ctrl('s'));
    assert!(terminal.app.state.mcp_pair.is_none(), "saved");
    let kept = locked.path().join("kept.json");
    let before = std::fs::read(&kept).expect("read");
    terminal.fill_mcp(
        &address_of(&host.info),
        host.info.host.address.port(),
        &ai_key(&host.info),
    );
    terminal.app.submit_mcp_pair();
    assert!(terminal.app.state.mcp_pair.is_some());
    terminal.app.handle_key(Key::Esc);
    assert_eq!(std::fs::read(&kept).expect("read"), before);
    assert!(!peers.exists(), "the unrelated path was never touched");
    terminal.app.shutdown();
}

#[test]
fn an_add_raced_by_an_existing_endpoint_needs_new_replace_consent() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(&device);
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    terminal.fill_mcp(
        &address_of(&host.info),
        host.info.bind.port(),
        &host.info.compact.encode(),
    );
    terminal.app.submit_mcp_pair();
    assert!(
        !terminal.peers.exists(),
        "Add review must not persist enrollment"
    );
    let endpoint = serial_nexus_client::RemoteEndpoint::from_socket_addr(host.info.bind);
    let raced_secret = serial_nexus_protocol::PairingSecret {
        role: PairingRole::Ai,
        credential: serial_nexus_protocol::encode_bytes(&[0x5a; 32]),
    };
    serial_nexus_client::save_peer(
        &terminal.peers,
        endpoint,
        host.info.host.clone(),
        raced_secret,
        false,
    )
    .expect("concurrent writer adds endpoint");
    let before = std::fs::read(&terminal.peers).expect("existing bytes");
    host.owner
        .stop_sharing()
        .expect("cached enrollment needs no redial");
    terminal.app.handle_key(Key::Ctrl('s'));
    let form = terminal
        .app
        .state
        .mcp_pair
        .as_ref()
        .expect("Replace needs a fresh review");
    assert!(
        form.pending_replace && form.confirm_replace,
        "Add consent cannot authorize Replace"
    );
    assert!(
        std::fs::read(&terminal.peers).is_ok_and(|bytes| bytes == before),
        "raced Add cannot overwrite existing bytes"
    );
    for _ in 0..10 {
        terminal.app.handle_key(Key::Enter);
    }
    assert!(
        std::fs::read(&terminal.peers).is_ok_and(|bytes| bytes == before),
        "queued Enter cannot confirm Replace either"
    );
    terminal.app.handle_key(Key::Ctrl('s'));
    assert!(
        terminal.app.state.mcp_pair.is_none(),
        "fresh Replace consent saves cached enrollment"
    );
    let peers = serial_nexus_client::Peers::load(&terminal.peers).expect("peer file");
    assert!(
        peers
            .find(&endpoint)
            .is_ok_and(|peer| peer.secret.credential == host.info.ai.credential),
        "approved replacement must store the verified AI credential"
    );
    terminal.app.shutdown();
}

/// A real TCP forward, not a rewritten PairedHost fixture. Both the form's
/// enrollment and the saved legacy reconnect must traverse it.
fn forward_to(
    host: std::net::SocketAddr,
    ip: Ipv4Addr,
    connections: usize,
) -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind((ip, 0)).expect("forward bind");
    let entered = listener.local_addr().expect("forward address");
    std::thread::spawn(move || {
        for _ in 0..connections {
            let Ok((mut downstream, _)) = listener.accept() else {
                return;
            };
            let Ok(mut upstream) = std::net::TcpStream::connect(host) else {
                return;
            };
            let mut read = downstream.try_clone().expect("forward read");
            let mut write = upstream.try_clone().expect("forward write");
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut read, &mut write);
                let _ = write.shutdown(std::net::Shutdown::Write);
            });
            std::thread::spawn(move || {
                let _ = std::io::copy(&mut upstream, &mut downstream);
                let _ = downstream.shutdown(std::net::Shutdown::Write);
            });
        }
    });
    entered
}

#[test]
fn compact_form_forward_saves_entered_port_and_reconnects_but_refuses_a_different_ip() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(&device);
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    let entered = forward_to(host.info.bind, Ipv4Addr::LOCALHOST, 2);
    assert!(
        entered.port() != host.info.bind.port(),
        "a different port is exercised"
    );
    terminal.fill_mcp(
        &entered.ip().to_string(),
        entered.port(),
        &host.info.compact.encode(),
    );
    terminal.app.submit_mcp_pair();
    let form = terminal.app.state.mcp_pair.as_ref().expect("review");
    assert!(
        form.enrollment.is_some() && form.confirm_replace,
        "verified enrollment needs consent"
    );
    assert!(!terminal.peers.exists(), "enrollment must not save");
    terminal.app.handle_key(Key::Ctrl('s'));
    assert!(terminal.app.state.mcp_pair.is_none(), "approved form saves");
    let peers = serial_nexus_client::Peers::load(&terminal.peers).expect("load");
    let endpoint = serial_nexus_client::RemoteEndpoint::from_socket_addr(entered);
    let saved = peers.find(&endpoint).expect("entered endpoint saved");
    assert!(
        saved.paired.address == entered,
        "saved dial address is the entered endpoint"
    );
    assert!(
        saved.paired.host_name == host.info.host.host_name,
        "TLS name stays authenticated"
    );
    assert!(
        saved.paired.ca_cert_der_b64 == host.info.host.ca_cert_der_b64,
        "CA stays authenticated"
    );
    assert!(
        saved.paired.host_cert_fingerprint_sha256 == host.info.host.host_cert_fingerprint_sha256,
        "pin stays authenticated"
    );
    assert!(
        saved.secret.credential == host.info.ai.credential,
        "verified AI credential saved"
    );
    let metadata = std::fs::metadata(&terminal.peers).expect("metadata");
    use std::os::unix::fs::MetadataExt;
    assert!(
        metadata.permissions().mode() & 0o777 == 0o600,
        "private file mode"
    );
    assert!(
        metadata.uid() == nix::unistd::getuid().as_raw(),
        "private file owner"
    );
    let client = serial_nexus_client::RemoteClient::connect_to(
        endpoint,
        &saved.paired,
        &saved.secret,
        Some("form-forward".into()),
        Duration::from_secs(5),
    )
    .expect("real legacy reconnect through entered port");
    assert!(
        client.role() == PairingRole::Ai,
        "saved credential grants AI role"
    );
    assert!(
        client
            .list_devices()
            .expect("list")
            .devices
            .iter()
            .any(|entry| entry.path == device.path),
        "reconnected peer sees checked device"
    );
    let before = std::fs::read(&terminal.peers).expect("existing file");
    let different = forward_to(host.info.bind, Ipv4Addr::new(127, 0, 0, 2), 1);
    terminal.fill_mcp(
        &different.ip().to_string(),
        different.port(),
        &host.info.compact.encode(),
    );
    terminal.app.submit_mcp_pair();
    let form = terminal.app.state.mcp_pair.as_ref().expect("refused form");
    assert!(
        !form.confirm_replace && form.enrollment.is_none(),
        "different IP is refused before review"
    );
    assert!(
        terminal.mcp_error().contains("different address"),
        "different IP refusal is explicit"
    );
    assert!(
        std::fs::read(&terminal.peers).is_ok_and(|bytes| bytes == before),
        "different IP leaves file byte-exact"
    );
    assert_no_secret_in(&terminal.mcp_error(), &host.info);
    terminal.app.shutdown();
}

/// The scan's inputs and captures are never formatted in assertion diagnostics.
fn channel_is_clean(bytes: &[u8], secrets: &[String]) -> bool {
    secrets.iter().all(|secret| {
        !secret.is_empty()
            && !bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes())
    })
}

#[test]
fn output_scan_detects_each_forbidden_value_without_printing_it() {
    let values: Vec<String> = (0..5)
        .map(|_| {
            serial_nexus_protocol::CompactKey::generate()
                .expect("key")
                .encode()
        })
        .collect();
    for value in &values {
        assert!(
            !channel_is_clean(value.as_bytes(), &values),
            "scan must reject every forbidden value, including payload encodings"
        );
    }
    assert!(
        channel_is_clean(b"ordinary diagnostic", &values),
        "clean diagnostic accepted"
    );
}

/// Run the whole session in a subprocess so real core/test stderr, stdout and
/// a Rust crash report are observable without redirecting the parallel test
/// runner's file descriptors. Secrets cross only a private Unix stream, never
/// arguments, environment values, a proof file, stdout or stderr.
#[test]
fn both_terminal_forms_full_session_forbidden_output_channels() {
    use std::io::Read;
    use std::os::unix::net::UnixListener;
    use std::process::{Command, Stdio};
    let directory = TempDir::new().expect("capture directory");
    let socket = directory.path().join("capture.sock");
    let listener = UnixListener::bind(&socket).expect("private capture socket");
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .expect("private socket mode");
    listener.set_nonblocking(true).expect("nonblocking");
    let child = Command::new(std::env::current_exe().expect("test executable"))
        .args([
            "--exact",
            "full_session_output_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("SER26_CAPTURE_SOCKET", &socket)
        .env("RUST_BACKTRACE", "0")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("session subprocess");
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut stream = loop {
        if let Ok((stream, _)) = listener.accept() {
            break stream;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "session must supply in-memory scan values"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .expect("capture timeout");
    let mut bytes = Vec::new();
    stream
        .read_to_end(&mut bytes)
        .expect("private in-memory values");
    let secrets: Vec<String> = serde_json::from_slice(&bytes).expect("scan values");
    assert!(
        secrets.len() == 5,
        "compact, both credentials, raw and encoded enrollment payload required"
    );
    let output = child.wait_with_output().expect("session output");
    assert!(
        !output.status.success(),
        "intentional crash-report control must fail the worker"
    );
    assert!(
        !output
            .stderr
            .windows(b"forbidden value in actual notices".len())
            .any(|window| window == b"forbidden value in actual notices"),
        "worker scan detected a forbidden value in actual production notices"
    );
    for stage in [
        "SER26 stage serial",
        "SER26 stage PTY connect",
        "SER26 stage PTY enroll",
        "SER26 stage PTY error",
        "SER26 stage PTY quit",
        "SER26 stage scans",
    ] {
        assert!(
            output
                .stderr
                .windows(stage.len())
                .any(|window| window == stage.as_bytes()),
            "worker did not reach fixed stage: {stage}"
        );
    }
    assert!(
        output
            .stderr
            .windows(b"SER26 intentional crash-report control".len())
            .any(|window| window == b"SER26 intentional crash-report control"),
        "worker must reach the deliberate crash after all session assertions"
    );
    assert!(
        channel_is_clean(&output.stdout, &secrets),
        "forbidden value in test/subprocess stdout"
    );
    let crash_start = output
        .stderr
        .windows(b"SER26 intentional crash-report control".len())
        .position(|window| window == b"SER26 intentional crash-report control")
        .expect("crash-report boundary");
    assert!(
        channel_is_clean(&output.stderr[..crash_start], &secrets),
        "forbidden value in actual process/core log stderr"
    );
    assert!(
        channel_is_clean(&output.stderr[crash_start..], &secrets),
        "forbidden value in actual crash-report stderr"
    );
    // Prove sensitivity for each actual session value on each captured stream;
    // poison only a disposable in-memory copy, never the real output.
    for channel in [&output.stdout, &output.stderr] {
        for secret in &secrets {
            let mut poisoned = channel.clone();
            poisoned.extend_from_slice(secret.as_bytes());
            assert!(
                !channel_is_clean(&poisoned, &secrets),
                "per-channel negative control must detect every forbidden value"
            );
        }
    }
}

#[test]
#[ignore = "invoked by the channel-capture parent, never run directly"]
fn full_session_output_worker() {
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use support::tui::{TuiSession, KEY_ENTER, KEY_ESC, KEY_TAB};
    let Some(capture) = std::env::var_os("SER26_CAPTURE_SOCKET") else {
        return;
    };
    let mut stream = UnixStream::connect(capture).expect("private capture stream");
    let mut device = SimulatedDevice::new();
    let host = start_host(&device);
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    let compact = host.info.compact.encode();
    let address = address_of(&host.info);
    let port = host.info.bind.port();
    let mut notices = Vec::new();
    let mut errors = Vec::new();

    // Both real production app forms use one live owner's session and one key.
    terminal.open_connect();
    terminal.fill_connect(&address, port, &compact);
    terminal.app.submit_connect();
    assert!(
        terminal.app.state.connect.is_none(),
        "compact Human Connect succeeds"
    );
    assert!(
        terminal.app.state.remote_labels.len() == 1,
        "Human endpoint installed"
    );
    notices.push(format!("{:?}", terminal.app.state.notice));
    terminal.fill_mcp(&address, port, &compact);
    terminal.app.submit_mcp_pair();
    let form = terminal
        .app
        .state
        .mcp_pair
        .as_ref()
        .expect("enrollment review");
    let enrolled = form
        .enrollment
        .as_ref()
        .expect("verified form candidate")
        .clone();
    let payload = serde_json::to_vec(&enrolled).expect("verified payload encoding");
    let secrets = vec![
        compact.clone(),
        host.info.human.credential.clone(),
        host.info.ai.credential.clone(),
        String::from_utf8(payload.clone()).expect("JSON payload"),
        serial_nexus_protocol::encode_bytes(&payload),
    ];
    stream
        .write_all(&serde_json::to_vec(&secrets).expect("scan values"))
        .expect("private scan values");
    drop(stream);
    errors.push(form.error.clone().expect("review text"));
    let mut debug = format!(
        "{:?} {:?} {:?}",
        host.info, enrolled, terminal.app.state.notice
    );
    terminal.app.handle_key(Key::Ctrl('s'));
    assert!(
        terminal.app.state.mcp_pair.is_none(),
        "approved enrollment saves"
    );
    notices.push(format!("{:?}", terminal.app.state.notice));
    let metadata = std::fs::metadata(&terminal.peers).expect("peer metadata");
    use std::os::unix::fs::MetadataExt;
    assert!(
        metadata.mode() & 0o777 == 0o600 && metadata.uid() == nix::unistd::getuid().as_raw(),
        "approved save is owner-only"
    );
    let file = std::fs::read_to_string(&terminal.peers).expect("peer file");
    assert!(
        !file.contains(&compact)
            && !file.contains(&host.info.human.credential)
            && !file.contains(&secrets[3])
            && !file.contains(&secrets[4])
            && file.contains(&host.info.ai.credential),
        "only approved long AI credential is persisted"
    );

    // Actual serial traffic makes this a non-vacuous device-output capture.
    terminal.app.refresh_devices();
    let endpoint = *terminal
        .app
        .state
        .remote_labels
        .keys()
        .next()
        .expect("remote endpoint");
    let id = terminal
        .app
        .open_endpoint(endpoint, &device.path, Some(115200))
        .expect("open checked device");
    terminal.app.state.show_device(id);
    terminal
        .app
        .write_shown(b"serial-output-control\n", Key::Enter);
    let mut device_output = device.read_n(b"serial-output-control\n".len(), Duration::from_secs(5));
    device_output.extend(device.try_read());
    assert!(
        device_output.starts_with(b"serial-output-control\n"),
        "serial capture observes real writes"
    );

    // Exercise both keyboard-driven production terminal forms too, against
    // exactly the same session. Input is masked, so their entire transcript
    // (not just selected Debug strings) is a forbidden output channel.
    eprintln!("SER26 stage serial");
    let xdg = TempDir::new().expect("PTY home");
    let (_pty_core, pty_socket) =
        start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut tui = TuiSession::spawn_capturing_stderr(&pty_socket, xdg.path(), 40, 120);
    tui.wait_for_text("focus: sidebar");
    tui.send_text("c");
    tui.wait_until("Connect capability and action in one frame", |text| {
        text.contains("Connect · Human session with sharing key")
            && text.contains("Enter connects")
            && !text.contains("compact human key")
            && !text.contains("compact AI key")
    });
    tui.send_text(&address);
    tui.send(KEY_TAB);
    tui.send_text(&port.to_string());
    tui.send(KEY_TAB);
    tui.send(format!("\x1b[200~{compact}\x1b[201~").as_bytes());
    tui.send(KEY_ENTER);
    tui.wait_for_text("connected to");
    eprintln!("SER26 stage PTY connect");
    tui.send_text("m");
    tui.wait_until(
        "MCP enrollment and later save wording in one frame",
        |text| {
            text.contains("Configure MCP pairing · pair with the host, then save")
                && text.contains("Enter pairs and reviews")
                && text.contains("Ctrl+S confirms save")
                && !text.contains("compact AI key")
                && !text.contains("compact human key")
        },
    );
    tui.send_text(&address);
    tui.send(KEY_TAB);
    tui.send_text(&port.to_string());
    tui.send(KEY_TAB);
    tui.send(format!("\x1b[200~{compact}\x1b[201~").as_bytes());
    tui.send(KEY_ENTER);
    tui.wait_for_text("Save this MCP/AI pairing");
    tui.send(b"\x13");
    tui.wait_for_text("MCP pairing saved");
    eprintln!("SER26 stage PTY enroll");
    // An actual failed enrollment produces a real form error in both captures.
    tui.send_text("m");
    tui.wait_for_text("Configure MCP pairing");
    tui.send_text(&address);
    tui.send(KEY_TAB);
    tui.send_text(&port.to_string());
    tui.send(KEY_TAB);
    let wrong = serial_nexus_protocol::CompactKey::generate()
        .expect("wrong key")
        .encode();
    tui.send(format!("\x1b[200~{wrong}\x1b[201~").as_bytes());
    tui.send(KEY_ENTER);
    tui.wait_for_text("not paired");
    tui.send(KEY_ESC);
    tui.wait_for_text("focus: sidebar");
    eprintln!("SER26 stage PTY error");
    let (pty, process_stderr) = tui.quit_capturing_channels();
    eprintln!("SER26 stage PTY quit");
    terminal.open_connect();
    terminal.fill_connect(&address, port, &wrong);
    terminal.app.submit_connect();
    errors.push(terminal.form_error());
    terminal.fill_mcp(&address, port, &wrong);
    terminal.app.submit_mcp_pair();
    errors.push(terminal.mcp_error());
    debug.push_str(&format!(" {:?}", terminal.app.state.notice));
    terminal.app.shutdown();
    host.owner.stop_sharing().expect("stop session");
    assert!(
        channel_is_clean(notices.join("\n").as_bytes(), &secrets),
        "forbidden value in actual notices"
    );
    assert!(
        channel_is_clean(debug.as_bytes(), &secrets),
        "forbidden value in actual Debug rendering"
    );
    assert!(
        channel_is_clean(errors.join("\n").as_bytes(), &secrets),
        "forbidden value in actual errors/review messages"
    );
    assert!(
        channel_is_clean(&device_output, &secrets),
        "forbidden value in actual serial-device output"
    );
    assert!(
        channel_is_clean(&pty, &secrets),
        "forbidden value in full production terminal/test PTY capture"
    );
    assert!(
        channel_is_clean(&process_stderr, &secrets),
        "forbidden value in production terminal process stderr"
    );
    // Each forbidden channel gets a real-value poison control in memory.
    // These copies never enter a log or subprocess argument, even on failure.
    let notice_output = notices.join("\n");
    let error_output = errors.join("\n");
    for channel in [
        notice_output.as_bytes(),
        debug.as_bytes(),
        error_output.as_bytes(),
        device_output.as_slice(),
        pty.as_slice(),
        process_stderr.as_slice(),
    ] {
        for secret in &secrets {
            let mut poisoned = channel.to_vec();
            poisoned.extend_from_slice(secret.as_bytes());
            assert!(
                !channel_is_clean(&poisoned, &secrets),
                "actual-channel poison control must detect every forbidden value"
            );
        }
    }
    eprintln!("SER26 stage scans");
    // Real panic hook and test-harness failure reporting, captured by parent.
    // Deliberately render the secret-bearing types through their Debug impls.
    panic!(
        "SER26 intentional crash-report control: {:?} {:?}",
        host.info, enrolled
    );
}

#[test]
fn compact_mcp_enrollment_asks_before_saving_and_a_bad_key_writes_nothing() {
    let _guard = serial_test();
    let device = SimulatedDevice::new();
    let host = start_host(&device);
    let (_local, socket) = start_core(Duration::from_secs(30), Duration::from_secs(300), 500);
    let mut terminal = Terminal::new(&socket);
    let peers = terminal.peers.clone();

    // A wrong compact key fails during enrollment, before any save prompt.
    let wrong = serial_nexus_protocol::CompactKey::generate().expect("key");
    terminal.fill_mcp(
        &address_of(&host.info),
        host.info.host.address.port(),
        &wrong.encode(),
    );
    terminal.app.submit_mcp_pair();
    assert!(!peers.exists(), "a refused key writes nothing");
    assert!(
        terminal
            .app
            .state
            .mcp_pair
            .as_ref()
            .expect("form")
            .error
            .is_some(),
        "the failure is shown"
    );

    // The right key enrolls and then asks for explicit save consent.
    terminal.fill_mcp(
        &address_of(&host.info),
        host.info.host.address.port(),
        &host.info.compact.encode(),
    );
    terminal.app.submit_mcp_pair();
    assert!(!peers.exists(), "enrollment alone never saves");
    let form = terminal.app.state.mcp_pair.as_ref().expect("form stays");
    assert!(form.enrollment.is_some(), "a verified enrollment is held");
    assert!(
        form.confirm_replace && form.error.is_some(),
        "the first Enter only asks for consent"
    );
    for _ in 0..20 {
        terminal.app.handle_key(Key::Enter);
    }
    assert!(
        !peers.exists(),
        "queued Enter after enrollment must not write a peer file"
    );
    terminal.app.resize_stream(1, 10);
    terminal.app.handle_key(Key::Ctrl('s'));
    assert!(
        !peers.exists(),
        "an undisplayable confirmation cannot be approved"
    );
    terminal.app.resize_stream(40, 110);
    host.owner.stop_sharing().expect("stop before save");
    terminal.app.handle_key(Key::Ctrl('s'));
    assert!(
        terminal.app.state.mcp_pair.is_none(),
        "confirming saves the cached enrollment without redialling"
    );
    let loaded = serial_nexus_client::Peers::load(&peers).expect("load");
    assert_eq!(
        loaded
            .find(&serial_nexus_client::RemoteEndpoint::from_socket_addr(
                host.info.host.address
            ))
            .expect("saved")
            .secret
            .role,
        PairingRole::Ai
    );
    terminal.app.shutdown();
}
