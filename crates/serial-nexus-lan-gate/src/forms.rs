//! Drive the receiving production terminal. Keys only travel through PTY input.

use std::io::ErrorKind;
use std::path::Path;
use std::time::Duration;

use serial_nexus_client::{Peers, RemoteEndpoint};
use serial_nexus_protocol::SharingKey;

use crate::exchange::read_private;
use crate::pty::{Tui, KEY_CTRL_BRACKET, KEY_CTRL_S};

const STEP: Duration = Duration::from_secs(20);

fn fill(tui: &mut Tui, endpoint: RemoteEndpoint, key: &str) -> Result<(), String> {
    tui.send(
        format!(
            "{}\t{}\t\x1b[200~{key}\x1b[201~",
            endpoint.address, endpoint.port
        )
        .as_bytes(),
    )
}

pub fn connect(
    tui: &mut Tui,
    endpoint: RemoteEndpoint,
    key: &str,
    device: &str,
) -> Result<(), String> {
    tui.wait_for_text("focus: sidebar", STEP)?;
    tui.send(b"c")?;
    tui.wait_for_text("Connect · Human session with sharing key", STEP)?;
    fill(tui, endpoint, key)?;
    tui.send(b"\r")?;
    let bind = endpoint.to_string();
    tui.wait_until(
        "the connected endpoint and its checked device",
        STEP,
        |screen| {
            screen.contains("focus: sidebar") && screen.contains(&bind) && screen.contains(device)
        },
    )
}

fn require_absent(path: &Path) -> Result<(), String> {
    match path.symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        _ => Err("MCP peer file was not absent before distinct save consent".into()),
    }
}

pub fn enroll(
    tui: &mut Tui,
    endpoint: RemoteEndpoint,
    key: &str,
    expected_ai: &SharingKey,
    path: &Path,
) -> Result<(), String> {
    require_absent(path)?;
    tui.send(b"m")?;
    tui.wait_for_text("Configure MCP pairing", STEP)?;
    fill(tui, endpoint, key)?;
    // Queue the repeat events before enrollment returns, never as save consent.
    tui.send(b"\r\r\r\r\r\r\r\r\r\r")?;
    let action = format!("Add endpoint: {endpoint}");
    tui.wait_until("complete Add and Ctrl+S consent", STEP, |screen| {
        screen.contains("Save this MCP/AI pairing")
            && screen.contains(&action)
            && screen.contains("Ctrl+S saves this pairing")
    })?;
    require_absent(path)?;
    // Exercise the refusal when the action cannot be displayed in full. Three
    // rows leaves one content row, so the wrapped confirmation cannot fit even
    // at this width; 100 columns still shows the focus acknowledgement below.
    // Do not use a delay as a consent boundary.
    tui.resize(3, 100)?;
    tui.wait_for_text("Enlarge this pane", STEP)?;
    // A subsequent focus toggle is an input-order acknowledgement, not a
    // timing heuristic or a match against the already-visible resize warning.
    // It proves Ctrl+S was consumed while the pane was still too short.
    tui.send(KEY_CTRL_S)?;
    tui.send(KEY_CTRL_BRACKET)?;
    tui.wait_for_text("focus: sidebar", STEP)?;
    require_absent(path)?;
    tui.send(KEY_CTRL_BRACKET)?;
    tui.wait_for_text("focus: MCP pairing", STEP)?;
    tui.resize(30, 100)?;
    tui.wait_for_text("Ctrl+S saves this pairing", STEP)?;
    require_absent(path)?;
    tui.send(KEY_CTRL_S)?;
    tui.wait_for_text("MCP pairing saved", STEP)?;

    let peers = Peers::load(path).map_err(|_| "cannot load private MCP peer file")?;
    let peer = peers
        .find(&endpoint)
        .map_err(|_| "the approved endpoint was not saved")?;
    let expected_host = expected_ai
        .paired_with(endpoint.socket_addr())
        .map_err(|_| "invalid expected enrolled host")?;
    let bytes = read_private(path).map_err(|_| "cannot read private MCP peer file")?;
    if peers.len() != 1
        || peer.secret != *expected_ai.secret()
        || peer.paired != expected_host
        || bytes
            .windows(key.len())
            .any(|window| window == key.as_bytes())
    {
        return Err("peer file did not contain exactly the authorized Long AI entry".into());
    }
    Ok(())
}
