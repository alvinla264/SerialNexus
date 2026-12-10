# Clients and interfaces

## Using the client library

The terminal and MCP use `serial-nexus-client` rather than speaking local
IPC themselves. The human terminal connects to the core. MCP uses the running
terminal's gateway when it is listening, and otherwise reaches the same
ordinary per-user core directly, starting it through the normal client
launcher. The quickest direct-library example (for trusted same-user programs)
is:

```rust
use serial_nexus_client::{Client, ClientConfig, ClientInfo, WaitSpec};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Starts serial-nexus-core if it is not already running, then says hello.
    let client = Client::connect(ClientConfig::new(ClientInfo::ai("my-agent")))?;

    // Live updates for a human-facing view.
    let events = client.subscribe();

    for device in client.list_devices()?.devices {
        println!("{} open={} baud={:?}", device.path, device.open, device.baud);
    }

    // Open and claim write control.
    let opened = client.open("/dev/ttyUSB0", Some(115_200), true)?;
    println!("role {:?}, control {:?}", opened.role, opened.control);

    // Recent history, then send exactly "version\r" and wait for one line.
    let history = client.read(opened.device_id, Some(20))?;
    let written = client.write_bytes(
        opened.device_id,
        b"version\r",
        Some(WaitSpec { lines: 1, timeout_ms: Some(2_000) }),
    )?;
    println!("{} lines, timed out: {}", written.lines.len(), written.timed_out);

    client.close(opened.device_id)?;
    Ok(())
}
```

### Local trust and terminal gateway

All programs running as the laptop user are trusted. The core socket's UID
check does not authenticate an executable, and local client kinds are
self-asserted. A same-UID program can impersonate the terminal, access local
serial, or enable/change sharing. The terminal gateway is the supported MCP
route and lifetime owner, not an isolation barrier against those programs.
Different local OS users cannot use the private per-user socket; remote clients
are not trusted just because the laptop user is trusted and still need TLS host
verification, a matching pairing credential/role, and the share allowlist.

The terminal hosts a bounded, versioned per-user IPC socket (default
`$XDG_RUNTIME_DIR/serial-nexus/gateway.sock`, override with
`SERIAL_NEXUS_GATEWAY_SOCKET`). The terminal and MCP host must use the same
path. Every explicit remote endpoint call goes through this socket, and so does
each new local MCP connection while the terminal is there; an established local
session keeps its own connection. Each MCP process keeps separate local and
per-endpoint sessions, and the gateway creates one upstream client for each. Both sides verify the peer's effective UID before exchanging
protocol messages. MCP sees no sharing administration. Local-only MCP needs no
active LAN share. Gateway/terminal exit disconnects the local and outgoing
remote MCP sessions it hosts; terminal exit also stops its owner share and
revokes the session credentials.

A local MCP session with no terminal running connects to the ordinary per-user
core directly (`Client::connect`, the same socket, binary discovery and
environment overrides the terminal uses, including the single-core startup
lock), as an AI client. The MCP process re-selects a route only when it needs a
new connection: an established session keeps its own connection, so a terminal
opened later joins that same core without interrupting it, and a fresh MCP
session prefers the running gateway. Only a dial that proves nothing is
listening on the gateway socket may use the direct route: `NotFound` where a
path component is simply missing (a runtime directory the terminal never
created), or `ConnectionRefused` where the path really is a socket file a
gateway left behind. A symlink to an existing directory is followed normally.
An accepted gateway connection that then fails peer verification, the
handshake, the protocol or its own upstream, and a dial that fails for another
reason, is reported and never becomes a direct connection: that includes
permissions, a non-socket file at the path, and a symlink component that does
not resolve. The
gateway socket is never deleted or taken over. A lost connection's device ids
are not reused: `read`, `send` and `disconnect` never select a route, so they
report that this session has no live connection and to call `connect` again, and
nothing is retried or replayed. `connect` and `list_devices` are the calls that
select a route. A core that dies while a connection is in use makes the call in
flight fail with a lost-connection message that says nothing was retried and to
connect again; an explicit `connect` or `list_devices` reconnects. If `SERIAL_NEXUS_SOCKET` names the
gateway socket path (or an alias of it), the direct route is refused with a
configuration error rather than letting the core take over that socket. The `device_id` an MCP `connect` returns is a session handle: on
the first connection it is the core's device id, and after a reconnection it is
a session-specific number, so a number from a lost connection can never denote
another device; a number this session did not issue is refused rather than
passed to the core.

### API surface

| Call | What it does |
| --- | --- |
| `Client::connect(config)` | Connect, starting the core when needed. |
| `Client::connect_to_socket(path, info)` | Connect to a running core without auto-start (tests, embedding, trusted same-user programs). |
| `Client::connect_to_gateway(path, target, info)` | Connect to the running terminal gateway for a local core or paired remote endpoint; no core auto-start or direct network dial. |
| `Client::try_connect_to_gateway(path, target, info)` | The same, but returns `GatewayConnectError`: `NotListening` only when the dial proves no gateway is present (`NotFound` or a stale socket's `ConnectionRefused`), else `Failed` for every accepted-but-unusable connection or other dial failure. |
| `hello()` | Core version, client id, socket and `Limits`. |
| `list_devices()` | `Vec<DeviceSummary>`: every detected device plus open devices (baud, client count, control holder). |
| `open(port, baud: Option<u32>, request_control)` | Open or join; returns `OpenResult { device_id, port, baud, role, control }`. |
| `close(device_id)` | Detach; the last client closes the device. |
| `read(device_id, lines: Option<usize>)` | `ReadResult { lines, dropped_lines, truncated }`; newest lines last; a partial tail is included and marked. |
| `write_bytes(device_id, bytes, wait: Option<WaitSpec>)` | Send exact bytes; optionally wait for post-write device lines. `WriteResult { bytes_written, lines, timed_out, truncated }`. |
| `status(device_id)` | `DeviceStatus` with control holder and history counts. |
| `subscribe()` | `Receiver<Event>`; each subscriber gets every future event. |
| `is_connected()` | False after the connection closes (a `TransportClosed` event is also sent). |
| `socket()` | The socket this client is using. |

`Event` variants cover raw device output, write echoes with source, client
join/leave, control granted/released/denied, device closed and core shutdown.
`DeviceOutput` and `Write` carry the original bytes (base64 on the wire),
decoded with `event.bytes()`.

Errors are `ClientError`. Use `error.code()` to match the core's `ErrorCode`
(`BaudConflict`, `ControlHeld`, `NotAttached`, `DeviceClosed`, `DeviceFailed`,
`NotFound`, `PermissionDenied`, ...); `is_control_held()` and
`is_device_gone()` cover the two common cases.

### Remote (LAN) transport

`RemoteClient` reaches devices a host shares on the local network. It is used
by the terminal's Connect form and, for MCP, inside the terminal gateway. The
MCP process itself does not create a `RemoteClient` or open a network
connection. `RemoteClient` never talks to the local core socket, and a network
failure is an error rather than a quiet local retry.
IPv6 link-local addresses include the connecting machine's numeric interface
scope (for example `fe80::1%3`) so the connection uses that local interface.

```rust
use std::net::{IpAddr, Ipv4Addr};
use serial_nexus_client::{RemoteClient, RemoteEndpoint};

# fn main() -> Result<(), Box<dyn std::error::Error>> {
// The exact address and port, plus the pairing information and credential the
// host terminal showed. In a real program the pairing comes from configuration,
// not from a tool argument.
let endpoint = RemoteEndpoint::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)), 7000);
let paired = /* PairedHost from the host's pairing details */;
let secret = /* PairingSecret: role plus credential */;
let client = RemoteClient::connect_to(endpoint, &paired, &secret, Some("my-client".into()), std::time::Duration::from_secs(5))?;
let devices = client.list_devices()?;
# Ok(())
# }
```

| Call | What it does |
| --- | --- |
| `RemoteEndpoint::new(ip, port)` | The address and port to dial. Use `with_scope(ip, port, interface_index)` for link-local IPv6. `validate()` refuses port 0, wildcards, multicast and broadcast; IPv4-mapped IPv6 is the same endpoint as its IPv4 form. |
| `RemoteClient::connect_to(endpoint, paired, secret, name, timeout)` | Dial exactly that endpoint. Refuses an endpoint the pairing does not describe (`ClientError::EndpointMismatch`). |
| `RemoteClient::connect(paired, secret, name, timeout)` | The same, dialling the pairing's own address. |
| `list_devices`, `open`, `close`, `read`, `write_bytes`, `status` | Same shapes as `Client`. |
| `role()`, `auth()`, `limits()` | What the host authenticated this connection as, and its bounds. |
| `is_connected()`, `subscribe()` | Connection state and events; a close also arrives as `Event::TransportClosed`. |

Authentication happens before any request:

1. the host must present a certificate chain that verifies under the pairing's
   certificate authority **and** a leaf certificate whose SHA-256 equals
   `host_cert_fingerprint_sha256`; a different certificate is refused and the
   credential is not sent;
2. the pairing credential is then sent as the first frame, and the host derives
   the role from it. The client checks that the role the host reports is the
   role the pairing promised, so a credential used under the wrong role is
   refused.

Frames are bounded by `MAX_REMOTE_FRAME_BYTES`, the handshake and pairing have
deadlines, and a write whose answer is lost becomes `ClientError::WriteUncertain`
(`may_have_reached_device`): the transport never replays it. `is_write_uncertain()`
recognizes both that and a host answer carrying the same flag.

### The private pairing file

The MCP tool schema never accepts credentials. The laptop user configures one
private file instead. The MCP process sends its path (not its contents) over the
local terminal gateway; the gateway opens and validates it before connecting.
`Peers` loads it:

- path: `SERIAL_NEXUS_MCP_PEERS`, else `$XDG_CONFIG_HOME/serial-nexus/mcp-peers.json`,
  else `~/.config/serial-nexus/mcp-peers.json`; with none of those set the
  loader fails instead of reading a relative default file. If the explicit
  `SERIAL_NEXUS_MCP_PEERS` value is relative, it is resolved against the MCP
  process's working directory before its path is sent to the gateway;
- shape: `{ "version": 1, "peers": [ { "endpoint": {"address", "port"}, "paired": {...}, "secret": {"role", "credential"} } ] }`;
- it must be a regular file owned by the current user with no group or world
  permission bits; a symlink, another owner or mode `644` is refused
  (`PeerError`), and no error message contains the credential;
- one entry per endpoint; duplicate endpoints are refused as ambiguous, and a
  file larger than 64 KiB is refused rather than read whole;
- the entry's endpoint, the pairing's address and the pairing's TLS name must
  all be the same endpoint, and the certificate fingerprint must be 64
  lowercase hex characters.

`Peers::find(endpoint)` returns the one entry for exactly that address and
port. [`crates/serial-nexus-mcp/README.md`](../crates/serial-nexus-mcp/README.md)
shows the file a user writes.

### Auto-start and packaging

`Client::connect` (used by the terminal) tries the core socket first. If
nothing answers and auto-start is on, it starts `serial-nexus-core` detached
(its own session, so Ctrl-C in the terminal does not kill the shared core) and
polls until the socket accepts. The core locks its socket directory, so
clients racing to start it still end up with one core. `spawn_core()` returns
the new process id. MCP reaches the core the same way, and only when
`try_connect_to_gateway` says the gateway is not listening; a gateway that
answers and fails is reported instead of being bypassed.

The executable is found in this order:

1. `ClientConfig::core_binary` (an explicit path, for embedding);
2. `$SERIAL_NEXUS_CORE`;
3. the path compiled in with `SERIAL_NEXUS_CORE_DEFAULT` at build time (the
   Nix flake points this at its `serial-nexus-core` store path, so the
   terminal can start the core it was built against);
4. a `serial-nexus-core` next to the current executable (what `cargo build`
   gives);
5. `serial-nexus-core` on `PATH`.

A packaged client that keeps the core elsewhere sets either the explicit path
or `SERIAL_NEXUS_CORE` at runtime; `find_core_binary()` and `spawn_core()` are
public for wrappers with their own launch strategy.

### Human terminal

`serial-nexus-terminal` is the supported human client and sole supported local
gateway. It connects with `Client::connect` (so a missing core is started
automatically) as a human client and never takes AI write control. One supported
terminal runs per laptop; a second exits clearly. While it runs, a new local MCP
connection and every remote MCP call use its gateway, and remote calls require
it. Local MCP needs no terminal and no LAN sharing: with no terminal the first
`list_devices` or `connect` starts the ordinary local core through the same
client launcher, while `read`, `send` and `disconnect` only act on a device the
session already connected. Terminal exit closes the local and outgoing remote
MCP sessions it hosts, stops sharing it owns, and leaves a direct local MCP
session on its own core connection.

- At a usable width the terminal shows the device sidebar on the left and the
  right pane beside it: the shown device's stream, its scrollback, Settings,
  the owner's Share page, or the remote Connect page. A narrow terminal cannot fit both, so it shows the focused
  pane only. `Ctrl+]` moves the keyboard focus between the sidebar and the right
  pane; the header names the focused pane, the focused pane's title (or the
  pane edge) is highlighted, and the visible cursor follows the focus — the
  device's own cursor in the stream, the highlighted row in the sidebar, and
  the selected flag in the settings. While the sidebar has the focus, the
  stream still marks the device's live cursor with a reversed cell. The focus
  can move to the sidebar even while the settings are open; the draft is kept
  either way.
- The sidebar's highlighted row and the device shown in the right pane are
  separate. A single click (or arrow key) only moves the highlight; it never
  changes the stream, so choosing a row never redirects a write. `Enter` or a
  double-click opens a closed device (after the baud prompt, default `115200`)
  or joins an open one at its active rate and shows it. Other attached devices
  stay attached. The row markers tell them apart: `▸` is both highlighted and
  shown, `›` only highlighted, `▹` only shown.
- If the shown device disconnects, a notice says so, the terminal stays open,
  and the other attached sessions stay attached: the right pane shows the next
  one and the keyboard focus returns to the sidebar (scrollback keeps its
  navigation keys). Opening or joining a device takes typing again.
- In the sidebar, `↑`/`↓` (or `j`/`k`) highlight, `Enter` (or `o`) opens or
  joins the highlighted device, `b` shows the highlighted attached device's
  scrollback (or, for a closed device that has none, the baud prompt) and `d`
  disconnects the highlighted device. `m` opens the MCP pairing form. The sidebar also has Share and Connect
  buttons before Settings. Both only open their page in the right pane: neither
  a click, a highlight, nor `Enter` starts or stops sharing or connects a host.
  `s` and `p` open the Share page; `c` opens the Connect page. Focus buttons with
  arrows and activate with `Enter`, or click them. Every network action is a
  separate button on the page.
  `Ctrl+Q` quits from here, even while the baud prompt is open. `]`
  sends a literal `Ctrl+]` to the shown device while that device's stream is in
  the right pane; it writes nothing while the settings or scrollback are shown,
  and no other key typed in the sidebar reaches a device. `Ctrl+]` during the
  baud prompt drops the prompt and moves the focus. Opening the settings
  abandons an open baud prompt, and clicking the visible right pane takes the
  keys back from a pending prompt.
- In the focused stream, keys are sent to the shown device as-is: arrows are
  ANSI sequences, Enter is CR and Backspace is DEL, and `Tab`, `Ctrl+Q` and
  every printable key go to the device. `Ctrl+]` is the only plain key the
  terminal keeps, to move the focus back to the sidebar; that is why the
  sidebar's `]` sends the literal byte. The header always names the shown
  device, its active baud, the AI control holder, whether this terminal is
  attached and which pane has the focus.
- The stream keeps its scrolled-off rows (up to 1000) while the `scrollback`
  setting is on, so earlier output can be read again. `Ctrl+]` focuses the
  sidebar and `b` there opens the scrollback for the attached device under the
  highlight; `↑`/`↓` move a line, `PageUp`/`PageDown` move a page, the mouse
  wheel moves three lines a notch, and `Esc` returns to that device's live
  stream (as does opening the device again). The scrollback view starts at the
  live screen; its status line says how far back the view is, and its keys are
  never sent to the device. The device cursor is hidden there. With the setting
  off nothing is kept, `b` says so in the footer instead of opening an empty
  view, and turning the setting off frees what was kept. Each device keeps its
  own scrollback and scrolled position, which a focus switch or a resize never
  resets.
- Device output is rendered through a small ANSI screen (cursor movement,
  erase, SGR colours/attributes, OSC titles ignored). AI writes appear inline in
  a distinct colour, without labels; human writes are not added to the stream as
  events.
- Local echo is off by default: a device that echoes what it receives does not
  show every key twice, and genuine device echo stays visible. Turn it on in the
  settings to show the keys a person types in the focused stream in the screen's
  default style once the device accepted the write, for a device that does not
  echo.
- The settings open in the right pane while the sidebar stays visible. The view
  lists `local_echo`, `scrollback`, the share address and port, and one
  session-only checkbox per detected local device. `Tab`, `Shift+Tab` and
  `↑`/`↓` move between rows; `Space` or `Enter` toggles a device checkbox or
  flag. Press `Enter` on the address or port row to replace its value; Space
  leaves text rows unchanged. `Ctrl+S` saves the file and only then puts the
  changes into effect, and `Esc` throws every change away. With the mouse, a flag row toggles on click, and the
  `[ Save ]` and `[ Cancel ]` buttons on the page do what they say — a mouse
  save uses the same save-then-apply path as `Ctrl+S`. Save and Cancel both
  return to the shown device's live stream. A save that fails — including a
  launch with no settings file to write — leaves the options as they were, says
  so in the footer, and stays in the settings so the draft is not lost; the
  terminal never reports a save it did not make. While the settings hold an
  unsaved draft, a device opening from the sidebar (Enter or a double-click) is
  refused with a footer message and the draft is kept, even if the sidebar was
  clicked; Save or Cancel is the way out. Scrollback is saved like the other
  flag: turning it off frees every session's kept rows and brings the view back
  to live, and turning it on starts keeping rows from then on.
- The footer has a status line (notices, the baud prompt) and a line of key
  hints for the focused pane. An ordinary notice — including a validation
  reason that is not shown in its form — clears itself after about six seconds,
  and a successful corrective action can clear it sooner. A serious warning,
  such as a write whose answer was lost or sharing status that cannot be
  confirmed, stays visible until it is explicitly dismissed from the sidebar
  with the `[ Dismiss warning ]` row (`x`), even if ordinary notices arrive;
  multiple warnings are shown one at a time and counted. Dismissal never takes
  an ordinary keystroke from a focused serial stream. A short terminal keeps
  the status line and hides the hints.
- Settings are stored per user in `$XDG_CONFIG_HOME/serial-nexus/terminal.json`
  (`~/.config/serial-nexus/terminal.json` when `XDG_CONFIG_HOME` is unset and
  `HOME` is set). The file holds `local_echo` (off by default) and `scrollback`
  (on by default), plus `share_address` (loopback by default) and `share_port`
  (7331 by default). The checked-device list and pairing credentials are
  session-only. The terminal loads settings at launch and writes defaults on
  first launch. An invalid or unreadable file is reported in the footer and
  left untouched, never silently replaced, and settings changed in that launch
  are not saved; saves go to a temporary file and are renamed into place, and a
  failed save is reported and changes nothing.
- `Ctrl+Q` in the sidebar (or `F10`) quits. Normal exit, I/O errors and panics
  restore raw mode, the alternate screen and mouse capture, and explicitly
  disconnect every device. Catchable termination signals (SIGTERM, SIGHUP) are
  not handled and may leave the terminal in raw mode; SIGKILL cannot be
  handled.

Tests drive the real client/core seam through PTY-backed simulated devices:
opening by prompt, Enter and double-click, joining without reopening, a single
click only highlighting a row and never redirecting a write, focus switching
with `Ctrl+]`, the stream owning `Tab` and `Ctrl+Q` while the sidebar quits on
`Ctrl+Q`, the sidebar sending a literal `Ctrl+]` to the shown device, `b` from
the sidebar opening the scrollback and `Esc` returning to the live stream,
scrolling with the arrow and page keys through output kept by the `scrollback`
setting (and nothing kept when it is off), scrollback keys not reaching the
device, settings drafts saved on `Ctrl+S` and discarded on `Esc`, an unsaved
draft refusing device opening, a resize keeping the session, draft and scroll
position, a disconnect keeping the settings and other sessions, device echo,
visible AI writes, baud conflicts, unplug notices, explicit disconnect and
shutdown.
State/input/render and the terminal cleanup guard are tested without a real
terminal.

### Core CLI

```
serial-nexus-core [--socket PATH] [--grace-secs N] [--control-idle-secs N]
                  [--history-lines N] [--default-baud N]
```

The same settings can come from `SERIAL_NEXUS_SOCKET`,
`SERIAL_NEXUS_GRACE_SECS`, `SERIAL_NEXUS_CONTROL_IDLE_SECS`,
`SERIAL_NEXUS_HISTORY_LINES` and `SERIAL_NEXUS_DEFAULT_BAUD`. Clients normally
never run it by hand.

## MCP server (`serial-nexus-mcp`)

`serial-nexus-mcp` is an MCP server over stdio: the AI host launches it and it
serves local serial calls over the running terminal's gateway, or, when no
gateway is listening, over the ordinary per-user core (starting it through the
normal client launcher). Remote calls always use the gateway. The MCP process
never opens a serial port or dials a remote host, and it never uses the direct
route after a gateway that answered has failed. The gateway maintains an
upstream client per MCP session and endpoint, so the core's rules (one AI
writer per device, baud conflicts, idle expiry, human writes) still apply.
Local-only MCP works while LAN sharing is off, with or without the terminal.

```json
{
  "mcpServers": {
    "serial": { "command": "/path/to/serial-nexus-mcp" }
  }
}
```

or, without installing anything, point the host at the flake (some hosts want
one command and no arguments):

```json
{
  "mcpServers": {
    "serial": {
      "command": "nix",
      "args": ["run", "github:alvinla264/SerialNexus#serial-nexus-mcp"]
    }
  }
}
```

After `nix profile install github:alvinla264/SerialNexus`, or `cargo install` of
the three crates, `"command": "serial-nexus-mcp"` works too. No terminal is
needed for local serial work: the first `list_devices` or `connect` without a
running terminal starts the ordinary per-user core through the normal client
launcher (binary discovery is described under
[Auto-start and packaging](#auto-start-and-packaging)). `read`, `send` and
`disconnect` act only on a device the session already connected, so they never
start a core. A new local connection uses the running terminal's gateway when
there is one. A call that fails to start or reach the core returns one
actionable message naming the absent gateway, the core socket and what to fix;
no pairing value or device data is included. Remote calls still need the
terminal.

Tools: `list_devices` (paths, open state, baud, control holder), `connect`
(`port`, optional `baud` and `request_control`; reports active baud and either
granted AI control or read-only with the holder), `disconnect`, `read` (recent
history lines labelled `device`/`ai`/`human`, partial lines marked, truncation
and drops reported) and `send` (exact text, no newline added; waits for the
requested device-output lines or a bounded timeout and returns what arrived,
including a marked partial line). One MCP session can connect to several
devices. There is no continuous stream: poll `read`.

See [`crates/serial-nexus-mcp/README.md`](../crates/serial-nexus-mcp/README.md)
for the tool reference, protocol notes and limitations (text only, one request at
a time per session, bounded waits and reads, Linux only).

The MCP server can use a remote sharing session through the private pairing
file described in [the MCP pairing guide](../crates/serial-nexus-mcp/README.md#reach-a-device-shared-by-another-host).
In the terminal, start sharing and open the Share page (`p`/`s`, or the sidebar
button) to read the **compact sharing key**. With the sidebar focused, `m` opens
the MCP pairing form: enter the endpoint address, port and paste that key, then
`Enter`. The terminal performs a user-initiated AI enrollment and asks for
explicit save consent in a wrapped Add/Replace endpoint confirmation before
saving the long AI credential. Ctrl+S approves the save; repeated Enter never
saves, and an undersized pane disables approval. The compact key is never saved. The terminal then writes the entry to
`~/.config/serial-nexus/mcp-peers.json` (or the configured
`SERIAL_NEXUS_MCP_PEERS` path) with mode `0600`, atomically and without touching
any other endpoint. If that endpoint is already paired the form asks first;
`Esc` or a failure leaves the file exactly as it was. A long `snx1` AI key still
only saves without dialing; saving requests no control and changes no sharing.
The credential and key stay out of shell history, the repository, MCP host
configuration arguments and every tool call: the MCP process sends only the file
path through the terminal gateway, which reads the file and keeps the credential
out of tool arguments and output. Stopping sharing or closing the owner terminal
revokes the credential; a new session requires updating the pairing file. A hand-written file in the
documented format still works.

### Sharing devices on the LAN from the terminal

Sharing is opt-in and off by default. The sidebar has `[ Share: off ]` between
the device list and the Settings button; clicking it, highlighting it and
pressing `Enter`, or pressing `s`/`p`, only opens the **Share page**. Nothing
listens on the network until the page's explicit `[ Start sharing ]` button is
activated.

1. On the Share page, type the interface address and port the host should
   listen on: one concrete IPv4 or IPv6 address (for example `192.168.1.20` or
   `::1`). A link-local IPv6 address carries its interface index, for example
   `fe80::1%3`. A wildcard such as `0.0.0.0` or `::` is refused. The address
   and port are saved preferences; the device checklist is not.
2. Tick the detected devices to share. A device does not need to be open by the
   host, and at least one must be ticked before sharing can start. `Space` or
   `Enter` toggles a checkbox; clicking it does the same.
3. `[ Save ]` writes the preferences and applies the checklist; `[ Cancel ]`
   throws the edits away and keeps the effective share exactly as it was. A
   save that fails — a refused checklist change or a settings file that cannot
   be written — applies neither the checklist nor the preferences, keeps the
   draft, and shows the reason in the page.
4. Activate `[ Start sharing ]`. With unsaved address, port or selection the
   page first asks `[ Save and start ]` or `[ Cancel ]`; a failed save keeps the
   draft and leaves sharing off. A bind failure is shown in the page and
   sharing stays off. Once on, the page shows the bound state and the keys.

While sharing is active, checklist edits apply only on an explicit `[ Save ]`;
`[ Cancel ]` leaves the effective share unchanged and discards the draft. A
changed address or port requires a second confirmation: the terminal first
binds and prepares the replacement while the old listener, keys and remote
clients remain live, then publishes settings and commits the handover. A
successful handover disconnects every old remote client and issues fresh long
keys. If binding/preparation or settings publication fails, the old listener,
keys and clients remain active and the draft stays available to correct.

The Share page normally shows the bound address and **one 22-character compact
sharing key**, with a mandatory combined-access warning in the same panel. The
same key opens a Human session from the Connect form or enrolls an AI peer from
the MCP form; anyone holding it can do both and can impersonate this host, and
an AI enrollment receives the session's long AI credential. Treat it as a
password. Activate **Copy sharing key** to put the exact ungrouped 22 characters
on the clipboard through OSC 52; if the terminal ignores that escape, activate
**Show sharing key** to display it as one soft-wrapped line for selection. The
pane must be tall enough to show the whole line; otherwise the terminal refuses
rather than clipping it.

Select **Format: Long** to see the two distinct `snx1` keys. Each long key
bundles the host CA, pinned leaf and one role's credential; the Long view keeps
its separate Human and MCP/AI Copy and Show buttons. Compact and long keys are
never interchangeable and never fall back to each other. Keys are shown only to
the owner, are never written to the settings file or a device, and stop working
when sharing stops or restarts.

Activate the Advanced row for the **older host fields** (host name, the host
certificate's SHA-256 fingerprint, the CA certificate and the two separate
credentials) for a terminal that predates keys. `PageUp`/`PageDown` (or the mouse
wheel) scrolls the long certificate; `↑`/`↓` move the form selection.

While sharing is on, saving a checklist that unchecks a device tells the core
to revoke it at once: remote clients on that device are detached and their
queued writes dropped. Local clients and other checked devices are untouched.
Unplugging a device, or replacing it with a different device at the same path,
clears its checkbox; a replacement must be ticked again. The core's checked
list is authoritative, never the UI's idea of it.

Stopping sharing (`[ Stop sharing ]` on the Share page, which asks for a second
confirmation, or leaving the terminal) closes the listener, disconnects every
remote client and revokes the compact key and both Long credentials. A
crashed terminal is noticed by the core when its owner connection closes, with
the same effect. Restarting is off and creates fresh credentials.

**Firewall and router exposure.** Binding an address only makes the process
listen on it. Whether another machine can reach it is decided by the host
firewall and by router/NAT configuration; opening a home router port exposes
the service beyond the LAN. Share only on a trusted network, share only the
devices needed, and stop sharing when finished.

**A write is not transactional.** Accepting a write means it may reach the
device; a USB unplug, an uncheck or a lost connection can leave a partially
written command. The terminal never retries or replays a write, and a write
whose answer was lost is reported as uncertain so the human can decide what to
do.

### Connecting to a shared host

The sidebar's `[ Connect ]` button (or `c`) opens the Connect page for the host
address, port and either the default **compact sharing key** or a **Long Human sharing key**;
opening the form does not dial a host. Paste the whole key in one action (including a terminal bracketed
paste) or type it. A compact key claims `(human, session)` and authenticates the
host with the exporter-bound mutual proof, not a key-borne CA or pin; a long key must be the Human role and
is verified against its CA and pinned leaf. A malformed, wrong-role, wrong-host
or stale key keeps the form open with a clear reason and never falls back
between formats or to an unverified connection. The key and the rest of the
form live only in memory: nothing is saved, logged or sent to a serial device.
The visible `[ Connect ]` button starts the connection; `[ Clear key ]` (or
`Ctrl+L`, or `Delete` in the key field) removes the complete key while keeping
the address and port. `Ctrl+A` switches the form to the older separate fields
(CA certificate, fingerprint and human credential) for connecting to a host
that predates keys.

After a successful pair, the connected host's approved devices appear in the
sidebar under a `Remote <address:port>` heading (the local devices stay under
`Local`). Identical device paths on two hosts are separate rows with separate
sessions, and only devices the host checked are listed. Selecting or
highlighting a row never changes the shown stream; only `Enter`, a double-click
or an explicit open does. A device the host allows but has not opened asks for a
baud rate; later clients join at the active rate. Remote devices keep their own
scrollback, settings and local echo like local ones.

A remote write failure, disconnect or unplug is shown in the footer. It affects
only that device (or that host's sessions on disconnect); local devices and
other remote hosts keep working. The terminal never retries a remote write. An
MCP client and a human may use the same shared device concurrently, and the
core's one-AI-writer rule still applies across local and remote AI clients.
Reconnecting after quitting the terminal requires entering the pairing
information again.
