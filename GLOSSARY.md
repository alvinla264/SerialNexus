# Glossary

Terms used by SerialNexus. The client tasks (MCP server, terminal) should use
these words in their tool names and user-facing text.

- **Core** (`serial-nexus-core`): the one process per local user that owns
  serial devices and serves clients over a Unix socket. The foreground terminal
  starts it for human access; a local MCP call with no terminal running starts
  the same core through the normal client launcher. There is never a special
  second core. The core exits after a grace period with no clients.
- **Client**: anything connected to the core. An **AI client** is an MCP
  server using AI role; a **human client** uses human role. Local role labels are
  claims from programs running as the laptop user, not proof of which program
  made the connection.
- **Device**: one serial port the core has open (e.g. `/dev/ttyUSB0`). The core
  identifies an open device by a numeric **device id**.
- **Open**: the first client to use a device chooses its **baud rate**; later
  clients **join** the open device instead of opening it again.
- **Reader**: an AI client attached to a device without write control. It can
  read history and live output, but not write.
- **Controller**: the one AI client that holds **write control** of a device
  and may write to it.
- **Write control**: the exclusive right of one AI client per device to write.
  Claimed explicitly with `open(..., request_control = true)`, released on
  disconnect, and expired after the **control idle timeout** with no request
  from the holder. A human client writes without holding control.
- **Control holder**: the client currently holding write control, reported in
  `ControlState` and control events.
- **History**: the bounded, in-memory record of **lines** per open device,
  labelled by **source** (device, AI, human). Discarded when the device closes.
- **Line**: bytes ending in `\n` (a trailing `\r` is trimmed). A line with no
  newline yet is **partial** and is marked as such.
- **Partial**: a line-like value without a terminating newline (a prompt, or a
  write that did not end in one). Flagged `partial` and ordered by when it
  started, so an old prompt does not appear newer than later writes.
- **Grace period**: the 30-second default during which the core stays alive
  after its last client disconnects.
- **Close**: detaching the last client. A local close drains accepted writes
  before releasing the handle and announcing `DeviceClosed`; a remote close
  announces and returns before that asynchronous drain, so `DeviceClosed` is
  not a release/drain barrier for remotes.
- **Truncated**: a read or waited-write result trimmed to the IPC frame budget.
  The newest lines are kept; `truncated` says older ones were left out.
- **MCP session**: one run of `serial-nexus-mcp`, launched by the AI host and
  spoken to over stdio. It may be attached to several devices at once; each
  device keeps its own baud, history and control.
- **Tool call**: one MCP request from the host to `serial-nexus-mcp`
  (`list_devices`, `connect`, `disconnect`, `read`, `send`). It returns one
  bounded result; there is no continuous stream.
- **Device handle** (MCP): the `device_id` a `connect` tool call returns, used
  by later `read`, `send` and `disconnect` calls, or a device path. It is the
  core's own device id on the MCP session's first connection and a
  session-specific number after a reconnection, so a handle from a lost
  connection never denotes a different device; `read`, `send` and `disconnect`
  refuse a number this session did not issue on its current connection.
  `list_devices` reports the handle for devices the session attached and the
  core's own id for the rest.
- **Settings**: the human terminal's own preferences, stored per user in
  `terminal.json` (`local_echo`, `scrollback`, `share_address` and `share_port`).
  Echo defaults off and scrollback on; sharing defaults to loopback at port
  7331. The checked-device list and pairing credentials are session-only, not
  settings.
- **Local echo**: showing the keys a human types in the **stream** in the
  terminal's own view. Off by default, so a device that echoes what it receives
  does not show every key twice; the `local_echo` **setting** turns it on for a
  device that does not echo.
- **Sidebar**: the terminal's list of **devices** and its Settings button. At a
  usable width it sits on the left, beside the right pane; a narrow terminal
  shows it only while it has the **focus**.
- **Highlighted row**: the device row the sidebar's arrow keys and commands act
  on. Moving or clicking it never changes the **shown device**, so it never
  redirects typed input.
- **Shown device**: the device whose **stream** (or **scrollback**) occupies the
  right pane. It changes only when a device is opened/joined, `b` shows an
  attached device's scrollback, or the shown device disconnects and another
  session takes over. Row markers tell the two apart: `▸` highlighted and shown,
  `›` only highlighted, `▹` only shown.
- **Stream**: the terminal view that shows the **shown device**'s output and
  sends the keys typed in it to that device.
- **Focus**: which pane receives keys: the **sidebar** or the right pane
  (stream, scrollback or settings). `Ctrl+]` moves it; the header and the
  focused pane's styling show it.
- **Scrollback**: the rows a **stream** keeps after they scroll off the top of
  the live view, so a human can read earlier output. Bounded, in memory, per
  session, and kept only while the `scrollback` **setting** is on. The
  **scrollback view** shows those rows in place of the live screen; it is
  opened with `b` from the **sidebar** for the highlighted attached device,
  navigated with the arrow and page keys, and left with `Esc` for the live
  **stream**. Its keys never reach the device, and each device keeps its own
  kept rows and scrolled position across focus switches and resizes.
- **Settings view**: the terminal view opened from the sidebar's Settings
  button into the right pane, while the sidebar stays visible. `local_echo` and
  `scrollback` are edited there and saved with `Ctrl+S` or the Save button.
  Save and Cancel return to the **shown device**'s stream. While the draft has
  unsaved changes, opening a device is refused and the draft is kept.
- **Event**: an unsolicited notification from the core (device output, write
  echo, client joined/left, control granted/released/denied, device closed,
  core shutdown). Local clients receive events from their subscription onward;
  remote clients receive only authorized device events, from a bounded
  best-effort queue.
- **Sharing session**: an opt-in TLS listener started from the laptop user's
  terminal workflow on one concrete IPv4 or IPv6 address and port. It grants
  remote access only to **checked devices** and lives only while its owner
  connection is active. Stopping it or losing that connection closes the
  listener, disconnects every **remote client** and revokes the credentials.
  Off by default; there is no listener until the local user starts one.
- **Local owner**: the local core connection that started a sharing session;
  the supported workflow is the human terminal. Programs running as the same
  laptop user are trusted and can claim the same role, so owner status does not
  authenticate the executable. Other OS users and unpaired remote clients are
  not trusted by this rule.
- **Terminal gateway**: the one supported foreground terminal process per
  laptop that hosts the local MCP IPC socket. Every remote MCP call, and every
  new local connection while the terminal is running, uses a separate gateway
  connection and upstream client for that MCP session; an established local
  session is never rerouted. Local MCP needs neither the terminal nor LAN
  sharing. A second supported terminal exits clearly.
  Gateway exit closes its gateway-backed local and outgoing remote MCP sessions;
  terminal exit also ends any share it owns, while a session on a **direct local
  route** keeps its own connection. This is a supported routing/lifetime rule,
  not a security barrier against same-user programs.
- **Direct local route**: the MCP server's own connection to the ordinary
  per-user core, used only when dialling the gateway socket proves nothing is
  listening there: a missing path component (a runtime directory the terminal
  never created), or `ConnectionRefused` where the path is a socket file a
  gateway left behind. A symlink to an existing directory is followed normally.
  It is an AI client on the normal core socket, using the same binary discovery
  and environment overrides as the terminal, and the core's single-startup
  lock, AI control and idle cleanup still apply. A gateway that accepted the
  connection and then failed peer verification, the handshake, the protocol or
  its upstream, and any other dial error such as permissions, a non-socket file
  or a symlink that does not resolve, never uses it. A lost connection's device ids are not reused on a new one:
  `read`, `send` and `disconnect` never select a route, while `connect` and
  `list_devices` do. A call already in flight when the core dies fails with a
  lost-connection message and is never retried; an explicit `connect` or
  `list_devices` reconnects. The
  direct route is refused when the configured core socket is the gateway socket
  (or an alias), so the core never takes over a gateway socket.
- **Same-user trust**: every program running as the laptop user may impersonate
  the terminal or client role, access local serial through the core, and start
  or change LAN sharing. The private Unix sockets exclude different OS users;
  they do not isolate programs owned by the same user.
- **Checked device**: a detected device path the owner selected in the
  settings checklist for the session's in-memory allowlist. Checking is
  session-only, defaults to none and does not open the device. The core's
  checked list, not the UI, authorizes what remote clients may see or use.
- **Device identity**: the concrete device node behind a path, internally
  captured as `(st_dev, st_ino, st_rdev)` and link count with an `O_PATH`
  descriptor pinning the node. A process-local opaque generation token labels
  that capture on discovery, snapshots and checklist requests; a fresh capture
  gets a fresh token, so a recycled inode cannot inherit the old selection.
  It is revalidated at authorization, open time and before a checked device is
  listed to remote clients; an unplugged, replaced, or relinked device (link
  count changed) loses its authorization (the entry expires and must be checked
  again) instead of letting a replacement inherit it. An ordinary last-detach
  close keeps the entry while the pinned node is still the same live device.
- **Unchecked**: a device removed from the allowlist. Remote access to it is
  revoked immediately, remote work pending on it fails, and local clients and
  other checked devices keep working. Checking it again is explicit.
- **Pairing credential**: a random, high-entropy secret generated fresh for each
  sharing session, one for human clients and a distinct one for AI clients. Its
  role is decided by the core from which credential matched, never by the
  client. The owner-response flow returns them once to the local owner; the
  intentional compact AI-enrollment flow returns the existing session AI
  credential in an authenticated remote payload (never a new credential).
- **Paired host**: the host information a remote client needs to authenticate
  the core: the session certificate authority, the host certificate's SHA-256
  fingerprint and the exact address to dial. A different certificate is never
  accepted silently.
- **Remote client**: a client connected over TLS to a sharing session,
  authenticated by a Long pairing credential or a compact Human Connect proof.
  It sees only checked devices and cannot control sharing.
- **Remote frame**: one length-prefixed JSON message on a remote connection
  (4-byte big-endian length, then that many bytes), bounded to keep one peer
  from exhausting memory.

LAN sharing and remote-client terms (the core contract is in
[docs/sharing.md](docs/sharing.md)):

- **Checklist draft**: the checked set being edited in the settings view. Save
  applies it (and writes the preferences); Cancel throws it away; a failed save
  applies neither.
- **Pairing information**: what a remote client needs for one session: the
  bound endpoint, host name, CA certificate, pinned host certificate
  fingerprint and one Long credential. The owner can display it; verified
  compact AI enrollment returns only the AI pairing information to the enrolling
  client, not the owner's Human credential.
- **Human credential** and **MCP credential**: the two distinct Long
  authentication secrets a session generates. The core derives the remote client's role from which one
  matched; neither is persisted by the host or sent to a device.
- **Long sharing key**: one bounded, versioned string (`snx1.<role>.<base64url>`)
  that bundles the host name, CA certificate, pinned certificate fingerprint
  and exactly one **pairing credential**. A long key names its role, so a long
  Human key and a long MCP/AI key are distinct and cannot be used for the other
  role. A key is password-equivalent: memory-only in the receiving terminal,
  never logged or sent to a device, and stale keys fail once sharing restarts.
- **Compact sharing key** (or **sharing key**): one 22-character,
  case-sensitive base58 string holding exactly 128 bits of CSPRNG output. It is
  a pre-shared secret that authenticates a mutual HMAC proof inside the
  existing TLS 1.3 connection, bound to that connection's exporter. It is not a
  truncated long key. **One key deliberately grants both capabilities**:
  **Human Connect** from the Connect form and **AI enrollment** from the MCP
  pairing form. Possession is the grant; the key never separates Human from AI.
  The Share page shows one key with a mandatory combined-access warning; it
  appears only there and in the two pairing forms, never in notices or logs.
- **Capability**: one permitted compact pairing action: Human Connect or AI
  enrollment. A compact sharing key grants both; choosing a capability selects
  the action, not a separate authority or a different kind of key.
- **Human Connect**: the compact capability `(human, session)`, which
  authorises a normal remote Human session directly. It is selected by using
  the key in the Connect form.
- **AI enrollment**: the compact capability `(ai, enroll)`, which returns the
  session's normal long AI credential plus the paired host; it grants no device
  access by itself and closes the compact connection. The issued long credential
  keeps working until Refresh keys, endpoint handover or Stop sharing.
- **Long Human key** and **Long MCP/AI key**: the two distinct `snx1` sharing
  keys shown under the **Long format**. Each still authenticates its own role
  and pins the host CA and leaf; they are unchanged by the compact key and are
  never interchangeable with it.
- **Refresh keys**: the Share page's explicit, confirmed action that rotates
  the one compact sharing key, both long credentials and the TLS material,
  resets the compact cooldown and disconnects every remote client while keeping
  the listener, session id, checked devices and owner. Compact keys never expire
  on a timer; they stop working on Refresh, Stop, owner loss or crash. Refresh
  also invalidates an AI credential issued by compact enrollment.
- **Compact cooldown**: five failed compact proofs pause *new compact pairing*
  for 60 seconds. It never disconnects existing clients and never affects long
  keys; it survives an endpoint handover and is replaced on Refresh.
- **Share page**: the owner-only right-pane view (`s`/`p` or the sidebar's
  Share button) with the address, port, device checklist and explicit Start and
  Stop buttons. Opening the page selects nothing on the network; Start with an
  unsaved draft asks `Save and start` or `Cancel`, and Stop asks for a second
  confirmation. While active, checklist edits apply only on Save. A changed
  address or port asks for a second confirmation; a prepared endpoint is bound
  before the settings file is published, so a bind or persistence failure keeps
  the old listener, long keys and remote clients active with the draft retained.
  A successful handover disconnects old remote clients and issues fresh long
  keys. The active state shows its bound address, the one compact sharing key
  with its combined-access warning, and the two long keys in Long format;
  visible Copy and Show key buttons ask for OSC 52 copying or display a key as
  one soft-wrapped line when clipboard escapes are ignored. The **older host fields**
  (host name, fingerprint, CA certificate and the separate raw credentials) for
  a terminal that predates keys.
- **Connect form**: the remote terminal's memory-only page for a host address,
  port and one sharing key (the default Compact form opens a Human session; the
  Long view has a distinct Human key), with explicit Connect and Clear key buttons;
  Clear removes the complete key and keeps the endpoint. Opening the page does
  not dial a host. `Ctrl+A` switches it to the older host fields
  (address, port, CA certificate, fingerprint and human credential) for a host
  that predates keys. A wrong certificate or key is refused rather than
  trusted.
- **MCP pairing form**: the terminal's explicit action (`m` in the sidebar) to
  pair an endpoint's address and port. A Long `snx1` MCP/AI key saves after
  explicit consent. The compact sharing key is used to perform the
  user-initiated **AI enrollment** exchange, then save only the verified Long
  AI credential and host trust material into the owner-only **pairing file**
  after distinct save consent; the compact key itself is never written there.
  It never requests control or changes sharing. Add and Replace name the full
  endpoint in a separate confirmation; Enter enrolls, while Ctrl+S approves the
  save only when that confirmation can be displayed in full.
- **Endpoint**: one connected host. `Local` is this machine's core; each
  connected remote host is a separate endpoint with its own transport and
  grouping heading. A **session key** is an endpoint plus that host's device
  id, so equal paths or ids on two hosts cannot collide.
- **Remote endpoint**: the exact IP address and TCP port of a sharing session's
  listener. It, not a device path or device id, identifies a remote session.
- **Pairing file**: the MCP host user's private per-endpoint file
  (`mcp-peers.json`) with one paired host and MCP pairing credential per remote
  endpoint. Readable by its owner only; never an AI tool argument or tool result.
  The terminal's **MCP pairing form** writes it atomically, preserving every
  other endpoint; an existing file with unsafe ownership, mode or shape is
  refused rather than replaced.
- **Remote session**: one MCP server's connection to one remote endpoint, with
  its own device ids, control and history, separate from the local core and
  every other endpoint.
- **Docker LAN gate**: the test that runs a real host terminal and core beside
  real remote clients in two separate containers on a private internal bridge
  network, with a container-local PTY published through production
  `/dev/serial/by-id` discovery. It proves the software LAN path without a
  board or a real LAN; it runs locally and as a visible, non-required GitHub
  Actions check on GitHub-hosted runners, and it does not replace the
  **board gate** (real hardware and real LAN).
