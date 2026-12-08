# Installation and device behavior

SerialNexus is pre-1.0. This tree is the planned v0.1.0 release, but no tag or
GitHub release exists yet. Linux is the only supported platform. See
[Verification status](#verification-status) for what has and has not been
tested, and [SECURITY.md](../SECURITY.md) for private vulnerability reporting.

## Installing

### Prerequisites

- **Linux.** This is the only supported platform. The core uses a Unix socket
  and `SO_PEERCRED` uid checks, reads `/dev/serial/by-id` and
  `/sys/class/tty`, and talks to ports through `serialport`. macOS and Windows
  are not supported.
- **A serial adapter** (or an on-board port) and access to it: see
  [Linux serial permissions](#linux-serial-permissions).
- **Rust 1.85 or newer** to build from source, or **Nix** with flakes enabled
  to use the flake.
- Linux header/tooling for `serialport` is not needed: this workspace builds
  it with `default-features = false`, so no `libudev` is required.

### Linux serial permissions

A serial port belongs to the `dialout` group on Debian and Ubuntu, `uucp` on
Arch, and a distro-specific group elsewhere. Add your user to it, then log out
and back in:

```sh
ls -l /dev/ttyUSB0                 # who owns the device
sudo usermod -aG dialout "$USER"   # Debian/Ubuntu
# sudo usermod -aG uucp "$USER"    # Arch
id -nG                             # confirm the group after logging in again
```

On NixOS the same in `configuration.nix`:

```nix
users.users.<name>.extraGroups = [ "dialout" ];
```

Everything runs as your user; no root, setuid or system service is involved.
The core itself never needs the port to be world-writable, and the socket
directory is private (0700, socket 0600).

### Cargo

```sh
cargo build --release
# target/release/serial-nexus-{core,mcp,terminal}
```

To put all three on `PATH`, install them next to each other:

```sh
cargo install --path crates/serial-nexus-core
cargo install --path crates/serial-nexus-mcp
cargo install --path crates/serial-nexus-terminal
```

They land in `~/.cargo/bin` together, so a client installed this way finds its
core as a sibling. A single `cargo build --release` is also fine: the clients
look for `serial-nexus-core` next to themselves and on `PATH`, and the second
client to start reuses the running core.

### Nix

The flake builds `serial-nexus-core`, the MCP server (`serial-nexus-mcp`), the
human terminal (`serial-nexus-terminal`), and a `default`/`serial-nexus` package
containing all three. Use `.` instead of the GitHub URL inside a checkout.

```sh
nix run github:alvinla264/SerialNexus  # the human TUI (default)
nix run github:alvinla264/SerialNexus#serial-nexus-mcp  # MCP server over stdio
nix run github:alvinla264/SerialNexus#serial-nexus-core -- --help
nix build github:alvinla264/SerialNexus  # ./result/bin/serial-nexus-{core,mcp,terminal}
nix profile install github:alvinla264/SerialNexus  # all three on PATH
nix develop  # cargo, rustc, rustfmt, clippy
```

Local checkout: the same with `.` instead of `github:alvinla264/SerialNexus`
(`nix run .`, `nix build .#serial-nexus-mcp`, ...). The flake supports
`x86_64-linux` and `aarch64-linux`. `nix flake check` builds and checks the
current system only; `nix flake check --all-systems --no-build` evaluates every
system without building it. Building for the other architecture needs a native
builder or an emulator.

The client package is built against the `serial-nexus-core` it ships with:
the flake compiles that store path in as `SERIAL_NEXUS_CORE_DEFAULT` (see
[Auto-start and packaging](clients.md#auto-start-and-packaging)), so the
terminal, and MCP on its direct local route, start the matching core. No
separate core install is needed; set `SERIAL_NEXUS_CORE` to use a different
one.

## Running

Start the foreground terminal when you want the human view; an AI host can do
local serial work without it. Every call to a paired remote host goes through
the terminal's gateway.

- **The core has no service.** The foreground terminal starts it detached
  (own session, stdio discarded) on the standard per-user socket; the core exits
  30 seconds after its last client disconnects. A local MCP call with no
  terminal running starts the same core the same way. The terminal also hosts
  the local MCP gateway, which local MCP prefers whenever it is listening. MCP
  never dials remote endpoints directly, and it never reaches the local core
  after a gateway that answered has failed.
- **One core per user.** Clients racing to start it still end up sharing one.
  `SERIAL_NEXUS_SOCKET` (or `--socket`) in a fresh parent directory isolates a
  second core for testing; the lock is `core.lock` in that directory, so two
  sockets in one directory still mean one core.
- **Stopping.** Close the terminal (`Ctrl+Q`) to stop its share, disconnect the
  local and outgoing remote MCP sessions it hosts, and release its core
  connection. Remote MCP calls then need the terminal again; a local MCP session
  that started its own core connection keeps working, and a new local call
  re-selects a route. The core goes away after its grace period when no clients
  remain. To stop it sooner, terminate `serial-nexus-core`; devices close and
  attached clients see the connection end.
- **Human access.** Run `serial-nexus-terminal` whenever you want: it lists the
  same devices as the AI, joins an open one at its active baud, follows the live
  stream from then on, and can always write. It does not replay earlier
  history; the AI's `read` tool does.
- **AI access.** Configure your MCP host with `serial-nexus-mcp` (below). One AI
  client per device may write; others join read-only.

## Behaviour and defaults

All core defaults are bounded and reported to clients in the `hello` response
(`Limits`), so client tools and docs never hard-code different numbers. Gateway
IPC is separately versioned and bounded; all programs running as the laptop
user are trusted, while different OS users remain excluded by the private
sockets.

| Setting | Default | Notes |
| --- | --- | --- |
| Baud | `115200` | Used when a new device is opened without a rate. |
| Framing | 8N1, no flow control | Baud rate is the only configurable serial setting. |
| Core exit grace | 30 s | The core exits 30 s after its last client disconnects. |
| AI control idle expiry | 5 min | Any request from the holder on that device refreshes it. |
| History | 2000 lines / 256 KiB per open device | In memory only; discarded when the device closes. Drops are counted and reported. |
| Read lines | 50 default, 2000 max | The AI chooses per call. |
| Write wait | 1000 ms default, 30 s max | The AI chooses per call. |
| Core socket | `$SERIAL_NEXUS_SOCKET`, else `$XDG_RUNTIME_DIR/serial-nexus/core.sock`, else `$TMPDIR/serial-nexus-<uid>/core.sock` | Directory 0700, socket 0600, peer uid checked. |
| Terminal gateway socket | `$SERIAL_NEXUS_GATEWAY_SOCKET`, else `$XDG_RUNTIME_DIR/serial-nexus/gateway.sock`, else `$TMPDIR/serial-nexus-<uid>/gateway.sock` | Per-user IPC, socket 0600, same-UID peer checked; terminal lifetime. |

Device rules:

- **Opening.** The first opener chooses the baud rate. A later client may join
  with no rate (the active rate) or the same rate; a different rate is rejected
  with `BaudConflict` and the active rate in the error details. Paths are
  resolved (`fs::canonicalize`) before lookup, so a symlink such as
  `/dev/serial/by-id/...` and `/dev/ttyUSB0` name the same open device, and
  discovery canonicalizes `by-id` aliases so each device is listed once.
- **Closing.** The last client disconnecting closes the device and releases its
  rate. For a local close, accepted writes drain and the serial file is released
  before `DeviceClosed` is reported, so immediate reopen is a drain barrier.
  Remote close returns before asynchronous drain and is not a release barrier;
  see [the client and interface guide](clients.md#remote-lan-transport).
- **Write control.** One AI client per device may write. It asks for control
  with `open(..., request_control = true)`. If another AI holds it, the open
  succeeds read-only and reports the holder; the holder is also told via a
  `ControlDenied` event. Writing without control fails with `ControlHeld`.
  Human clients may always write and never take control.
- **Expiry.** Control expires after 5 idle minutes. The holder calls `open`
  again (same call, `request_control = true`) to reclaim it. When the holder
  disconnects, control is released immediately.
- **History.** Device output and AI/human writes are kept, labelled by source,
  in a bounded per-device buffer. New joiners can read it. Invalid UTF-8 keeps
  its bytes internally and appears as U+FFFD in text.
- **Lines.** `read` returns the newest lines across device output and
  AI/human writes in arrival order, and includes the open partial tail (marked
  `partial`) in its chronological place. A `write` optionally waits for
  device-output lines received after the write, returning early when enough
  arrive (including a partial tail that started after the write) or returning
  what arrived plus the current partial tail on timeout. Writes send exactly
  the supplied bytes; no line ending is added.
- **Failures.** An unplugged or failed device is closed and every attached
  client gets `DeviceClosed`. Reconnecting is manual.
- **Ordering.** Writes from all clients are serialized in arrival order; bytes
  from two writes never interleave. Multiple devices are independent, including
  their control timers and history. A write that waits for response lines does
  not block other requests, live events or disconnect handling on the same
  connection. Waited writes still enqueue synchronously in arrival order; only
  waiting for their response lines is offloaded.
- **Response bounds.** Reads and waited writes keep the newest lines that fit a
  96 KiB text budget and report `truncated`; a response is never allowed to
  exceed the IPC frame limit or drop the connection. Incoming frames are read
  with a hard byte bound, so an unfinished line cannot grow memory without
  limit.

## LAN sharing and remote terminals

Sharing is off by default and needs no configuration until it is used. Nothing
listens on the network until the human terminal starts a session for one
concrete address. The same-user trust model applies: any program running as
your user can start or change sharing, so run only trusted software as that
user. The path between two physical computers has not been verified; the
automated sharing tests use loopback TLS (see
[Verification status](#verification-status)). The human terminal is the owner:
open the Share page from the sidebar's Share button (or `s`/`p`), set a
concrete IPv4 or IPv6 address and port, tick the devices to share, then use the
page's explicit Start sharing button. Opening the page never starts a listener.
See
[Sharing devices on the LAN from the terminal](clients.md#sharing-devices-on-the-lan-from-the-terminal)
for the controls.

The Share page shows **one 22-character compact sharing key** by default,
with a mandatory warning in the same panel: this one key lets a Human client
connect **and** enrolls an AI peer; anyone who has it can do both and can
pretend to be this host. An AI enrollment also receives this session's long AI
credential, which keeps working until Refresh keys, endpoint handover or Stop
sharing. Compact authenticates the host with an exporter-bound mutual proof,
not a key-borne CA or pin.

- The same key goes into another terminal's Connect form (with the host address
  and port) to open a **Human** session, or into the local terminal's MCP
  pairing action (`m` in the sidebar) to **enroll an AI peer**. The MCP form
  performs a real, user-initiated enrollment and then asks for distinct save
  consent on a wrapped Add/Replace endpoint confirmation. Ctrl+S approves the
  owner-only `mcp-peers.json` save; repeated Enter never saves. Only the long AI
  credential is saved, never the compact key.
- The **Long format** shows one Long `snx1` key per role. Its CA
  and pinned leaf independently authenticate the host. The compact and long
  formats never cross-parse.

Treat the key as a password. Do not paste it into shell history, a
repository, an issue or a tool call. Keys and credentials are per sharing
session: stopping or restarting sharing invalidates the old ones, new ones must
be paired, and an old key fails rather than connecting insecurely. Select the
Share page's **Advanced** control to show the older separate fields when a
terminal predates keys.

**Exposure.** The listener exists only on the chosen address, and only while
the terminal that started sharing is running. Firewall rules and router/NAT
configuration decide who can actually reach it; forwarding a port can expose it
outside the LAN. Prefer loopback (`127.0.0.1` or `::1`) for same-machine use and
a trusted LAN address only when another device must connect.

**Unplug and revocation.** Unchecking a device while sharing revokes remote
access immediately; unplugging it, or replacing it at the same path, clears its
checkbox and requires a recheck. A write already in progress may finish, and a
write whose answer is lost is reported as uncertain: nothing is retried or
rolled back.

## Verification status

What has been checked for this release:

- the workspace's automated tests on Linux, using PTY-based simulated serial
  devices and loopback TLS for LAN sharing;
- the x86_64-linux Nix package, built and checked locally;
- local serial I/O with an STM32 Nucleo board through the terminal.

What has not been verified:

- the sharing path between two physical computers, or a real LAN peer. The
  automated sharing tests use loopback TLS on one machine;
- aarch64-linux at runtime. The flake declares `x86_64-linux` and
  `aarch64-linux`, but a build or evaluation for the other architecture is not
  proof that it runs there;
- platforms other than Linux, which are not supported.

This is a draft for the planned first release; it is not a tag, a GitHub
release or a stability promise. See the
[draft v0.1.0 release notes](release-notes-v0.1.md).
