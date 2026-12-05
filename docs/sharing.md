# LAN sharing: internal contract

This page documents the core contract used by the terminal's LAN sharing
controls, remote terminal, and remote MCP client. Sharing is **off by default**
and there is no network listener unless a local owner starts one.

## Lifecycle

1. A **local owner** connects over the Unix socket and calls `ShareStart` with
   one concrete `ShareBind` address and port and zero or more detected device
   paths. The supported human workflow is the terminal. Wildcard (`0.0.0.0`,
   `::`), multicast and broadcast addresses are refused. The core's local
   client kind is self-asserted; it does not authenticate the executable.
2. The core binds the listener synchronously. A bind failure is returned as an
   error and leaves sharing off; no session, credentials or listener exist.
3. The session lives only while that owner connection lives. Closing it,
   `ShareStop`, a core shutdown or a crash closes the listener, disconnects
   every remote connection and revokes the compact key and both Long credentials.
   Sharing is off until started again, with a fresh session id, compact key, CA,
   leaf certificate and Long credentials.
   The listener is bound with `SO_REUSEADDR`, so stopping and starting again
   with the same address and port is not blocked by a previous session's
   closing sockets.
4. Only the owner connection may check, uncheck, inspect or stop its active
   session. This is connection ownership, not terminal-process authentication:
   every program running as the laptop user is trusted and can impersonate a
   human client, access local serial, and start or change sharing. Other OS
   users cannot connect through the private per-user socket; paired remote
   clients can use only their role and checked-device permissions and cannot
   control sharing.

On either the Share page or Settings, saving a changed active endpoint asks for
confirmation because handover disconnects remote clients and issues fresh long
keys. Cancel leaves the effective share unchanged. The terminal binds and
prepares the replacement before publishing settings; a bind/preparation or
settings-publication failure keeps the old listener, keys and remote clients
and leaves the draft available for correction. Successful confirmation switches
to the prepared listener and revokes the old session.

## Pairing and roles

`ShareStart`, the owner-only `ShareRotateKeys`, and a successful
`ShareRebindCommit` endpoint handover answer with `ShareSessionInfo`; that
owner-response flow is the only one that returns the compact key and both Long
credentials together to the local owner. The separate intentional compact
AI-enrollment flow returns the existing session AI credential in an authenticated remote payload
after the exporter-bound proof, never a new credential.

The local `Hello` reply advertises `compact_sharing: true`. An older core omits
that additive capability (equivalent to `false`); a new client keeps ordinary
local operations usable but refuses key-bearing Start, Refresh and handover
requests **before sending them**. It asks for a matching core version rather
than starting a listener whose old owner reply lacks the required compact key.
Older clients can ignore the added Hello field. This local owner-capability
check does not change Long LAN authentication.

The owner reply (`ShareSessionInfo`) carries:

- `session_id` (random, 128-bit);
- `bind` (the actual bound `SocketAddr`, including the port when 0 was asked);
- `host`: `address`, `host_name` (the bind IP as text), `ca_cert_der_b64`, and
  `host_cert_fingerprint_sha256`;
- `human` and `ai`: two distinct random 256-bit Long credentials, each with its
  `PairingRole` (the Long path);
- `compact`: the one 128-bit compact sharing key, which grants both the
  `(human, session)` and `(ai, enroll)` capabilities.

Only the local owner receives this reply. Inside TLS a remote authenticates
either with one Long credential in a `RemoteAuth` frame or with the one-key
compact exchange; neither sends the owner reply and the compact proof carries
no Long credential.

### Long sharing keys

For the **Long format** the terminal bundles the existing values into one
copy-and-paste **long sharing key** per role:

```
snx1.<human|ai>.<base64url-nopad JSON>
```

The JSON payload carries `v` (format version), `r` (role), `h` (the host's TLS
name, which is its bind IP as canonical text), `c` (the CA certificate, base64
DER), `f` (the pinned leaf SHA-256, 64 lowercase hex) and `k` (that role's
credential). The address and port are entered by the receiving person and are
not in the key, so an endpoint can be paired with a host whose certificate the
key pins.

`SharingKey::parse` (in `serial-nexus-protocol`) is strict: at most
`MAX_SHARING_KEY_BYTES` (4096), ASCII with no inner whitespace, exactly three
dot-separated parts, version `snx1`, a known role, canonical unpadded base64url,
a bounded payload with no unknown fields, and every field validated as above.
`parse_for(role)` refuses the other role. Surrounding whitespace from a paste is
trimmed; a malformed, oversized, wrong-role or stale key is an error whose
message never contains the key or its credential.

Keys are session-only. They are derived from the session's host certificate and
credentials, so stopping or restarting sharing produces different keys and old
ones fail the TLS trust/pin check (or authentication). The wire protocol is
unchanged: a key only encodes values that `RemoteAuth` and the TLS pin already
use, so older hosts and clients keep working with the older separate fields.
The Share page's **Advanced** control still shows those fields on a new host.

Each session generates a fresh certificate authority and a leaf certificate
for the bind address. On the Long path a remote client must:

1. trust only the pairing CA (put it in its root store), verify the TLS name
   against `host_name`, and **additionally** compare the leaf certificate's
   SHA-256 with `host_cert_fingerprint_sha256`; a mismatch is a hard failure;
2. open the TLS connection and send `RemoteAuth { credential, protocol,
   client }` as the first length-prefixed frame. `client` is a display name
   only.

The server derives the role from **which credential matched** (constant-time
digest comparison). Nothing the client sends can select or upgrade a role. A
human credential gets `ClientKind::Human`; the AI credential gets
`ClientKind::Ai`. One human credential may pair several human clients
(several humans may write); the single AI credential may pair several AI
connections, but the engine's existing per-device rule still allows exactly
one local or remote AI to hold write control.

`RemoteAuthResult` carries the engine `client_id`, protocol, core version, the
role, the usual `Limits`, `max_frame_bytes` and `max_pending_writes`. It never
contains a credential.

## Wire format

The Unix socket keeps newline-delimited JSON and `MAX_MESSAGE_BYTES`. Remote
connections use length-prefixed JSON: a 4-byte big-endian length then that many
bytes, bounded by `MAX_REMOTE_FRAME_BYTES` (64 KiB). Zero or oversized lengths
close the connection. The owner control messages extend the existing `Request`
type:

| Request | Answer | Notes |
| --- | --- | --- |
| `ShareStart(ShareStartParams)` | `ShareStarted(ShareSessionInfo)` | owner only, one active session |
| `ShareStop` | `ShareStopped` | owner only |
| `ShareRotateKeys` | `ShareStarted(ShareSessionInfo)` | owner only; Refresh rotates all compact + long + TLS material, disconnects clients, keeps the listener |
| `ShareCheck(ShareDevicesParams)` | `Sharing(SharingSnapshot)` | owner only |
| `ShareReplace(ShareDevicesParams)` | `Sharing(SharingSnapshot)` | owner only, atomic whole-list replacement |
| `SharePrepare(ShareDevicesParams)` | `SharePrepared(SharePrepared)` | owner only, validates without changing |
| `ShareCommit(ShareCommitParams)` | `Sharing(SharingSnapshot)` | owner only, applies a prepared list |
| `ShareUncheck(ShareDevicesParams)` | `Sharing(SharingSnapshot)` | owner only, revokes now |
| `ShareStatus` | `Sharing(SharingSnapshot)` | owner only; `active: false` when off |

`SharingSnapshot` has no secrets. Remote requests reuse `Request`, except that
`Hello` and every `Share*` request are refused. `Ping`, `ListDevices`, `Open`,
`Close`, `Read`, `Write` and `Status` are authorized on the request itself.

## Authorization

### Local trust boundary

All programs running as the laptop user are trusted. The Unix socket restricts
connections to that user's effective UID, but does not distinguish the
terminal from another same-UID program. `Hello.client.kind` is supplied by the
client, not OS-attested. Therefore a same-user program can impersonate the
terminal, access local serial, and enable/modify sharing. The terminal is the
supported human control path; its controls are not a security boundary against
the same user. This trust does not extend to another local OS user or to an
unpaired remote client. Remote access still requires authentication on the
path used: the Long path verifies the host CA/pin and the credential's role;
the Compact path verifies the exporter-bound mutual proof for the claimed
capability. Both enforce the session's checked-device allowlist.

- **Allowlist.** The checked list is an in-memory, session-scoped map of
  canonical device path to `DeviceIdentity`. A device may be checked when it is
  enumerated now or already open in the core; it does not need to stay open.
- **Identity.** `DeviceIdentity` internally records the node's
  `(st_dev, st_ino, st_rdev)` and link count plus an `O_PATH` descriptor that
  pins the node, captured when checked. The protocol uses two distinct opaque
  generation-token forms: discovery returns an `snx-*` token, while an open
  device or sharing snapshot returns an `identity-*` token. They identify the
  same pinned node through separate APIs and are not interchangeable; sharing
  requests accept either only when it matches the current pinned discovery
  entry. A new capture gets fresh tokens, so a recycled inode cannot inherit
  the old selection.
  The node is revalidated on `Open`, `Read`, `Write`, `Status`, `Close` and on
  the open itself: the serial descriptor's `fstat` and canonical path must
  still be that node, and the pinned node's link count must still equal the
  captured value (so an added hard link also expires it).
  A changed node or an unplug expires the entry: access stops at once and
  attached remote clients receive `DeviceClosed`. The expired path remains as
  a non-authorizing tombstone, retaining its pinned descriptor, until the next
  `ShareCheck` prunes it, the owner unchecks it, or the session ends. An
  ordinary last-detach close keeps the checked entry (the pinned node proves it
  is the same device), so reopening the same device does not need a recheck. Expired entries are not "checked", are not listed, and
  never grant access; an explicit `ShareCheck` with a live identity is required
  again.
- **Every operation.** `ListDevices` is filtered to checked devices. Remote
  requests for other device ids or paths fail with `PermissionDenied`,
  `NotFound` or `NotAttached`; they are not merely hidden from a UI. Events are
  filtered per remote connection against the allowlist, so unchecked devices
  never appear in device output, writes, client/control events or history.
- **Write control.** Remote AI writes go through the engine's existing control
  rule (`ControlHeld` without control); humans write without control. Control
  is shared across local and remote clients on the same device.
- **Unchecking.** `ShareUncheck` removes the entry, detaches every remote
  client from that device, releases any control it held, fails its pending
  waited writes and bumps the device's write generation so queued but not yet
  started remote commands are dropped by the writer. Local clients and other
  shared devices are untouched. A write already in progress can still finish or
  partially reach the device; there is no rollback and no automatic replay.
- **ShareStatus when off.** With no active session, `ShareStatus` returns the
  inactive snapshot to a same-UID local client; when a session is active, only
  its owner connection may inspect it. A different same-UID process can claim
  human kind when creating its own connection and is trusted under this model. `ShareStop` when off returns `was_active: false`.
- **Owner loss / stop.** The listener is closed, every remote socket is shut
  down and every device's write generation is bumped, so queued but not yet
  started remote writes are dropped, including writes from clients that have
  since detached (a write already in progress may finish). Remote waits fail and the client reports uncertainty
  (`ClientError::WriteUncertain` / `may_have_reached_device: true`); nothing is
  retried.

## Bound resources

- `MAX_REMOTE_FRAME_BYTES` per frame in either direction. An answer that cannot
  fit becomes a request-level `BadRequest` ("response too large"), not a
  dropped connection; a successful waited write is trimmed and stays a
  successful `WriteResult`, never an error.
- A bounded per-device remote write queue (64 accepted remote writes). A full
  queue answers `LimitExceeded` before accepting bytes, so a slow device cannot
  accumulate
  unbounded work from any client.
- TLS handshake deadline (`share_handshake_timeout`) and Long pairing deadline
  (`share_auth_timeout`). Shared first-frame admission is bounded by the earlier
  of that configured timeout and five seconds from TLS completion: a silent or
  partial peer has not yet selected a format. This intentionally caps admission
  even when the Long timeout is configured above five seconds; it does not wait
  for a late frame to decide whether a peer was Compact. After classification,
  Compact uses the remainder of its absolute five-second exchange window and
  Long retains the remainder of its configured deadline. A shorter configured
  admission timeout is an earlier refusal, never an extension of Compact's
  five-second maximum. Credentials, TLS trust and Long frames are unchanged.
- At most `share_max_connections` connections, counting peers still
  handshaking; beyond that, new TCP connections are closed immediately.
- At most `share_max_pending_writes` concurrent waited writes per connection;
  a request over the limit is refused before its bytes are accepted.
- At most `MAX_SHARED_DEVICES` checked devices per session.
- The engine's existing `read_max_lines` and `write_max_timeout` still bound
  result sizes and waits.
- Each remote connection has a bounded event queue (1024 messages). A peer
  that falls behind loses events rather than growing core memory or blocking
  local clients; it can re-read history through `Read`.

## Local compatibility and terminal gateway

Local core clients keep the Unix socket, framing, hello, open/join, control,
history, close and grace-period behavior. The UID check, per-user socket and
one-core-per-user lock separate OS users; they do not isolate same-UID
programs. The foreground terminal hosts a bounded/versioned per-user MCP
gateway. All MCP calls, including calls to paired remote endpoints, use this
gateway; one upstream core or remote client is kept per MCP session and
endpoint. MCP exposes no sharing administration. Local MCP needs a running
terminal but not an active LAN share. A second supported terminal exits clearly.
On terminal/gateway exit its local MCP clients and outgoing remote MCP clients
disconnect, its owner connection stops its share, inbound remote clients are
closed, and the credentials are revoked. A new share is opt-in and generates
fresh credentials. The gateway is a supported routing/lifetime rule, not a
security boundary against trusted same-UID programs.

## Test seams

The nondefault `test-hooks` feature exposes `#[doc(hidden)]` process-wide
seams so automated tests can exercise real authorization paths
deterministically. Production code never installs them. They fall into four
groups: replacing discovery or the I/O implementation, pinning the compact
host nonce/exporter transcript, pausing a teardown or activation window, and
injecting a fault (an identity-lookup stall, a post-preparation `LimitExceeded`
refusal, a failed cleanup spawn) or observing an asserted emission such as the
cleanup diagnostic. Featureless release and Docker gate binaries contain none
of them:

- `enumerate::install_port_lister`: makes an existing real device node appear
  in detection, so a checked-but-never-opened device can be shared and opened
  remotely. Authorization still captures and validates the real node, the
  real open, and the same allowlist/identity checks.
- `device::install_serial_factory`: after the real device is opened and its
  identity validated, replaces only the read/write implementation. Because
  that adapter returns before `flock`, `TIOCEXCL` and termios configuration,
  a factory-backed test proves engine behaviour but not those physical
  effects; §12 #21h uses a real PTY with no factory for exactly that reason.
  Tests also use it to fail after a known prefix and prove uncertainty
  reporting and no replay.
- `share::compact_test_hooks`: pins the host nonce or omits the exporter from
  the transcript for the replay/no-exporter control. It never weakens a
  production path unless an in-process test installs it.
- `engine::lifecycle_test_hooks`: pauses the claim-and-detach, connection-slot
  and activation windows, injects the test-only refusals and cleanup failure,
  and observes registration/order/diagnostic results so tests can assert the
  serialized locks and the reported failure without a back door into
  production behaviour.

`crates/serial-nexus-core/tests/seams.rs` serializes the device seams;
`crates/serial-nexus-core/tests/lifecycle_pause.rs` serializes the lifecycle
pauses. The compact hook is compiled only with the nondefault `test-hooks`
feature and is used by its own test binary and by the separately named Docker
replay fixture; ordinary gate and release binaries are featureless. They are
test infrastructure, not a configuration surface. The owner-only
`ShareRebindPrepare`, `ShareRebindCommit` and `ShareRebindCancel` requests
remain the endpoint-handover operations; `ShareRotateKeys` is Refresh.

## Security regression coverage

These tests cover the security and lifecycle invariants implemented by the
core and terminal. The real-hardware acceptance procedure is documented in
[`board-gate.md`](board-gate.md).

- **Remote list/event visibility of a replacement.** Discovery and event
  filtering now require the exact open device instance to have been authorized
  for sharing (`Device.shared`, set at open, at check, and when sharing
  starts), not merely a path present in the allowlist. Tests:
  `an_unchecked_entry_does_not_leak_events_for_a_later_instance`,
  `a_replacement_at_the_same_path_does_not_inherit_authorization`,
  `a_checked_device_survives_an_ordinary_close_and_reopen`,
  `a_checked_but_never_opened_device_rejects_a_recycled_node`.
- **Queued remote writes from detached clients.** Each device has a remote-write
  generation; uncheck, stop and owner loss bump it, and the writer drops any
  queued remote command with an old generation, independent of whether its
  client is still attached. Local queued writes are unaffected. Tests:
  `queued_writes_from_a_detached_remote_client_are_revoked`,
  `stopping_sharing_drops_queued_remote_writes_before_the_writer_gets_them`,
  `a_slow_remote_peer_hits_the_bounded_serial_queue_and_queued_work_is_revoked`.
- **Oversized waited-write answer.** A successful waited write is trimmed to a
  frame-safe budget and stays a successful `WriteResult` (never downgraded to
  an error), preserving write-outcome semantics. Test:
  `an_oversized_waited_write_answer_stays_a_successful_write`.
- The incremental frame decoder handles two valid pipelined frames without
  mistaking them for one oversized frame (`two_pipelined_frames_are_not_mistaken_for_one_oversized_frame`).
- **Stop/enqueue race.** `share_gate` (an `RwLock`) serializes stop/revocation
  with remote write admission; a write admitted concurrently either queued
  before the epoch bump (and is dropped) or waits and then sees the stopped
  session. Test: `a_remote_write_cannot_be_admitted_after_stop_begins`.
- **Unchecked-device discovery.** Open-device discovery requires the instance's
  share marker *and* current-session allowlist membership; uncheck and every
  new/stopped session clear the markers. Test:
  `unchecked_and_new_session_devices_are_not_discoverable`.
- **Waited-write size and TLS framing.** Responses are trimmed to the serialized
  frame budget, and the TLS transport flushes bounded chunks before a valid
  near-limit write answer can be lost. Tests:
  `many_empty_waited_lines_keep_a_successful_write`,
  `near_limit_waited_write_answers_survive_the_tls_send`, and
  `zero_write_recovery_never_duplicates_plaintext`.
- **Write-attempt observability.** The serial test seam records failed attempts
  and verifies that recovery writes only the unaccepted remainder.

## Client adapter

`serial_nexus_client::RemoteClient` is the client-facing production remote
adapter used by both the terminal and MCP server. On the Long path it performs
the session-CA and pinned-leaf checks; on the Compact path it verifies the
exporter-bound host proof without a key-borne CA/pin. After authentication it
exposes `list_devices`, `open`, `close`, `read`, `write_bytes`, `status` and
`subscribe`; callers do not re-implement TLS.

## Board gate

`docs/board-gate.md` is the coordinator's real-hardware, real-LAN acceptance
procedure (no flashing). It runs the ignored `board_gate` integration test
against a real STM32 and one concrete LAN address: local open, sharing start,
remote pair/list/join/read, optional probe and echo, uncheck revocation, and
local access after stop.

## Not covered here

- mDNS, NAT traversal, non-Linux platforms and hardware behaviour.
- PTY fixtures are not enumerated by the real `enumerate::list_ports`, so most
  sharing tests open a PTY in the core first. The injected-lister test covers
  the checked-but-never-opened enumerated path; the production rule
  (enumerated **or** open) is unchanged.

## Compact pairing keys (default display)

The Share page shows **one compact sharing key** by default, exactly **22
characters** of the Bitcoin base58 alphabet
(`123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz`), encoding
exactly 16 bytes (128 bits) of `ring::rand::SystemRandom` output. The encoding
is a fixed-length big-endian integer in base 58, left-padded with `1`; the
parser refuses any other length, padding, grouping, case folding or
non-alphabet character. It never repairs a key. The compact key is **not** a
truncated `snx1` long key.

The one key deliberately grants two capabilities: it opens a **Human
session** from the Connect form, and enrolls an AI peer from the MCP pairing
form. Anyone who has the key can do both, and because the proof is a
symmetric shared secret, can impersonate this host to another holder of the
same key. The Share page therefore renders a mandatory combined-access warning
in the same panel and frame as the key, above it and its Copy/Show controls.
The warning is not a dismissible notice and remains while the key can be
copied. It also states that an AI enrollment hands out the session's long AI
credential, which keeps working until Refresh keys, endpoint handover or Stop
sharing.

Select **Format: Compact / Long** on the Share page to show the two distinct
long `snx1` keys instead. The long path still authenticates each role with its
own credential and pins the host CA and leaf; the compact and long formats
never cross-parse or downgrade into each other. A build with
`--no-default-features` (the `compact-keys` feature off) hides compact-key
presentation and defaults to the long format. Each format has visible **Copy**
and **Show** actions; Copy always copies the exact ungrouped 22 characters (or
the whole long key), and Show prints the key as one selectable soft-wrapped
line when OSC 52 is unavailable. The compact key appears only on the Share page
and in the two pairing forms; it is never written to settings,
`mcp-peers.json`, logs, notices, error strings, device output or test proof
artifacts.

### Wire protocol

A compact key authenticates a mutual HMAC-SHA256 proof inside the existing
TLS 1.3 connection on the same listener; no new port or transport is added. The
compact path does not use a key-borne CA or certificate pin: the exporter-bound
host proof is its authentication, and the long `connect_to` path never reaches
that private verifier.
Envelope version is **2**, and the transcript label is
`SNX2-COMPACT-AUTH-v2`, so a mixed v1/v2 pair fails closed rather than
mis-deriving. The first length-prefixed JSON frame selects the path by a
top-level `cx` key:

```
C→H  {"cx":"h","v":2,"role":"human"|"ai","purpose":"session"|"enroll",
      "nc":"<16B canonical unpadded base64url>","name":"<≤64 chars>"}   ≤ 512B
H→C  {"cx":"c","v":2,"ns":"<16B>"}                                      ≤ 256B
C→H  {"cx":"p","v":2,"tag":"<32B>"}                                     ≤ 256B
H→C  {"cx":"r","v":2,"tag":"<32B>","payload_b64":"<canonical base64url>"} ≤ 8KiB
H→C  {"cx":"e","v":2,"code":"paused"|"refused"|"unsupported",
      "retry_after_seconds":<0..3600, paused only>}                     ≤ 256B
```

Every compact struct is `deny_unknown_fields`; duplicate keys, unknown fields,
a wrong `v`, non-canonical base64url, wrong field lengths or an over-bound
frame close the connection. A compact frame is never retried as a legacy
`RemoteAuth`, and the compact path never falls back to `snx1`. A top-level `cx`
after authentication is fatal on both authenticated paths.

Derivation (`HKDF-SHA256` + `HMAC-SHA256`, `ring`):

```
cap_salt = "SNX2 compact capability v1" || role || purpose
prk      = HKDF-Extract(cap_salt, key)
k_c2h    = HKDF-Expand(prk, "client-to-host", 32)
k_h2c    = HKDF-Expand(prk, "host-to-client", 32)
ekm = TLS1.3 exporter("EXPORTER-Channel-Binding", context="", 32)
transcript = "SNX2-COMPACT-AUTH-v2" || role || purpose || nc || ns || ekm
client_tag = HMAC-SHA256(k_c2h, transcript)
host_tag   = HMAC-SHA256(k_h2c, transcript || client_tag || SHA-256(payload))
```

The capability is the one the client **claims** and the host verifies exactly
once against its one stored key. The claim is not a privilege boundary: the key
grants both allowed capabilities. Role and purpose are in both the extract salt
and the transcript, so a proof made for one capability never verifies for the
other. The client verifies `host_tag` before parsing or trusting any payload.
TLS 1.3 is required on both ends; the compact client disables session
resumption.

### Capabilities and enrollment

| claimed capability | outcome |
| --- | --- |
| `(human, session)` | normal human remote session |
| `(ai, enroll)` | the host's `PairedHost` + the session's normal AI `PairingSecret`; no device access |
| `(human, enroll)` | refused before any key work |
| `(ai, session)` | refused before any key work |

The compact Human form connects directly with the entered address and port.
The same key in the **MCP pairing form** performs an explicit, user-initiated
enrollment exchange, validates the authenticated host address, CA and pin, and
asks for distinct save consent in a wrapped Add/Replace endpoint confirmation
before writing the owner-only `mcp-peers.json`. Ctrl+S confirms the save;
held or queued Enter never saves, and an undisplayable confirmation disables
saving. Only the normal long AI credential is stored; the
compact key never is. Enrollment alone grants no device access; the saved long
credential still follows the normal AI authentication and per-device control
rules. The MCP server and the long `snx1` path are unchanged, and a long AI key
pasted into the same form still saves without dialing.

### Refresh keys

**Refresh keys** is a separate Share-page button (keyboard and mouse). Its
confirmation names the one sharing key, both long credentials and the TLS
material. It then rotates the compact key, **both** long credentials and the
TLS CA/leaf material, resets the compact cooldown, disconnects every remote
client (including pending connections), and releases their device occupancy,
while keeping the same listener, session id, bind, checked devices and owner.
A failed generation or a definite error changes nothing and keeps the old
session. An unknown outcome stops sharing rather than showing stale keys. A
prepared endpoint handover is invalidated by a Refresh. Compact keys do not
expire on a timer; they stop working on Refresh, Stop, owner loss, core
shutdown or crash. Refresh also invalidates an AI credential issued by compact
enrollment.

Endpoint handover keeps the compact key and the cooldown state, rotates both
long keys and TLS material, and disconnects clients. A failed or cancelled
handover keeps the old listener, keys and clients.

### Rate limiting

Five failed compact proofs pause **new compact pairing** for 60 seconds. The
counter is shared by both capabilities and every peer. A paused attempt neither
counts nor extends the pause, and expiry is lazy (no timer thread). Existing
sessions, long-key pairing, device I/O and the owner are unaffected. The pause
state lives with the compact key, survives endpoint handover, and is replaced on
Refresh. Any LAN peer can deliberately burn five attempts and delay new compact
pairings; this is accepted because it never affects existing clients or long
keys, and 128-bit keys make guessing pointless.
### Security notes (also accepted residual risks)

- A compact key is a **group pre-shared secret**, not a host identity. Any
  holder of a compact key can impersonate the host to another holder of the
  same key. The long key's CA + certificate pin is the independently
  authenticated host option and remains available.
- A **rogue AI enrollment** can give a victim a rogue host's CA and pin. That
  saved trust has **no expiration**: the legitimate host's Refresh, Stop or
  restart does not revoke it. It keeps working until the person deletes or
  re-enrolls that peer entry. A PAKE would not remove this; only the long-key
  host identity does.
- The compact key names no host. Pasting it with the wrong address reaches a
  host that cannot prove the key; the client refuses, and the wrong host gains
  only a verifier, never the key. The 128-bit entropy makes offline guessing
  infeasible.
- Compact keys are memory-only on the host and in the terminal. Removing a key
  from memory is best effort in Rust.
