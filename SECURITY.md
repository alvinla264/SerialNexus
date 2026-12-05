# Security policy

## Reporting a vulnerability

Please report suspected security vulnerabilities privately through GitHub
Security advisories for
[alvinla264/SerialNexus](https://github.com/alvinla264/SerialNexus): open the
repository's **Security** tab and choose **Report a vulnerability**. Do not open
a public issue, discussion or pull request for a suspected vulnerability, and do
not attach live pairing credentials, tokens or device data.

A useful report includes:

- the affected component (core, terminal, MCP server, client library or LAN
  sharing) and the exact commit you tested;
- your Linux distribution and how the component was built or installed;
- steps to reproduce, the expected and actual behavior, and the impact you
  believe the issue has;
- any suggested fix or mitigation, if you have one.

## Scope and trust model

SerialNexus runs serial devices for one local OS user. The following are in
scope:

- the core's Unix socket, local client protocol and device access rules;
- the terminal's MCP gateway;
- the opt-in LAN sharing listener, TLS host verification, pairing credentials,
  role handling and checked-device allowlist;
- the human terminal and the MCP server;
- packaging and build configuration that affects the shipped binaries.

The same-user trust model is intentional, not a vulnerability: programs running
as the laptop user are trusted and can impersonate the terminal or client,
access local serial devices, and start or change LAN sharing. The private Unix
sockets exclude other local OS users, but they are not an isolation boundary
between programs owned by the same user. Unpaired remote clients and other OS
users are outside that trust and should not be able to access devices or change
sharing.

### Compact pairing keys

The default 22-character **compact sharing key** is a group pre-shared secret,
not an independently authenticated host identity. **One key deliberately grants
both capabilities**: it opens a Human session and enrolls an AI peer. Anyone who
has it can do both. Any holder can also impersonate the host to another holder
of the same key, in either capability. A rogue enrollment can persist in a
victim's `mcp-peers.json` after the legitimate host refreshes or stops; it has
no expiration until that entry is deleted. These are accepted, documented
limitations of the compact design, not vulnerabilities.

An AI enrollment returns the session's normal **long AI credential**. That
credential can be used without the compact key from the enrolling machine, and
keeps working until Refresh keys, endpoint handover or Stop sharing. Extra
enrollments confer no extra authority; the owner may not see that a holder
enrolled.

The long `snx1` keys' CA and certificate pin remain the option for an
independently authenticated host; the compact and long formats never
cross-parse. Five failed compact proofs pause new compact pairing for 60
seconds; any LAN peer can trigger that pause, which never affects existing
clients, long keys or device I/O. Compact keys are memory-only, and best-effort
zeroisation is not a guarantee. See
[LAN sharing](docs/sharing.md#compact-pairing-keys-default-display).

Linux is the only supported platform. There is no tagged release yet; please
report against `main` or the exact commit you tested and include its hash.

## What to expect

Reports are handled on a best-effort basis by the maintainer. This project does
not promise a response time, a fix deadline, a bug bounty or public credit.
Please give the maintainer time to investigate and fix the issue, and coordinate
public disclosure through the advisory rather than publishing details first.
