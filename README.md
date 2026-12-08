# SerialNexus

Copyright 2026 Alvin La. Licensed under the [Apache License, Version 2.0](LICENSE).

SerialNexus lets AI clients and humans share serial devices through one local
core. The core owns each device; the MCP server gives AI hosts tool access, and
an interactive terminal lets a human observe and type without taking AI control.
Linux is supported; macOS and Windows are not currently supported.

SerialNexus is pre-1.0. This tree is the planned v0.1.0 release, but no tag or
GitHub release exists yet. See the
[draft v0.1.0 release notes](docs/release-notes-v0.1.md).

![SerialNexus terminal showing the device sidebar beside a live serial stream](docs/terminal-screenshot.png)

*The terminal connected to an STM32 Nucleo board: devices on the left, live serial output on the right.*

## Table of contents

- [Quick start](#quick-start)
  - [Nix](#nix)
  - [Cargo](#cargo)
  - [Connect an AI host](#connect-an-ai-host)
- [How it works](#how-it-works)
- [Security and trust](#security-and-trust)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Quick start

You'll need access to your serial device. See [Linux serial permissions](docs/getting-started.md#linux-serial-permissions)
if opening it fails with a permission error. The foreground terminal starts the
core automatically; no separate service is needed. An AI host can also work
without the terminal: a local call then starts the same ordinary per-user core
itself. A paired remote host always needs the terminal's gateway.

### Nix

With Nix flakes enabled, start the human terminal directly:

```sh
nix run github:alvinla264/SerialNexus
```

### Cargo

With Rust and Cargo installed, clone and build the workspace:

```sh
git clone https://github.com/alvinla264/SerialNexus.git
cd SerialNexus
cargo build --release
./target/release/serial-nexus-terminal
```

The same build also produces `target/release/serial-nexus-core` and
`target/release/serial-nexus-mcp`. See
[Installing](docs/getting-started.md#installing) for prerequisites and
installation options.

### Connect an AI host

Configure an MCP-compatible host on the same laptop to start the MCP server.
Local serial work needs no running terminal: the first local `list_devices` or
`connect` starts the ordinary per-user core through the normal client launcher.
`read`, `send` and `disconnect` only act on a device the session already
connected, so they never start a core. A new local connection uses the running
terminal's gateway when there is one, and a paired remote host always requires
it. For example, with Nix:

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

For a Cargo build, use the absolute path to `target/release/serial-nexus-mcp`
as the command. See the
[MCP guide](docs/clients.md#mcp-server-serial-nexus-mcp) for tools and
configuration details.

## How it works

- **serial-nexus-core** owns devices and enforces one AI writer per device, while
  allowing multiple readers and human writes.
- **serial-nexus-mcp** exposes devices to an AI host through MCP tool calls. It
  uses the foreground terminal's gateway when that is listening, and otherwise
  reaches the ordinary local core directly; remote calls always go through the
  gateway.
- **serial-nexus-terminal** provides the human terminal: a device sidebar
  beside the live stream of the device you are watching. It also hosts the
  gateway and owns LAN sharing. Sharing is opt-in, off by default, and connects
  only to another host's explicitly shared devices.
- **serial-nexus-client** and **serial-nexus-protocol** share the core interface
  and communication types, including the opt-in LAN sharing seam.

The first client opening a device chooses its baud rate; later clients share
that rate. See [Behaviour and defaults](docs/getting-started.md#behaviour-and-defaults)
for control, history, and lifecycle details.

## Security and trust

- **Linux only.** The core uses Unix sockets, `SO_PEERCRED` and Linux serial
  discovery. macOS and Windows are not supported.
- **Same-user trust.** Local access is limited to programs running as your OS
  user. The private Unix sockets exclude other OS users, but they do not isolate
  programs owned by the same user: a same-UID program can act as the terminal or
  client, access local serial devices, and start or change LAN sharing. Run only
  trusted software as that user.
- **LAN sharing is opt-in.** Nothing listens on the network until the owning
  terminal starts a sharing session for one concrete address. The session lasts
  only while that terminal is running, exposes only the devices you checked, and
  uses a session-only sharing key. The default display is one 22-character
  compact sharing key that deliberately grants both a Human Connect session
  and AI enrollment. Compact authenticates the host with an exporter-bound
  mutual proof, not a key-borne CA or pin. The MCP form performs user-initiated
  enrollment before a separate Add/Replace save confirmation: Ctrl+S gives save
  consent; repeated Enter never saves. The Long format keeps two distinct
  `snx1` keys whose CA and pinned leaf independently authenticate the host.
- **Private reporting.** Report suspected vulnerabilities as described in
  [SECURITY.md](SECURITY.md), not in a public issue.

## Documentation

- [Installation, running, and device behavior](docs/getting-started.md)
- [Client library, human terminal, LAN sharing and MCP server](docs/clients.md)
- [Security, building, and testing](docs/development.md)
- [LAN sharing internal contract](docs/sharing.md)
- [Docker LAN gate: two containers, real TLS](docs/lan-docker.md)
- [Draft v0.1.0 release notes](docs/release-notes-v0.1.md)
- [Security policy and private reporting](SECURITY.md)
- [MCP tool reference](crates/serial-nexus-mcp/README.md)

## Contributing

Contributions are welcome, including bug reports, documentation, tests, and
code. To contribute:

1. Open an issue to report a bug or discuss a proposed change. Include steps to
   reproduce bugs, the expected and actual behavior, and relevant system details.
   Do not report suspected security vulnerabilities in a public issue; use the
   private route in [SECURITY.md](SECURITY.md).
2. Fork the repository, create a branch, and make your changes. Add or update
   tests where appropriate.
3. Run the formatting, lint, and test commands in [Building and testing](docs/development.md#building-and-testing).
4. Open a pull request against `main` describing the change and how you tested it.
   Link the related issue if there is one.

Use [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) for
commit messages. Pull requests are squash-merged with a conventional commit
message. Contributions are subject to the project's [Apache 2.0 license](LICENSE).

## License

SerialNexus is licensed under the [Apache License, Version 2.0](LICENSE).
