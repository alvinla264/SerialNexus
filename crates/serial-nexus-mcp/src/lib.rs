//! `serial-nexus-mcp`: the AI's client of SerialNexus, exposed to an MCP host over
//! stdio.
//!
//! The server is launched by the AI host. It speaks newline-delimited
//! JSON-RPC 2.0 on stdin/stdout and routes local and explicit remote endpoint
//! calls through the running foreground terminal's bounded, versioned per-user
//! gateway. A new local connection uses that gateway whenever it is listening,
//! and an established one is never rerouted; only when the gateway is genuinely
//! absent does the MCP process reach the ordinary per-user core directly,
//! starting it through the normal client launcher when it is not running.
//! Remote calls always require the gateway: MCP never dials a remote host itself
//! and never falls back to a local device. Each MCP session/endpoint gets its
//! own upstream client; gateway exit closes its gateway-backed sessions. The
//! gateway has no sharing controls.
//!
//! Remote pairing credentials stay in the laptop user's private pairing file;
//! only its path and the requested endpoint cross local IPC, never a
//! credential. Sharing is opt-in and local-only MCP operations do not require
//! it. Same-user programs are trusted and can impersonate the terminal or
//! enable sharing; the gateway is a supported routing/lifetime rule, not a
//! same-UID security barrier.
//!
//! ```text
//! AI host <-- MCP stdio --> serial-nexus-mcp
//!                            |-- terminal gateway (preferred) --> core or paired remote host
//!                            `-- no gateway listening: core socket --> local core
//! ```

pub mod jsonrpc;
pub mod server;
pub mod tools;

pub use server::serve;
pub use tools::Session;
