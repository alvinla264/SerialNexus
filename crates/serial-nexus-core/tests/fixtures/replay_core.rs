//! Explicit LAN gate fixture. The production daemon never reads this flag.

use std::process::ExitCode;

use serial_nexus_core::{share::compact_test_hooks, CoreConfig};

fn main() -> ExitCode {
    let omit_exporter = match std::env::var("SNX_LAN_GATE_REPLAY_MODE").as_deref() {
        Ok("pinned") => false,
        Ok("no-exporter") => true,
        _ => {
            eprintln!("replay fixture requires a recognized fixture mode");
            return ExitCode::from(2);
        }
    };
    let config = match CoreConfig::from_args(std::env::args().skip(1)) {
        Ok(config) => config,
        Err(_) => {
            eprintln!("invalid replay fixture configuration");
            return ExitCode::from(2);
        }
    };
    compact_test_hooks::set(Some([0x53; 16]), omit_exporter);
    match serial_nexus_core::server::run(config) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("replay fixture could not run core");
            ExitCode::FAILURE
        }
    }
}
