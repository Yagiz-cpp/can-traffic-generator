mod catalog;
mod log;
mod random;
mod schedule;
mod sender;

use std::process::ExitCode;

use socketcan::{CanSocket, Socket};

use crate::log::Log;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let result = match args.as_slice() {
        [_, catalog, interface, log] => run(catalog, interface, log, "1"),
        [_, catalog, interface, log, seed] => run(catalog, interface, log, seed),
        _ => Err(
            "usage: can-traffic-generator <catalog.csv> <CAN interface> <new log file> [seed]"
                .to_string(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(catalog_path: &str, interface: &str, log_path: &str, seed: &str) -> Result<(), String> {
    let seed = seed
        .parse()
        .map_err(|_| format!("bad seed '{seed}', use a whole number"))?;
    let text = std::fs::read_to_string(catalog_path).map_err(|e| format!("{catalog_path}: {e}"))?;
    let messages = catalog::parse(&text).map_err(|e| format!("{catalog_path}: {e}"))?;
    let socket = CanSocket::open(interface).map_err(|e| format!("{interface}: {e}"))?;
    let log = Log::create(log_path).map_err(|e| format!("{log_path}: {e}"))?;

    println!(
        "Sending {} messages on {interface} with seed {seed}, stop with Ctrl-C",
        messages.len()
    );
    sender::send_all(socket, log, messages, seed)
}
