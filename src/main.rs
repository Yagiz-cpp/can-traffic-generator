mod catalog;
mod random;
mod schedule;
mod sender;

use std::process::ExitCode;

use socketcan::{CanSocket, Socket};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let (catalog_path, interface, seed) = match args.as_slice() {
        [_, catalog_path, interface] => (catalog_path, interface, "1"),
        [_, catalog_path, interface, seed] => (catalog_path, interface, seed.as_str()),
        _ => {
            eprintln!("Usage: can-traffic-generator <catalog.csv> <CAN interface> [seed]");
            return ExitCode::FAILURE;
        }
    };
    match run(catalog_path, interface, seed) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(catalog_path: &str, interface: &str, seed: &str) -> Result<(), String> {
    let seed = seed
        .parse()
        .map_err(|_| format!("bad seed '{seed}', use a whole number"))?;
    let text = std::fs::read_to_string(catalog_path).map_err(|e| format!("{catalog_path}: {e}"))?;
    let messages = catalog::parse(&text).map_err(|e| format!("{catalog_path}: {e}"))?;
    let socket = CanSocket::open(interface).map_err(|e| format!("{interface}: {e}"))?;

    println!(
        "Sending {} messages on {interface} with seed {seed}, stop with Ctrl-C",
        messages.len()
    );
    sender::send_all(socket, messages, seed).map_err(|e| format!("{interface}: {e}"))
}
