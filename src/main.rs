mod catalog;
mod sender;

use std::process::ExitCode;

use socketcan::{CanSocket, Socket};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, catalog_path, interface] = args.as_slice() else {
        eprintln!("Usage: can-traffic-generator <catalog.csv> <CAN interface>");
        return ExitCode::FAILURE;
    };
    match run(catalog_path, interface) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(catalog_path: &str, interface: &str) -> Result<(), String> {
    let text = std::fs::read_to_string(catalog_path).map_err(|e| format!("{catalog_path}: {e}"))?;
    let messages = catalog::parse(&text).map_err(|e| format!("{catalog_path}: {e}"))?;
    let socket = CanSocket::open(interface).map_err(|e| format!("{interface}: {e}"))?;

    // For now, only the first message of the catalogue is sent.
    let message = &messages[0];
    println!(
        "Sending ID {:03x} ({} bytes) every {:?} on {interface}, stop with Ctrl-C",
        message.id, message.len, message.period
    );
    sender::send_periodically(&socket, message).map_err(|e| format!("{interface}: {e}"))
}
