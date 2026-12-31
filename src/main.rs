mod attack;
mod catalog;
mod log;
mod profile;
mod random;
mod schedule;
mod sender;

use std::process::ExitCode;

use socketcan::{CanSocket, Socket};

use crate::log::Log;
use crate::profile::Profile;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let [_, catalog, interface, log, options @ ..] = args.as_slice() else {
        eprintln!(
            "usage: can-traffic-generator <catalog.csv> <CAN interface> <new log file> \
             [seed=N] [profile=FILE] [attack=SPEC]"
        );
        return ExitCode::FAILURE;
    };
    match run(catalog, interface, log, options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run(
    catalog_path: &str,
    interface: &str,
    log_path: &str,
    options: &[String],
) -> Result<(), String> {
    let mut seed = 1;
    let mut profile = Profile::default();
    let mut attack = None;
    for option in options {
        match option.split_once('=') {
            Some(("seed", value)) => {
                seed = value
                    .parse()
                    .map_err(|_| format!("bad seed '{value}', use a whole number"))?;
            }
            Some(("profile", path)) => {
                let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
                profile = profile::parse(&text).map_err(|e| format!("{path}: {e}"))?;
            }
            Some(("attack", value)) => attack = Some(attack::parse(value)?),
            _ => {
                return Err(format!(
                    "unknown option '{option}', use seed=N, profile=FILE or attack=SPEC"
                ));
            }
        }
    }

    let text = std::fs::read_to_string(catalog_path).map_err(|e| format!("{catalog_path}: {e}"))?;
    let messages = catalog::parse(&text).map_err(|e| format!("{catalog_path}: {e}"))?;
    let socket = CanSocket::open(interface).map_err(|e| format!("{interface}: {e}"))?;
    let log = Log::create(log_path).map_err(|e| format!("{log_path}: {e}"))?;

    match &attack {
        None => println!(
            "Sending {} messages on {interface} with seed {seed}, stop with Ctrl-C",
            messages.len()
        ),
        Some(attack) => println!(
            "Sending {} messages and a {} attack on {interface} with seed {seed}, \
             stop with Ctrl-C",
            messages.len(),
            attack.class()
        ),
    }
    sender::send_all(socket, log, messages, seed, &profile, attack)
}
