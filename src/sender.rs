//! Sends the messages of the catalogue periodically, each like one ECU.

use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Instant;

use socketcan::{CanFrame, CanSocket, EmbeddedFrame, Socket, StandardId};

use crate::catalog::Message;
use crate::log::{Entry, Log};
use crate::random::Random;
use crate::schedule::Schedule;

/// What all threads use together.
struct Shared {
    socket: CanSocket,
    log: Log,
    start: Instant,
}

/// One message, with everything its thread needs to send it.
struct Ecu {
    message: Message,
    schedule: Schedule,
    data: Random,
}

/// Sends all messages at the same time, each from its own thread. Runs until the
/// first error in any of them.
pub fn send_all(
    socket: CanSocket,
    log: Log,
    messages: Vec<Message>,
    seed: u64,
) -> Result<(), String> {
    let ecus = create_ecus(messages, seed);
    let shared = Arc::new(Shared {
        socket,
        log,
        start: Instant::now(),
    });
    let (results, first_result) = mpsc::channel();

    for ecu in ecus {
        let shared = Arc::clone(&shared);
        let results = results.clone();
        thread::spawn(move || {
            let result = run_ecu(&shared, ecu);
            // This fails only if send_all() has already returned.
            let _ = results.send(result);
        });
    }
    // Only the threads can send results now: if all are gone, recv() returns.
    drop(results);

    first_result.recv().unwrap_or(Ok(()))
}

/// Each ECU gets seeds of its own: otherwise, messages with the same period
/// would always be sent together, with the same data.
fn create_ecus(messages: Vec<Message>, seed: u64) -> Vec<Ecu> {
    let mut seeds = Random::new(seed);
    messages
        .into_iter()
        .map(|message| Ecu {
            schedule: Schedule::new(message.period, seeds.next()),
            data: Random::new(seeds.next()),
            message,
        })
        .collect()
}

/// Sends one message until an error occurs.
fn run_ecu(shared: &Shared, mut ecu: Ecu) -> Result<(), String> {
    let Message { id, len, .. } = ecu.message;

    for time in ecu.schedule {
        let data = random_data(&mut ecu.data, len);
        let frame = build_frame(id, len, &data).ok_or("impossible ID or length")?;

        // Wait for a point in time, not for a period: being late once does not
        // delay all later frames.
        thread::sleep(time.saturating_sub(shared.start.elapsed()));

        let ready = shared.start.elapsed();
        shared
            .socket
            .write_frame(&frame)
            .map_err(|e| format!("cannot send: {e}"))?;
        let sent = shared.start.elapsed();

        // After sending, so that the log never contains a frame that failed.
        shared
            .log
            .write(&Entry {
                sent,
                ready,
                id,
                len,
                data,
            })
            .map_err(|e| format!("cannot write the log: {e}"))?;
    }
    Ok(())
}

/// Random values in the first `len` bytes, 0 in the others.
fn random_data(random: &mut Random, len: u8) -> [u8; 8] {
    let mut data = [0; 8];
    for byte in data.iter_mut().take(len.into()) {
        *byte = random.below(256) as u8;
    }
    data
}

/// None if the ID or the length is not possible in classical CAN.
fn build_frame(id: u32, len: u8, data: &[u8; 8]) -> Option<CanFrame> {
    let id = StandardId::new(id.try_into().ok()?)?;
    CanFrame::new(id, data.get(..len.into())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn two_ecus(seed: u64) -> Vec<Ecu> {
        let message = |id| Message {
            id,
            period: Duration::from_millis(10),
            len: 8,
        };
        create_ecus(vec![message(0x100), message(0x200)], seed)
    }

    #[test]
    fn ecus_with_the_same_period_differ_in_time_and_data() {
        let [a, b] = &mut two_ecus(1)[..] else {
            panic!("two ECUs expected");
        };
        assert_ne!(a.schedule.next(), b.schedule.next());
        assert_ne!(random_data(&mut a.data, 8), random_data(&mut b.data, 8));
    }

    #[test]
    fn data_is_repeatable_by_seed() {
        let first_data = |seed| random_data(&mut two_ecus(seed)[0].data, 8);
        assert_eq!(first_data(7), first_data(7));
        assert_ne!(first_data(7), first_data(8));
    }

    #[test]
    fn only_the_first_bytes_are_random() {
        let mut random = Random::new(1);
        let all: Vec<_> = (0..100).map(|_| random_data(&mut random, 3)).collect();
        for i in 0..8 {
            assert_eq!(all.iter().any(|data| data[i] != 0), i < 3, "byte {i}");
        }
    }

    #[test]
    fn frame_has_the_id_and_the_first_bytes() {
        let frame = build_frame(0x7FF, 3, &[1, 2, 3, 0, 0, 0, 0, 0]).unwrap();
        assert_eq!(frame.id(), StandardId::new(0x7FF).unwrap().into());
        assert_eq!(frame.data(), [1, 2, 3]);
    }

    #[test]
    fn impossible_frames_are_refused() {
        assert!(build_frame(0x800, 8, &[0; 8]).is_none());
        assert!(build_frame(0x10100, 8, &[0; 8]).is_none());
        assert!(build_frame(0x100, 9, &[0; 8]).is_none());
    }
}
