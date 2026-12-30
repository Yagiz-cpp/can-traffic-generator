//! Sends the messages of the catalogue periodically, each like one ECU.

use std::io;
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::Instant;

use socketcan::{CanFrame, CanSocket, EmbeddedFrame, Socket, StandardId};

use crate::catalog::Message;
use crate::random::Random;
use crate::schedule::Schedule;

/// Sends all messages at the same time, each from its own thread. Runs until the
/// first error in any of them.
pub fn send_all(socket: CanSocket, messages: Vec<Message>, seed: u64) -> io::Result<()> {
    let socket = Arc::new(socket);
    let schedules = plan(&messages, seed);
    let start = Instant::now();
    let (results, first_result) = mpsc::channel();

    for (message, schedule) in messages.into_iter().zip(schedules) {
        let socket = Arc::clone(&socket);
        let results = results.clone();
        thread::spawn(move || {
            let result = send_on_schedule(&socket, &message, start, schedule);
            // This fails only if send_all() has already returned.
            let _ = results.send(result);
        });
    }
    // Only the threads can send results now: if all are gone, recv() returns.
    drop(results);

    first_result.recv().unwrap_or(Ok(()))
}

/// One schedule per message. Each gets a seed of its own: otherwise, messages
/// with the same period would always be sent together.
fn plan(messages: &[Message], seed: u64) -> Vec<Schedule> {
    let mut seeds = Random::new(seed);
    messages
        .iter()
        .map(|message| Schedule::new(message.period, seeds.next()))
        .collect()
}

/// Sends one message until an error occurs. The data bytes are all 0 for now.
fn send_on_schedule(
    socket: &CanSocket,
    message: &Message,
    start: Instant,
    schedule: Schedule,
) -> io::Result<()> {
    let frame = build_frame(message).ok_or(io::ErrorKind::InvalidInput)?;

    for time in schedule {
        // Wait for a point in time, not for a period: being late once does not
        // delay all later frames.
        thread::sleep(time.saturating_sub(start.elapsed()));
        socket.write_frame(&frame)?;
    }
    Ok(())
}

/// None if the ID or the length is not possible in classical CAN.
fn build_frame(message: &Message) -> Option<CanFrame> {
    let id = StandardId::new(message.id.try_into().ok()?)?;
    let data = [0; 8];
    CanFrame::new(id, data.get(..message.len.into())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn message(id: u32, len: u8) -> Message {
        Message {
            id,
            period: Duration::from_millis(10),
            len,
        }
    }

    #[test]
    fn messages_with_the_same_period_are_not_sent_together() {
        let messages = [message(0x100, 8), message(0x200, 8)];
        let mut schedules = plan(&messages, 1);
        assert_ne!(schedules[0].next(), schedules[1].next());
    }

    #[test]
    fn frame_has_the_id_and_length_of_the_message() {
        let frame = build_frame(&message(0x7FF, 3)).unwrap();
        assert_eq!(frame.id(), StandardId::new(0x7FF).unwrap().into());
        assert_eq!(frame.data(), [0, 0, 0]);
    }

    #[test]
    fn impossible_messages_are_refused() {
        assert!(build_frame(&message(0x800, 8)).is_none());
        assert!(build_frame(&message(0x10100, 8)).is_none());
        assert!(build_frame(&message(0x100, 9)).is_none());
    }
}
