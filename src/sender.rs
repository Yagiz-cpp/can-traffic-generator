//! Sends one message of the catalogue periodically, like one ECU.

use std::io;
use std::thread;
use std::time::Instant;

use socketcan::{CanFrame, CanSocket, EmbeddedFrame, Socket, StandardId};

use crate::catalog::Message;

/// Sends the message until an error occurs. The data bytes are all 0 for now.
pub fn send_periodically(socket: &CanSocket, message: &Message) -> io::Result<()> {
    let frame = build_frame(message).ok_or(io::ErrorKind::InvalidInput)?;

    let mut next = Instant::now();
    loop {
        // Wait for a point in time, not for a period: being late once does not
        // delay all later frames.
        thread::sleep(next.saturating_duration_since(Instant::now()));
        socket.write_frame(&frame)?;
        next += message.period;
    }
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
