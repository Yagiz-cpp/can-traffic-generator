//! Writes one line to a CSV file for each frame that was sent.

use std::fs::File;
use std::io::{self, Write};
use std::sync::Mutex;
use std::time::Duration;

const HEADER: &str = "t_sent_us,t_ready_us,id,len,d0,d1,d2,d3,d4,d5,d6,d7,source,label,class\n";

/// One frame that was sent. Times are counted from the start of the program.
pub struct Entry {
    /// Just after the kernel accepted the frame, not when it was on the wire.
    pub sent: Duration,
    /// Just before the frame was given to the kernel.
    pub ready: Duration,
    pub id: u32,
    pub len: u8,
    /// Bytes after the first `len` are 0.
    pub data: [u8; 8],
}

/// The log file, shared by all threads.
pub struct Log {
    file: Mutex<File>,
}

impl Log {
    /// Refuses to overwrite an existing file, for example an earlier log.
    pub fn create(path: &str) -> io::Result<Self> {
        let mut file = File::create_new(path)?;
        file.write_all(HEADER.as_bytes())?;
        Ok(Log {
            file: Mutex::new(file),
        })
    }

    pub fn write(&self, entry: &Entry) -> io::Result<()> {
        let line = format_line(entry);
        // Only one thread at a time gets past lock(), so lines never mix.
        let mut file = self.file.lock().unwrap();
        file.write_all(line.as_bytes())
    }
}

/// Label 0 and class "Normal": there are no attacks yet.
fn format_line(entry: &Entry) -> String {
    let data: Vec<String> = entry.data.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{},{},0x{:03X},{},{},0x{:03X},0,Normal\n",
        entry.sent.as_micros(),
        entry.ready.as_micros(),
        entry.id,
        entry.len,
        data.join(","),
        entry.id, // the source: the catalogue has no names for the ECUs
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn line_has_the_columns_of_the_header() {
        let line = format_line(&Entry {
            sent: Duration::from_nanos(1_234_567),
            ready: Duration::from_micros(1200),
            id: 0x1A,
            len: 2,
            data: [0xAB, 5, 0, 0, 0, 0, 0, 0],
        });
        assert_eq!(
            line,
            "1234,1200,0x01A,2,AB,05,00,00,00,00,00,00,0x01A,0,Normal\n"
        );
        assert_eq!(line.split(',').count(), HEADER.split(',').count());
    }
}
