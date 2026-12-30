//! Reads the message catalogue: which IDs are sent, and how often.

use std::time::Duration;

/// One line of the catalogue: a message that one ECU sends periodically.
#[derive(Debug, PartialEq)]
pub struct Message {
    pub id: u32,
    pub period: Duration,
    /// Number of data bytes, 0 to 8.
    pub len: u8,
}

/// Reads a whole catalogue. The first line contains the column names.
pub fn parse(text: &str) -> Result<Vec<Message>, String> {
    let mut messages = Vec::new();
    for (index, line) in text.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let message = parse_line(line).map_err(|e| format!("line {}: {e}", index + 1))?;
        messages.push(message);
    }
    if messages.is_empty() {
        return Err("no messages in the catalogue".to_string());
    }
    Ok(messages)
}

/// Columns: id, period, p10, p50 (median), p90, count, length. Times in us.
fn parse_line(line: &str) -> Result<Message, String> {
    let columns: Vec<&str> = line.split(',').map(str::trim).collect();
    if columns.len() < 7 {
        return Err(format!("7 columns needed, found {}", columns.len()));
    }

    let digits = columns[0].strip_prefix("0x").unwrap_or(columns[0]);
    let id = u32::from_str_radix(digits, 16).map_err(|_| format!("bad ID '{}'", columns[0]))?;
    if id > 0x7FF {
        return Err(format!("ID '{}' is larger than 0x7FF", columns[0]));
    }

    // Period 0 means "irregular": use the median instead, like the C version.
    let mut period_us = parse_us(columns[1])?;
    if period_us == 0 {
        period_us = parse_us(columns[3])?;
    }
    if period_us == 0 {
        return Err("the period and the median are both 0".to_string());
    }

    let len = match columns[6].parse() {
        Ok(len) if len <= 8 => len,
        _ => return Err(format!("bad length '{}'", columns[6])),
    };

    Ok(Message {
        id,
        period: Duration::from_micros(period_us),
        len,
    })
}

/// Whole microseconds. The median may have decimals ("10000.5"): cut them off.
fn parse_us(text: &str) -> Result<u64, String> {
    match text.parse::<f64>() {
        Ok(us) if us.is_finite() && us >= 0.0 => Ok(us as u64),
        _ => Err(format!("bad time '{text}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str = "id_hex,period_us,p10_us,p50_us,p90_us,count,dlc\n";

    fn parse_one(line: &str) -> Result<Vec<Message>, String> {
        parse(&format!("{HEADER}{line}\n"))
    }

    #[test]
    fn reads_a_normal_line() {
        let expected = Message {
            id: 0x1A0,
            period: Duration::from_millis(10),
            len: 8,
        };
        assert_eq!(parse_one("0x1A0,10000,1,2,3,4,8"), Ok(vec![expected]));
    }

    #[test]
    fn irregular_message_uses_the_median() {
        let messages = parse_one("0x500,0,1,2500.7,3,4,2").unwrap();
        assert_eq!(messages[0].period, Duration::from_micros(2500));
    }

    #[test]
    fn mistakes_are_reported_with_the_line_number() {
        for (line, error) in [
            ("0x100,10000", "line 2: 7 columns needed, found 2"),
            ("0x0x1,10000,1,2,3,4,8", "line 2: bad ID '0x0x1'"),
            ("hello,10000,1,2,3,4,8", "line 2: bad ID 'hello'"),
            (
                "0x800,10000,1,2,3,4,8",
                "line 2: ID '0x800' is larger than 0x7FF",
            ),
            ("0x100,-5,1,2,3,4,8", "line 2: bad time '-5'"),
            ("0x100,NaN,1,2,3,4,8", "line 2: bad time 'NaN'"),
            (
                "0x100,0,1,0,3,4,8",
                "line 2: the period and the median are both 0",
            ),
            ("0x100,10000,1,2,3,4,9", "line 2: bad length '9'"),
        ] {
            assert_eq!(parse_one(line), Err(error.to_string()));
        }
    }

    #[test]
    fn empty_catalogue_is_an_error() {
        assert!(parse(HEADER).is_err());
    }
}
