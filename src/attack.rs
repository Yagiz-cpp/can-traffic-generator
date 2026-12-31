//! A labelled attack, sent alongside the normal traffic to test intrusion
//! detection: a denial-of-service flood, fuzzing, spoofing, masquerade, or
//! suspension so far.

use std::time::Duration;

/// Which attack, and when.
#[derive(PartialEq, Debug)]
pub struct Attack {
    pub kind: Kind,
    pub start: Duration,
    pub duration: Duration,
    /// Frames per second the attacker tries to send.
    pub rate_hz: f64,
}

#[derive(PartialEq, Debug)]
pub enum Kind {
    /// Floods the bus with the highest-priority ID (0x000), so that it wins
    /// every arbitration and the other nodes can hardly send.
    Dos,
    /// Sends frames with a random ID, length and data. `dlc` fixes the length.
    Fuzz { dlc: Option<u8> },
    /// Sends frames with a real ID (`id`), as if from the ECU that owns it, but
    /// with the attacker's own content. `data` is a fixed payload; without it
    /// the first `len` bytes are random.
    Spoof {
        id: u32,
        len: u8,
        data: Option<[u8; 8]>,
    },
    /// Silences the ECU that owns `id` while the attack runs and sends that ID in
    /// its place, at the ECU's own period, so its frequency does not change. Only
    /// the content and the sender differ. `data` (with its length) is a fixed
    /// payload; without it the data is random, as long as the ECU's own frames.
    Masquerade {
        id: u32,
        data: Option<(u8, [u8; 8])>,
    },
    /// Silences the ECU that owns `id` while the attack runs, and sends nothing
    /// itself. The attack is the absence of that ID, not an extra frame.
    Suspend { id: u32 },
}

impl Attack {
    /// The name written in the log for this attack's frames.
    pub fn class(&self) -> &'static str {
        match &self.kind {
            Kind::Dos => "DoS",
            Kind::Fuzz { .. } => "Fuzzing",
            Kind::Spoof { .. } => "Spoofing",
            Kind::Masquerade { .. } => "Masquerade",
            Kind::Suspend { .. } => "Suspension",
        }
    }
}

/// Reads a spec like "dos" or "dos:rate=2000,start=1,dur=2".
pub fn parse(spec: &str) -> Result<Attack, String> {
    let (name, options) = spec.split_once(':').unwrap_or((spec, ""));
    let mut attack = match name {
        "dos" => Attack {
            kind: Kind::Dos,
            start: Duration::from_secs(1),
            duration: Duration::from_secs(2),
            rate_hz: 5000.0,
        },
        "fuzz" => Attack {
            kind: Kind::Fuzz { dlc: None },
            start: Duration::from_secs(1),
            duration: Duration::from_secs(2),
            rate_hz: 2000.0,
        },
        "spoof" => Attack {
            kind: Kind::Spoof {
                id: 0,
                len: 8,
                data: None,
            },
            start: Duration::from_secs(1),
            duration: Duration::from_secs(2),
            rate_hz: 1000.0,
        },
        "masq" | "masquerade" => Attack {
            kind: Kind::Masquerade { id: 0, data: None },
            start: Duration::from_secs(1),
            duration: Duration::from_secs(2),
            // 0 means: send at the target ECU's own period (set `rate` to override).
            rate_hz: 0.0,
        },
        "susp" | "suspension" => Attack {
            kind: Kind::Suspend { id: 0 },
            start: Duration::from_secs(1),
            duration: Duration::from_secs(2),
            rate_hz: 0.0, // suspension sends nothing, so the rate is unused
        },
        other => {
            return Err(format!(
                "unknown attack '{other}', only 'dos', 'fuzz', 'spoof', 'masq' and 'susp' so far"
            ));
        }
    };
    // A spoof or masquerade must say which real ID it targets; there is no default.
    let mut id_set = false;
    for option in options.split(',').filter(|o| !o.is_empty()) {
        let (key, value) = option
            .split_once('=')
            .ok_or_else(|| format!("bad attack option '{option}', use key=value"))?;
        match key {
            "rate" => attack.rate_hz = parse_f64(value, "rate")?,
            "start" => attack.start = parse_seconds(value, "start")?,
            "dur" => attack.duration = parse_seconds(value, "dur")?,
            "dlc" => match &mut attack.kind {
                Kind::Fuzz { dlc } => *dlc = Some(parse_dlc(value)?),
                _ => return Err("dlc is only for the fuzz attack".to_string()),
            },
            "id" => {
                let parsed = parse_id(value)?;
                match &mut attack.kind {
                    Kind::Spoof { id, .. } | Kind::Masquerade { id, .. } | Kind::Suspend { id } => {
                        *id = parsed;
                        id_set = true;
                    }
                    _ => {
                        return Err("id is only for the spoof, masquerade and \
                                    suspension attacks"
                            .to_string());
                    }
                }
            }
            "data" => match &mut attack.kind {
                Kind::Spoof { len, data, .. } => {
                    let (n, bytes) = parse_data(value)?;
                    *len = n;
                    *data = Some(bytes);
                }
                Kind::Masquerade { data, .. } => *data = Some(parse_data(value)?),
                _ => {
                    return Err("data is only for the spoof and masquerade attacks".to_string());
                }
            },
            "len" => match &mut attack.kind {
                // data already fixes the length, so the two cannot disagree.
                Kind::Spoof { data: Some(_), .. } => {
                    return Err("len and data cannot be used together".to_string());
                }
                Kind::Spoof { len, .. } => *len = parse_dlc(value)?,
                _ => return Err("len is only for the spoof attack".to_string()),
            },
            _ => return Err(format!("unknown attack option '{key}'")),
        }
    }
    if attack.rate_hz < 0.0 {
        return Err("rate must not be negative".to_string());
    }
    // DoS, fuzzing and spoofing need a rate; masquerade and suspension do not
    // (masquerade borrows the ECU's period, suspension sends nothing at all).
    if attack.rate_hz == 0.0
        && !matches!(attack.kind, Kind::Masquerade { .. } | Kind::Suspend { .. })
    {
        return Err("rate must be greater than 0".to_string());
    }
    match (&attack.kind, id_set) {
        (Kind::Spoof { .. }, false) => {
            return Err("spoof needs a target id, e.g. spoof:id=0x100".to_string());
        }
        (Kind::Masquerade { .. }, false) => {
            return Err("masquerade needs a target id, e.g. masq:id=0x100".to_string());
        }
        (Kind::Suspend { .. }, false) => {
            return Err("suspension needs a target id, e.g. susp:id=0x100".to_string());
        }
        _ => {}
    }
    Ok(attack)
}

fn parse_f64(text: &str, name: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(value) if value.is_finite() => Ok(value),
        _ => Err(format!("bad {name} '{text}'")),
    }
}

fn parse_dlc(text: &str) -> Result<u8, String> {
    match text.parse() {
        Ok(dlc) if dlc <= 8 => Ok(dlc),
        _ => Err(format!("bad dlc '{text}', use 0 to 8")),
    }
}

/// A standard CAN ID, in hex ("0x100" or "100") or decimal.
fn parse_id(text: &str) -> Result<u32, String> {
    let id = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u32::from_str_radix(hex, 16),
        None => text.parse(),
    };
    match id {
        Ok(id) if id <= 0x7FF => Ok(id),
        _ => Err(format!("bad id '{text}', use 0 to 0x7FF")),
    }
}

/// A fixed payload as hex bytes, like "00ff1a". Returns its length and the bytes.
fn parse_data(text: &str) -> Result<(u8, [u8; 8]), String> {
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    let bad = || format!("bad data '{text}', use 1 to 8 hex bytes like 00ff1a");
    if hex.is_empty() || hex.len() % 2 != 0 || hex.len() > 16 {
        return Err(bad());
    }
    let mut data = [0; 8];
    for (byte, pair) in data.iter_mut().zip(hex.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).map_err(|_| bad())?;
    }
    Ok((hex.len() as u8 / 2, data))
}

fn parse_seconds(text: &str, name: &str) -> Result<Duration, String> {
    let seconds = parse_f64(text, name)?;
    if seconds < 0.0 {
        return Err(format!("{name} must not be negative"));
    }
    Duration::try_from_secs_f64(seconds).map_err(|_| format!("bad {name} '{text}'"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults() {
        let attack = parse("dos").unwrap();
        assert_eq!(attack.kind, Kind::Dos);
        assert_eq!(attack.rate_hz, 5000.0);
        assert_eq!(attack.start, Duration::from_secs(1));
        assert_eq!(attack.duration, Duration::from_secs(2));
        assert_eq!(attack.class(), "DoS");
    }

    #[test]
    fn options_override_the_defaults() {
        let attack = parse("dos:rate=2000,start=0.5,dur=3").unwrap();
        assert_eq!(attack.rate_hz, 2000.0);
        assert_eq!(attack.start, Duration::from_millis(500));
        assert_eq!(attack.duration, Duration::from_secs(3));
    }

    #[test]
    fn fuzz_defaults_and_fixed_length() {
        let attack = parse("fuzz").unwrap();
        assert_eq!(attack.kind, Kind::Fuzz { dlc: None });
        assert_eq!(attack.rate_hz, 2000.0);
        assert_eq!(attack.class(), "Fuzzing");
        assert_eq!(
            parse("fuzz:dlc=3").unwrap().kind,
            Kind::Fuzz { dlc: Some(3) }
        );
    }

    #[test]
    fn spoof_needs_an_id_and_can_fix_its_data() {
        assert_eq!(
            parse("spoof:id=0x100").unwrap().kind,
            Kind::Spoof {
                id: 0x100,
                len: 8,
                data: None
            }
        );
        assert_eq!(parse("spoof:id=256").unwrap().class(), "Spoofing");
        // data fixes both the content and the length
        assert_eq!(
            parse("spoof:id=0x7ff,data=deadbeef").unwrap().kind,
            Kind::Spoof {
                id: 0x7FF,
                len: 4,
                data: Some([0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0])
            }
        );
        assert_eq!(
            parse("spoof:id=1,len=2").unwrap().kind,
            Kind::Spoof {
                id: 1,
                len: 2,
                data: None
            }
        );
    }

    #[test]
    fn masquerade_needs_an_id_and_borrows_the_period() {
        let attack = parse("masq:id=0x100").unwrap();
        assert_eq!(
            attack.kind,
            Kind::Masquerade {
                id: 0x100,
                data: None
            }
        );
        assert_eq!(attack.class(), "Masquerade");
        // rate_hz 0 is the signal to use the ECU's own period
        assert_eq!(attack.rate_hz, 0.0);
        // "masquerade" is accepted as well, and rate can still be set
        assert_eq!(parse("masquerade:id=1,rate=50").unwrap().rate_hz, 50.0);
        assert_eq!(
            parse("masq:id=0x7ff,data=deadbeef").unwrap().kind,
            Kind::Masquerade {
                id: 0x7FF,
                data: Some((4, [0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0]))
            }
        );
    }

    #[test]
    fn suspension_needs_only_an_id() {
        let attack = parse("susp:id=0x200").unwrap();
        assert_eq!(attack.kind, Kind::Suspend { id: 0x200 });
        assert_eq!(attack.class(), "Suspension");
        assert_eq!(attack.rate_hz, 0.0);
        // "suspension" is accepted as well
        assert_eq!(
            parse("suspension:id=1").unwrap().kind,
            Kind::Suspend { id: 1 }
        );
    }

    #[test]
    fn mistakes_are_reported() {
        for (spec, error) in [
            (
                "replay",
                "unknown attack 'replay', only 'dos', 'fuzz', 'spoof', 'masq' and 'susp' so far",
            ),
            ("fuzz:dlc=9", "bad dlc '9', use 0 to 8"),
            ("dos:dlc=2", "dlc is only for the fuzz attack"),
            ("dos:rate", "bad attack option 'rate', use key=value"),
            ("dos:rate=0", "rate must be greater than 0"),
            ("dos:rate=x", "bad rate 'x'"),
            ("dos:start=-1", "start must not be negative"),
            ("dos:foo=1", "unknown attack option 'foo'"),
            ("spoof", "spoof needs a target id, e.g. spoof:id=0x100"),
            ("spoof:id=0x800", "bad id '0x800', use 0 to 0x7FF"),
            ("spoof:id=xyz", "bad id 'xyz', use 0 to 0x7FF"),
            (
                "dos:id=1",
                "id is only for the spoof, masquerade and suspension attacks",
            ),
            (
                "dos:data=00",
                "data is only for the spoof and masquerade attacks",
            ),
            ("dos:len=2", "len is only for the spoof attack"),
            (
                "spoof:id=1,data=0,len=2",
                "bad data '0', use 1 to 8 hex bytes like 00ff1a",
            ),
            (
                "spoof:id=1,data=deadbeef,len=2",
                "len and data cannot be used together",
            ),
            ("masq", "masquerade needs a target id, e.g. masq:id=0x100"),
            ("masq:id=1,rate=-5", "rate must not be negative"),
            ("masq:id=1,len=2", "len is only for the spoof attack"),
            ("susp", "suspension needs a target id, e.g. susp:id=0x100"),
            (
                "susp:id=1,data=00",
                "data is only for the spoof and masquerade attacks",
            ),
        ] {
            assert_eq!(parse(spec), Err(error.to_string()));
        }
    }
}
