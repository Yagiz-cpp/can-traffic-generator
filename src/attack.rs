//! A labelled attack, sent alongside the normal traffic to test intrusion
//! detection. Only a denial-of-service flood so far.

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
}

impl Attack {
    /// The name written in the log for this attack's frames.
    pub fn class(&self) -> &'static str {
        match &self.kind {
            Kind::Dos => "DoS",
            Kind::Fuzz { .. } => "Fuzzing",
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
        other => {
            return Err(format!(
                "unknown attack '{other}', only 'dos' and 'fuzz' so far"
            ));
        }
    };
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
            _ => return Err(format!("unknown attack option '{key}'")),
        }
    }
    if attack.rate_hz <= 0.0 {
        return Err("rate must be greater than 0".to_string());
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
    fn mistakes_are_reported() {
        for (spec, error) in [
            (
                "spoof",
                "unknown attack 'spoof', only 'dos' and 'fuzz' so far",
            ),
            ("fuzz:dlc=9", "bad dlc '9', use 0 to 8"),
            ("dos:dlc=2", "dlc is only for the fuzz attack"),
            ("dos:rate", "bad attack option 'rate', use key=value"),
            ("dos:rate=0", "rate must be greater than 0"),
            ("dos:rate=x", "bad rate 'x'"),
            ("dos:start=-1", "start must not be negative"),
            ("dos:foo=1", "unknown attack option 'foo'"),
        ] {
            assert_eq!(parse(spec), Err(error.to_string()));
        }
    }
}
