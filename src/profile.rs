//! An optional payload profile: for each message, which data bytes are fixed and
//! which are re-rolled at random on every frame. Without a profile, or for an ID
//! the profile does not list, every byte is random, exactly as before.

use std::collections::HashMap;

/// One data byte of a message.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Byte {
    /// Re-rolled on every frame.
    Random,
    /// The same value on every frame.
    Fixed(u8),
}

/// Per-ID byte templates. An ID that is not listed is all-random.
#[derive(Default, PartialEq, Debug)]
pub struct Profile {
    templates: HashMap<u32, [Byte; 8]>,
}

impl Profile {
    /// The 8-byte template for an ID: all-random if the ID has no profile.
    pub fn template(&self, id: u32) -> [Byte; 8] {
        self.templates
            .get(&id)
            .copied()
            .unwrap_or([Byte::Random; 8])
    }
}

/// Reads a whole profile. The first line contains the column names. Each later
/// line is an ID and up to 8 cells, each a hex byte, "R"/"r", or empty.
pub fn parse(text: &str) -> Result<Profile, String> {
    let mut templates = HashMap::new();
    for (index, line) in text.lines().enumerate().skip(1) {
        if line.trim().is_empty() {
            continue;
        }
        let (id, template) = parse_line(line).map_err(|e| format!("line {}: {e}", index + 1))?;
        if templates.insert(id, template).is_some() {
            return Err(format!("line {}: ID {id:#05x} appears twice", index + 1));
        }
    }
    Ok(Profile { templates })
}

fn parse_line(line: &str) -> Result<(u32, [Byte; 8]), String> {
    let mut cells = line.split(',').map(str::trim);

    let id_text = cells.next().unwrap_or("");
    let digits = id_text.strip_prefix("0x").unwrap_or(id_text);
    let id = u32::from_str_radix(digits, 16).map_err(|_| format!("bad ID '{id_text}'"))?;
    if id > 0x7FF {
        return Err(format!("ID '{id_text}' is larger than 0x7FF"));
    }

    let mut template = [Byte::Random; 8];
    for (i, cell) in cells.enumerate() {
        if i >= 8 {
            return Err("more than 8 data bytes".to_string());
        }
        template[i] = parse_cell(cell)?;
    }
    Ok((id, template))
}

/// A cell is a fixed hex byte ("ff"), or random ("R", "r", or empty).
fn parse_cell(cell: &str) -> Result<Byte, String> {
    if cell.is_empty() || cell.eq_ignore_ascii_case("r") {
        return Ok(Byte::Random);
    }
    u8::from_str_radix(cell, 16)
        .map(Byte::Fixed)
        .map_err(|_| format!("bad byte '{cell}', use a hex value, R, or nothing"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_id_is_all_random() {
        let profile = Profile::default();
        assert_eq!(profile.template(0x100), [Byte::Random; 8]);
    }

    #[test]
    fn reads_fixed_and_random_cells() {
        let profile = parse("id_hex,b0,b1,b2,b3,b4,b5,b6,b7\n0x100,00,R,,ff,r,R,R,01\n").unwrap();
        assert_eq!(
            profile.template(0x100),
            [
                Byte::Fixed(0),
                Byte::Random,
                Byte::Random,
                Byte::Fixed(0xFF),
                Byte::Random,
                Byte::Random,
                Byte::Random,
                Byte::Fixed(1),
            ]
        );
        // an ID that is not listed stays all-random
        assert_eq!(profile.template(0x200), [Byte::Random; 8]);
    }

    #[test]
    fn fewer_than_8_cells_leave_the_rest_random() {
        let profile = parse("id,b0,b1\n0x7ff,aa,bb\n").unwrap();
        let mut want = [Byte::Random; 8];
        want[0] = Byte::Fixed(0xAA);
        want[1] = Byte::Fixed(0xBB);
        assert_eq!(profile.template(0x7FF), want);
    }

    #[test]
    fn mistakes_are_reported() {
        for (text, error) in [
            ("h\n0x800,00\n", "line 2: ID '0x800' is larger than 0x7FF"),
            ("h\nxyz,00\n", "line 2: bad ID 'xyz'"),
            (
                "h\n0x100,0g\n",
                "line 2: bad byte '0g', use a hex value, R, or nothing",
            ),
            (
                "h\n0x100,00,11,22,33,44,55,66,77,88\n",
                "line 2: more than 8 data bytes",
            ),
            ("h\n0x100,00\n0x100,11\n", "line 3: ID 0x100 appears twice"),
        ] {
            assert_eq!(parse(text), Err(error.to_string()));
        }
    }
}
