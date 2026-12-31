//! Region selection and the watcher's two-sample confirmation policy.
use std::collections::BTreeMap;

const ZONES: &[(&str, &str)] = &[
    ("Central European Standard Time", "PL HR RS BA MK"),
    (
        "W. Europe Standard Time",
        "NL DE CH NO SE IT AT LU MT LI VA MC SM",
    ),
    ("FLE Standard Time", "FI UA EE LT LV BG"),
    ("E. Europe Standard Time", "CY"),
    ("Romance Standard Time", "FR ES BE DK"),
    ("Central Europe Standard Time", "AL HU CZ SK SI ME"),
    ("Russian Standard Time", "RU"),
    ("Eastern Standard Time", "US CA"),
    ("Tokyo Standard Time", "JP"),
    ("China Standard Time", "CN HK MO"),
    ("SE Asia Standard Time", "VN TH KH LA"),
    ("Turkey Standard Time", "TR"),
    ("Greenwich Standard Time", "IS GH SN"),
    ("E. South America Standard Time", "BR"),
    ("W. Central Africa Standard Time", "NG"),
    ("GMT Standard Time", "GB IE PT"),
    ("Singapore Standard Time", "SG MY"),
    ("Qyzylorda Standard Time", "KZ"),
    ("India Standard Time", "IN"),
    ("GTB Standard Time", "GR RO"),
    ("Belarus Standard Time", "BY"),
    ("Korea Standard Time", "KR"),
    ("Taipei Standard Time", "TW"),
    ("Arabian Standard Time", "AE OM"),
    ("Arab Standard Time", "SA QA KW BH"),
    ("Israel Standard Time", "IL"),
    ("Georgian Standard Time", "GE"),
    ("Caucasus Standard Time", "AM"),
    ("Azerbaijan Standard Time", "AZ"),
    ("West Asia Standard Time", "UZ TJ TM"),
    ("AUS Eastern Standard Time", "AU"),
    ("New Zealand Standard Time", "NZ"),
    ("South Africa Standard Time", "ZA"),
    ("Argentina Standard Time", "AR"),
    ("Central Standard Time (Mexico)", "MX"),
    ("Egypt Standard Time", "EG"),
    ("Pakistan Standard Time", "PK"),
    ("Bangladesh Standard Time", "BD"),
    ("West Pacific Standard Time", "PG"),
    ("SA Pacific Standard Time", "CO PE"),
    ("Pacific SA Standard Time", "CL"),
];

pub fn zones() -> BTreeMap<&'static str, &'static str> {
    ZONES
        .iter()
        .flat_map(|(zone, codes)| codes.split_ascii_whitespace().map(|c| (c, *zone)))
        .collect()
}

pub fn country(name: &str) -> Option<String> {
    let mut flags = name
        .char_indices()
        .filter(|(_, ch)| ('🇦'..='🇿').contains(ch));
    let (a, x) = flags.next()?;
    let (b, y) = flags.next()?;
    if b != a + 4 || flags.next().is_some() {
        return None;
    }
    Some(
        [x, y]
            .map(|c| (b'A' + (c as u32 - '🇦' as u32) as u8) as char)
            .into_iter()
            .collect(),
    )
}

#[unsafe(no_mangle)]
extern "C" fn region_zones(out: *mut u8, len: i32) -> i32 {
    crate::output(out, len, Ok(zones()))
}

#[unsafe(no_mangle)]
extern "C" fn region_country(input: *const u16, len: i32) -> i32 {
    if input.is_null() || !(4..=8192).contains(&len) {
        return 0;
    }
    // P/Invoke pins len UTF-16 code units for the duration of this call.
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(input, len as usize) });
    country(&s).map_or(0, |s| {
        (s.as_bytes()[0] as i32) * 256 + s.as_bytes()[1] as i32
    })
}

#[repr(i32)]
#[derive(PartialEq, Debug, Clone, Copy)]
enum Mode {
    Off,
    Unknown,
    Original,
    Pending,
    Applied,
    Error,
    Retry,
}

// Low byte: mode. Bit 8: publish, bit 9: restore baseline, bit 10: apply target.
// On failures, discard confirmation and retry once before rolling back.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn region_step(
    enabled: i32,
    restoring: i32,
    uncertain: i32,
    desired: i32,
    same: i32,
    errors: i32,
    prior: i32,
    elapsed: i64,
) -> i32 {
    use Mode::*;
    let (mode, action) = if errors != 0 {
        if restoring == 1 && errors >= 2 {
            (Error, 512)
        } else {
            (Retry, 0)
        }
    } else if enabled != 1 {
        if restoring == 1 {
            (Off, 512)
        } else if uncertain != 0 {
            (Unknown, 0)
        } else {
            (Off, 0)
        }
    } else if desired != 1 {
        (Original, 512)
    } else if same != 1 {
        (Pending, 0)
    } else {
        (Applied, 1024)
    };
    let publish = mode != Retry
        && (mode as i32 != prior
            || (desired == 1 && same != 1)
            || !(0..=150_000_000).contains(&elapsed)
            || mode == Error);
    mode as i32 | action | ((publish as i32) << 8)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn flags_and_zones() {
        assert_eq!(country("a 🇵🇱 !").as_deref(), Some("PL"));
        for bad in ["🇵", "🇵 🇱", "🇵🇱🇩", "🇵🇱 🇩🇪", "PL"] {
            assert_eq!(country(bad), None)
        }
        let map = zones();
        assert_eq!(
            map.len(),
            ZONES
                .iter()
                .map(|(_, c)| c.split_whitespace().count())
                .sum::<usize>()
        );
        assert_eq!(map["MX"], "Central Standard Time (Mexico)");
        assert!(!map.contains_key("EU"));
    }
    #[test]
    fn watcher() {
        assert_eq!(region_step(0, 0, 1, 0, 1, 0, -1, 0), 257);
        assert_eq!(region_step(0, 0, 0, 0, 1, 0, 0, 0), 0);
        assert_eq!(region_step(0, 0, 0, 0, 1, 0, 0, 150_000_001), 256);
        assert_eq!(region_step(1, 1, 0, 1, 0, 0, 3, 5), 259);
        assert_eq!(region_step(1, 1, 0, 1, 1, 0, 3, 5), 1024 + 260);
        assert_eq!(region_step(1, 1, 0, 0, 0, 0, 4, 0), 512 + 258);
        assert_eq!(region_step(0, 1, 0, 1, 1, 0, 4, 0), 512 + 256);
        assert_eq!(region_step(1, 1, 0, 1, 1, 1, 4, 0), 6);
        assert_eq!(region_step(1, 1, 0, 1, 1, 2, 4, 0), 512 + 261);
    }
}
