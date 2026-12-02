//! Human readable durations for config files: `500ms`, `2s`, `5m`, `1h`, `1d` or a bare number of seconds.
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serializer};

/// Parse a duration string.
pub fn parse(s: &str) -> Result<Duration, String> {
    let s = s.trim();
    let (num, unit) = match s.find(|c: char| !c.is_ascii_digit() && c != '.') {
        Some(i) => (&s[..i], &s[i..]),
        None => (s, "s"),
    };
    let v: f64 = num.parse().map_err(|_| format!("invalid duration '{s}'"))?;
    let secs = match unit {
        "ms" => v / 1000.0,
        "s" | "" => v,
        "m" => v * 60.0,
        "h" => v * 3600.0,
        "d" => v * 86400.0,
        _ => return Err(format!("invalid duration unit in '{s}' (use ms, s, m, h, d)")),
    };
    if !(0.0..=31_536_000.0).contains(&secs) {
        return Err(format!("duration out of range: '{s}'"));
    }
    Ok(Duration::from_secs_f64(secs))
}

/// Format a duration compactly.
pub fn format(d: &Duration) -> String {
    let ms = d.as_millis();
    if !ms.is_multiple_of(1000) { format!("{ms}ms") } else { format!("{}s", d.as_secs()) }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Raw {
    Num(u64),
    Str(String),
}

pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&format(d))
}

pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    match Raw::deserialize(d)? {
        Raw::Num(n) => Ok(Duration::from_secs(n)),
        Raw::Str(s) => parse(&s).map_err(serde::de::Error::custom),
    }
}

pub mod option {
    use super::*;
    pub fn serialize<S: Serializer>(d: &Option<Duration>, s: S) -> Result<S::Ok, S::Error> {
        match d {
            Some(d) => s.serialize_str(&super::format(d)),
            None => s.serialize_none(),
        }
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Duration>, D::Error> {
        // Unlike a mandatory Duration, an optional duration must accept an
        // explicit YAML/JSON null. API overlays persisted by earlier releases
        // contain null for unset options, including policy_update_interval.
        match Option::<Raw>::deserialize(d)? {
            None => Ok(None),
            Some(Raw::Num(n)) => Ok(Some(Duration::from_secs(n))),
            Some(Raw::Str(s)) => parse(&s).map(Some).map_err(serde::de::Error::custom),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parse_units() {
        assert_eq!(super::parse("500ms").unwrap().as_millis(), 500);
        assert_eq!(super::parse("2s").unwrap().as_secs(), 2);
        assert_eq!(super::parse("5m").unwrap().as_secs(), 300);
        assert_eq!(super::parse("10").unwrap().as_secs(), 10);
        assert!(super::parse("5y").is_err());
        assert!(super::parse("abc").is_err());
    }

    #[test]
    fn optional_duration_roundtrips_null_missing_and_values() {
        use std::time::Duration;

        #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
        struct OptionalDuration {
            #[serde(default, with = "super::option")]
            interval: Option<Duration>,
        }

        let empty = OptionalDuration { interval: None };
        let yaml = serde_norway::to_string(&empty).unwrap();
        assert_eq!(serde_norway::from_str::<OptionalDuration>(&yaml).unwrap(), empty);
        assert_eq!(serde_norway::from_str::<OptionalDuration>("interval: null\n").unwrap(), empty);
        assert_eq!(serde_norway::from_str::<OptionalDuration>("{}\n").unwrap(), empty);
        assert_eq!(serde_json::from_str::<OptionalDuration>(r#"{"interval":null}"#).unwrap(), empty);
        let five = OptionalDuration { interval: Some(Duration::from_secs(5)) };
        assert_eq!(serde_norway::from_str::<OptionalDuration>("interval: 5s\n").unwrap(), five);
        assert_eq!(serde_norway::from_str::<OptionalDuration>("interval: 5\n").unwrap(), five);
        assert_eq!(serde_json::from_str::<OptionalDuration>(r#"{"interval":"5s"}"#).unwrap(), five);
        assert_eq!(serde_norway::from_str::<OptionalDuration>(&serde_norway::to_string(&five).unwrap()).unwrap(), five);
        assert!(serde_norway::from_str::<OptionalDuration>("interval: never\n").is_err());
    }
}
