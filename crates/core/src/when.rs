//! Dates the way people and agents write them.

use time::{
    Date, OffsetDateTime, Time,
    format_description::well_known::{Iso8601, Rfc3339},
};

use crate::{Error, Result, now};

/// `2027-01-31`
pub fn date(ms: u64) -> String {
    OffsetDateTime::from_unix_timestamp((ms / 1000) as i64).map(|t| t.date().to_string()).unwrap_or_default()
}

/// `2 minutes ago`
pub fn ago(ms: u64) -> String {
    let minutes = now().saturating_sub(ms) / 60_000;
    let (count, unit) = match minutes {
        0 => return "just now".into(),
        1..60 => (minutes, "minute"),
        60..1440 => (minutes / 60, "hour"),
        _ => (minutes / 1440, "day"),
    };
    format!("{count} {unit}{} ago", if count == 1 { "" } else { "s" })
}

/// `2027-01-31T10:00:00Z`, the way services write it.
pub fn moment(text: &str) -> Option<u64> {
    OffsetDateTime::parse(text.trim(), &Rfc3339).ok().and_then(|t| u64::try_from(t.unix_timestamp()).ok()).map(|seconds| seconds * 1000)
}

/// `90m`, `12h`, `30d` or `2027-01-31`, which lasts until that day ends. `never` is 0.
pub fn parse(text: &str) -> Result<u64> {
    let text = text.trim();
    if text.eq_ignore_ascii_case("never") {
        return Ok(0);
    }
    let split = text.find(|c: char| !c.is_ascii_digit()).unwrap_or(text.len());
    let unit = match &text[split..] {
        "s" | "" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => 0,
    };
    if let (Ok(count @ 0..1_000_000_000), 1..) = (text[..split].parse::<u64>(), unit) {
        return Ok(now() + count * unit * 1000);
    }
    let day = Date::parse(text, &Iso8601::DATE).ok().filter(|d| d.year() > 1970);
    let end = day.map(|d| d.with_time(Time::MAX).assume_utc().unix_timestamp() as u64 * 1000);
    end.ok_or_else(|| Error(format!("“{text}” isn't a time. Use 90m, 12h, 30d, a date like 2027-01-31, or never.")))
}

/// How many minutes there are until then: `90m`, `2h`.
pub fn minutes(text: &str) -> Result<u64> {
    match parse(text)? {
        0 => Err(Error("It has to end some time.".into())),
        end => Ok(end.saturating_sub(now()).div_ceil(60_000).max(1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_people_write() {
        let near = |text: &str, seconds: u64| parse(text).unwrap().abs_diff(now() + seconds * 1000) < 5000;
        assert!(near("90", 90) && near("90m", 5400) && near("12h", 43200) && near("30d", 2_592_000));
        assert_eq!(parse("never"), Ok(0));
        assert_eq!(date(parse("2027-01-31").unwrap()), "2027-01-31");
        assert_eq!(moment("2027-01-31T10:00:00Z"), Some(1_801_389_600_000));
        assert_eq!(moment("soon"), None);
        for (minutes, expected) in [(0, "just now"), (1, "1 minute ago"), (59, "59 minutes ago"), (60, "1 hour ago"), (3000, "2 days ago")] {
            assert_eq!(ago(now() - minutes * 60_000), expected);
        }
        assert!(["", "soon", "31/01/2027", "2027-02-31", "-5d", "99999999999d"].iter().all(|t| parse(t).is_err()));
    }
}
