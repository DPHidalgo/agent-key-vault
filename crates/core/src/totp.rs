//! One-time codes (RFC 6238), so an agent can sign in without ever getting the setup key.

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

use crate::{Error, Result, bail};

/// `setup` is a base32 key or a whole `otpauth://` link.
pub fn code(setup: &str, seconds: u64) -> Result<String> {
    let (mut secret, mut digits, mut period) = (setup.trim().to_string(), 6u32, 30u64);
    if let Ok(link) = url::Url::parse(setup.trim())
        && link.scheme() == "otpauth"
    {
        for (name, value) in link.query_pairs() {
            match &*name {
                "secret" => secret = value.into(),
                "digits" => digits = value.parse().unwrap_or(0),
                "period" => period = value.parse().unwrap_or(0),
                "algorithm" if !value.eq_ignore_ascii_case("SHA1") => bail!("One-time codes with {value} aren't supported."),
                _ => {}
            }
        }
    }
    if !(6..=8).contains(&digits) || period == 0 {
        bail!("The one-time code setup isn't valid.");
    }
    let key = base32(&secret).filter(|k| !k.is_empty()).ok_or_else(|| Error("The one-time code setup key isn't valid.".into()))?;
    let mut mac = Hmac::<Sha1>::new_from_slice(&key).expect("any length works");
    mac.update(&(seconds / period).to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = (hash[19] & 15) as usize;
    let number = u32::from_be_bytes([hash[offset] & 0x7f, hash[offset + 1], hash[offset + 2], hash[offset + 3]]);
    Ok(format!("{:0width$}", number % 10u32.pow(digits), width = digits as usize))
}

fn base32(text: &str) -> Option<Vec<u8>> {
    let (mut bits, mut count, mut output) = (0u32, 0, Vec::new());
    for c in text.bytes().filter(|c| !matches!(c, b' ' | b'-' | b'=')) {
        let value = match c.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        bits = bits << 5 | value as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            output.push((bits >> count) as u8);
        }
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::code;

    #[test]
    fn matches_the_standard() {
        let link = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";
        assert_eq!(code(link, 59).unwrap(), "94287082");
        assert_eq!(code(link, 1111111109).unwrap(), "07081804");
        assert_eq!(code("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59).unwrap(), "287082");
        assert!(code("not base32!", 0).is_err() && code("", 0).is_err());
    }
}
