//! One-time codes: TOTP (RFC 6238), HOTP (RFC 4226) and Steam Guard, read from a setup key, an `otpauth://` link,
//! a Google Authenticator export or a picture of the QR code. Agents only ever get the current code.

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use hmac::{Hmac, KeyInit, Mac};
use url::Url;

use crate::{Error, Result, bail};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Kind {
    Time { period: u64 },
    Counter { next: u64 },
    Steam,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Otp {
    secret: Vec<u8>,
    algorithm: Algorithm,
    digits: u32,
    kind: Kind,
    /// Such as `GitHub:me@example.com`.
    pub label: String,
}

pub struct Code {
    pub text: String,
    /// Seconds until the next one. Nil if it only changes when it's used.
    pub remaining: Option<u64>,
    pub period: u64,
}

fn invalid() -> Error {
    Error("That isn't a setup key or an otpauth:// link.".into())
}

impl Otp {
    pub fn parse(setup: &str) -> Result<Self> {
        let setup = setup.trim();
        let from_key = |key: &str, kind| {
            let secret = base32(key).filter(|k| !k.is_empty()).ok_or_else(invalid)?;
            Ok(Otp { secret, algorithm: Algorithm::Sha1, digits: if kind == Kind::Steam { 5 } else { 6 }, kind, label: String::new() })
        };
        if let Some(key) = setup.strip_prefix("steam://") {
            return from_key(key, Kind::Steam);
        }
        if !setup.contains("://") {
            return from_key(setup, Kind::Time { period: 30 });
        }
        let link = Url::parse(setup).map_err(|_| invalid())?;
        if link.scheme() == "otpauth-migration" {
            let mut all = from_export(&link)?;
            if all.len() != 1 {
                bail!("That export has {} codes. Add them from the app, or export one at a time.", all.len());
            }
            return Ok(all.remove(0));
        }
        if link.scheme() != "otpauth" {
            return Err(invalid());
        }
        let find = |name: &str| link.query_pairs().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.into_owned());
        let number = |name: &str, otherwise: u64| find(name).map_or(Ok(otherwise), |v| v.trim().parse().map_err(|_| invalid()));
        let label = percent_decoded(link.path().trim_start_matches('/'));
        let is_steam = find("encoder").is_some_and(|e| e.eq_ignore_ascii_case("steam")) || label.to_lowercase().starts_with("steam:");
        let kind = match link.host_str() {
            _ if is_steam => Kind::Steam,
            Some("hotp") => Kind::Counter { next: number("counter", 0)? },
            _ => Kind::Time { period: number("period", 30)? },
        };
        let algorithm = match find("algorithm").unwrap_or_default().to_uppercase().replace('-', "").as_str() {
            "" | "SHA1" => Algorithm::Sha1,
            "SHA256" => Algorithm::Sha256,
            "SHA512" => Algorithm::Sha512,
            other => bail!("One-time codes with {other} aren't supported."),
        };
        let label = match find("issuer") {
            Some(issuer) if !label.to_lowercase().starts_with(&issuer.to_lowercase()) => format!("{issuer}:{label}"),
            _ => label,
        };
        let digits = if is_steam { 5 } else { number("digits", 6)? as u32 };
        let otp = Otp { secret: from_key(&find("secret").unwrap_or_default(), kind)?.secret, algorithm, digits, kind, label };
        if !(5..=10).contains(&otp.digits) || kind == (Kind::Time { period: 0 }) {
            return Err(invalid());
        }
        Ok(otp)
    }

    /// Every code in a link. A Google Authenticator export can hold several.
    pub fn parse_all(setup: &str) -> Result<Vec<Self>> {
        match Url::parse(setup.trim()) {
            Ok(link) if link.scheme() == "otpauth-migration" => from_export(&link),
            _ => Ok(vec![Self::parse(setup)?]),
        }
    }

    /// Reads the QR code that a website shows, from a PNG, JPEG, WebP, GIF or BMP.
    pub fn from_image(bytes: &[u8]) -> Result<Vec<Self>> {
        let picture = image::load_from_memory(bytes).map_err(|_| Error("That file isn't a picture that can be read.".into()))?;
        // A code on a dark page, or with a transparent background, only shows up on white.
        let mut flat = image::RgbaImage::from_pixel(picture.width(), picture.height(), image::Rgba([255; 4]));
        image::imageops::overlay(&mut flat, &picture.to_rgba8(), 0, 0);
        let mut gray = image::DynamicImage::ImageRgba8(flat).to_luma8();
        for _ in 0..2 {
            let mut prepared = rqrr::PreparedImage::prepare(gray.clone());
            let texts = prepared.detect_grids().into_iter().filter_map(|grid| grid.decode().ok()).map(|(_, text)| text);
            let mut found = Vec::new();
            for text in texts.filter(|t| t.starts_with("otpauth")) {
                found.extend(Self::parse_all(&text)?);
            }
            if !found.is_empty() {
                return Ok(found);
            }
            image::imageops::invert(&mut gray);
        }
        bail!("There's no one-time code QR in that picture.")
    }

    pub fn code(&self, seconds: u64) -> Code {
        let (moment, remaining, period) = match self.kind {
            Kind::Time { period } => (seconds / period, Some(period - seconds % period), period),
            Kind::Steam => (seconds / 30, Some(30 - seconds % 30), 30),
            Kind::Counter { next } => (next, None, 0),
        };
        let number = match self.algorithm {
            Algorithm::Sha1 => truncate(&mac::<Hmac<sha1::Sha1>>(&self.secret, moment)),
            Algorithm::Sha256 => truncate(&mac::<Hmac<sha2::Sha256>>(&self.secret, moment)),
            Algorithm::Sha512 => truncate(&mac::<Hmac<sha2::Sha512>>(&self.secret, moment)),
        };
        let text = if self.kind == Kind::Steam {
            const LETTERS: &[u8; 26] = b"23456789BCDFGHJKMNPQRTVWXY";
            (0..5).scan(number, |left, _| Some(LETTERS[(std::mem::replace(left, *left / 26) % 26) as usize] as char)).collect()
        } else {
            format!("{:0width$}", number as u64 % 10u64.pow(self.digits), width = self.digits as usize)
        };
        Code { text, remaining, period }
    }

    /// The setup for the next code, if using one spends it.
    pub fn after_use(&self) -> Option<String> {
        let Kind::Counter { next } = self.kind else { return None };
        Some(Otp { kind: Kind::Counter { next: next + 1 }, ..self.clone() }.link())
    }

    pub fn link(&self) -> String {
        let label = crate::template::percent_encoded(&self.label).replace("%3A", ":");
        let secret = to_base32(&self.secret);
        let mut link = match self.kind {
            Kind::Counter { next } => format!("otpauth://hotp/{label}?secret={secret}&counter={next}"),
            Kind::Steam => return format!("otpauth://totp/{label}?secret={secret}&encoder=steam"),
            Kind::Time { period: 30 } => format!("otpauth://totp/{label}?secret={secret}"),
            Kind::Time { period } => format!("otpauth://totp/{label}?secret={secret}&period={period}"),
        };
        if self.digits != 6 {
            link += &format!("&digits={}", self.digits);
        }
        match self.algorithm {
            Algorithm::Sha1 => {}
            Algorithm::Sha256 => link += "&algorithm=SHA256",
            Algorithm::Sha512 => link += "&algorithm=SHA512",
        }
        link
    }
}

fn mac<M: Mac + KeyInit>(secret: &[u8], moment: u64) -> Vec<u8> {
    let mut mac = <M as KeyInit>::new_from_slice(secret).expect("any length works");
    mac.update(&moment.to_be_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn truncate(hash: &[u8]) -> u32 {
    let offset = (hash[hash.len() - 1] & 15) as usize;
    u32::from_be_bytes([hash[offset] & 0x7f, hash[offset + 1], hash[offset + 2], hash[offset + 3]])
}

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32(text: &str) -> Option<Vec<u8>> {
    let (mut bits, mut count, mut output) = (0u32, 0, Vec::new());
    for c in text.bytes().filter(|c| !matches!(c, b' ' | b'-' | b'=')) {
        let value = ALPHABET.iter().position(|a| *a == c.to_ascii_uppercase())?;
        bits = bits << 5 | value as u32;
        count += 5;
        if count >= 8 {
            count -= 8;
            output.push((bits >> count) as u8);
        }
    }
    Some(output)
}

fn to_base32(bytes: &[u8]) -> String {
    let bit = |index: usize| bytes.get(index / 8).map_or(0, |b| b >> (7 - index % 8) & 1);
    (0..bytes.len() * 8).step_by(5).map(|start| ALPHABET[(0..5).fold(0, |value, i| value << 1 | bit(start + i)) as usize] as char).collect()
}

fn percent_decoded(text: &str) -> String {
    url::form_urlencoded::parse(format!("x={}", text.replace('+', "%2B").replace('&', "%26")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// Google Authenticator's export: a protocol buffer with one message per account.
fn from_export(link: &Url) -> Result<Vec<Otp>> {
    let damaged = || Error("That export is damaged.".into());
    let data = link.query_pairs().find(|(n, _)| n == "data").map(|(_, v)| v.replace(' ', "+")).ok_or_else(damaged)?;
    let data = BASE64.decode(data).map_err(|_| damaged())?;
    let mut found = Vec::new();
    for (field, value) in message(&data).ok_or_else(damaged)? {
        let (1, Value::Bytes(account)) = (field, value) else { continue };
        let mut otp = Otp { secret: vec![], algorithm: Algorithm::Sha1, digits: 6, kind: Kind::Time { period: 30 }, label: String::new() };
        let (mut issuer, mut counter, mut is_counter) = (String::new(), 0, false);
        for item in message(account).ok_or_else(damaged)? {
            match item {
                (1, Value::Bytes(secret)) => otp.secret = secret.into(),
                (2, Value::Bytes(name)) => otp.label = String::from_utf8_lossy(name).into(),
                (3, Value::Bytes(name)) => issuer = String::from_utf8_lossy(name).into(),
                (4, Value::Number(2)) => otp.algorithm = Algorithm::Sha256,
                (4, Value::Number(3)) => otp.algorithm = Algorithm::Sha512,
                (5, Value::Number(2)) => otp.digits = 8,
                (6, Value::Number(1)) => is_counter = true,
                (7, Value::Number(next)) => counter = next,
                _ => {}
            }
        }
        if is_counter {
            otp.kind = Kind::Counter { next: counter };
        }
        if !issuer.is_empty() && !otp.label.starts_with(&issuer) {
            otp.label = format!("{issuer}:{}", otp.label);
        }
        if !otp.secret.is_empty() {
            found.push(otp);
        }
    }
    if found.is_empty() { Err(damaged()) } else { Ok(found) }
}

enum Value<'a> {
    Number(u64),
    Bytes(&'a [u8]),
}

fn message(mut data: &[u8]) -> Option<Vec<(u64, Value<'_>)>> {
    fn number(data: &mut &[u8]) -> Option<u64> {
        let mut value = 0u64;
        for shift in (0..64).step_by(7) {
            let (byte, rest) = data.split_first()?;
            *data = rest;
            value |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Some(value);
            }
        }
        None
    }
    let mut fields = Vec::new();
    while !data.is_empty() {
        let tag = number(&mut data)?;
        let value = match tag & 7 {
            0 => Value::Number(number(&mut data)?),
            2 => {
                let length = usize::try_from(number(&mut data)?).ok()?;
                let (bytes, rest) = data.split_at_checked(length)?;
                data = rest;
                Value::Bytes(bytes)
            }
            _ => return None,
        };
        fields.push((tag >> 3, value));
    }
    Some(fields)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    fn code(setup: &str, seconds: u64) -> String {
        Otp::parse(setup).unwrap().code(seconds).text
    }

    #[test]
    fn matches_the_standards() {
        // RFC 6238, appendix B
        let link = |algorithm: &str, bytes: usize| {
            let secret: Vec<u8> = b"1234567890".iter().cycle().take(bytes).copied().collect();
            format!("otpauth://totp/x?secret={}&digits=8&algorithm={algorithm}", to_base32(&secret))
        };
        for (seconds, sha1, sha256, sha512) in
            [(59, "94287082", "46119246", "90693936"), (1111111109, "07081804", "68084774", "25091201"), (20000000000, "65353130", "77737706", "47863826")]
        {
            assert_eq!(code(&link("SHA1", 20), seconds), sha1);
            assert_eq!(code(&link("SHA256", 32), seconds), sha256);
            assert_eq!(code(&link("SHA512", 64), seconds), sha512);
        }
        // RFC 4226, appendix D
        let mut setup = format!("otpauth://hotp/Bank:me?secret={KEY}&counter=0");
        for expected in ["755224", "287082", "359152"] {
            let otp = Otp::parse(&setup).unwrap();
            assert_eq!(otp.code(0).text, expected);
            setup = otp.after_use().unwrap();
        }
        assert_eq!(code("gezd gnbv gy3t qojq gezd gnbv gy3t qojq", 59), "287082");
        assert_eq!(Otp::parse(KEY).unwrap().code(59).remaining, Some(1));
        assert!(Otp::parse(KEY).unwrap().after_use().is_none());
    }

    #[test]
    fn steam_codes_use_their_own_letters() {
        for setup in [format!("steam://{KEY}"), format!("otpauth://totp/Steam:me?secret={KEY}&issuer=Steam")] {
            let otp = Otp::parse(&setup).unwrap();
            // The same number as the standard code: 1094287082 in Steam's base 26.
            assert_eq!(otp.code(59).text, steam(1094287082));
            assert_eq!(Otp::parse(&otp.link()).unwrap(), otp);
        }
    }

    fn steam(mut number: u32) -> String {
        let letters: Vec<char> = "23456789BCDFGHJKMNPQRTVWXY".chars().collect();
        (0..5)
            .map(|_| {
                let letter = letters[(number % 26) as usize];
                number /= 26;
                letter
            })
            .collect()
    }

    #[test]
    fn links_survive_a_round_trip() {
        for setup in [
            format!("otpauth://totp/GitHub:me%40example.com?secret={KEY}&issuer=GitHub"),
            format!("otpauth://totp/x?secret={KEY}&digits=8&period=60&algorithm=SHA512"),
            format!("otpauth://hotp/x?secret={KEY}&counter=41"),
        ] {
            let otp = Otp::parse(&setup).unwrap();
            assert_eq!(Otp::parse(&otp.link()).unwrap(), otp);
        }
        assert_eq!(Otp::parse(&format!("otpauth://totp/me%40example.com?secret={KEY}&issuer=GitHub")).unwrap().label, "GitHub:me@example.com");
        for wrong in [
            "",
            "not base32!",
            "https://example.com",
            "otpauth://totp/x",
            "otpauth://totp/x?secret=AAAA&period=0",
            "otpauth://totp/x?secret=AAAA&algorithm=MD5",
        ] {
            assert!(Otp::parse(wrong).is_err(), "{wrong}");
        }
    }

    fn picture(text: &str, is_dark: bool) -> Vec<u8> {
        let code = qrcode::QrCode::new(text).unwrap();
        let (width, colors) = (code.width(), code.to_colors());
        let (ink, paper) = if is_dark { (255, 20) } else { (0, 255) };
        let image = image::GrayImage::from_fn((width as u32 + 8) * 6, (width as u32 + 8) * 6, |x, y| {
            let inside = |v: u32| (v / 6).checked_sub(4).filter(|v| *v < width as u32);
            let is_ink = inside(x).zip(inside(y)).is_some_and(|(x, y)| colors[y as usize * width + x as usize] == qrcode::Color::Dark);
            image::Luma([if is_ink { ink } else { paper }])
        });
        let mut bytes = std::io::Cursor::new(Vec::new());
        image.write_to(&mut bytes, image::ImageFormat::Png).unwrap();
        bytes.into_inner()
    }

    #[test]
    fn reads_pictures_and_exports() {
        let link = format!("otpauth://totp/GitHub:me?secret={KEY}&issuer=GitHub");
        for is_dark in [false, true] {
            assert_eq!(Otp::from_image(&picture(&link, is_dark)).unwrap()[0].code(59).text, "287082");
        }
        assert!(Otp::from_image(&picture("https://example.com", false)).is_err());
        assert!(Otp::from_image(b"not a picture").is_err());

        // Two accounts as Google Authenticator writes them: a timed one, and a counter with 8 digits.
        let account = |name: &str, extra: &[u8]| {
            let mut message = vec![0x0a, 20];
            message.extend(b"12345678901234567890");
            message.extend([0x12, name.len() as u8]);
            message.extend(name.as_bytes());
            message.extend([0x1a, 4]);
            message.extend(b"Acme");
            message.extend(extra);
            message
        };
        let mut data = Vec::new();
        for message in [account("me", &[0x20, 1, 0x28, 1, 0x30, 2]), account("you", &[0x28, 2, 0x30, 1, 0x38, 1])] {
            data.extend([0x0a, message.len() as u8]);
            data.extend(message);
        }
        let export = format!("otpauth-migration://offline?data={}", crate::template::percent_encoded(&BASE64.encode(data)));
        let all = Otp::from_image(&picture(&export, false)).unwrap();
        assert_eq!(all.iter().map(|o| o.label.as_str()).collect::<Vec<_>>(), ["Acme:me", "Acme:you"]);
        assert_eq!(all[0].code(59).text, "287082");
        assert_eq!(all[1].code(0).text, "94287082");
        assert!(Otp::parse(&export).is_err(), "one line holds one code");
    }
}
