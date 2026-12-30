//! Signs with a private key, so whoever asks never needs the key: the short tokens that services such as App Store
//! Connect want instead of a password, and what Git and SSH ask for.

use std::collections::BTreeMap;

use aws_lc_rs::{
    cipher::{AES_256, DecryptingKey, DecryptionContext, UnboundCipherKey},
    digest, hmac,
    rand::SystemRandom,
    rsa::{KeyPairComponents, PublicKeyComponents},
    signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256, RSA_PKCS1_SHA512, RsaKeyPair,
    },
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD as BASE64, URL_SAFE_NO_PAD},
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    Error, Result, bail,
    model::{Field, Sign},
    now,
    template::fill,
};

const LASTS: u64 = 10 * 60;
/// A clock that's a little fast shouldn't make a token from the future.
const EARLIER: u64 = 10;

pub enum Key {
    P256(EcdsaKeyPair),
    P384(EcdsaKeyPair),
    Rsa(Box<RsaKeyPair>),
    Ed25519(Ed25519KeyPair),
}

impl Key {
    /// Reads any of the ways private keys are written: `.p8`, `.pem` and what `ssh-keygen` makes. `password` is only for the
    /// last ones.
    pub fn parse(text: &str, password: Option<&str>) -> Result<Self> {
        // Some tools keep it in one line.
        let text = Zeroizing::new(text.replace("\\n", "\n"));
        let armored = text.find("-----BEGIN ").map(|start| &text[start + 11..]);
        let (kind, inside) = match armored.and_then(|t| t.split_once("-----")) {
            Some((kind, rest)) => (kind.to_string(), rest.split("-----END").next().unwrap_or_default()),
            None => ("PRIVATE KEY".into(), text.as_str()),
        };
        if inside.contains("Proc-Type:") || kind.starts_with("ENCRYPTED") {
            bail!("The private key has its own password. Save it without one: the vault already protects it.");
        }
        let packed: Zeroizing<String> = Zeroizing::new(inside.chars().filter(|c| !c.is_whitespace()).collect());
        let unreadable = || Error("That isn't a private key the app can read.".into());
        let der = Zeroizing::new(BASE64.decode(packed.as_bytes()).map_err(|_| unreadable())?);
        if kind == "OPENSSH PRIVATE KEY" {
            return openssh(&der, password);
        }
        let ecdsa = |algorithm| EcdsaKeyPair::from_pkcs8(algorithm, &der).or_else(|_| EcdsaKeyPair::from_private_key_der(algorithm, &der)).ok();
        ecdsa(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .map(Key::P256)
            .or_else(|| ecdsa(&ECDSA_P384_SHA384_FIXED_SIGNING).map(Key::P384))
            .or_else(|| RsaKeyPair::from_pkcs8(&der).or_else(|_| RsaKeyPair::from_der(&der)).ok().map(|key| Key::Rsa(Box::new(key))))
            .or_else(|| Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).ok().map(Key::Ed25519))
            .ok_or_else(unreadable)
    }

    /// What tokens call it.
    fn algorithm(&self) -> &'static str {
        match self {
            Key::P256(_) => "ES256",
            Key::P384(_) => "ES384",
            Key::Rsa(_) => "RS256",
            Key::Ed25519(_) => "EdDSA",
        }
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let failed = |_| Error("Couldn't sign with that key.".into());
        Ok(match self {
            Key::P256(key) | Key::P384(key) => key.sign(&SystemRandom::new(), data).map_err(failed)?.as_ref().to_vec(),
            Key::Ed25519(key) => key.sign(data).as_ref().to_vec(),
            Key::Rsa(key) => sign_rsa(key, false, data)?,
        })
    }

    /// The public half, the way SSH writes it.
    pub fn public(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Key::P256(key) | Key::P384(key) => {
                let curve = if matches!(self, Key::P256(_)) { "nistp256" } else { "nistp384" };
                for part in [format!("ecdsa-sha2-{curve}").as_bytes(), curve.as_bytes(), key.public_key().as_ref()] {
                    put(&mut out, part);
                }
            }
            Key::Ed25519(key) => {
                put(&mut out, b"ssh-ed25519");
                put(&mut out, key.public_key().as_ref());
            }
            Key::Rsa(key) => {
                put(&mut out, b"ssh-rsa");
                put_number(&mut out, key.public_key().exponent().big_endian_without_leading_zero());
                put_number(&mut out, key.public_key().modulus().big_endian_without_leading_zero());
            }
        }
        out
    }

    /// What an SSH agent answers. `flags` says which hash RSA uses.
    pub fn sign_for_ssh(&self, data: &[u8], flags: u32) -> Result<Vec<u8>> {
        let (kind, signature) = match self {
            Key::P256(_) | Key::P384(_) => {
                let fixed = self.sign(data)?;
                let (r, s) = fixed.split_at(fixed.len() / 2);
                let mut both = Vec::new();
                put_number(&mut both, r);
                put_number(&mut both, s);
                (if matches!(self, Key::P256(_)) { "ecdsa-sha2-nistp256" } else { "ecdsa-sha2-nistp384" }, both)
            }
            Key::Ed25519(_) => ("ssh-ed25519", self.sign(data)?),
            Key::Rsa(key) if flags & 4 != 0 => ("rsa-sha2-512", sign_rsa(key, true, data)?),
            Key::Rsa(key) if flags & 2 != 0 => ("rsa-sha2-256", sign_rsa(key, false, data)?),
            Key::Rsa(_) => bail!("That server asks for a kind of signature that isn't safe any more."),
        };
        let mut out = Vec::new();
        put(&mut out, kind.as_bytes());
        put(&mut out, &signature);
        Ok(out)
    }
}

fn sign_rsa(key: &RsaKeyPair, is_long: bool, data: &[u8]) -> Result<Vec<u8>> {
    let mut signature = vec![0; key.public_modulus_len()];
    let padding = if is_long { &RSA_PKCS1_SHA512 } else { &RSA_PKCS1_SHA256 };
    key.sign(padding, &SystemRandom::new(), data, &mut signature).map_err(|_| Error("Couldn't sign with that key.".into()))?;
    Ok(signature)
}

/// The public half of a private key. Most say it even if they have a password.
pub fn public_of(text: &str, password: Option<&str>) -> Option<Vec<u8>> {
    let inside = text.split_once("-----BEGIN OPENSSH PRIVATE KEY-----").and_then(|(_, rest)| rest.split("-----END").next());
    let Some(inside) = inside else { return Key::parse(text, password).ok().map(|key| key.public()) };
    let packed: Zeroizing<String> = Zeroizing::new(inside.replace("\\n", "").chars().filter(|c| !c.is_whitespace()).collect());
    let file = Zeroizing::new(BASE64.decode(packed.as_bytes()).ok()?);
    let mut reader = Reader(file.strip_prefix(MAGIC)?);
    let _ = (reader.text()?, reader.text()?, reader.text()?, reader.number()?);
    reader.text().map(<[u8]>::to_vec)
}

/// The line that services such as GitHub ask for.
pub fn public_line(text: &str, password: Option<&str>, comment: &str) -> Option<String> {
    let blob = public_of(text, password)?;
    let kind = String::from_utf8_lossy(Reader(&blob).text()?).into_owned();
    Some(format!("{kind} {} {}", BASE64.encode(&blob), comment.trim()).trim().into())
}

/// A new key for Git and SSH that has never been in a file.
pub fn new_ssh_key(comment: &str) -> Zeroizing<String> {
    let seed = Zeroizing::new(crate::random::<32>());
    let key = Ed25519KeyPair::from_seed_unchecked(&*seed).expect("any 32 bytes are a key");
    let public = key.public_key().as_ref().to_vec();
    let mut blob = Vec::new();
    put(&mut blob, b"ssh-ed25519");
    put(&mut blob, &public);
    let mut inside = Zeroizing::new(Vec::new());
    let check = crate::random::<4>();
    inside.extend([check, check].concat());
    put(&mut inside, b"ssh-ed25519");
    put(&mut inside, &public);
    put(&mut inside, &[&seed[..], &public].concat());
    put(&mut inside, comment.as_bytes());
    let padding: Vec<u8> = (1..=(8 - inside.len() % 8) as u8 % 8).collect();
    inside.extend(padding);
    let mut out = Zeroizing::new(MAGIC.to_vec());
    put(&mut out, b"none");
    put(&mut out, b"none");
    put(&mut out, b"");
    out.extend(1u32.to_be_bytes());
    put(&mut out, &blob);
    put(&mut out, &inside);
    let text = Zeroizing::new(BASE64.encode(&*out));
    let lines: Vec<_> = text.as_bytes().chunks(70).map(|l| std::str::from_utf8(l).expect("base64")).collect();
    Zeroizing::new(format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n", lines.join("\n")))
}

// MARK: How SSH writes things

pub(crate) fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}

/// A number has no zeros in front, except one if it would look negative.
fn put_number(out: &mut Vec<u8>, bytes: &[u8]) {
    let bytes = &bytes[bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len())..];
    let sign: &[u8] = if bytes.first().is_some_and(|b| b & 0x80 != 0) { &[0] } else { &[] };
    put(out, &[sign, bytes].concat());
}

pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    pub fn number(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    pub fn text(&mut self) -> Option<&'a [u8]> {
        let length = self.number()? as usize;
        self.take(length)
    }
}

const MAGIC: &[u8] = b"openssh-key-v1\0";

fn openssh(file: &[u8], password: Option<&str>) -> Result<Key> {
    let broken = || Error("That SSH key is incomplete.".into());
    let mut reader = Reader(file.strip_prefix(MAGIC).ok_or_else(broken)?);
    let mut next = || reader.text().ok_or_else(broken);
    let (cipher, _, options) = (next()?, next()?, next()?);
    let _ = reader.number().filter(|count| *count == 1).ok_or_else(broken)?;
    let _public = reader.text().ok_or_else(broken)?;
    let mut inside = Zeroizing::new(reader.text().ok_or_else(broken)?.to_vec());
    match cipher {
        b"none" => {}
        b"aes256-ctr" => {
            let password = password.filter(|p| !p.is_empty()).ok_or_else(|| Error("The SSH key has a password. Add it in a line called PASSPHRASE.".into()))?;
            let mut options = Reader(options);
            let (salt, rounds) = options.text().zip(options.number()).ok_or_else(broken)?;
            let mut derived = Zeroizing::new([0u8; 48]);
            bcrypt_pbkdf::bcrypt_pbkdf(password, salt, rounds, &mut *derived).map_err(|_| broken())?;
            let key = UnboundCipherKey::new(&AES_256, &derived[..32]).and_then(DecryptingKey::ctr).map_err(|_| broken())?;
            let start: [u8; 16] = derived[32..].try_into().expect("16 bytes");
            key.decrypt(&mut inside, DecryptionContext::Iv128(start.into())).map_err(|_| broken())?;
        }
        other => bail!("The SSH key is locked with {}, which the app doesn't know.", String::from_utf8_lossy(other)),
    }
    let mut reader = Reader(&inside);
    if reader.number().zip(reader.number()).is_none_or(|(a, b)| a != b) {
        bail!("The password of the SSH key isn't right.");
    }
    let mut next = || reader.text().ok_or_else(broken);
    let key = match next()? {
        b"ssh-ed25519" => {
            let (_, private) = (next()?, next()?);
            Ed25519KeyPair::from_seed_unchecked(private.get(..32).ok_or_else(broken)?).ok().map(Key::Ed25519)
        }
        kind @ (b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384") => {
            let (_, public, private) = (next()?, next()?, next()?);
            let is_small = kind.ends_with(b"256");
            let (algorithm, size) = if is_small { (&ECDSA_P256_SHA256_FIXED_SIGNING, 32) } else { (&ECDSA_P384_SHA384_FIXED_SIGNING, 48) };
            let digits = &private[private.iter().position(|b| *b != 0).unwrap_or(0)..];
            let private = Zeroizing::new([vec![0; size - digits.len().min(size)], digits.to_vec()].concat());
            let pair = EcdsaKeyPair::from_private_key_and_public_key(algorithm, &private, public).ok();
            pair.map(if is_small { Key::P256 } else { Key::P384 })
        }
        b"ssh-rsa" => {
            let (n, e, d, inverse, p, q) = (next()?, next()?, next()?, next()?, next()?, next()?);
            let whole = |number: &[u8]| number[number.iter().position(|b| *b != 0).unwrap_or(0)..].to_vec();
            let [n, e, d, p, q, inverse] = [n, e, d, p, q, inverse].map(|part| Zeroizing::new(whole(part)));
            let (d_p, d_q) = (remainder(&d, &minus_one(&p)), remainder(&d, &minus_one(&q)));
            let parts = KeyPairComponents {
                public_key: PublicKeyComponents { n: &n[..], e: &e[..] },
                d: &d[..],
                p: &p[..],
                q: &q[..],
                dP: &d_p[..],
                dQ: &d_q[..],
                qInv: &inverse[..],
            };
            RsaKeyPair::from_components(&parts).ok().map(|key| Key::Rsa(Box::new(key)))
        }
        other => bail!("The app doesn't know SSH keys of the kind {}.", String::from_utf8_lossy(other)),
    };
    key.ok_or_else(broken)
}

/// Of an odd number, so nothing is borrowed.
fn minus_one(number: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut number = Zeroizing::new(number.to_vec());
    if let Some(last) = number.last_mut() {
        *last &= 0xfe;
    }
    number
}

/// `number % by`, one bit at a time. SSH leaves out two parts of an RSA key that can be worked out from the rest.
fn remainder(number: &[u8], by: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut left = Zeroizing::new(vec![0u8; by.len() + 1]);
    let by = [&[0], by].concat();
    for bit in number.iter().flat_map(|byte| (0..8).rev().map(move |i| byte >> i & 1)) {
        let mut carry = bit;
        for byte in left.iter_mut().rev() {
            (*byte, carry) = (*byte << 1 | carry, *byte >> 7);
        }
        if left[..] >= by[..] {
            let mut borrowed = false;
            for (byte, take) in left.iter_mut().zip(&by).rev() {
                let (a, first) = byte.overflowing_sub(*take);
                let (b, second) = a.overflowing_sub(borrowed.into());
                (*byte, borrowed) = (b, first || second);
            }
        }
    }
    let start = left.iter().position(|b| *b != 0).unwrap_or(left.len() - 1);
    Zeroizing::new(left[start..].to_vec())
}

// MARK: Tokens

/// A signed token (JWT). `extra` are claims for this one, such as the app a request is about.
pub fn token(sign: &Sign, fields: &[Field], extra: &[(&str, &str)]) -> Result<String> {
    let find = |name: &str| crate::template::find(name, fields).filter(|value| !value.is_empty());
    let key = find(&sign.key).ok_or_else(|| Error(format!("{} is empty, so there's nothing to sign with.", sign.key)))?;
    let filled = |values: &BTreeMap<String, Value>| {
        let one = |value: &Value| match value {
            Value::String(text) => fill(text, fields, None, false, str::to_string).map(|filled| filled.text.into()),
            other => Ok(other.clone()),
        };
        values.iter().map(|(name, value)| Ok((name.clone(), one(value)?))).collect::<Result<serde_json::Map<_, _>>>()
    };
    let time = now() / 1000 - EARLIER;
    let lasts = if sign.lasts == 0 { LASTS } else { sign.lasts.into() };
    let mut claims = json!({ "iat": time, "exp": time + lasts });
    let all = claims.as_object_mut().expect("just made");
    all.extend(filled(&sign.claims)?);
    for (name, value) in extra {
        // A list or an object is written as JSON.
        let json = serde_json::from_str::<Value>(value).ok().filter(|v| v.is_array() || v.is_object());
        all.insert(name.to_string(), json.unwrap_or_else(|| (*value).into()));
    }
    let shared = sign.algorithm.eq_ignore_ascii_case("HS256");
    let pair = if shared { None } else { Some(Key::parse(&key, None)?) };
    let mut header = json!({ "alg": pair.as_ref().map_or("HS256", Key::algorithm), "typ": "JWT" });
    header.as_object_mut().expect("just made").extend(filled(&sign.header)?);
    let start = [&header, &claims].map(|part| URL_SAFE_NO_PAD.encode(part.to_string())).join(".");
    let signature = match pair {
        Some(pair) => pair.sign(start.as_bytes())?,
        None => hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, key.as_bytes()), start.as_bytes()).as_ref().to_vec(),
    };
    Ok(format!("{start}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// The short name of a public key, such as `SHA256:…`.
pub fn fingerprint(public: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, public);
    format!("SHA256:{}", BASE64.encode(hash.as_ref()).trim_end_matches('='))
}

/// Any key, the way Apple gives them.
#[cfg(test)]
pub(crate) fn key_for_tests() -> String {
    let der = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap().to_pkcs8v1().unwrap();
    format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----", BASE64.encode(der.as_ref()))
}

#[cfg(test)]
mod tests {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

    use super::*;
    use crate::model::FieldKind;

    #[test]
    fn signs_tokens_a_service_accepts() {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let der = pair.to_pkcs8v1().unwrap();
        let text = BASE64.encode(der.as_ref());
        // As a file, in one line, and without its first and last lines.
        let armored = format!("-----BEGIN PRIVATE KEY-----\n{text}\n-----END PRIVATE KEY-----\n");
        for value in [armored.clone(), armored.replace('\n', "\\n"), text] {
            let fields = [Field::new("PRIVATE_KEY", &value, FieldKind::Secret), Field::new("KEY_ID", "ABC", FieldKind::Text)];
            let sign = Sign {
                key: "PRIVATE_KEY".into(),
                header: [("kid".into(), "{{KEY_ID}}".into())].into(),
                claims: [("aud".into(), "somewhere".into()), ("n".into(), json!(3))].into(),
                ..Default::default()
            };
            let token = token(&sign, &fields, &[("bid", "com.example.app"), ("scope", "[\"a\"]")]).unwrap();
            let (start, signature) = token.rsplit_once('.').unwrap();
            let public = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, pair.public_key());
            public.verify(start.as_bytes(), &URL_SAFE_NO_PAD.decode(signature).unwrap()).unwrap();
            let part = |index: usize| serde_json::from_slice::<Value>(&URL_SAFE_NO_PAD.decode(token.split('.').nth(index).unwrap()).unwrap()).unwrap();
            assert_eq!(part(0), json!({ "alg": "ES256", "typ": "JWT", "kid": "ABC" }));
            let claims = part(1);
            assert_eq!((&claims["aud"], &claims["bid"], &claims["n"]), (&json!("somewhere"), &json!("com.example.app"), &json!(3)));
            assert_eq!(claims["scope"], json!(["a"]));
            assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), LASTS);
        }
        let shared = Sign { key: "SECRET".into(), algorithm: "HS256".into(), ..Default::default() };
        assert!(token(&shared, &[Field::new("SECRET", "s", FieldKind::Secret)], &[]).unwrap().starts_with("eyJhbGciOiJIUzI1NiI"));
        assert!(token(&shared, &[], &[]).is_err());
        assert!(Key::parse("nothing", None).is_err());
    }

    #[test]
    fn a_new_ssh_key_can_be_read_back() {
        let text = new_ssh_key("me@here");
        let key = Key::parse(&text, None).unwrap();
        assert!(public_line(&text, None, "me").unwrap().starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5"));
        assert_eq!(public_of(&text, None), Some(key.public()));
        assert!(fingerprint(&key.public()).starts_with("SHA256:"));
    }

    /// Keys made by the real `ssh-keygen`, with and without a password.
    #[test]
    fn reads_the_keys_people_have() {
        let folder = tempfile::tempdir().unwrap();
        let made =
            [("ed25519", "", ""), ("ed25519", "", "open sesame"), ("ecdsa", "256", ""), ("ecdsa", "384", ""), ("rsa", "2048", ""), ("rsa", "2048", "PEM")];
        for (index, (kind, bits, password)) in made.into_iter().enumerate() {
            let path = folder.path().join(index.to_string());
            let mut command = std::process::Command::new("ssh-keygen");
            command.args(["-q", "-t", kind, "-C", "me", "-f"]).arg(&path);
            if !bits.is_empty() {
                command.args(["-b", bits]);
            }
            let is_old = password == "PEM";
            command.args(if is_old { ["-m", "PEM"] } else { ["-a", "2"] }).args(["-N", if is_old { "" } else { password }]);
            let Ok(status) = command.status() else { return eprintln!("There's no ssh-keygen here.") };
            assert!(status.success());
            let text = std::fs::read_to_string(&path).unwrap();
            let key = Key::parse(&text, Some(password)).unwrap_or_else(|e| panic!("{kind} {bits}: {e}"));
            // The public half doesn't need the password.
            assert_eq!(public_line(&text, None, "me").unwrap(), std::fs::read_to_string(path.with_extension("pub")).unwrap().trim(), "{kind} {bits}");
            if !password.is_empty() && !is_old {
                assert!(Key::parse(&text, None).is_err_and(|e| e.0.contains("PASSPHRASE")));
                assert!(Key::parse(&text, Some("wrong")).is_err_and(|e| e.0.contains("isn't right")));
            }
            let signed = key.sign_for_ssh(b"data", 2).unwrap();
            let mut reader = Reader(&signed);
            let (name, signature) = (reader.text().unwrap(), reader.text().unwrap());
            match &key {
                Key::Ed25519(pair) => UnparsedPublicKey::new(&ED25519, pair.public_key()).verify(b"data", signature).unwrap(),
                Key::Rsa(pair) => UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, pair.public_key()).verify(b"data", signature).unwrap(),
                Key::P256(_) | Key::P384(_) => assert!(name.starts_with(b"ecdsa-sha2-")),
            }
            assert!(!matches!(key, Key::Rsa(_)) || key.sign_for_ssh(b"data", 0).is_err());
        }
    }
}
