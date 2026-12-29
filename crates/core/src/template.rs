//! Fills `{{FIELD}}` and `{{basic USER_FIELD:PASSWORD_FIELD}}`.

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

use crate::{Result, bail, model::Field};

pub struct Filled {
    pub text: String,
    /// Values computed from secrets, which must be hidden too.
    pub derived: Vec<String>,
    pub changed: bool,
}

/// Text that isn't a placeholder for one of `fields` is an error, or stays as it is if `keep_unknown`.
pub fn fill(text: &str, fields: &[Field], keep_unknown: bool, encode: fn(&str) -> String) -> Result<Filled> {
    let mut filled = Filled { text: String::with_capacity(text.len()), derived: Vec::new(), changed: false };
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let Some(length) = rest[start..].find("}}") else { break };
        let (before, inside) = (&rest[..start], rest[start + 2..start + length].trim());
        filled.text.push_str(before);
        let find = |name: &str| fields.iter().find(|f| f.name == name).map(|f| f.value.as_str());
        let value = match inside.strip_prefix("basic ").and_then(|pair| pair.trim().split_once(':')) {
            Some((user, password)) => find(user).zip(find(password)).map(|(user, password)| {
                let basic = BASE64.encode(format!("{user}:{password}"));
                filled.derived.push(basic.clone());
                basic
            }),
            None => find(inside).map(String::from),
        };
        match value {
            Some(value) => {
                filled.text.push_str(&encode(&value));
                filled.changed = true;
                rest = &rest[start + length + 2..];
            }
            None if keep_unknown => {
                filled.text.push_str("{{");
                rest = &rest[start + 2..];
            }
            None => {
                let names: Vec<_> = fields.iter().map(|f| f.name.as_str()).collect();
                bail!("{{{{{inside}}}}} doesn't match a field. Fields: {}.", names.join(", "));
            }
        }
    }
    filled.text.push_str(rest);
    Ok(filled)
}

pub fn percent_encoded(text: &str) -> String {
    text.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}
