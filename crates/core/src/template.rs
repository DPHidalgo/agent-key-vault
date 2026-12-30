//! Fills `{{FIELD}}`, `{{basic USER_FIELD:PASSWORD_FIELD}}` (or `{{basic 'user':PASSWORD_FIELD}}`), `{{FIELD.name}}` for something inside a JSON file, and `{{jwt}}`
//! for a token signed with the entry's private key.

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

use crate::{
    Result, bail, http,
    model::{Field, Sign},
    sign,
};

pub struct Filled {
    pub text: String,
    /// Values computed from secrets, which must be hidden too.
    pub derived: Vec<String>,
    pub changed: bool,
}

/// The value of a line, or of something inside it if it's JSON.
pub fn find(name: &str, fields: &[Field]) -> Option<String> {
    if let Some(field) = fields.iter().find(|f| f.name == name) {
        return Some(field.text().into_owned());
    }
    let (field, path) = name.split_once('.')?;
    http::pick(&fields.iter().find(|f| f.name == field)?.bytes(), path).ok()
}

/// Text that isn't a placeholder for one of `fields` is an error, or stays as it is if `keep_unknown`.
pub fn fill(text: &str, fields: &[Field], sign: Option<&Sign>, keep_unknown: bool, encode: fn(&str) -> String) -> Result<Filled> {
    let mut filled = Filled { text: String::with_capacity(text.len()), derived: Vec::new(), changed: false };
    let mut rest = text;
    while let Some(start) = rest.find("{{") {
        let Some(length) = rest[start..].find("}}") else { break };
        let (before, inside) = (&rest[..start], rest[start + 2..start + length].trim());
        filled.text.push_str(before);
        let find = |name: &str| self::find(name, fields);
        let mut words = inside.split_whitespace();
        let value = match inside.strip_prefix("basic ").and_then(|pair| pair.trim().split_once(':')) {
            // `'me'` is just that, and not the name of a line.
            Some(pair) => [pair.0, pair.1]
                .map(|part| part.strip_prefix('\'').and_then(|p| p.strip_suffix('\'')).map(String::from).or_else(|| find(part)))
                .into_iter()
                .collect::<Option<Vec<_>>>()
                .map(|pair| {
                    let basic = BASE64.encode(pair.join(":"));
                    filled.derived.push(basic.clone());
                    basic
                }),
            None => match (find(inside), sign, words.next()) {
                (None, Some(sign), Some("jwt")) => {
                    let extra: Vec<_> = words.filter_map(|word| word.split_once('=')).collect();
                    let token = sign::token(sign, fields, &extra)?;
                    filled.derived.push(token.clone());
                    Some(token)
                }
                (value, ..) => {
                    if inside.contains('.') {
                        filled.derived.extend(value.clone());
                    }
                    value
                }
            },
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
                if inside == "jwt" || inside.starts_with("jwt ") {
                    bail!("The app doesn't know how to sign tokens for this entry. Say how with `akv edit ENTRY --json '{{\"sign\": …}}'`.");
                }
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
