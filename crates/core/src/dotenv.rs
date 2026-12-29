//! Reads `.env` files, including `akv://` links that point at a vault instead of holding the value.

use crate::{model::field_name, proto::Reference};

pub fn parse(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        let (line, after) = rest.split_once('\n').unwrap_or((rest, ""));
        let all = std::mem::replace(&mut rest, after);
        let trimmed = line.trim_start();
        let Some((name, value)) = trimmed.strip_prefix("export ").unwrap_or(trimmed).split_once('=').filter(|_| !trimmed.starts_with('#')) else { continue };
        let name = field_name(name);
        let value = value.trim_start();
        let start = line.len() - value.len();
        // A quoted value can go on for several lines, such as a private key.
        let value = if let Some((value, end)) = quoted(&all[start..]) {
            rest = all[start + end..].split_once('\n').map_or("", |(_, after)| after);
            value
        } else {
            value.split(" #").next().unwrap_or_default().trim().into()
        };
        if !name.is_empty() {
            found.push((name, value));
        }
    }
    found
}

/// What's between the quotes, and where the closing one ends.
fn quoted(text: &str) -> Option<(String, usize)> {
    let quote = text.chars().next().filter(|c| ['"', '\''].contains(c))?;
    let mut value = String::new();
    let mut characters = text.char_indices().skip(1);
    while let Some((position, c)) = characters.next() {
        match c {
            _ if c == quote => return Some((value, position + 1)),
            '\\' if quote == '"' => match characters.next()?.1 {
                'n' => value.push('\n'),
                next @ ('"' | '\\') => value.push(next),
                next => value.extend(['\\', next]),
            },
            '\r' => {}
            _ => value.push(c),
        }
    }
    None
}

/// `akv://Entry/FIELD` or `akv://Vault/Entry/FIELD`.
pub fn reference(name: &str, value: &str) -> Option<Reference> {
    let path = value.strip_prefix("akv://")?;
    let path = percent_decoded(path);
    let (entry, field) = path.rsplit_once('/')?;
    Some(Reference { name: name.into(), entry: entry.into(), field: field.into() })
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let (mut output, mut index) = (Vec::new(), 0);
    while index < bytes.len() {
        let hex = (bytes[index] == b'%').then(|| text.get(index + 1..index + 3)).flatten();
        if let Some(byte) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
            output.push(byte);
            index += 3;
        } else {
            output.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&output).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_common_forms() {
        let lines = parse("# note\nexport A=1\nB=\"x y\\nz\"\nC='q=1'\nD=2 # why\nnothing\nE=\nF=\"it's\" # quoted\nG=\"one\ntwo=2\"\nH=\"open\n");
        let pairs: Vec<_> = lines.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(pairs, [("A", "1"), ("B", "x y\nz"), ("C", "q=1"), ("D", "2"), ("E", ""), ("F", "it's"), ("G", "one\ntwo=2"), ("H", "\"open")]);
    }

    #[test]
    fn reads_links() {
        let link = reference("KEY", "akv://Work/My%20API/TOKEN").unwrap();
        assert_eq!((link.entry.as_str(), link.field.as_str()), ("Work/My API", "TOKEN"));
        assert!(reference("KEY", "https://x/y").is_none());
        assert!(reference("KEY", "akv://nothing").is_none());
    }
}
