//! Reads `.env` files, including `akv://` links that point at a vault instead of holding the value.

use crate::{model::field_name, proto::Reference};

pub fn parse(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let line = line.trim();
            let line = line.strip_prefix("export ").unwrap_or(line);
            let (name, value) = line.split_once('=').filter(|_| !line.starts_with('#'))?;
            let (name, value) = (field_name(name), value.trim());
            let quoted = |q: char| value.strip_prefix(q).and_then(|v| v.strip_suffix(q));
            let value = match (quoted('"'), quoted('\'')) {
                (Some(v), _) => v.replace("\\n", "\n").replace("\\\"", "\""),
                (_, Some(v)) => v.into(),
                _ => value.split(" #").next().unwrap_or_default().trim().into(),
            };
            (!name.is_empty()).then_some((name, value))
        })
        .collect()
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
        let lines = parse("# note\nexport A=1\nB=\"x y\\nz\"\nC='q=1'\nD=2 # why\nnothing\nE=\n");
        let pairs: Vec<_> = lines.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(pairs, [("A", "1"), ("B", "x y\nz"), ("C", "q=1"), ("D", "2"), ("E", "")]);
    }

    #[test]
    fn reads_links() {
        let link = reference("KEY", "akv://Work/My%20API/TOKEN").unwrap();
        assert_eq!((link.entry.as_str(), link.field.as_str()), ("Work/My API", "TOKEN"));
        assert!(reference("KEY", "https://x/y").is_none());
        assert!(reference("KEY", "akv://nothing").is_none());
    }
}
