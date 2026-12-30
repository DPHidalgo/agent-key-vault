//! Reads `.env` files, including `akv://` links that point at a vault instead of holding the value, and swaps one for
//! the other without touching the rest of the file.

use std::ops::Range;

use crate::{model::field_name, proto::Reference};

/// One `NAME=value` and where its value is.
struct Assignment {
    name: String,
    value: String,
    /// Without the quotes.
    span: Range<usize>,
    quote: Option<char>,
}

fn assignments(text: &str) -> Vec<Assignment> {
    let mut found = Vec::new();
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let line = rest.split('\n').next().unwrap_or_default();
        let start_of_line = at;
        at += line.len() + 1;
        let trimmed = line.trim_start();
        let Some((name, value)) = trimmed.strip_prefix("export ").unwrap_or(trimmed).split_once('=').filter(|_| !trimmed.starts_with('#')) else { continue };
        let name = field_name(name);
        let value = value.trim_start();
        let start = start_of_line + line.len() - value.len();
        // A quoted value can go on for several lines, such as a private key.
        let (value, span, quote) = if let Some((value, end)) = quoted(&text[start..]) {
            at = text[start + end..].find('\n').map_or(text.len(), |n| start + end + n + 1);
            (value, start + 1..start + end - 1, text[start..].chars().next())
        } else {
            let value = value.split(" #").next().unwrap_or_default().trim();
            (value.into(), start..start + value.len(), None)
        };
        if !name.is_empty() {
            found.push(Assignment { name, value, span, quote });
        }
    }
    found
}

pub fn parse(text: &str) -> Vec<(String, String)> {
    assignments(text).into_iter().map(|a| (a.name, a.value)).collect()
}

/// Gives some variables another value. Everything else in the file, such as comments and quotes, stays as it was.
pub fn replace(text: &str, mut new: impl FnMut(&str, &str) -> Option<String>) -> String {
    let mut output = String::with_capacity(text.len());
    let mut copied = 0;
    for Assignment { name, value, span, quote } in assignments(text) {
        let Some(new) = new(&name, &value) else { continue };
        let is_plain = new.chars().all(|c| !c.is_whitespace() && !"\"'#\\".contains(c));
        let fits_in_single = !new.contains(['\'', '\n', '\r']);
        let whole = if quote.is_some() { span.start - 1..span.end + 1 } else { span.clone() };
        // Not every program reads a backslash inside double quotes the same way, so they're the last resort.
        let (span, new) = match quote {
            None if is_plain => (span, new),
            Some('\'') if fits_in_single => (span, new),
            Some('"') if !new.contains(['"', '\\', '\n']) => (span, new),
            _ if fits_in_single => (whole, format!("'{new}'")),
            _ => (whole, format!("\"{}\"", escaped(&new))),
        };
        output += &text[copied..span.start];
        output += &new;
        copied = span.end;
    }
    output + &text[copied..]
}

fn escaped(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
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

/// The link that [`reference`] reads.
pub fn link(vault: &str, entry: &str, field: &str) -> String {
    let encoded = |text: &str| -> String {
        let is_plain = |c: char| !c.is_whitespace() && !c.is_control() && !"%\"'#\\".contains(c);
        text.chars().map(|c| if is_plain(c) { c.to_string() } else { c.to_string().bytes().map(|b| format!("%{b:02X}")).collect() }).collect()
    };
    format!("akv://{}/{}/{}", encoded(vault), encoded(entry), encoded(field))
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

    const TEXT: &str = "# note\nexport A=1\nB=\"x y\\nz\"\nC='q=1'\nD=2 # why\nnothing\nE=\nF=\"it's\" # quoted\nG=\"one\ntwo=2\"\nH=\"open\n";

    #[test]
    fn reads_common_forms() {
        let lines = parse(TEXT);
        let pairs: Vec<_> = lines.iter().map(|(n, v)| (n.as_str(), v.as_str())).collect();
        assert_eq!(pairs, [("A", "1"), ("B", "x y\nz"), ("C", "q=1"), ("D", "2"), ("E", ""), ("F", "it's"), ("G", "one\ntwo=2"), ("H", "\"open")]);
        assert_eq!(parse("A=1\r\nB='2'\r\n"), [("A".into(), "1".into()), ("B".into(), "2".into())]);
    }

    #[test]
    fn swaps_values_and_nothing_else() {
        assert_eq!(replace(TEXT, |_, _| None), TEXT);
        let linked = replace(TEXT, |name, _| ["A", "B", "C", "D", "F"].contains(&name).then(|| format!("akv://V/{name}")));
        assert_eq!(
            linked,
            "# note\nexport A=akv://V/A\nB=\"akv://V/B\"\nC='akv://V/C'\nD=akv://V/D # why\nnothing\nE=\nF=\"akv://V/F\" # quoted\nG=\"one\ntwo=2\"\nH=\"open\n"
        );
        let before = parse(TEXT);
        let back = replace(&linked, |name, value| value.starts_with("akv://").then(|| before.iter().find(|(n, _)| n == name).unwrap().1.clone()));
        assert_eq!(back, TEXT);
        assert_eq!(replace("K=akv://a/b\r\nL=1\r\n", |n, _| (n == "K").then(|| "a #b".into())), "K='a #b'\r\nL=1\r\n");
        assert_eq!(replace("K=\"akv://a/b\"", |_, _| Some(r#"ab\new"9f"#.into())), r#"K='ab\new"9f'"#, "without anything to unescape");
        assert_eq!(parse(&replace("K='x'", |_, _| Some("it's \"\\\"\nso".into()))), [("K".into(), "it's \"\\\"\nso".into())]);
    }

    #[test]
    fn reads_and_writes_links() {
        let link_of = reference("KEY", "akv://Work/My%20API/TOKEN").unwrap();
        assert_eq!((link_of.entry.as_str(), link_of.field.as_str()), ("Work/My API", "TOKEN"));
        assert!(reference("KEY", "https://x/y").is_none());
        assert!(reference("KEY", "akv://nothing").is_none());
        let text = link("Mi bóveda", "50% \"off\" #1", "KEY");
        assert_eq!(text, "akv://Mi%20bóveda/50%25%20%22off%22%20%231/KEY");
        assert_eq!(reference("X", &text).unwrap().entry, "Mi bóveda/50% \"off\" #1");
    }
}
