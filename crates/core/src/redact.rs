//! Replaces secret values in a stream of bytes, including values split across chunks.
//!
//! This catches accidents, such as a tool printing its own key. It can't stop a command that
//! deliberately disguises a value before printing it.

use std::collections::HashMap;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

use crate::{
    model::{Field, FieldKind},
    template::percent_encoded,
};

const SHORTEST_SECRET: usize = 4;

struct Pattern {
    bytes: Vec<u8>,
    marker: Vec<u8>,
}

pub struct Redactor {
    patterns: HashMap<u8, Vec<Pattern>>,
    pending: Vec<u8>,
}

impl Redactor {
    /// `derived` holds values computed from secrets, such as a basic auth header.
    pub fn new(fields: &[Field], derived: &[String]) -> Self {
        let secrets = fields.iter().filter(|f| f.kind != FieldKind::Text).map(|f| (f.name.as_str(), f.text()));
        let mut seen: Vec<(Vec<u8>, &str)> = Vec::new();
        for (name, value) in secrets.chain(derived.iter().map(|d| ("SECRET", d.as_str().into()))) {
            for form in forms(&value) {
                if form.len() >= SHORTEST_SECRET && !seen.iter().any(|(bytes, _)| bytes == form.as_bytes()) {
                    seen.push((form.into_bytes(), name));
                }
            }
        }
        seen.sort_by_key(|(bytes, _)| std::cmp::Reverse(bytes.len()));
        let mut patterns: HashMap<u8, Vec<Pattern>> = HashMap::new();
        for (bytes, name) in seen {
            patterns.entry(bytes[0]).or_default().push(Pattern { marker: format!("[{name} hidden]").into_bytes(), bytes });
        }
        Redactor { patterns, pending: Vec::new() }
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        self.pending.extend_from_slice(chunk);
        self.drain(false)
    }

    pub fn finish(&mut self) -> Vec<u8> {
        self.drain(true)
    }

    fn drain(&mut self, is_last: bool) -> Vec<u8> {
        let mut output = Vec::with_capacity(self.pending.len());
        let mut index = 0;
        'scan: while index < self.pending.len() {
            let rest = &self.pending[index..];
            for pattern in self.patterns.get(&rest[0]).into_iter().flatten() {
                if rest.starts_with(&pattern.bytes) {
                    output.extend_from_slice(&pattern.marker);
                    index += pattern.bytes.len();
                    continue 'scan;
                }
                if !is_last && pattern.bytes.starts_with(rest) {
                    break 'scan; // It may continue in the next chunk.
                }
            }
            output.push(rest[0]);
            index += 1;
        }
        self.pending.drain(..index);
        output
    }
}

pub fn redact(data: &[u8], fields: &[Field], derived: &[String]) -> Vec<u8> {
    let mut redactor = Redactor::new(fields, derived);
    let mut output = redactor.push(data);
    output.extend(redactor.finish());
    output
}

pub fn redact_text(text: &str, fields: &[Field], derived: &[String]) -> String {
    String::from_utf8_lossy(&redact(text.as_bytes(), fields, derived)).into()
}

/// The ways a value commonly shows up in output.
pub fn forms(value: &str) -> Vec<String> {
    let json = serde_json::to_string(value).unwrap_or_default();
    let json = json.get(1..json.len().saturating_sub(1)).unwrap_or_default().to_string();
    vec![value.into(), value.trim().into(), percent_encoded(value), BASE64.encode(value), json.replace('/', "\\/"), json]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_values_across_every_chunk_boundary() {
        let fields = [
            Field::new("KEY", "sk/abc+123", FieldKind::Secret),
            Field::new("LONG", "sk/abc+123-more", FieldKind::Secret),
            Field::new("ID", "4321", FieldKind::Text),
        ];
        let text = format!(r"a sk/abc+123 b sk/abc+123-more c 4321 sk%2Fabc%2B123 sk\/abc+123 {} sk/ab", BASE64.encode("sk/abc+123"));
        let expected = "a [KEY hidden] b [LONG hidden] c 4321 [KEY hidden] [KEY hidden] [KEY hidden] sk/ab";
        for size in 1..=text.len() {
            let mut redactor = Redactor::new(&fields, &[]);
            let mut output: Vec<u8> = text.as_bytes().chunks(size).flat_map(|c| redactor.push(c)).collect();
            output.extend(redactor.finish());
            assert_eq!(String::from_utf8(output).unwrap(), expected);
        }
    }
}
