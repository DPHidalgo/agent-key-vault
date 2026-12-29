//! What a vault holds.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::{Error, Result, bail, now};

/// How many earlier versions of an entry are kept, in case a new value turns out wrong.
const VERSIONS_KEPT: usize = 10;
const LARGEST_IMAGE: usize = 64 * 1024;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    /// Masked in the app and hidden from what agents read back.
    #[default]
    Secret,
    /// Not sensitive, such as an account ID.
    Text,
    /// The setup key of a one-time code. Agents only ever get the current code.
    Totp,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Field {
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub kind: FieldKind,
}

impl Field {
    pub fn new(name: &str, value: &str, kind: FieldKind) -> Self {
        Field { name: name.into(), value: value.into(), kind }
    }

    /// The value an agent's request or command receives.
    pub fn usable(&self) -> Result<Field> {
        let value = if self.kind == FieldKind::Totp { crate::totp::code(&self.value, now() / 1000)? } else { self.value.clone() };
        Ok(Field { name: self.name.clone(), value, kind: self.kind })
    }
}

/// An emoji or a letter on a color, or a small picture.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Icon {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub symbol: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub color: String,
    /// A PNG as a data URL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
}

impl Icon {
    pub fn check(&self) -> Result<()> {
        if self.image.as_ref().is_some_and(|i| i.len() > LARGEST_IMAGE || !i.starts_with("data:image/png;base64,")) {
            bail!("The picture must be a PNG under 64 KB.");
        }
        let is_color = |c: &str| c.len() == 7 && c.starts_with('#') && c[1..].bytes().all(|b| b.is_ascii_hexdigit());
        if self.symbol.chars().count() > 12 || !(self.color.is_empty() || is_color(&self.color)) {
            bail!("The icon isn't valid.");
        }
        Ok(())
    }
}

/// The kinds of access an agent can have, from the most to the least protected.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Capability {
    /// Web requests that only read. The value never leaves the app.
    Fetch,
    /// Web requests that can change something.
    Send,
    /// Commands receive the values.
    Run,
    /// Save new values.
    Change,
    /// Read values directly.
    See,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Ask,
    Always,
    Never,
}

/// Anything missing follows the level above.
pub type Access = BTreeMap<Capability, Decision>;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Version {
    pub time: u64,
    pub fields: Vec<Field>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub notes: String,
    pub icon: Icon,
    pub fields: Vec<Field>,
    /// Where web requests may send the values: `api.example.com`, `*.example.com` or `localhost:3000`.
    pub hosts: Vec<String>,
    /// Lets web requests carry values in the body, not only in the URL and headers.
    pub in_body: bool,
    /// `YYYY-MM-DD`, or empty.
    pub expires: String,
    pub access: Access,
    /// Exceptions for one agent, by name.
    pub agents: BTreeMap<String, Access>,
    pub changed: u64,
    pub previous: Vec<Version>,
}

impl Entry {
    pub fn new(name: &str) -> Self {
        Entry { id: crate::new_id(), name: name.into(), ..Default::default() }
    }

    pub fn field(&self, name: &str) -> Result<&Field> {
        self.fields.iter().find(|f| f.name == name).ok_or_else(|| {
            let names: Vec<_> = self.fields.iter().map(|f| f.name.as_str()).collect();
            Error(format!("“{}” has no field named {name}. Fields: {}.", self.name, names.join(", ")))
        })
    }

    pub fn usable_fields(&self) -> Result<Vec<Field>> {
        self.fields.iter().map(Field::usable).collect()
    }

    pub fn set(&mut self, name: &str, value: &str, kind: FieldKind) {
        match self.fields.iter_mut().find(|f| f.name == name) {
            Some(field) => field.value = value.into(),
            None => self.fields.push(Field::new(name, value, kind)),
        }
    }

    /// Tidies what a person or an agent typed and says what's wrong with the rest.
    pub fn clean(&mut self) -> Result<()> {
        self.name = self.name.trim().into();
        if self.name.is_empty() {
            bail!("Give the entry a name.");
        }
        if self.name.contains('/') {
            bail!("Names can't contain a slash.");
        }
        self.icon.check()?;
        self.fields.retain(|f| !(f.name.trim().is_empty() && f.value.is_empty()));
        for field in &mut self.fields {
            field.name = field_name(&field.name);
            if field.name.is_empty() {
                bail!("Every line needs a name.");
            }
            if field.kind == FieldKind::Totp && !field.value.is_empty() {
                crate::totp::code(&field.value, 0)?;
            }
        }
        let mut names: Vec<_> = self.fields.iter().map(|f| f.name.clone()).collect();
        names.sort();
        if let Some(pair) = names.windows(2).find(|pair| pair[0] == pair[1]) {
            bail!("Two lines are named {}.", pair[0]);
        }
        self.hosts = self.hosts.iter().map(|h| crate::http::clean_host(h)).collect::<Result<_>>()?;
        self.hosts.sort();
        self.hosts.dedup();
        if !self.expires.is_empty() && time::Date::parse(&self.expires, time::macros::format_description!("[year]-[month]-[day]")).is_err() {
            bail!("The expiry date must look like 2027-01-31.");
        }
        self.agents.retain(|name, access| !name.is_empty() && !access.is_empty());
        Ok(())
    }

    fn remember(&mut self, time: u64, fields: &[Field]) {
        if !fields.is_empty() && fields != self.fields && !self.previous.iter().any(|v| v.fields == fields) {
            self.previous.push(Version { time, fields: fields.to_vec() });
        }
        self.previous.sort_by_key(|v| std::cmp::Reverse(v.time));
        self.previous.truncate(VERSIONS_KEPT);
    }
}

/// Turns "App ID" into a name that works as an environment variable: `APP_ID`.
pub fn field_name(text: &str) -> String {
    let mut name = String::new();
    for c in text.trim().nfd().filter(|c| !unicode_normalization::char::is_combining_mark(*c)) {
        if c.is_ascii_alphanumeric() || c == '_' {
            name.push(c);
        } else if !name.ends_with('_') {
            name.push('_');
        }
    }
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        name.insert(0, '_');
    }
    if text.trim().contains(' ') { name.to_uppercase() } else { name }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct Contents {
    pub name: String,
    pub icon: Icon,
    /// What agents may do with entries that don't say otherwise.
    pub access: Access,
    pub agents: BTreeMap<String, Access>,
    pub info_changed: u64,
    pub entries: Vec<Entry>,
    /// When each deleted entry was deleted, so another device's copy doesn't bring it back.
    pub deleted: BTreeMap<String, u64>,
}

impl Contents {
    pub fn new(name: &str) -> Self {
        Contents { name: name.into(), info_changed: now(), ..Default::default() }
    }

    pub fn put(&mut self, mut entry: Entry) -> Result<()> {
        entry.clean()?;
        if self.entries.iter().any(|e| e.id != entry.id && e.name.eq_ignore_ascii_case(&entry.name)) {
            bail!("Another entry is already named “{}”.", entry.name);
        }
        if let Some(position) = self.entries.iter().position(|e| e.id == entry.id) {
            let old = self.entries.remove(position);
            entry.previous = old.previous.clone();
            entry.changed = now().max(old.changed + 1);
            entry.remember(old.changed, &old.fields);
        } else {
            entry.changed = now().max(self.deleted.remove(&entry.id).unwrap_or(0) + 1);
            entry.previous.clear();
        }
        self.entries.push(entry);
        self.sort();
        Ok(())
    }

    pub fn delete(&mut self, id: &str) {
        if let Some(position) = self.entries.iter().position(|e| e.id == id) {
            let entry = self.entries.remove(position);
            self.deleted.insert(id.into(), now().max(entry.changed + 1));
        }
    }

    pub fn touch_info(&mut self) {
        self.info_changed = now().max(self.info_changed + 1);
    }

    /// Combines two copies changed on different devices. The latest change to each entry wins, and
    /// the values it replaces are kept as an earlier version. Both devices reach the same result.
    pub fn merge(&mut self, other: Contents) {
        let newer = |a: u64, b: u64, a_text: &str, b_text: &str| (a, a_text) >= (b, b_text);
        let info = |c: &Contents| serde_json::to_string(&(&c.name, &c.icon, &c.access, &c.agents)).unwrap_or_default();
        if !newer(self.info_changed, other.info_changed, &info(self), &info(&other)) {
            self.name = other.name.clone();
            self.icon = other.icon.clone();
            self.access = other.access.clone();
            self.agents = other.agents.clone();
            self.info_changed = other.info_changed;
        }
        for (id, time) in other.deleted {
            let known = self.deleted.entry(id).or_default();
            *known = time.max(*known);
        }
        for mut theirs in other.entries {
            let Some(position) = self.entries.iter().position(|e| e.id == theirs.id) else {
                self.entries.push(theirs);
                continue;
            };
            let mut mine = self.entries.remove(position);
            if mine != theirs {
                let text = |e: &Entry| serde_json::to_string(e).unwrap_or_default();
                if !newer(mine.changed, theirs.changed, &text(&mine), &text(&theirs)) {
                    std::mem::swap(&mut mine, &mut theirs);
                }
                for version in &theirs.previous {
                    mine.remember(version.time, &version.fields);
                }
                mine.remember(theirs.changed, &theirs.fields);
            }
            self.entries.push(mine);
        }
        self.entries.retain(|e| self.deleted.get(&e.id).is_none_or(|time| *time < e.changed));
        self.deleted.retain(|id, _| !self.entries.iter().any(|e| e.id == *id));
        self.sort();
    }

    fn sort(&mut self) {
        self.entries.sort_by_cached_key(|e| (e.name.to_lowercase(), e.id.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, value: &str) -> Entry {
        let mut entry = Entry::new(name);
        entry.set("KEY", value, FieldKind::Secret);
        entry
    }

    #[test]
    fn names_work_as_variables() {
        for (typed, name) in [("App ID", "APP_ID"), ("apiKey", "apiKey"), ("2fa-code", "_2fa_code"), ("Contraseña", "Contrasena"), ("  ", "")] {
            assert_eq!(field_name(typed), name);
        }
    }

    #[test]
    fn keeps_earlier_values() {
        let mut vault = Contents::new("Test");
        let mut e = entry("A", "0");
        vault.put(e.clone()).unwrap();
        for value in 1..=12 {
            e.set("KEY", &value.to_string(), FieldKind::Secret);
            vault.put(e.clone()).unwrap();
        }
        let saved = &vault.entries[0];
        assert_eq!(saved.fields[0].value, "12");
        assert_eq!(saved.previous.len(), VERSIONS_KEPT);
        assert_eq!(saved.previous[0].fields[0].value, "11");
        assert!(vault.put(entry("a", "same name")).is_err());
    }

    #[test]
    fn devices_agree_after_merging() {
        let mut one = Contents::new("Test");
        for name in ["Edited here", "Edited there", "Both", "Deleted here", "Deleted then edited"] {
            one.put(entry(name, "old")).unwrap();
        }
        let mut two = one.clone();
        let edit = |vault: &mut Contents, name: &str, value: &str, time: u64| {
            let mut e = vault.entries.iter().find(|e| e.name == name).unwrap().clone();
            e.set("KEY", value, FieldKind::Secret);
            vault.put(e.clone()).unwrap();
            vault.entries.iter_mut().find(|x| x.id == e.id).unwrap().changed += time;
        };
        edit(&mut one, "Edited here", "1", 0);
        edit(&mut two, "Edited there", "2", 0);
        edit(&mut one, "Both", "1", 0);
        edit(&mut two, "Both", "2", 1000);
        let id = |v: &Contents, name: &str| v.entries.iter().find(|e| e.name == name).unwrap().id.clone();
        one.delete(&id(&one, "Deleted here"));
        one.delete(&id(&one, "Deleted then edited"));
        edit(&mut two, "Deleted then edited", "kept", 1000);
        two.put(entry("New there", "n")).unwrap();

        let (mut a, mut b) = (one.clone(), two.clone());
        a.merge(two.clone());
        b.merge(one.clone());
        assert_eq!(a, b);
        let value = |name: &str| a.entries.iter().find(|e| e.name == name).map(|e| e.fields[0].value.clone());
        assert_eq!(value("Edited here").as_deref(), Some("1"));
        assert_eq!(value("Edited there").as_deref(), Some("2"));
        assert_eq!(value("Both").as_deref(), Some("2"));
        assert_eq!(value("Deleted here"), None);
        assert_eq!(value("Deleted then edited").as_deref(), Some("kept"));
        assert_eq!(value("New there").as_deref(), Some("n"));
        let both = a.entries.iter().find(|e| e.name == "Both").unwrap();
        assert!(both.previous.iter().any(|v| v.fields[0].value == "1"), "the losing value is kept");

        let settled = a.clone();
        a.merge(one);
        a.merge(two);
        assert_eq!(a, settled, "merging old copies again changes nothing");
    }
}
