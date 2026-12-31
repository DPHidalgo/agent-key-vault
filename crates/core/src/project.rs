//! `akv.json`: what a project needs from the vault. It has names and no values, so it goes with the code.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::{
    Error, Result, bail,
    model::FieldKind,
    proto::{Project, Summary, WantedField},
};

pub const FILE: &str = "akv.json";
const LARGEST: u64 = 1024 * 1024;
const MOST_ENTRIES: usize = 200;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Needs {
    #[serde(deserialize_with = "names_or_more")]
    pub entries: BTreeMap<String, Need>,
    /// Whatever else someone wrote there.
    #[serde(flatten)]
    others: Map<String, Value>,
}

/// What it uses of an entry. It's there to ask for it on another computer, so all of it can be missing.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Need {
    /// The same as in `akv request`: `NAME`, `NAME:text` or `NAME=Where to find it`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub url: String,
    #[serde(flatten)]
    others: Map<String, Value>,
}

/// `["Stripe"]` says enough, too.
fn names_or_more<'de, D: Deserializer<'de>>(from: D) -> Result<BTreeMap<String, Need>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged, expecting = "entries has to be like {\"Stripe\": {}} or [\"Stripe\"]")]
    enum Entries {
        Names(Vec<String>),
        More(BTreeMap<String, Need>),
    }
    Ok(match Entries::deserialize(from)? {
        Entries::Names(names) => names.into_iter().map(|name| (name, Need::default())).collect(),
        Entries::More(entries) => entries,
    })
}

/// The one for this folder, which can be in any of the ones it's in.
pub fn find(folder: &Path) -> Option<PathBuf> {
    folder.ancestors().map(|folder| folder.join(FILE)).find(|path| path.is_file())
}

/// Where a new one goes: with the rest of the code.
pub fn place_for(folder: &Path) -> PathBuf {
    folder.ancestors().find(|folder| folder.join(".git").exists()).unwrap_or(folder).join(FILE)
}

impl Needs {
    pub fn read(path: &Path) -> Result<Self> {
        let not_valid = |why: String| Error(format!("{} isn't right: {why}", path.display()));
        if fs::metadata(path)?.len() > LARGEST {
            return Err(not_valid("it's too large.".into()));
        }
        let needs: Self = serde_json::from_str(&fs::read_to_string(path)?).map_err(|e| not_valid(e.to_string()))?;
        if needs.entries.len() > MOST_ENTRIES {
            return Err(not_valid(format!("it has more than {MOST_ENTRIES} entries.")));
        }
        Ok(needs)
    }

    pub fn write(&self, path: &Path) -> Result<()> {
        let text = serde_json::to_string_pretty(self).map_err(|e| Error(e.to_string()))?;
        Ok(fs::write(path, text + "\n")?)
    }

    /// False if it was there already. What someone wrote about it stays.
    pub fn add(&mut self, name: &str, entry: &Summary) -> bool {
        let long = format!("{}/{}", entry.vault, entry.name);
        if self.entries.keys().any(|known| [name, &entry.name, &long].iter().any(|name| known.trim().eq_ignore_ascii_case(name))) {
            return false;
        }
        let kind = |kind| match kind {
            FieldKind::Secret => "",
            FieldKind::Text => ":text",
            FieldKind::Otp => ":otp",
            FieldKind::File => ":file",
        };
        let fields = entry.fields.iter().map(|f| format!("{}{}", f.name, kind(f.kind))).collect();
        self.entries.insert(name.into(), Need { fields, hosts: entry.hosts.clone(), ..Default::default() });
        true
    }
}

/// What the app has to know about the project in this folder, if it says what it needs.
pub fn of(folder: &Path) -> Result<Option<Project>> {
    let Some(path) = find(folder) else { return Ok(None) };
    let entries = Needs::read(&path)?.entries.into_keys().collect();
    Ok(Some(Project { folder: path.parent().unwrap_or(folder).display().to_string(), entries }))
}

/// `NAME`, `NAME:text`, `NAME=hint` or `NAME:otp=hint`.
pub fn wanted_field(text: &str) -> Result<WantedField> {
    let (name, hint) = text.split_once('=').unwrap_or((text, ""));
    let (name, kind) = name.split_once(':').unwrap_or((name, "secret"));
    let kind = match kind {
        "secret" => FieldKind::Secret,
        "text" => FieldKind::Text,
        "otp" => FieldKind::Otp,
        "file" => FieldKind::File,
        other => bail!("“{other}” isn't a kind of field. Use secret, text, otp or file."),
    };
    Ok(WantedField { name: name.into(), kind, hint: hint.into() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::FieldSummary;

    #[test]
    fn a_project_says_what_it_needs() {
        let folder = tempfile::tempdir().unwrap();
        let inside = folder.path().join("shop/web/pages");
        fs::create_dir_all(&inside).unwrap();
        assert_eq!((find(&inside), of(&inside).unwrap()), (None, None));
        fs::create_dir(folder.path().join("shop/.git")).unwrap();
        let path = place_for(&inside);
        assert_eq!(path, folder.path().join("shop/akv.json"));

        let field = |name: &str, kind| FieldSummary { name: name.into(), kind, ..Default::default() };
        let fields = vec![field("KEY", FieldKind::Secret), field("ID", FieldKind::Text)];
        let stripe = Summary { vault: "Main".into(), name: "Stripe".into(), fields, hosts: vec!["api.stripe.com".into()], ..Default::default() };
        fs::write(&path, r#"{"entries": ["Mail"], "about": {"b": 1}}"#).unwrap();
        let mut needs = Needs::read(&path).unwrap();
        assert!(needs.add("Stripe", &stripe) && !needs.add("Stripe", &stripe) && !needs.add("main/stripe", &stripe));
        needs.write(&path).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        for part in ["\"Mail\": {}", "\"KEY\",\n        \"ID:text\"", "\"api.stripe.com\"", "\"b\": 1"] {
            assert!(text.contains(part), "{part}: {text}");
        }
        let project = of(&inside).unwrap().unwrap();
        assert_eq!((project.folder, project.entries), (folder.path().join("shop").display().to_string(), vec!["Mail".into(), "Stripe".into()]));

        for (text, says) in [("{", "akv.json isn't right: EOF"), (r#"{"entries": 5}"#, "has to be like"), (r#"{}"#, "missing field `entries`")] {
            fs::write(&path, text).unwrap();
            let error = of(&inside).unwrap_err().0;
            assert!(error.contains(says), "{text}: {error}");
        }
    }
}
