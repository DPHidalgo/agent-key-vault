//! What the `akv` tool and the app say to each other.

use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};

use crate::{
    leaks::Place,
    model::{Capability, Decision, Field, FieldKind, Renew, Scopes, Tested, Verdict, WebRequest},
    scan::Found,
};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Call {
    #[serde(flatten)]
    pub op: Op,
    /// How many seconds to wait for the person before answering “still waiting”.
    #[serde(default)]
    pub wait: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    List {
        /// Words to look for in names, descriptions, hosts and fields.
        #[serde(default)]
        search: String,
    },
    Http {
        entry: String,
        request: HttpRequest,
        /// Saves parts of a JSON answer: field name to a path such as `data.access_token`.
        #[serde(default)]
        save: BTreeMap<String, String>,
    },
    Run {
        #[serde(default)]
        entries: Vec<String>,
        #[serde(default)]
        references: Vec<Reference>,
        command: Vec<String>,
        directory: String,
    },
    Get {
        entry: String,
        field: String,
    },
    /// Saves `value`, or a random one that nobody sees.
    Set {
        entry: String,
        field: String,
        value: Option<String>,
        length: Option<usize>,
        kind: FieldKind,
        /// When the value stops working, or 0.
        #[serde(default)]
        expires: u64,
    },
    /// Changes everything about an entry except its values.
    Edit {
        entry: String,
        changes: Box<Changes>,
    },
    /// Checks that entries still work. All of them, if none are named.
    Test {
        #[serde(default)]
        entries: Vec<String>,
    },
    /// Gets a new temporary token now.
    Renew {
        entry: String,
    },
    /// Checks credentials found on this computer, and saves them.
    Import {
        vault: Option<String>,
        found: Vec<Found>,
        save: Save,
    },
    /// Looks for copies of the values in plain text: in folders, or in text that isn't in a file yet.
    Leaks {
        #[serde(default)]
        paths: Vec<PathBuf>,
        #[serde(default)]
        pieces: Vec<Piece>,
        /// Someone is waiting for a commit, so it never waits for the person or asks them to unlock.
        #[serde(default)]
        is_commit: bool,
    },
    /// Moves the keys of a `.env` file to the vault and leaves links in their place.
    Clean {
        path: PathBuf,
        vault: Option<String>,
    },
    /// Asks the person to fill something in.
    Request(CredentialRequest),
    /// Waits for an earlier request to be answered.
    Wait {
        id: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Save {
    /// Only look and check.
    #[default]
    Nothing,
    /// The ones their service accepted.
    Working,
    /// Those, and the ones that can't be checked.
    Unrefused,
}

/// Some lines together, and where they are.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Piece {
    pub path: String,
    pub line: u64,
    pub text: String,
}

/// A copy of a value in plain text.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Sighting {
    /// `Vault/Entry`, or empty if the agent can't use it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub entry: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub field: String,
    pub path: PathBuf,
    /// The first one, or 0 in files without lines.
    pub line: u64,
    pub count: u32,
    pub place: Place,
    /// The value was replaced, and may still have to be revoked.
    #[serde(default)]
    pub is_old: bool,
}

/// Anything missing stays as it is.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Changes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub docs: Option<Vec<String>>,
    /// Added to the list.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delete_expired: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scopes: Option<Scopes>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test: Option<WebRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub renew: Option<Renew>,
}

impl Changes {
    /// These changes, with the ones they leave out taken from `other`.
    pub fn or(self, other: Changes) -> Changes {
        Changes {
            description: self.description.or(other.description),
            instructions: self.instructions.or(other.instructions),
            docs: self.docs.or(other.docs),
            hosts: [self.hosts, other.hosts].concat(),
            expires: self.expires.or(other.expires),
            delete_expired: self.delete_expired.or(other.delete_expired),
            scopes: self.scopes.or(other.scopes),
            test: self.test.or(other.test),
            renew: self.renew.or(other.renew),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Outcome {
    /// `Vault/Entry`, or the name of something that was found.
    pub name: String,
    pub verdict: Verdict,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    /// Where it was saved, or where it already was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Reference {
    /// The environment variable to set.
    pub name: String,
    pub entry: String,
    pub field: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, with = "base64_bytes")]
    pub body: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct HttpAnswer {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    #[serde(with = "base64_bytes")]
    pub body: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct CredentialRequest {
    pub entry: String,
    pub fields: Vec<WantedField>,
    pub hosts: Vec<String>,
    /// Why the agent needs it.
    pub reason: String,
    /// Where the person can get it.
    pub url: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct WantedField {
    pub name: String,
    pub kind: FieldKind,
    pub hint: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
#[serde(default)]
pub struct Reply {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// The person hasn't answered this request yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pending: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// What the agent has to show the person, so they know which one is asking.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub number: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<Summary>>,
    /// Vaults that exist but are locked.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locked: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<Field>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpAnswer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcomes: Option<Vec<Outcome>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaks: Option<Vec<Sighting>>,
}

/// What agents are told about an entry. Never includes values.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Summary {
    pub vault: String,
    pub name: String,
    pub description: String,
    pub instructions: String,
    pub docs: Vec<String>,
    pub fields: Vec<FieldSummary>,
    pub hosts: Vec<String>,
    pub scopes: Vec<String>,
    /// Milliseconds since 1970, or 0.
    pub expires: u64,
    pub tested: Option<Tested>,
    pub renews: bool,
    pub access: BTreeMap<Capability, Decision>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FieldSummary {
    pub name: String,
    pub kind: FieldKind,
    pub expires: u64,
}

mod base64_bytes {
    use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&BASE64.encode(bytes))
    }

    pub fn deserialize<'a, D: Deserializer<'a>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        BASE64.decode(String::deserialize(deserializer)?).map_err(D::Error::custom)
    }
}
