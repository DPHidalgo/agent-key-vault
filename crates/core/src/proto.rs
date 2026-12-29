//! What the `akv` tool and the app say to each other.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::model::{Capability, Decision, Field, FieldKind};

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
    List,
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
    },
    /// Asks the person to fill something in.
    Request(CredentialRequest),
    /// Waits for an earlier request to be answered.
    Wait {
        id: String,
    },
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<Summary>>,
    /// Vaults that exist but are locked.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub locked: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<Field>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpAnswer>,
}

/// What agents are told about an entry. Never includes values.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Summary {
    pub vault: String,
    pub name: String,
    pub notes: String,
    pub fields: Vec<String>,
    pub hosts: Vec<String>,
    pub expires: String,
    pub access: BTreeMap<Capability, Decision>,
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
