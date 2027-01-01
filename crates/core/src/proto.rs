//! What the `akv` tool and the app say to each other.

use std::{collections::BTreeMap, path::PathBuf};

use serde::{Deserialize, Serialize};

use crate::{
    browser::Spot,
    leaks::Place,
    model::{Capability, Decision, Exception, Field, FieldKind, OAuth, Only, Renew, Scopes, Sign, Tested, Verdict, WebRequest},
    scan::Found,
};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Call {
    #[serde(flatten)]
    pub op: Op,
    /// How many seconds to wait for the person before answering “still waiting”.
    #[serde(default)]
    pub wait: u64,
    /// The project the agent is in, if it says what it needs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Project>,
    /// The share it comes through, if it's from another computer. `akv share` puts it in, and nobody there can take it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
}

impl Call {
    pub fn new(op: Op, wait: u64) -> Self {
        Self { op, wait, project: None, from: None }
    }
}

/// What a project says it needs, in its `akv.json`. Agents there only see these, and anything else always asks.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Project {
    /// The folder with that file.
    pub folder: String,
    /// `Entry` or `Vault/Entry`.
    pub entries: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    List {
        /// Words to look for in names, descriptions, hosts and fields.
        #[serde(default)]
        search: String,
        /// Also the ones the project doesn't need.
        #[serde(default)]
        all: bool,
    },
    /// What could be better in the vaults: copies, what has expired, what nobody uses…
    Review {
        #[serde(default)]
        all: bool,
    },
    Http {
        entry: String,
        request: HttpRequest,
        /// Saves parts of a JSON answer: field name to a path such as `data.access_token`.
        #[serde(default)]
        save: BTreeMap<String, String>,
        /// Sends the body of a good answer after the reply, in pieces, whatever its size.
        #[serde(default)]
        stream: bool,
    },
    Run {
        #[serde(default)]
        entries: Vec<String>,
        #[serde(default)]
        references: Vec<Reference>,
        command: Vec<String>,
        directory: String,
    },
    /// Like `Run`, but the command gets fake values, and the app puts the real ones in its web requests.
    Fake {
        #[serde(default)]
        entries: Vec<String>,
        #[serde(default)]
        references: Vec<Reference>,
        command: Vec<String>,
        directory: String,
    },
    /// Fills in the login page that's open in the browser of the agent.
    Login {
        entry: String,
        /// Its port or its address. Nothing to look for it.
        #[serde(default)]
        browser: String,
        /// Where each field goes, if the page is an odd one.
        #[serde(default)]
        spots: Vec<Spot>,
        /// Leaves the button to the agent.
        #[serde(default)]
        stay: bool,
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
        /// What the file is called, if it's one.
        #[serde(default)]
        file: String,
    },
    /// Changes everything about an entry except its values.
    Edit {
        entry: String,
        changes: Box<Changes>,
    },
    /// Renames, moves and deletes entries. The person decides about the whole plan at once.
    Organize {
        steps: Vec<Step>,
    },
    /// Asks for everything a task needs before it starts.
    Plan(Task),
    /// Checks that entries still work. All of them, if none are named.
    Test {
        #[serde(default)]
        entries: Vec<String>,
        /// Also the ones the project doesn't need, if none are named.
        #[serde(default)]
        all: bool,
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
    /// Moves the keys of a file to the vault and leaves links in their place. It's a `.env`, or the settings of an agent.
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
    /// Lets the agents of a server ask for things too, for as long as this connection is open.
    Share {
        /// What `ssh` calls it.
        host: String,
    },
    /// What happened the last times that Git and SSH wanted a key.
    Why,
    /// What this computer lacks so that agents, Git and SSH get along with the vault.
    Doctor {
        /// The address of the code whoever asks is working on, as Git has it.
        #[serde(default)]
        code: String,
    },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Health {
    /// Something the person counts on doesn't work.
    Broken,
    /// It works, and it could do more.
    Better,
    Fine,
}

/// Something about this computer that was looked at.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Check {
    /// What it's about. The app has a button for most of them.
    pub id: String,
    pub health: Health,
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// What to do about it without the app, if there's a way.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix: String,
    /// The agent, the file, the server or the vault it's about.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target: String,
}

impl Check {
    pub fn new(id: &str, health: Health, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Check { id: id.into(), health, title: title.into(), detail: detail.into(), fix: String::new(), target: String::new() }
    }
}

/// One thing to tidy up. Every name is the one it has before any of it happens.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub action: Action,
    pub entry: String,
    /// The new name, or the vault it goes to.
    #[serde(default)]
    pub to: String,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Rename,
    Move,
    Delete,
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
    /// The code its SSH key is for, also added.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<String>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign: Option<Sign>,
    /// Ask before anything that could do harm. Only the person can take it back.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub careful: Option<bool>,
}

impl Changes {
    /// These changes, with the ones they leave out taken from `other`.
    pub fn or(self, other: Changes) -> Changes {
        Changes {
            description: self.description.or(other.description),
            instructions: self.instructions.or(other.instructions),
            docs: self.docs.or(other.docs),
            hosts: [self.hosts, other.hosts].concat(),
            repos: [self.repos, other.repos].concat(),
            expires: self.expires.or(other.expires),
            delete_expired: self.delete_expired.or(other.delete_expired),
            scopes: self.scopes.or(other.scopes),
            test: self.test.or(other.test),
            renew: self.renew.or(other.renew),
            sign: self.sign.or(other.sign),
            careful: self.careful.or(other.careful),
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

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Problem {
    /// Its service doesn't accept it any more.
    Refused,
    /// It has expired, or will soon.
    Expired,
    /// The same key is in all of these entries.
    Same,
    /// An agent can do harm with it without asking.
    Loose,
    /// Nobody has said where it goes, so each request asks.
    Nowhere,
    /// Nobody has used it in a long time.
    Unused,
    /// Nobody has said what it's for, so agents can't tell when to use it.
    Undescribed,
    /// There's nothing in it.
    Empty,
    /// Nobody has checked in a while that it still works.
    Unchecked,
}

/// Something that could be better, and where. Never includes values.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Finding {
    pub problem: Problem,
    /// Which agent has these permissions. Empty if they're for anyone, or for whoever asks.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub agent: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<Capability>,
    pub entries: Vec<Flagged>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Flagged {
    pub vault: String,
    pub name: String,
    /// Only for the app's own windows.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// The lines it's about, if it isn't about all of them.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// When it was refused, checked or used for the last time, or when it expires. 0 if never.
    pub time: u64,
    /// What its service said.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    /// Where it probably goes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Reference {
    /// The environment variable to set.
    pub name: String,
    pub entry: String,
    pub field: String,
}

/// What an agent is about to do, so the person can decide about all of it at once.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Task {
    /// What it's for.
    pub reason: String,
    pub items: Vec<TaskItem>,
    /// How long it takes. 0 is the usual.
    #[serde(default)]
    pub minutes: u64,
    /// How many times it'll use something, all together. 0 is the usual.
    #[serde(default)]
    pub uses: u32,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TaskItem {
    /// `Entry` or `Vault/Entry`.
    pub entry: String,
    pub capabilities: Vec<Capability>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, with = "base64_bytes")]
    pub body: Vec<u8>,
    /// A file that goes as the body. `akv` sends it once the app is ready for it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upload: Option<Upload>,
    /// Seconds to wait until the service starts answering. 0 is the usual.
    #[serde(default)]
    pub timeout: u64,
    /// The body has no placeholders, even if it looks like it.
    #[serde(skip)]
    pub is_literal: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Upload {
    pub name: String,
    pub size: u64,
    /// So that a yes is only for this file.
    pub hash: String,
    /// Whether it could be an order to delete something. Only whoever has the file can tell.
    #[serde(default)]
    pub deletes: bool,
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
    /// The app gets the tokens by itself once the person signs in here. With nothing but scopes, where the entry says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth: Option<OAuth>,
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
    /// The `Vault/Entry` that each name of the project is for. None if it's missing, or several if it could be any of them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<BTreeMap<String, Vec<String>>>,
    /// How many were left out because the project doesn't need them.
    #[serde(skip_serializing_if = "is_zero")]
    pub outside: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<Field>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpAnswer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcomes: Option<Vec<Outcome>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<Finding>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checks: Option<Vec<Check>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub leaks: Option<Vec<Sighting>>,
    /// The app is waiting for the file.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub is_ready: bool,
    /// The body comes next, in pieces.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proxy: Option<Proxy>,
    /// What to say with everything that comes from the server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub share: Option<String>,
}

/// Where a command with fake values sends its web requests while it runs.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Proxy {
    pub url: String,
    /// The certificate it has to trust, only good for this run.
    pub certificate: String,
    /// The only ones it's for, if the command is in another computer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
}

/// What agents are told about an entry. Never includes values.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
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
    /// Where the person signs in with the browser, if that's how it gets its tokens.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_in: Option<SignIn>,
    /// It signs tokens with `{{jwt}}`.
    #[serde(default)]
    pub signs: bool,
    /// Where web requests carry its key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<Auth>,
    /// The public half of its SSH key.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh: String,
    /// The code that key is for.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<Exception>,
    /// What this agent can do without asking, where it would have to.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub only: Vec<Only>,
    #[serde(default)]
    pub per_day: u64,
    /// Whatever could do harm goes on asking, even if the person always allows it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub careful: bool,
    /// The project doesn't say it needs it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outside: bool,
    pub access: BTreeMap<Capability, Decision>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct SignIn {
    /// `Google`, or the host of the page.
    pub place: String,
    pub scopes: Vec<String>,
    /// Someone has done it.
    pub done: bool,
}

/// How a service takes its key, as far as the app knows.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Auth {
    pub host: String,
    /// The app adds it to the requests that say nothing about it.
    pub automatic: bool,
    /// Nobody has said how it goes there, so this is only what most services want.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub guess: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    /// For the services that want it at the end of the address: `apikey={{KEY}}`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub query: String,
    /// For the ones that want it in the middle of the address, where nobody else can put it: what one looks like.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// The lines that could be the key, if there's more than one. Whoever writes the request has to say which.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<String>,
}

impl Auth {
    /// What it adds, to read it: `Authorization: Bearer {{API_KEY}}`.
    pub fn parts(&self) -> Vec<String> {
        let headers = self.headers.iter().map(|(name, value)| format!("{name}: {value}"));
        headers.chain(Some(self.query.clone()).filter(|q| !q.is_empty())).collect()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct FieldSummary {
    pub name: String,
    pub kind: FieldKind,
    pub expires: u64,
    /// What a file is called.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
}

fn is_zero(number: &usize) -> bool {
    *number == 0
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
