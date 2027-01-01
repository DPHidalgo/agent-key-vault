//! What a vault holds.

use std::{borrow::Cow, collections::BTreeMap};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    Error, Result, bail,
    cert::{self, Certificate},
    now,
    otp::Otp,
    proto::HttpRequest,
};

/// How many earlier versions of an entry are kept, in case a new value turns out wrong.
const VERSIONS_KEPT: usize = 10;
const NAMES_KEPT: usize = 10;
/// How long what was deleted can be put back.
pub const TRASH_LASTS: u64 = 30 * 24 * 60 * 60 * 1000;
const LARGEST_IMAGE: usize = 64 * 1024;
/// The whole vault is written every time something changes, so it isn't a place for big files.
pub const LARGEST_FILE: usize = 512 * 1024;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    /// Masked in the app and hidden from what agents read back.
    #[default]
    Secret,
    /// Not sensitive, such as an account ID.
    Text,
    /// The setup of a one-time code. Agents only ever get the current code.
    #[serde(alias = "totp")]
    Otp,
    /// A certificate or any other file. Commands receive its path.
    File,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Field {
    pub name: String,
    #[serde(default)]
    pub value: String,
    #[zeroize(skip)]
    #[serde(default)]
    pub kind: FieldKind,
    /// When this value stops working, for temporary tokens. 0 if it doesn't.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub expires: u64,
    /// What a file is called, such as `distribution.p12`. Its value is what's inside, in base64.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
    /// What the file says about itself, if it's a certificate.
    #[zeroize(skip)]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<Certificate>,
}

fn is_zero(number: &u64) -> bool {
    *number == 0
}

impl Field {
    pub fn new(name: &str, value: &str, kind: FieldKind) -> Self {
        Field { name: name.into(), value: value.into(), kind, expires: 0, file: String::new(), certificate: None }
    }

    /// `path` is only for its name.
    pub fn file(name: &str, path: &str, contents: &[u8]) -> Self {
        let mut field = Field::new(name, &BASE64.encode(contents), FieldKind::File);
        field.file = path.rsplit(['/', '\\']).next().unwrap_or_default().into();
        field
    }

    pub fn until(mut self, expires: u64) -> Self {
        self.expires = expires;
        self
    }

    /// The value an agent's request or command receives.
    pub fn usable(&self) -> Result<Field> {
        let mut field = self.clone();
        if self.kind == FieldKind::Otp {
            field.value = Otp::parse(&self.value)?.code(now() / 1000).text;
        }
        Ok(field)
    }

    /// What's in the file, or the value as it is.
    pub fn bytes(&self) -> Vec<u8> {
        if self.kind == FieldKind::File { BASE64.decode(&self.value).unwrap_or_default() } else { self.value.clone().into_bytes() }
    }

    /// The value, or what the file says if it's text.
    pub fn text(&self) -> Cow<'_, str> {
        match self.kind {
            FieldKind::File => String::from_utf8(self.bytes()).map_or(Cow::Borrowed(&self.value), Cow::Owned),
            _ => Cow::Borrowed(&self.value),
        }
    }

    /// What a copy of it in plain text would look like. The part of a certificate that everyone may see isn't worth
    /// looking for, and neither is a file that isn't text.
    pub fn plain_copy(&self) -> Option<Zeroizing<String>> {
        if self.kind != FieldKind::File {
            return Some(self.value.clone().into()).filter(|v: &Zeroizing<String>| !v.is_empty() && self.kind != FieldKind::Text);
        }
        let text = Zeroizing::new(String::from_utf8(self.bytes()).ok()?);
        if !text.contains("-----BEGIN CERTIFICATE-----") {
            return Some(text).filter(|t| !t.is_empty());
        }
        let end = text.find("PRIVATE KEY-----")?;
        let start = text[..end].rfind("-----BEGIN ")?;
        let stop = text[start..].find("-----END ").and_then(|n| Some(start + n + 9 + text[start + n + 9..].find("-----")? + 5))?;
        Some(text[start..stop].to_string().into())
    }

    /// Whether it only signs, so it's never sent anywhere.
    pub fn is_private_key(&self) -> bool {
        self.kind != FieldKind::Text && self.text().contains("PRIVATE KEY-----")
    }

    /// Whether it's a private key that only Git and SSH use.
    fn is_ssh_key(&self) -> bool {
        matches!(self.kind, FieldKind::Secret | FieldKind::File) && self.text().contains("-----BEGIN OPENSSH PRIVATE KEY-----")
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
    /// Web requests that delete something.
    Delete,
    /// Web requests to a host that isn't on the entry's list.
    Elsewhere,
    /// Bring code from a Git server.
    Pull,
    /// Send code to a Git server.
    Push,
    /// Open a session in another computer with SSH.
    Login,
    /// Sign commits, or anything else, with an SSH key.
    Sign,
    /// Commands receive the values.
    Run,
    /// Read the current one-time code, never its setup.
    Code,
    /// Save new values.
    Change,
    /// Read values directly.
    See,
}

impl Capability {
    pub const ALL: [Self; 12] = [
        Self::Fetch,
        Self::Send,
        Self::Delete,
        Self::Elsewhere,
        Self::Pull,
        Self::Push,
        Self::Login,
        Self::Sign,
        Self::Run,
        Self::Code,
        Self::Change,
        Self::See,
    ];

    pub fn is_web(self) -> bool {
        matches!(self, Self::Fetch | Self::Send | Self::Delete)
    }

    /// Whether it goes to an address, so the rules of an entry are about it.
    pub fn has_address(self) -> bool {
        self.is_web() || matches!(self, Self::Pull | Self::Push)
    }

    /// What Git and SSH do with a key.
    pub fn is_git(self) -> bool {
        matches!(self, Self::Pull | Self::Push | Self::Login | Self::Sign)
    }

    /// How agents call the ones they can ask for ahead of time. The rest always ask on their own.
    pub const WORDS: [(&'static str, Self); 9] = [
        ("read", Self::Fetch),
        ("write", Self::Send),
        ("pull", Self::Pull),
        ("push", Self::Push),
        ("ssh", Self::Login),
        ("sign", Self::Sign),
        ("run", Self::Run),
        ("code", Self::Code),
        ("edit", Self::Change),
    ];

    pub fn from_word(word: &str) -> Result<Self> {
        let word = word.trim().to_lowercase();
        Self::WORDS.iter().find(|(known, _)| *known == word).map(|(_, capability)| *capability).ok_or_else(|| {
            let words = Self::WORDS.map(|(word, _)| word).join(", ");
            Error(format!("“{word}” can't be in a plan. Use {words}. Deleting, new places and reading values always ask on their own."))
        })
    }

    /// How the person knows it. The windows say the same, in `access.js`.
    pub fn title(self) -> &'static str {
        match self {
            Self::Fetch => "Read from the web",
            Self::Send => "Change things on the web",
            Self::Delete => "Delete things on the web",
            Self::Elsewhere => "Use new places",
            Self::Pull => "Get code",
            Self::Push => "Push code",
            Self::Login => "Log in to other computers",
            Self::Sign => "Sign as you",
            Self::Run => "Run commands",
            Self::Code => "Read one-time codes",
            Self::Change => "Save and describe",
            Self::See => "See the values",
        }
    }

    pub fn word(self) -> Option<&'static str> {
        Self::WORDS.iter().find(|(_, capability)| *capability == self).map(|(word, _)| *word)
    }

    /// Whether it can do harm, so it always asks in an entry that's handled with care.
    pub fn needs_care(self) -> bool {
        !matches!(self, Self::Fetch | Self::Pull | Self::Code | Self::Change)
    }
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

/// What the key itself was given access to by its service. A note for agents, so they pick the right one.
/// A plain list is a table with one column.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Scopes {
    pub columns: Vec<String>,
    pub rows: Vec<ScopeRow>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ScopeRow {
    pub name: String,
    /// The columns that are ticked.
    pub has: Vec<String>,
}

/// A request with placeholders, kept with the entry.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct WebRequest {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

impl WebRequest {
    pub fn http(&self) -> HttpRequest {
        let method = if self.method.is_empty() { "GET".into() } else { self.method.clone() };
        HttpRequest { method, url: self.url.trim().into(), headers: self.headers.clone(), body: self.body.clone().into_bytes(), ..Default::default() }
    }
}

/// How to get a new temporary token, such as an OAuth refresh.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct Renew {
    pub request: WebRequest,
    /// Field to a path in the JSON answer: `ACCESS_TOKEN` to `access_token`.
    pub save: BTreeMap<String, String>,
    /// Where the answer says how many seconds it lasts, such as `expires_in`.
    pub lasts: String,
}

/// How to make a signed token with a private key that never leaves the app.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Sign {
    /// The line with the private key, or `LINE.private_key` if it's inside a JSON file.
    pub key: String,
    /// Only needed for `HS256`, which uses a shared secret. Otherwise the key says which one it is.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub algorithm: String,
    /// Texts can have placeholders: `{"kid": "{{KEY_ID}}"}`.
    pub header: BTreeMap<String, serde_json::Value>,
    pub claims: BTreeMap<String, serde_json::Value>,
    /// Seconds each token works. 0 is ten minutes.
    pub lasts: u32,
}

/// Where the person signs in with the browser, so the app gets the tokens by itself.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default)]
pub struct OAuth {
    /// One that the app knows, such as `Google`. Otherwise, the two addresses say where it is.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub service: String,
    /// The page where the person says yes.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub authorize: String,
    /// The address that gives the tokens.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token: String,
    /// Where the app registers itself, in the services that let anyone do it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub register: String,
    /// What it asks for.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    /// What else the address of that page says: `access_type` to `offline`.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
    /// Where the browser comes back to, if the usual place isn't good.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub redirect: String,
}

/// One thing that an agent can do without asking.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Only {
    pub agent: String,
    pub capability: Capability,
    /// The address, the command or whatever stays the same each time: `GET api.example.com/v1/me`.
    pub what: String,
}

/// What happens with some requests, whatever the permissions say.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Exception {
    /// `GET`, `POST`… None means all of them.
    #[serde(default)]
    pub methods: Vec<String>,
    /// `/v1/customers/*`, or with a host in front: `api.example.com/v1/*`.
    pub path: String,
    pub decision: Decision,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Works,
    Fails,
    /// The service didn't give a clear answer, or there's no way to test it.
    Unsure,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Tested {
    pub time: u64,
    pub verdict: Verdict,
    pub detail: String,
    /// Whose SSH key it is, if its server says so: `me`, or `me/code` if it only opens that one.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub account: String,
}

impl Tested {
    pub fn new(verdict: Verdict, detail: impl Into<String>) -> Self {
        Tested { time: now(), verdict, detail: detail.into(), account: String::new() }
    }

    /// There's nobody to ask.
    pub fn unknown() -> Self {
        Tested::new(Verdict::Unsure, "There's no way to check it yet")
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct Entry {
    pub id: String,
    pub name: String,
    /// What it was called before, so links to it keep working.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub former: Vec<String>,
    /// The vaults it has left, from the last one, for the same reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub homes: Vec<String>,
    /// What it's for, so agents find the right one.
    pub description: String,
    /// How agents should use it.
    pub instructions: String,
    /// Links to documentation.
    pub docs: Vec<String>,
    pub icon: Icon,
    pub fields: Vec<Field>,
    /// Where web requests may send the values: `api.example.com`, `*.example.com` or `localhost:3000`.
    pub hosts: Vec<String>,
    /// Lets web requests carry values in the body, not only in the URL and headers.
    pub in_body: bool,
    /// When it stops working. 0 if it doesn't.
    pub expires: u64,
    /// Delete it once it has expired.
    pub delete_expired: bool,
    pub scopes: Scopes,
    /// How to check that it still works. Known services have their own way.
    pub test: Option<WebRequest>,
    pub tested: Option<Tested>,
    pub renew: Option<Renew>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oauth: Option<OAuth>,
    /// How to sign a token with its private key. Known services have their own way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign: Option<Sign>,
    pub access: Access,
    /// Exceptions for one agent, by name.
    pub agents: BTreeMap<String, Access>,
    /// Exceptions for some requests. The first one that matches is the one that counts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub exceptions: Vec<Exception>,
    /// What each agent can always do with it, and nothing else like it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub only: Vec<Only>,
    /// How many uses it allows in 24 hours. After those, each one asks. 0 if there's no limit.
    #[serde(skip_serializing_if = "is_zero")]
    pub per_day: u64,
    /// Handled with care: whatever could do harm goes on asking, even if it's always allowed. Nil if nobody has said.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub careful: Option<bool>,
    /// Its private key is for Git and SSH.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ssh: bool,
    /// The code its SSH key is for: `github.com/owner` or `github.com/owner/code`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub repos: Vec<String>,
    /// The app worked out how it renews itself, and nobody has said so.
    #[serde(skip)]
    pub is_completed: bool,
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

    pub fn set(&mut self, name: &str, value: &str, kind: FieldKind, expires: u64) {
        self.set_field(&Field::new(name, value, kind).until(expires));
    }

    /// A line that's already there keeps its kind, unless it starts or stops being a file.
    pub fn set_field(&mut self, new: &Field) {
        match self.fields.iter_mut().find(|f| f.name == new.name) {
            Some(field) => {
                let kind = if [field.kind, new.kind].contains(&FieldKind::File) { new.kind } else { field.kind };
                // Until the new file is read, this says whose expiry date the entry has.
                let certificate = field.certificate.take();
                *field = new.clone();
                field.kind = kind;
                field.certificate = field.certificate.take().or(certificate);
            }
            None => self.fields.push(new.clone()),
        }
    }

    /// The private key that Git and SSH can use, and its password if it has one.
    pub fn ssh_key(&self) -> Option<(&Field, Option<&str>)> {
        let is_key = |f: &&Field| f.is_ssh_key() || self.ssh && f.is_private_key();
        let field = self.fields.iter().find(is_key)?;
        let password = self.fields.iter().find(|f| f.name.to_uppercase().contains("PASS") && f.kind == FieldKind::Secret);
        Some((field, password.map(|f| f.value.as_str())))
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
            if field.kind == FieldKind::Otp && !field.value.is_empty() {
                Otp::parse(&field.value).map_err(|e| Error(format!("{}: {e}", field.name)))?;
            }
        }
        for index in 0..self.fields.len() {
            if self.fields[index].kind != FieldKind::File {
                (self.fields[index].file, self.fields[index].certificate) = (String::new(), None);
                continue;
            }
            let field = &self.fields[index];
            if field.value.len() > LARGEST_FILE / 3 * 4 + 4 {
                bail!("{} is larger than {} KB.", if field.file.is_empty() { &field.name } else { &field.file }, LARGEST_FILE / 1024);
            }
            let known = field.certificate.as_ref().map_or(0, |c| c.expires);
            let read = cert::of_field(field, self);
            if let Some(certificate) = read.as_ref().filter(|c| c.expires != known && (self.expires == known || self.expires == 0)) {
                self.expires = certificate.expires;
            }
            self.fields[index].certificate = read;
        }
        let mut names: Vec<_> = self.fields.iter().map(|f| f.name.clone()).collect();
        names.sort();
        if let Some(pair) = names.windows(2).find(|pair| pair[0] == pair[1]) {
            bail!("Two lines are named {}.", pair[0]);
        }
        self.hosts = self.hosts.iter().map(|h| crate::http::clean_host(h)).collect::<Result<_>>()?;
        self.hosts.sort();
        self.hosts.dedup();
        self.repos = self.repos.iter().map(|r| crate::repos::clean(r)).collect::<Result<_>>()?;
        self.repos.sort_by_key(|r| r.to_lowercase());
        self.repos.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        for text in [&mut self.description, &mut self.instructions] {
            *text = text.trim().into();
        }
        self.docs = self.docs.iter().map(|d| d.trim().to_string()).filter(|d| !d.is_empty()).collect();
        if let Some(link) = self.docs.iter().find(|d| !url::Url::parse(d).is_ok_and(|u| matches!(u.scheme(), "https" | "http"))) {
            bail!("“{link}” isn't a link. It should start with https://.");
        }
        self.scopes.clean();
        for request in [&self.test, &self.renew.as_ref().map(|r| r.request.clone())].into_iter().flatten() {
            if request.url.trim().is_empty() {
                bail!("Give the request a URL.");
            }
        }
        if self.renew.as_ref().is_some_and(|r| r.save.is_empty()) {
            bail!("Say which line gets the new token.");
        }
        if let Some(oauth) = &mut self.oauth {
            oauth.clean()?;
        }
        if self.sign.as_ref().is_some_and(|s| s.key.trim().is_empty()) {
            bail!("Say which line has the private key.");
        }
        self.exceptions.retain(|e| !e.path.trim().is_empty());
        for exception in &mut self.exceptions {
            exception.path = exception.path.trim().trim_start_matches("https://").into();
            exception.methods = exception.methods.iter().map(|m| m.trim().to_uppercase()).filter(|m| !m.is_empty() && m != "*").collect();
        }
        self.agents.retain(|name, access| !name.is_empty() && !access.is_empty());
        for only in std::mem::take(&mut self.only) {
            if !only.what.is_empty() && !self.only.contains(&only) {
                self.only.push(only);
            }
        }
        Ok(())
    }

    /// Whether a test or a renewal would use this line.
    pub fn mentions(request: &WebRequest, field: &str) -> bool {
        let texts = request.headers.values().chain([&request.url, &request.body]);
        texts.flat_map(|t| t.split("{{").skip(1)).filter_map(|t| t.split("}}").next()).any(|t| t.split([' ', ':']).any(|word| word == field))
    }

    pub fn is_careful(&self) -> bool {
        self.careful == Some(true)
    }

    /// Gives it another name. The one it had goes on working.
    pub fn rename(&mut self, name: &str) {
        let old = std::mem::replace(&mut self.name, name.trim().into());
        keep_name(&mut self.former, &old, &self.name);
    }

    /// Whether it was ever in a vault with this name.
    pub fn was_in(&self, vault: &str) -> bool {
        self.homes.iter().any(|home| home.eq_ignore_ascii_case(vault))
    }

    /// `from` is the vault it leaves.
    pub fn leave(&mut self, from: &Contents) {
        self.homes.splice(..0, std::iter::once(&from.name).chain(&from.former).cloned());
        self.homes.truncate(2 * NAMES_KEPT);
    }

    pub fn is_expired(&self, time: u64) -> bool {
        self.expires != 0 && self.expires <= time
    }

    fn remember(&mut self, time: u64, fields: &[Field]) {
        if !fields.is_empty() && fields != self.fields && !self.previous.iter().any(|v| v.fields == fields) {
            self.previous.push(Version { time, fields: fields.to_vec() });
        }
        self.previous.sort_by_key(|v| std::cmp::Reverse(v.time));
        self.previous.truncate(VERSIONS_KEPT);
    }
}

impl Scopes {
    fn clean(&mut self) {
        let tidy = |names: &mut Vec<String>| {
            let mut seen = Vec::new();
            for name in names.drain(..).map(|n| n.trim().to_string()) {
                if !name.is_empty() && !seen.contains(&name) {
                    seen.push(name);
                }
            }
            *names = seen;
        };
        tidy(&mut self.columns);
        self.rows.retain(|r| !r.name.trim().is_empty());
        for row in &mut self.rows {
            row.name = row.name.trim().into();
            tidy(&mut row.has);
            row.has.retain(|c| self.columns.contains(c));
        }
        if self.rows.is_empty() {
            self.columns.clear();
        }
    }

    /// What each thing can be used for: `Customers` to `Read` and `Write`. Nothing at all means it's simply allowed.
    pub fn new(rows: Vec<(String, Vec<String>)>) -> Self {
        let mut scopes = Scopes::default();
        for (name, has) in rows {
            let has = if has.is_empty() { vec!["Allowed".to_string()] } else { has };
            scopes.columns.extend(has.iter().cloned());
            scopes.rows.push(ScopeRow { name, has });
        }
        scopes.clean();
        scopes
    }

    /// One line per row: `Customers: Read, Write`.
    pub fn text(&self) -> Vec<String> {
        let line = |r: &ScopeRow| match &r.has[..] {
            [] => format!("{}: no access", r.name),
            _ if self.columns.len() == 1 => r.name.clone(),
            has => format!("{}: {}", r.name, has.join(", ")),
        };
        self.rows.iter().map(line).collect()
    }
}

fn keep_name(former: &mut Vec<String>, old: &str, new: &str) {
    former.retain(|n| !n.eq_ignore_ascii_case(new) && !n.eq_ignore_ascii_case(old));
    if !old.eq_ignore_ascii_case(new) {
        former.insert(0, old.into());
    }
    former.truncate(NAMES_KEPT);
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
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub former: Vec<String>,
    pub icon: Icon,
    /// What agents may do with entries that don't say otherwise.
    pub access: Access,
    pub agents: BTreeMap<String, Access>,
    pub info_changed: u64,
    pub entries: Vec<Entry>,
    /// When each deleted entry was deleted, so another device's copy doesn't bring it back.
    pub deleted: BTreeMap<String, u64>,
    /// The ones deleted lately, by ID, in case someone wants them back. Nil once one is gone for good, so another device
    /// doesn't bring that back either.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub trash: BTreeMap<String, Option<Entry>>,
}

impl Contents {
    pub fn new(name: &str) -> Self {
        Contents { name: name.into(), info_changed: now(), ..Default::default() }
    }

    /// An older app saved these without what it doesn't know. What was there comes back, except what lets agents do more: the
    /// person may have taken that away since, and asking again does no harm. If it wasn't the last one to save them, neither
    /// does anything else they could have turned off.
    pub fn give_back(&mut self, known: &Contents, is_last: bool) {
        let fill = |access: &mut Access, from: &Access| {
            for (capability, decision) in from.iter().filter(|(c, d)| (c.is_git() || **c == Capability::Delete) && **d != Decision::Always) {
                access.entry(*capability).or_insert(*decision);
            }
        };
        let fill_all = |access: &mut Access, agents: &mut BTreeMap<String, Access>, from: &Access, from_agents: &BTreeMap<String, Access>| {
            fill(access, from);
            for (agent, from) in from_agents {
                let mut theirs = agents.get(agent).cloned().unwrap_or_default();
                fill(&mut theirs, from);
                if !theirs.is_empty() {
                    agents.insert(agent.clone(), theirs);
                }
            }
        };
        if self.info_changed >= known.info_changed {
            let before = (self.access.clone(), self.agents.clone());
            fill_all(&mut self.access, &mut self.agents, &known.access, &known.agents);
            self.info_changed += u64::from(before != (self.access.clone(), self.agents.clone()));
        }
        for entry in &mut self.entries {
            let Some(from) = known.entries.iter().find(|e| e.id == entry.id && e.changed <= entry.changed) else { continue };
            let before = entry.clone();
            fill_all(&mut entry.access, &mut entry.agents, &from.access, &from.agents);
            let is_same = |a: &Exception, b: &Exception| (&a.methods, &a.path) == (&b.methods, &b.path);
            let mut rules = from.exceptions.clone();
            rules.retain(|rule| rule.decision != Decision::Always && !entry.exceptions.iter().any(|known| is_same(known, rule)));
            // The first one that fits is the one that counts.
            entry.exceptions.splice(..0, rules);
            if entry.per_day == 0 {
                entry.per_day = from.per_day;
            }
            if is_last {
                entry.sign = entry.sign.take().or_else(|| from.sign.clone());
                entry.ssh |= from.ssh;
                if entry.repos.is_empty() {
                    entry.repos = from.repos.clone();
                }
            }
            // Newer than what the other app saved, so every computer takes it.
            entry.changed += u64::from(*entry != before);
        }
    }

    /// Whether everything in `other` is here, as it was or as it changed later.
    pub fn follows(&self, other: &Contents) -> bool {
        let is_known = |old: &Entry| self.deleted.contains_key(&old.id) || self.entries.iter().any(|e| e.id == old.id && e.changed >= old.changed);
        self.info_changed >= other.info_changed && other.entries.iter().all(is_known)
    }

    /// The version of the file these need. An older app would drop what it doesn't know, such as the rules of an entry.
    pub fn version(&self) -> u32 {
        let is_new = |access: &Access| access.keys().any(|c| c.is_git() || *c == Capability::Delete);
        let has_new = |access: &Access, agents: &BTreeMap<String, Access>| is_new(access) || agents.values().any(is_new);
        let is_new_entry = |e: &Entry| {
            let has_file = e.fields.iter().chain(e.previous.iter().flat_map(|v| &v.fields)).any(|f| f.kind == FieldKind::File);
            has_file || e.ssh || e.sign.is_some() || e.per_day != 0 || !e.exceptions.is_empty() || has_new(&e.access, &e.agents)
        };
        if self.entries.iter().any(Entry::is_careful) {
            3
        } else if has_new(&self.access, &self.agents) || self.entries.iter().any(is_new_entry) {
            2
        } else {
            1
        }
    }

    /// Changes an entry that's here.
    pub fn edit(&mut self, id: &str, edit: impl FnOnce(&mut Entry)) -> Result<()> {
        let mut entry = self.entries.iter().find(|e| e.id == id).cloned().ok_or_else(|| Error("The entry was deleted.".into()))?;
        edit(&mut entry);
        self.put(entry)
    }

    pub fn put(&mut self, mut entry: Entry) -> Result<()> {
        entry.clean()?;
        if self.entries.iter().any(|e| e.id != entry.id && e.name.eq_ignore_ascii_case(&entry.name)) {
            bail!("Another entry is already named “{}”.", entry.name);
        }
        if let Some(position) = self.entries.iter().position(|e| e.id == entry.id) {
            let old = self.entries.remove(position);
            entry.previous = old.previous.clone();
            entry.former = old.former.clone();
            entry.homes = old.homes.clone();
            keep_name(&mut entry.former, &old.name, &entry.name);
            entry.changed = now().max(old.changed + 1);
            // What was checked is no longer true of new values.
            let is_same = entry.test == old.test && entry.fields.iter().map(|f| &f.value).eq(old.fields.iter().map(|f| &f.value));
            entry.tested = if is_same { old.tested.clone() } else { None };
            entry.remember(old.changed, &old.fields);
        } else {
            entry.changed = now().max(self.deleted.remove(&entry.id).unwrap_or(0) + 1);
            self.trash.remove(&entry.id);
            entry.previous.clear();
            entry.former.clear();
            entry.homes.clear();
            entry.careful = entry.careful.or_else(|| crate::services::is_costly(&entry).then_some(true));
        }
        self.entries.push(entry);
        self.sort();
        Ok(())
    }

    /// Replaces values that change by themselves, such as a renewed token. They aren't worth keeping as earlier versions.
    pub fn refresh(&mut self, id: &str, fields: &[Field]) -> Result<&mut Entry> {
        let entry = self.entries.iter_mut().find(|e| e.id == id).ok_or_else(|| Error("The entry was deleted, so nothing was saved.".into()))?;
        for field in fields {
            entry.set_field(field);
        }
        entry.changed = now().max(entry.changed + 1);
        Ok(entry)
    }

    /// It can be put back for a while.
    pub fn delete(&mut self, id: &str) {
        if let Some(entry) = self.take(id) {
            self.trash.insert(id.into(), Some(entry));
        }
    }

    /// Takes an entry out to put it in another vault.
    pub fn take(&mut self, id: &str) -> Option<Entry> {
        let entry = self.entries.remove(self.entries.iter().position(|e| e.id == id)?);
        self.deleted.insert(id.into(), now().max(entry.changed + 1));
        Some(entry)
    }

    /// Lets in an entry as it is, with its history. Whoever brings it has looked at its name.
    pub fn receive(&mut self, mut entry: Entry) {
        self.trash.remove(&entry.id);
        entry.changed = now().max(self.deleted.remove(&entry.id).unwrap_or(0).max(entry.changed) + 1);
        self.entries.push(entry);
        self.sort();
    }

    /// Several at once, by ID, so two can swap their names. Whoever does it has looked at them.
    pub fn rename_entries(&mut self, names: &BTreeMap<&str, &str>) {
        for entry in &mut self.entries {
            if let Some(name) = names.get(entry.id.as_str()) {
                entry.rename(name);
                entry.changed = now().max(entry.changed + 1);
            }
        }
        self.sort();
    }

    /// Puts back what was deleted, with another name if someone else has it now, and returns its name.
    pub fn restore(&mut self, id: &str) -> Result<String> {
        let entry = self.trash.get_mut(id).and_then(Option::take);
        let mut entry = entry.ok_or_else(|| Error("It isn't there any more.".into()))?;
        let is_free = |name: &str| !self.entries.iter().any(|e| e.name.eq_ignore_ascii_case(name));
        if !is_free(&entry.name) {
            let name = (2..).map(|n| format!("{} {n}", entry.name)).find(|name| is_free(name)).expect("some name is free");
            entry.name = name;
        }
        // If it went because it had expired, it would go again.
        entry.delete_expired &= !entry.is_expired(now());
        let name = entry.name.clone();
        self.receive(entry);
        Ok(name)
    }

    /// What can be put back, and when it was deleted.
    pub fn in_trash(&self) -> impl Iterator<Item = (&Entry, u64)> {
        self.trash.iter().filter_map(|(id, entry)| Some((entry.as_ref()?, *self.deleted.get(id)?)))
    }

    /// Whether something has been in the trash for long enough.
    pub fn has_old_trash(&self) -> bool {
        self.in_trash().any(|(_, time)| time + TRASH_LASTS < now())
    }

    pub fn empty_old_trash(&mut self) {
        let Contents { trash, deleted, .. } = self;
        trash.retain(|id, entry| {
            let time = deleted.get(id);
            if time.is_some_and(|time| time + TRASH_LASTS < now()) {
                *entry = None;
            }
            time.is_some()
        });
    }

    /// Deletes for good what could still be put back.
    pub fn forget(&mut self, id: &str) {
        if let Some(entry) = self.trash.get_mut(id) {
            *entry = None;
        }
    }

    pub fn rename(&mut self, name: &str) {
        let old = std::mem::replace(&mut self.name, name.into());
        keep_name(&mut self.former, &old, name);
    }

    pub fn touch_info(&mut self) {
        self.info_changed = now().max(self.info_changed + 1);
    }

    /// Combines two copies changed on different devices. The latest change to each entry wins, and
    /// the values it replaces are kept as an earlier version. Both devices reach the same result.
    pub fn merge(&mut self, other: Contents) {
        let newer = |a: u64, b: u64, a_text: &str, b_text: &str| (a, a_text) >= (b, b_text);
        let info = |c: &Contents| serde_json::to_string(&(&c.name, &c.former, &c.icon, &c.access, &c.agents)).unwrap_or_default();
        let text = |e: &Entry| serde_json::to_string(e).unwrap_or_default();
        if !newer(self.info_changed, other.info_changed, &info(self), &info(&other)) {
            self.name = other.name.clone();
            self.former = other.former.clone();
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
                if !newer(mine.changed, theirs.changed, &text(&mine), &text(&theirs)) {
                    std::mem::swap(&mut mine, &mut theirs);
                }
                // Checking an entry doesn't change it, so the last check counts wherever it was.
                let time = |e: &Entry| e.tested.as_ref().map_or(0, |t| t.time);
                if time(&theirs) > time(&mine) && theirs.test == mine.test && theirs.fields == mine.fields {
                    mine.tested = theirs.tested.clone();
                }
                // Someone always said it on purpose. An older app that changes the entry only leaves it out.
                mine.careful = mine.careful.or(theirs.careful);
                if theirs.homes.len() > mine.homes.len() {
                    mine.homes = theirs.homes.clone();
                }
                for version in &theirs.previous {
                    mine.remember(version.time, &version.fields);
                }
                mine.remember(theirs.changed, &theirs.fields);
            }
            self.entries.push(mine);
        }
        for (id, theirs) in other.trash {
            let latest = |mine: Entry, theirs: Entry| if newer(mine.changed, theirs.changed, &text(&mine), &text(&theirs)) { mine } else { theirs };
            let kept = match self.trash.remove(&id) {
                Some(mine) => mine.zip(theirs).map(|(mine, theirs)| latest(mine, theirs)),
                None => theirs,
            };
            self.trash.insert(id, kept);
        }
        for gone in self.entries.extract_if(.., |e| self.deleted.get(&e.id).is_some_and(|time| *time >= e.changed)) {
            // Whoever deleted it didn't know about the last change, but whoever wants it back does.
            if let Some(kept) = self.trash.get_mut(&gone.id).and_then(Option::as_mut).filter(|kept| kept.changed < gone.changed) {
                *kept = gone;
            }
        }
        self.deleted.retain(|id, _| !self.entries.iter().any(|e| e.id == *id));
        self.empty_old_trash();
        self.sort();
    }

    fn sort(&mut self) {
        self.entries.sort_by_cached_key(|e| (e.name.to_lowercase(), e.id.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_windows_call_everything_the_same() {
        let windows = include_str!("../../../app/ui/access.js");
        for capability in Capability::ALL {
            let key = serde_json::to_value(capability).unwrap();
            let line = format!("    {}: ['{}', '", key.as_str().unwrap(), capability.title());
            assert!(windows.contains(&line), "{line}");
        }
    }

    fn entry(name: &str, value: &str) -> Entry {
        let mut entry = Entry::new(name);
        entry.set("KEY", value, FieldKind::Secret, 0);
        entry
    }

    #[test]
    fn names_work_as_variables() {
        for (typed, name) in [("App ID", "APP_ID"), ("apiKey", "apiKey"), ("2fa-code", "_2fa_code"), ("Contraseña", "Contrasena"), ("  ", "")] {
            assert_eq!(field_name(typed), name);
        }
    }

    #[test]
    fn only_the_secret_part_of_a_file_is_worth_looking_for() {
        let certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let key = "-----BEGIN RSA PRIVATE KEY-----\nBBBB\n-----END RSA PRIVATE KEY-----";
        for (contents, copy) in [
            (certificate.to_string(), None),
            (format!("{certificate}{key}\n"), Some(key)),
            (format!("{key}\n{certificate}"), Some(key)),
            (format!("{certificate}-----BEGIN PRIVATE KEY-----"), None),
            ("{\"private_key\": 1}".into(), Some("{\"private_key\": 1}")),
            (String::new(), None),
        ] {
            assert_eq!(Field::file("F", "a.pem", contents.as_bytes()).plain_copy().as_ref().map(|t| t.as_str()), copy, "{contents}");
        }
        assert!(Field::file("F", "a.p12", b"\xff\x00\x30").plain_copy().is_none());
        assert!(Field::new("T", "text", FieldKind::Text).plain_copy().is_none());
        assert_eq!(Field::new("K", "key", FieldKind::Secret).plain_copy().unwrap().as_str(), "key");
    }

    #[test]
    fn keeps_earlier_values() {
        let mut vault = Contents::new("Test");
        let mut e = entry("A", "0");
        vault.put(e.clone()).unwrap();
        for value in 1..=12 {
            e.set("KEY", &value.to_string(), FieldKind::Secret, 0);
            vault.put(e.clone()).unwrap();
        }
        let saved = &vault.entries[0];
        assert_eq!(saved.fields[0].value, "12");
        assert_eq!(saved.previous.len(), VERSIONS_KEPT);
        assert_eq!(saved.previous[0].fields[0].value, "11");
        assert!(vault.put(entry("a", "same name")).is_err());
    }

    #[test]
    fn a_check_doesnt_undo_a_change() {
        let mut one = Contents::new("Test");
        one.put(entry("A", "old")).unwrap();
        let mut two = one.clone();
        let mut changed = one.entries[0].clone();
        changed.set("KEY", "new", FieldKind::Secret, 0);
        one.put(changed).unwrap();
        // The other one hasn't heard about the new key yet, and checks the old one a little later.
        let tested = |time| Some(Tested { time, ..Tested::new(Verdict::Works, "") });
        two.entries[0].tested = tested(now() + 5000);
        let mut merged = one.clone();
        merged.merge(two.clone());
        two.merge(one);
        assert_eq!(merged, two);
        assert_eq!((merged.entries[0].fields[0].value.as_str(), &merged.entries[0].tested), ("new", &None));

        // With the same values, the last check counts.
        let mut three = two.clone();
        (two.entries[0].tested, three.entries[0].tested) = (tested(1), tested(2));
        let before = two.clone();
        two.merge(three.clone());
        three.merge(before);
        assert_eq!((&two, &two.entries[0].tested), (&three, &tested(2)));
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
            e.set("KEY", value, FieldKind::Secret, 0);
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

    #[test]
    fn what_was_deleted_can_come_back() {
        let both = |one: &Contents, two: &Contents| {
            let (mut a, mut b) = (one.clone(), two.clone());
            a.merge(two.clone());
            b.merge(one.clone());
            assert_eq!(a, b);
            a
        };
        let trash = |vault: &Contents| {
            let mut names: Vec<_> = vault.in_trash().map(|(e, _)| format!("{} {}", e.name, e.fields[0].value)).collect();
            names.sort();
            names
        };
        let mut one = Contents::new("Test");
        for name in ["A", "B", "Edited there"] {
            one.put(entry(name, "1")).unwrap();
        }
        let mut two = one.clone();
        let [a, b, edited] = [0, 1, 2].map(|n| one.entries[n].id.clone());
        // Someone else had just changed it.
        two.edit(&edited, |e| e.set("KEY", "2", FieldKind::Secret, 0)).unwrap();
        for id in [&a, &b, &edited] {
            one.delete(id);
        }
        *one.deleted.get_mut(&edited).unwrap() += 1000;
        assert_eq!(trash(&one), ["A 1", "B 1", "Edited there 1"]);
        one = both(&one, &two);
        two = one.clone();
        // Checking it doesn't change when it changed, so both say the same about the time.
        two.trash.get_mut(&a).unwrap().as_mut().unwrap().tested = Some(Tested::new(Verdict::Works, ""));
        one = both(&one, &two);
        assert!(one.entries.is_empty());
        assert_eq!(trash(&one), ["A 1", "B 1", "Edited there 2"]);

        // It comes back to every device with its history, and with another name if someone has taken its own.
        two = one.clone();
        one.put(entry("a", "another")).unwrap();
        assert_eq!(one.restore(&a).unwrap(), "A 2");
        assert_eq!(one.restore(&edited).unwrap(), "Edited there");
        assert!(one.restore(&a).is_err());
        one = both(&one, &two);
        assert_eq!(one.entries.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(), ["a", "A 2", "Edited there"]);
        assert_eq!((one.trash.len(), one.deleted.len()), (1, 1));

        // What's gone for good on one is gone for good on all, and so is what has been there for long.
        two = one.clone();
        one.forget(&b);
        assert!(one.restore(&b).is_err());
        one = both(&one, &two);
        assert_eq!((trash(&one).len(), one.trash.get(&b)), (0, Some(&None)));
        *two.deleted.get_mut(&b).unwrap() -= TRASH_LASTS + 1000;
        assert!(two.has_old_trash());
        two.empty_old_trash();
        assert_eq!((two.has_old_trash(), two.trash.get(&b)), (false, Some(&None)));

        // One that went because it had expired doesn't go again.
        let mut token = entry("Token", "t");
        (token.expires, token.delete_expired) = (1, true);
        let id = token.id.clone();
        two.put(token).unwrap();
        two.delete(&id);
        two.restore(&id).unwrap();
        assert!(two.entries.iter().any(|e| e.id == id && !e.delete_expired));
    }

    #[test]
    fn moving_leaves_a_trail() {
        let (mut from, mut to) = (Contents::new("Old"), Contents::new("New"));
        from.rename("Now");
        let mut e = entry("A", "1");
        from.put(e.clone()).unwrap();
        e.set("KEY", "2", FieldKind::Secret, 0);
        from.put(e.clone()).unwrap();
        let before = from.clone();
        let mut moved = from.take(&e.id).unwrap();
        moved.leave(&from);
        to.receive(moved);
        let here = &to.entries[0];
        assert_eq!((&here.homes[..], here.previous.len()), (&["Now".to_string(), "Old".into()][..], 1));
        assert!(here.was_in("old") && !here.was_in("New"));
        // A device that hasn't heard doesn't bring it back, and nothing is in the trash.
        from.merge(before);
        assert!(from.entries.is_empty() && from.trash.is_empty());
        // An older app leaves out what it doesn't know.
        let mut older = to.clone();
        older.entries[0].homes.clear();
        older.edit(&e.id, |e| e.description = "Changed".into()).unwrap();
        let mut newer = to.clone();
        newer.merge(older.clone());
        older.merge(to);
        assert_eq!(newer, older);
        assert_eq!((newer.entries[0].homes.len(), newer.entries[0].description.as_str()), (2, "Changed"));
        // Two can swap their names.
        newer.put(entry("B", "b")).unwrap();
        let [a, b] = [0, 1].map(|n| newer.entries[n].id.clone());
        newer.rename_entries(&[(a.as_str(), "B"), (b.as_str(), "A")].into());
        assert_eq!(newer.entries.iter().map(|e| (e.name.as_str(), e.id == a, e.former[0].as_str())).collect::<Vec<_>>(), [("A", false, "B"), ("B", true, "A")]);
    }
}
