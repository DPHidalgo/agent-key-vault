//! The running app without its windows: open vaults, permissions, and requests waiting for the person.
//!
//! Agents come in through [`Hub::handle`]. The app calls the other methods and shows [`Hub::view`].

mod advice;
mod agents;
mod brake;
mod change;
mod doctor;
mod fake;
mod found;
mod guard;
mod log_in;
mod night;
mod organize;
mod phone;
mod plan;
mod rescue;
mod review;
mod share;
mod sign_in;
mod ssh;
mod who;

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, MutexGuard, atomic::Ordering, mpsc::Sender},
    time::{Duration, SystemTime},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Error, Result,
    activity::{Limits, Log, Record},
    bail,
    crypto::{Key, LockedFile},
    http, leaks,
    model::{Access, Capability, Contents, Decision, Entry, Field, FieldKind, Icon, Only, Tested, Verdict, WebRequest, field_name},
    new_id, now, oauth,
    otp::{Code, Otp},
    paths::{self, suggested_folders},
    peer::{Added, Agent, Trust},
    policy::{Rules, is_visible},
    proof::Program,
    proto::CredentialRequest,
    services,
    ssh::{Login, Purpose},
    updates::{self, Update},
    vault::{Vault, find_files, write_private},
};

pub use advice::Suggestion;
pub use agents::{Line, Stays};
pub use change::{Changed, Users};
pub use guard::{Exposed, Linked, Loose};
pub use night::{NightChoice, NightReport};
pub use organize::Planned;
pub use phone::{Phone, PhonePage};
pub use plan::{Needed, Plan};
pub use rescue::Sheet;
pub use share::Share;
pub use sign_in::SignInPage;
pub(crate) use ssh::{Offer, Story};
pub use who::{Connected, Known};

const KEYRING: &str = "agent-key-vault-keyring";
const MINUTE: u64 = 60 * 1000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// How long a late “allow once” waits for the agent to try again.
const ONCE_LASTS: u64 = 15 * MINUTE;
/// How long a refusal answers the same request by itself, so an agent can't nag.
const REFUSAL_LASTS: u64 = MINUTE;
const CONFIRMATION_LASTS: u64 = MINUTE;
const LONGEST_WAIT: u64 = 60 * 60;
const MOST_WAITING: usize = 50;
/// How often what this computer remembers is written down, if it's different.
const NOTES_EVERY: u64 = MINUTE / 2;
/// Who the app itself is in Activity.
const APP: &str = "Agent Key Vault";

pub enum Event {
    /// Something the windows show is different.
    Changed,
    /// An agent needs the person.
    Asked(Box<Request>),
    /// A request no longer needs an answer.
    Settled(String),
    /// Something worth knowing that needs no answer, such as a key that expires soon.
    Notice(Notice),
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Notice {
    pub title: String,
    pub text: String,
    /// Where the app explains it.
    pub page: &'static str,
    /// A file whose keys can move to the vault with one click.
    pub link: Option<PathBuf>,
}

impl Notice {
    fn new(title: impl Into<String>, text: impl Into<String>, page: &'static str) -> Self {
        Notice { title: title.into(), text: text.into(), page, link: None }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Alert {
    #[default]
    Notification,
    /// A notification and a small window that never takes the keyboard.
    Window,
    /// Only the menu bar or tray icon changes.
    Quiet,
}

/// Kept inside the encrypted keyring, so no other program can change them.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(default, rename_all = "camelCase")]
pub struct Settings {
    /// Ask for Touch ID or the main password before approving, showing values or loosening permissions.
    pub confirm: bool,
    pub alert: Alert,
    pub sound: bool,
    pub activity: Limits,
    /// How long a request waits before it's refused by itself.
    pub request_minutes: u32,
    /// How long it waits for an answer here before it goes to the phone, if there's one.
    pub phone_seconds: u32,
    /// What agents may do in vaults that don't say otherwise.
    #[serde(flatten)]
    pub rules: Rules,
    /// Lock after this long without anyone using it.
    pub lock_minutes: Option<u32>,
    /// How long before an entry expires to say so.
    pub expiry_days: u32,
    /// Check every entry this often.
    pub test_days: Option<u32>,
    /// How long a copied value stays in the clipboard. 0 leaves it there.
    pub clipboard_seconds: u32,
    /// How long a value stays on screen.
    pub show_seconds: u32,
    /// Look for copies of the values in plain text every day.
    pub guard: bool,
    /// Say when a key appears in a `.env` file or in the settings of an agent.
    pub watch: bool,
    /// Stop an agent that uses the vault more than this many times in a minute, or suddenly wants keys it never uses.
    pub brake: Option<u32>,
    /// What night mode was like the last time.
    pub night: NightChoice,
    /// Programs the person says are agents.
    pub programs: Vec<Added>,
    /// Ask for a number in each session also to the agents that prove who they are, since a script can start them.
    pub check_all: bool,
    /// Git and SSH ask the app for the keys in the vault.
    pub ssh: bool,
    /// If they do, Git also uses SSH for the web addresses of each account, and its name and email there.
    pub git: bool,
    /// Look once a day for a new version.
    pub updates: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            confirm: false,
            alert: Alert::default(),
            sound: true,
            activity: Limits::default(),
            request_minutes: 15,
            phone_seconds: 20,
            rules: Rules::default(),
            lock_minutes: None,
            expiry_days: 7,
            test_days: None,
            clipboard_seconds: 30,
            show_seconds: 30,
            guard: true,
            watch: true,
            brake: Some(120),
            night: NightChoice::default(),
            programs: vec![],
            check_all: false,
            ssh: false,
            git: true,
            updates: true,
        }
    }
}

/// What the main password opens: the keys of the vaults linked to it, and this computer's settings.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Keyring {
    settings: Settings,
    activity_key: String,
    vaults: BTreeMap<String, String>,
    rescue: rescue::Kept,
    notes: Notes,
    phone: Option<phone::Paired>,
}

/// What this computer remembers of how the vault is used. It never leaves it.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Notes {
    /// When each agent last used each entry: entry, agent, time. The person is an agent without a name.
    uses: BTreeMap<String, BTreeMap<String, u64>>,
    /// When each entry was first seen here.
    since: BTreeMap<String, u64>,
    /// What the person has allowed again and again, by `agent/entry`.
    allowed: BTreeMap<String, advice::Allowed>,
    /// Suggestions they didn't want, and when they said so.
    dismissed: BTreeMap<String, u64>,
    guard: guard::Kept,
    /// Entries with a new key whose old one should be revoked.
    revoke: BTreeMap<String, change::Old>,
    night: Option<night::Night>,
    last_night: Option<NightReport>,
    /// How many times the entries with a limit were used, by the hour.
    hours: BTreeMap<String, BTreeMap<u64, u64>>,
}

struct OpenKeyring {
    file: LockedFile,
    key: Key,
    contents: Keyring,
    log: Log,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Config {
    folders: Vec<PathBuf>,
    /// The same as in the settings, which can't be read while the app is locked.
    ssh: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum RequestState {
    Waiting,
    Approved,
    Refused,
    Expired,
}

#[derive(Serialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "lowercase", rename_all_fields = "camelCase")]
pub enum RequestKind {
    /// A vault, or the whole app, is locked.
    Unlock { vault: Option<String>, name: String },
    Access {
        vault: String,
        vault_name: String,
        /// Nil if the agent wants to create it.
        entry: Option<String>,
        entry_name: String,
        icon: Icon,
        capabilities: Vec<Capability>,
        action: String,
        directory: Option<String>,
        /// A host that isn't on the entry's list.
        new_host: Option<String>,
        /// How many times the person has already allowed this agent to use this entry.
        allowed: u32,
        /// They want to hear about each one, so there's no way to allow more than this.
        is_once: bool,
        /// What they can allow from now on without allowing anything else.
        same: Option<String>,
        /// How many uses there have been in 24 hours, if that's all the entry allows.
        used: Option<u64>,
        /// The entry is handled with care, so this goes on asking.
        is_careful: bool,
        /// The project's folder, if it says what it needs and this isn't there. It goes on asking too.
        outside: Option<String>,
        /// The website it logs in to, in its browser.
        site: Option<String>,
    },
    /// Lets the agents of a server ask too. `address` is where that name really goes: empty if it's the same, and nothing if
    /// SSH can't tell.
    Share { host: String, address: Option<String> },
    /// The person says which number the agent shows, so the app knows it's the one they're looking at.
    Number {
        numbers: [u8; 3],
        #[serde(skip)]
        right: u8,
        #[serde(skip)]
        program: Option<Program>,
    },
    /// The app stopped the agent because it seems out of control.
    Brake { reason: String },
    Credentials {
        request: CredentialRequest,
        vault: Option<String>,
        entry: Option<String>,
        /// Where the person signs in, if that's how the app gets them.
        sign_in: Option<oauth::About>,
    },
    /// Other names, other vaults and what can go. All of it or nothing.
    Organize { steps: Vec<Planned> },
    /// Everything a task needs, before it starts.
    Plan {
        reason: String,
        needs: Vec<Needed>,
        /// How long it says it takes, and how many times it'll use something.
        minutes: u64,
        uses: u32,
        /// What it asked for and didn't have to.
        #[serde(skip)]
        free: Vec<Needed>,
    },
    /// Several SSH keys could be the one for some code, and only the person knows which.
    Key {
        /// `github.com/owner/code`
        code: String,
        /// `github.com/owner`
        owner: String,
        action: String,
        directory: Option<String>,
        keys: Vec<PossibleKey>,
        #[serde(skip)]
        purpose: Option<Purpose>,
    },
}

/// An SSH key that could be the one.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PossibleKey {
    pub vault: String,
    pub vault_name: String,
    pub entry: String,
    pub name: String,
    pub icon: Icon,
    /// Whose it is, if the server has said it.
    pub account: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct Request {
    pub id: String,
    pub agent: String,
    pub trust: Trust,
    /// The agent's program.
    pub file: String,
    pub created: u64,
    pub expires: u64,
    pub state: RequestState,
    /// What to tell the agent once it's answered.
    #[serde(skip)]
    pub message: String,
    #[serde(flatten)]
    pub kind: RequestKind,
    #[serde(skip)]
    digest: String,
}

impl Request {
    /// What it says where there's only room for two lines.
    pub fn headline(&self) -> (String, String) {
        let agent = &self.agent;
        match &self.kind {
            RequestKind::Unlock { name, .. } => (format!("{agent} needs you to unlock"), format!("{name} is locked.")),
            RequestKind::Access { entry_name, action, .. } => (format!("{agent} wants to use {entry_name}"), action.lines().next().unwrap_or_default().into()),
            RequestKind::Number { .. } => (format!("Is it really {agent}?"), "Choose the number it shows you.".into()),
            RequestKind::Brake { reason } => (format!("{agent} was stopped"), reason.clone()),
            RequestKind::Credentials { request: wanted, sign_in, .. } => {
                let what = if sign_in.is_some() { "needs you to sign in to" } else { "needs" };
                (format!("{agent} {what} {}", wanted.entry), wanted.reason.clone())
            }
            RequestKind::Key { code, .. } => (format!("Which key is for {code}?"), format!("{agent} wants to use it.")),
            RequestKind::Share { host, .. } => {
                (format!("{agent} wants to share your vault with {host}"), "Agents there could ask you for what they need.".into())
            }
            RequestKind::Organize { steps } => {
                (format!("{agent} wants to tidy up"), format!("{} to rename, move or delete. You decide about all of it at once.", steps.len()))
            }
            RequestKind::Plan { reason, needs, .. } => {
                let entries = if let [need] = &needs[..] { need.entry_name.clone() } else { format!("{} entries", needs.len()) };
                let text = if reason.is_empty() { "You decide about all of it at once." } else { reason };
                (format!("{agent} needs {entries} for a task"), text.into())
            }
        }
    }

    /// Whether it's about using an entry in a usual way. A new place and what can't be undone deserve a proper look.
    pub fn is_plain(&self) -> bool {
        matches!(&self.kind, RequestKind::Access { new_host: None, outside: None, capabilities, .. } if !capabilities.contains(&Capability::Delete))
    }
}

#[derive(Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Lasts {
    Once,
    Hour,
    /// Until the vault is locked.
    Session,
    /// Always, but only exactly this.
    Same,
    Always,
}

#[derive(Deserialize, Clone, Debug)]
pub struct Answer {
    pub allow: bool,
    #[serde(default = "Answer::once")]
    pub lasts: Lasts,
    /// The whole vault instead of one entry.
    #[serde(default)]
    pub whole_vault: bool,
    /// Something to tell the agent.
    #[serde(default)]
    pub message: String,
    /// The number the person sees in the agent.
    #[serde(default)]
    pub number: Option<u8>,
}

impl Answer {
    fn once() -> Lasts {
        Lasts::Once
    }
}

struct Grant {
    agent: String,
    vault: String,
    entry: Option<String>,
    capabilities: Vec<Capability>,
    /// Only for this exact request, and only one time.
    digest: Option<String>,
    until: u64,
    /// The one it's part of, which can end before.
    plan: Option<String>,
}

/// When the person's SSH settings changed, and the ones of Git.
type ChangedAt = (Option<SystemTime>, [Option<SystemTime>; 2]);

struct State {
    config: Config,
    locked_keyring: Option<LockedFile>,
    keyring: Option<OpenKeyring>,
    vaults: Vec<Vault>,
    requests: Vec<Request>,
    grants: Vec<Grant>,
    plans: Vec<Plan>,
    sessions: Vec<who::Session>,
    shares: Vec<share::Open>,
    phone: phone::Talk,
    /// Programs that aren't agents and have asked for something, from the last one.
    strangers: Vec<String>,
    refusals: Vec<(String, u64, String)>,
    confirmed_until: u64,
    paused: bool,
    last_used: u64,
    /// Entries the person already heard about: ID, expiry and whether it had passed.
    warned: BTreeSet<(String, u64, bool)>,
    paces: HashMap<String, brake::Pace>,
    stopped: BTreeMap<String, brake::Stopped>,
    /// The search for copies that's going on, if there is one.
    looking: Option<Arc<leaks::Progress>>,
    seen_files: HashMap<PathBuf, guard::Seen>,
    /// The servers SSH was told to ask the app about, and when its settings had changed then.
    ssh: Option<(Vec<String>, Option<SystemTime>)>,
    /// The accounts Git was told about, and when the settings of SSH and Git had changed then.
    git: Option<(Vec<crate::git::Account>, ChangedAt)>,
    /// The keys whose owner the app has already asked about since it started, by the ID of their entry.
    asked_whose: BTreeSet<String>,
    /// Whether anyone can get some code, and when the app looked.
    public_code: BTreeMap<String, (bool, u64)>,
    /// The last times that Git and SSH wanted a key.
    stories: Vec<Story>,
    /// A newer version, and when the app last looked for one.
    update: Option<Update>,
    looked_for_update: u64,
    /// Whether there are notes to write down, and when they last were.
    has_new_notes: bool,
    notes_saved: u64,
}

pub struct Hub {
    home: PathBuf,
    /// The person's own folder.
    user: PathBuf,
    state: Mutex<State>,
    changed: Condvar,
    events: Mutex<Sender<Event>>,
    /// Held while getting a new token, because an old refresh token often works only once.
    renewing: Mutex<()>,
    /// The page where the person is about to say yes, in the browser.
    signing: Mutex<Option<Arc<oauth::Attempt>>>,
    /// The bot they're about to write to.
    linking: Mutex<Option<Arc<phone::Linking>>>,
}

enum Found {
    Entry { vault: String, entry: Box<Entry> },
    Missing { vault: Option<String> },
    LockedVault { id: String, name: String },
}

/// The vault and the entry in `Vault/Entry`, or only the entry.
fn parts(name: &str) -> (Option<&str>, &str) {
    name.rsplit_once('/').map_or((None, name.trim()), |(vault, entry)| (Some(vault.trim()), entry.trim()))
}

impl State {
    fn vault(&mut self, id: &str) -> Result<&mut Vault> {
        self.vaults.iter_mut().find(|v| v.file.id == id).ok_or_else(|| Error("That vault isn't here any more.".into()))
    }

    fn contents(&self, id: &str) -> Result<&Contents> {
        let vault = self.vaults.iter().find(|v| v.file.id == id).ok_or_else(|| Error("That vault isn't here any more.".into()))?;
        vault.open.as_ref().map(|o| &o.contents).ok_or_else(|| Error(format!("The vault “{}” is locked.", vault.name())))
    }

    fn keyring(&mut self) -> Result<&mut OpenKeyring> {
        self.keyring.as_mut().ok_or_else(|| Error("Agent Key Vault is locked.".into()))
    }

    fn notes(&self) -> Option<&Notes> {
        self.keyring.as_ref().map(|k| &k.contents.notes)
    }

    /// For changing them. They're written down a little later.
    fn notes_mut(&mut self) -> Option<&mut Notes> {
        self.has_new_notes = true;
        self.keyring.as_mut().map(|k| &mut k.contents.notes)
    }

    /// Every entry of the open vaults, with its vault.
    fn entries(&self) -> impl Iterator<Item = (&Vault, &Entry)> {
        self.vaults.iter().flat_map(|v| v.open.iter().flat_map(move |o| o.contents.entries.iter().map(move |e| (v, e))))
    }

    /// The names of the vaults that nobody has unlocked yet.
    fn locked(&self) -> Vec<String> {
        self.vaults.iter().filter(|v| v.open.is_none()).map(|v| v.name().to_string()).collect()
    }

    fn entry(&self, id: &str) -> Option<(&Vault, &Entry)> {
        self.entries().find(|(_, e)| e.id == id)
    }

    fn settings(&self) -> Settings {
        self.keyring.as_ref().map(|k| k.contents.settings.clone()).unwrap_or_default()
    }

    /// Where an entry is now. It may have moved while something was on its way.
    fn home_of(&self, vault: &str, entry: &str) -> String {
        self.entry(entry).map_or(vault, |(vault, _)| &vault.file.id).into()
    }

    /// The vaults with this name. If there's none, the ones that had it.
    fn vaults_named(&self, name: &str) -> Vec<&Vault> {
        let mut found: Vec<_> = self.vaults.iter().filter(|v| v.name().eq_ignore_ascii_case(name)).collect();
        if found.is_empty() {
            let was = |v: &&Vault| v.open.as_ref().is_some_and(|o| o.contents.former.iter().any(|f| f.eq_ignore_ascii_case(name)));
            found.extend(self.vaults.iter().filter(was));
        }
        found
    }

    fn no_vault(&self, name: &str) -> Error {
        let names: Vec<_> = self.vaults.iter().map(|v| v.name()).collect();
        Error(format!("There's no vault named “{name}”. Vaults: {}.", names.join(", ")))
    }

    /// The entries with this name. If there are none, the ones that had it. `name` is `Entry` or `Vault/Entry`.
    fn named(&self, name: &str, agent: &str) -> Vec<(&Vault, &Entry)> {
        let (vault, entry_name) = parts(name);
        let among = |vaults: &[&Vault], is_it: &dyn Fn(&Entry) -> bool| {
            let is_now = |e: &Entry| e.name.eq_ignore_ascii_case(entry_name);
            let was = |e: &Entry| e.former.iter().any(|f| f.eq_ignore_ascii_case(entry_name));
            let ids: BTreeSet<_> = vaults.iter().map(|v| &v.file.id).collect();
            let all = || {
                let entries = self.entries().filter(|(v, e)| ids.contains(&v.file.id) && is_it(e));
                entries.filter(|(v, e)| v.open.as_ref().is_some_and(|o| self.is_visible(&o.contents, e, agent)))
            };
            let found: Vec<_> = all().filter(|(_, e)| is_now(e)).collect();
            if found.is_empty() { all().filter(|(_, e)| was(e)).collect() } else { found }
        };
        let everywhere: Vec<_> = self.vaults.iter().collect();
        let Some(vault) = vault else { return among(&everywhere, &|_| true) };
        let found = among(&self.vaults_named(vault), &|_| true);
        // It may have moved to another one.
        if found.is_empty() { among(&everywhere, &|e| e.was_in(vault)) } else { found }
    }

    /// `name` is `Entry` or `Vault/Entry`.
    fn find(&self, name: &str, agent: &str) -> Result<Found> {
        let (vault_name, entry_name) = parts(name);
        let found = self.named(name, agent);
        match found[..] {
            [(vault, entry)] => Ok(Found::Entry { vault: vault.file.id.clone(), entry: Box::new(completed(entry)) }),
            [] => {
                let vaults = vault_name.map_or_else(|| self.vaults.iter().collect(), |name| self.vaults_named(name));
                if let (Some(vault), true) = (vault_name, vaults.is_empty()) {
                    return Err(self.no_vault(vault));
                }
                let locked = vaults.iter().find(|v| v.open.is_none());
                if let (Some(locked), Some(_)) = (locked, vault_name) {
                    return Ok(Found::LockedVault { id: locked.file.id.clone(), name: locked.name().into() });
                }
                let open: Vec<_> = vaults.iter().filter(|v| v.open.is_some()).collect();
                Ok(Found::Missing { vault: if let [one] = open[..] { Some(one.file.id.clone()) } else { None } })
            }
            _ => {
                let names: Vec<_> = found.iter().map(|(v, e)| format!("{}/{}", v.name(), e.name)).collect();
                bail!("More than one entry is named “{entry_name}”. Say which: {}.", names.join(", "))
            }
        }
    }

    /// What a request is about, as `Vault/Entry`, with the names they have now.
    fn name_now(&self, request: &str) -> Option<String> {
        let request = self.requests.iter().find(|r| r.id == request)?;
        let RequestKind::Access { vault, entry, entry_name, .. } = &request.kind else { return None };
        let vault = self.vaults.iter().find(|v| v.file.id == *vault)?;
        let entry = match entry {
            Some(id) => &vault.open.as_ref()?.contents.entries.iter().find(|e| e.id == *id)?.name,
            None => entry_name,
        };
        Some(format!("{}/{entry}", vault.name()))
    }

    fn missing(&self, name: &str) -> Error {
        let locked: Vec<_> = self.vaults.iter().filter(|v| v.open.is_none()).map(|v| v.name()).collect();
        let hint = if locked.is_empty() {
            "See `akv list`, or ask the user for it with `akv request`.".into()
        } else {
            format!("It may be in a locked vault ({}). Name it as Vault/Entry to ask the user to unlock it.", locked.join(", "))
        };
        Error(format!("There's no entry named “{name}” that you can use. {hint}"))
    }

    fn has_grant(&self, agent: &str, vault: &str, entry: &Entry, capability: Capability, digest: &str) -> bool {
        self.grants_for(agent, vault, entry, capability, digest, false).any(|g| g.plan.is_none())
    }

    /// Nobody thinks of what's `is_apart` when they allow the whole vault for an hour, or of what they handle with care.
    fn grants_for(&self, agent: &str, vault: &str, entry: &Entry, capability: Capability, digest: &str, is_apart: bool) -> impl Iterator<Item = &Grant> {
        let is_apart = is_apart || entry.is_careful() && capability.needs_care();
        self.grants.iter().filter(move |g| {
            g.agent == agent
                && g.vault == vault
                && g.until > now()
                && g.capabilities.contains(&capability)
                && g.entry.as_ref().map_or(!is_apart, |id| *id == entry.id)
                && g.digest.as_ref().is_none_or(|d| d == digest)
        })
    }

    fn uses_today(&self, entry: &str) -> u64 {
        let since = (now() / HOUR).saturating_sub(23);
        self.notes().and_then(|n| n.hours.get(entry)).map_or(0, |hours| hours.range(since..).map(|(_, count)| count).sum())
    }

    fn count_day_use(&mut self, entry: &str) {
        let hour = now() / HOUR;
        if let Some(notes) = self.notes_mut() {
            let hours = notes.hours.entry(entry.into()).or_default();
            hours.retain(|old, _| old + 24 > hour);
            *hours.entry(hour).or_default() += 1;
        }
    }

    fn record(&mut self, agent: &str, vault: &str, entry: &str, action: &str, outcome: &str) {
        let vault = self.vaults.iter().find(|v| v.file.id == vault).map(|v| v.name().to_string()).unwrap_or_default();
        if let Some(keyring) = &mut self.keyring {
            let record =
                Record { time: 0, agent: agent.into(), vault, entry: entry.into(), action: action.chars().take(2000).collect(), outcome: outcome.into() };
            keyring.log.add(record, keyring.contents.settings.activity);
        }
    }

    fn decide(&self, contents: &Contents, entry: &Entry, agent: &str, trust: Trust, capability: Capability) -> Decision {
        let none = Rules::default();
        let rules = self.keyring.as_ref().map_or(&none, |k| &k.contents.settings.rules);
        crate::policy::decide(rules, contents, entry, agent, trust, capability)
    }

    /// Whether this agent may do it with the entry without asking.
    fn is_free(&self, name: &str, who: &Agent, capability: Capability) -> bool {
        let Ok(Found::Entry { vault, entry }) = self.find(name, &who.name) else { return false };
        self.contents(&vault).is_ok_and(|contents| self.decide(contents, &entry, &who.name, self.trust(who), capability) == Decision::Always)
    }

    fn is_barred(&self, contents: &Contents, entry: &Entry, agent: &str, capability: Capability) -> bool {
        self.keyring.as_ref().is_some_and(|k| crate::policy::is_barred(&k.contents.settings.rules, contents, entry, agent, capability))
    }

    fn is_visible(&self, contents: &Contents, entry: &Entry, agent: &str) -> bool {
        let none = Rules::default();
        is_visible(self.keyring.as_ref().map_or(&none, |k| &k.contents.settings.rules), contents, entry, agent)
    }

    fn needs_confirmation(&self) -> Result<()> {
        if self.settings().confirm && self.confirmed_until < now() { bail!("confirm") } else { Ok(()) }
    }
}

impl Hub {
    pub fn new(home: &Path, events: Sender<Event>) -> Result<Self> {
        fs::create_dir_all(home)?;
        #[cfg(unix)]
        fs::set_permissions(home, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        let config = fs::read(home.join("config.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        let locked_keyring = match fs::read(home.join("keyring.json")) {
            Ok(bytes) => Some(LockedFile::parse(&bytes, KEYRING)?),
            Err(_) => None,
        };
        let state = State {
            config,
            locked_keyring,
            keyring: None,
            vaults: vec![],
            requests: vec![],
            grants: vec![],
            plans: vec![],
            sessions: vec![],
            shares: vec![],
            phone: phone::Talk::default(),
            strangers: vec![],
            refusals: vec![],
            confirmed_until: 0,
            paused: false,
            last_used: now(),
            warned: BTreeSet::new(),
            paces: HashMap::new(),
            stopped: BTreeMap::new(),
            looking: None,
            seen_files: HashMap::new(),
            ssh: None,
            git: None,
            asked_whose: BTreeSet::new(),
            public_code: BTreeMap::new(),
            stories: vec![],
            update: None,
            looked_for_update: 0,
            has_new_notes: false,
            notes_saved: now(),
        };
        let hub = Hub {
            home: home.into(),
            user: paths::user_of(home),
            state: Mutex::new(state),
            changed: Condvar::new(),
            events: Mutex::new(events),
            renewing: Mutex::new(()),
            signing: Mutex::new(None),
            linking: Mutex::new(None),
        };
        hub.refresh();
        Ok(hub)
    }

    fn lock_state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn backups(&self) -> PathBuf {
        self.home.join("backups")
    }

    fn emit(&self, event: Event) {
        let _ = self.events.lock().unwrap_or_else(|p| p.into_inner()).send(event);
    }

    /// Something to read. At night it can wait until the morning.
    fn tell(&self, state: &mut State, notice: Notice) {
        if state.is_quiet()
            && let Some(night) = state.notes_mut().and_then(|n| n.night.as_mut())
        {
            night.news.push(notice.title);
            return;
        }
        self.emit(Event::Notice(notice));
    }

    /// Wakes waiting agents and redraws the windows.
    fn announce(&self) {
        self.changed.notify_all();
        self.emit(Event::Changed);
    }

    // MARK: Files

    /// Looks for changes in the vault folders and lets old requests expire. Call this every couple of seconds.
    pub fn refresh(&self) {
        let mut state = self.lock_state();
        let mut is_different = self.rescan(&mut state);
        is_different |= self.join_moved(&mut state);
        if is_different {
            state.follow_moves();
        }
        if let Err(error) = self.connect_ssh(&mut state) {
            self.tell(&mut state, Notice::new("SSH can’t use the vault", error.0, "settings"));
        }
        if let Err(error) = self.connect_git(&mut state) {
            self.tell(&mut state, Notice::new("Git can’t use your accounts", error.0, "settings"));
        }
        let time = now();
        let mut expired = Vec::new();
        for request in &mut state.requests {
            if request.state == RequestState::Waiting && request.expires <= time {
                request.state = RequestState::Expired;
                request.message = "The user didn't answer in time.".into();
                expired.push(request.clone());
            }
        }
        for request in &expired {
            match &request.kind {
                RequestKind::Access { vault, entry_name, action, .. } => state.record(&request.agent, vault, entry_name, action, "No answer"),
                RequestKind::Organize { steps } => state.record(&request.agent, "", "", &organize::described(steps), "No answer"),
                RequestKind::Plan { reason, needs, .. } => state.record(&request.agent, "", "", &plan::text(reason, needs), "No answer"),
                RequestKind::Share { host, .. } => state.record(&request.agent, "", "", &format!("Share the vault with {host}"), "No answer"),
                _ => {}
            }
        }
        state.requests.retain(|r| r.state == RequestState::Waiting || r.expires + 60 * MINUTE > time);
        state.grants.retain(|g| g.until > time);
        is_different |= state.end_plans();
        state.refusals.retain(|(_, until, _)| *until > time);
        is_different |= state.end_sessions();
        let notices = self.check_expiry(&mut state);
        let has_news = !notices.is_empty() || self.end_night_in_time(&mut state);
        for (title, text) in notices {
            self.tell(&mut state, Notice::new(title, text, "attention"));
        }
        state.note_new_entries();
        if state.has_new_notes && state.notes_saved + NOTES_EVERY < time && state.keyring.is_some() {
            let _ = self.save_keyring(&mut state);
        }
        // Whoever leaves agents working at night doesn't want to find them locked out in the morning.
        let is_idle =
            state.keyring.is_some() && state.night().is_none() && state.settings().lock_minutes.is_some_and(|m| state.last_used + m as u64 * MINUTE < time);
        let is_idle = is_idle && !self.is_signing_in() && !self.is_linking();
        drop(state);
        for request in &expired {
            self.emit(Event::Settled(request.id.clone()));
        }
        if is_idle {
            self.lock();
        } else if is_different || has_news || !expired.is_empty() {
            self.announce();
        }
    }

    /// Someone is using the app, so it shouldn't lock by itself yet.
    pub fn touch(&self) {
        self.lock_state().last_used = now();
    }

    fn rescan(&self, state: &mut State) -> bool {
        let mut is_different = false;
        for path in find_files(&state.config.folders) {
            if state.vaults.iter().any(|v| v.paths.contains(&path)) {
                continue;
            }
            let Ok(mut vault) = Vault::load(&path) else { continue };
            is_different = true;
            if let Some(known) = state.vaults.iter_mut().find(|v| v.file.id == vault.file.id) {
                known.paths.push(path);
                continue;
            }
            Self::open_linked(state.keyring.as_ref(), &mut vault);
            state.vaults.push(vault);
        }
        let backups = self.backups();
        for vault in &mut state.vaults {
            is_different |= vault.sync(&backups);
        }
        let folders = state.config.folders.clone();
        let before = state.vaults.len();
        state.vaults.retain_mut(|vault| {
            vault.paths.retain(|p| p.parent().is_some_and(|folder| folders.iter().any(|f| f == folder)));
            // A locked vault whose file went away is just gone. An open one stays until it's saved or locked.
            !vault.paths.is_empty() && (vault.open.is_some() || vault.paths.iter().any(|p| p.exists()))
        });
        state.vaults.sort_by_cached_key(|v| (v.name().to_lowercase(), v.file.id.clone()));
        is_different || before != state.vaults.len()
    }

    fn open_linked(keyring: Option<&OpenKeyring>, vault: &mut Vault) {
        let key = keyring.and_then(|k| k.contents.vaults.get(&vault.file.id)).and_then(|text| Key::from_text(text).ok());
        if let (None, Some(key)) = (&vault.open, key) {
            let _ = vault.unlock(key);
        }
    }

    /// Deletes what should go once it has expired, and returns what the person should hear, once for each.
    fn check_expiry(&self, state: &mut State) -> Vec<(String, String)> {
        let (time, soon) = (now(), now() + state.settings().expiry_days as u64 * 24 * 60 * MINUTE);
        let State { vaults, warned, .. } = state;
        let (mut expiring, mut expired, mut to_delete) = (Vec::new(), Vec::new(), Vec::new());
        for vault in vaults.iter() {
            for entry in vault.open.iter().flat_map(|o| &o.contents.entries).filter(|e| e.expires != 0 && e.expires <= soon) {
                let is_over = entry.is_expired(time);
                if is_over && entry.delete_expired {
                    to_delete.push((vault.file.id.clone(), entry.id.clone(), entry.name.clone()));
                } else if warned.insert((entry.id.clone(), entry.expires, is_over)) {
                    if is_over { &mut expired } else { &mut expiring }.push(entry.name.clone());
                }
            }
        }
        let mut deleted = Vec::new();
        for (vault, id, name) in to_delete {
            let result = state.vault(&vault).and_then(|v| {
                v.change(&self.backups(), |contents| {
                    contents.delete(&id);
                    Ok(())
                })
            });
            if result.is_ok() {
                state.record(APP, &vault, &name, "Deleted because it expired", "Deleted");
                deleted.push(name);
            }
        }
        for vault in state.vaults.iter_mut().filter(|v| v.open.as_ref().is_some_and(|o| o.contents.has_old_trash())) {
            let _ = vault.change(&self.backups(), |contents| {
                contents.empty_old_trash();
                Ok(())
            });
        }
        let notice = |names: Vec<String>, one: &str, many: &str, text: &str| {
            (!names.is_empty()).then(|| {
                (
                    if let [name] = &names[..] { format!("{name} {one}") } else { format!("{} entries {many}", names.len()) },
                    format!("{}{text}", names.join(", ")),
                )
            })
        };
        [
            notice(expiring, "expires soon", "expire soon", " will stop working soon."),
            notice(expired, "has expired", "have expired", " needs a new value."),
            notice(deleted, "expired and was deleted", "expired and were deleted", ". You can still put back what was deleted, from the page of its vault."),
        ]
        .into_iter()
        .flatten()
        .collect()
    }

    fn save_config(&self, state: &State) -> Result<()> {
        Ok(write_private(&self.home.join("config.json"), &serde_json::to_vec_pretty(&state.config).expect("plain data"))?)
    }

    fn save_keyring(&self, state: &mut State) -> Result<()> {
        let keyring = state.keyring()?;
        keyring.file.write(&keyring.key, &keyring.contents, 1);
        write_private(&self.home.join("keyring.json"), &keyring.file.to_bytes())?;
        (state.has_new_notes, state.notes_saved) = (false, now());
        state.locked_keyring = state.keyring.as_ref().map(|k| k.file.clone());
        Ok(())
    }

    // MARK: Opening and closing

    /// Chooses the main password on a new computer.
    pub fn create(&self, password: &str) -> Result<()> {
        let mut state = self.lock_state();
        if state.locked_keyring.is_some() {
            bail!("There's already a main password.");
        }
        let (file, key) = LockedFile::create(KEYRING, password)?;
        let activity = Key::random();
        let contents = Keyring { activity_key: activity.to_text().to_string(), ..Default::default() };
        let log = Log::open(&self.home.join("activity.log"), activity);
        state.keyring = Some(OpenKeyring { file, key, contents, log });
        self.save_keyring(&mut state)?;
        self.rescan(&mut state);
        drop(state);
        self.announce();
        Ok(())
    }

    pub fn unlock(&self, password: &str) -> Result<()> {
        let file = self.lock_state().locked_keyring.clone().ok_or_else(|| Error("Choose a main password first.".into()))?;
        self.unlock_with(file.unlock(password)?)
    }

    /// Also used with a key remembered by the system's keychain.
    pub fn unlock_with(&self, key: Key) -> Result<()> {
        let mut state = self.lock_state();
        if state.keyring.is_some() {
            return Ok(());
        }
        let file = state.locked_keyring.clone().ok_or_else(|| Error("Choose a main password first.".into()))?;
        let contents: Keyring = file.read(&key)?;
        let mut log = Log::open(&self.home.join("activity.log"), Key::from_text(&contents.activity_key)?);
        let _ = log.trim(contents.settings.activity);
        state.keyring = Some(OpenKeyring { file, key, contents, log });
        state.last_used = now();
        let State { keyring, vaults, .. } = &mut *state;
        for vault in vaults {
            Self::open_linked(keyring.as_ref(), vault);
        }
        self.rescan(&mut state);
        self.cover(&mut state);
        let settled = Self::settle_unlocks(&mut state);
        drop(state);
        self.after_unlock(settled);
        Ok(())
    }

    fn settle_unlocks(state: &mut State) -> Vec<String> {
        let open: Vec<_> = state.vaults.iter().filter(|v| v.open.is_some()).map(|v| v.file.id.clone()).collect();
        let mut settled = Vec::new();
        for request in state.requests.iter_mut().filter(|r| r.state == RequestState::Waiting) {
            if let RequestKind::Unlock { vault, .. } = &request.kind
                && vault.as_ref().is_none_or(|id| open.contains(id))
            {
                request.state = RequestState::Approved;
                request.message = "It's unlocked now. Repeat your request.".into();
                settled.push(request.id.clone());
            }
        }
        settled
    }

    fn after_unlock(&self, settled: Vec<String>) {
        for id in settled {
            self.emit(Event::Settled(id));
        }
        self.announce();
    }

    /// Forgets every key.
    pub fn lock(&self) {
        self.stop_sign_in();
        self.stop_linking();
        let mut state = self.lock_state();
        self.end_night(&mut state);
        state.leave_phone("✕ The app was locked");
        if state.has_new_notes && state.keyring.is_some() {
            let _ = self.save_keyring(&mut state);
        }
        if let Some(looking) = state.looking.take() {
            looking.stop.store(true, Ordering::Relaxed);
        }
        state.keyring = None;
        state.seen_files.clear();
        state.grants.clear();
        state.plans.clear();
        state.sessions.clear();
        state.confirmed_until = 0;
        for vault in &mut state.vaults {
            vault.open = None;
        }
        let mut settled = Vec::new();
        for request in state.requests.iter_mut().filter(|r| r.state == RequestState::Waiting) {
            request.state = RequestState::Refused;
            request.message = "The user locked the vault.".into();
            settled.push(request.id.clone());
        }
        drop(state);
        self.after_unlock(settled);
    }

    /// Opens one vault with its own password. `link` lets the main password open it from now on.
    pub fn unlock_vault(&self, id: &str, password: &str, link: bool) -> Result<()> {
        let file = {
            let mut state = self.lock_state();
            state.keyring()?;
            state.vault(id)?.file.clone()
        };
        let key = file.unlock(password)?;
        let mut state = self.lock_state();
        state.vault(id)?.unlock(key.clone())?;
        if link {
            state.keyring()?.contents.vaults.insert(id.into(), key.to_text().to_string());
            self.save_keyring(&mut state)?;
        }
        self.rescan(&mut state);
        self.cover(&mut state);
        let settled = Self::settle_unlocks(&mut state);
        drop(state);
        self.after_unlock(settled);
        Ok(())
    }

    pub fn lock_vault(&self, id: &str) -> Result<()> {
        let mut state = self.lock_state();
        state.vault(id)?.open = None;
        state.grants.retain(|g| g.vault != id);
        drop(state);
        self.announce();
        Ok(())
    }

    /// Lets the main password open this vault, or stops it.
    pub fn link_vault(&self, id: &str, link: bool) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        let key = state.vault(id)?.open.as_ref().map(|o| o.key.to_text().to_string());
        let keyring = state.keyring()?;
        match key {
            Some(key) if link => keyring.contents.vaults.insert(id.into(), key),
            None if link => bail!("Unlock the vault first."),
            _ => keyring.contents.vaults.remove(id),
        };
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(())
    }

    /// Starts over on this computer with a new main password. Vaults keep their own passwords.
    pub fn reset(&self) -> Result<()> {
        self.lock();
        let mut state = self.lock_state();
        fs::rename(self.home.join("keyring.json"), self.home.join(format!("keyring-{}.old", now())))?;
        let _ = fs::remove_file(self.home.join("activity.log"));
        state.locked_keyring = None;
        drop(state);
        self.announce();
        Ok(())
    }

    /// For the system's keychain, if the person wants the app to unlock by itself.
    pub fn key_to_remember(&self) -> Result<Key> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        Ok(state.keyring()?.key.clone())
    }

    pub fn change_main_password(&self, current: &str, new: &str) -> Result<()> {
        let file = self.lock_state().locked_keyring.clone().ok_or_else(|| Error("Choose a main password first.".into()))?;
        let key = file.unlock(current)?;
        let mut state = self.lock_state();
        state.keyring()?.file.set_password(new, &key)?;
        self.save_keyring(&mut state)
    }

    // MARK: Confirming it's the person

    pub fn confirm_with_password(&self, password: &str) -> Result<()> {
        let file = self.lock_state().locked_keyring.clone().ok_or_else(|| Error("Choose a main password first.".into()))?;
        file.unlock(password)?;
        self.confirmed();
        Ok(())
    }

    /// The system checked that it's them, for example with Touch ID.
    pub fn confirmed(&self) {
        self.lock_state().confirmed_until = now() + CONFIRMATION_LASTS;
    }

    // MARK: Vaults and entries

    pub fn create_vault(&self, name: &str, icon: Icon, password: &str, folder: &Path, link: bool) -> Result<String> {
        let name = Self::vault_name(name)?;
        icon.check()?;
        let mut contents = Contents::new(&name);
        contents.icon = icon;
        {
            let mut state = self.lock_state();
            state.keyring()?;
            if state.vaults.iter().any(|v| v.name().eq_ignore_ascii_case(&name)) {
                bail!("Another vault is already named “{name}”.");
            }
        }
        let vault = Vault::create(contents, password, folder)?;
        let id = vault.file.id.clone();
        let mut state = self.lock_state();
        if link {
            let key = vault.open.as_ref().expect("just created").key.to_text().to_string();
            state.keyring()?.contents.vaults.insert(id.clone(), key);
            self.save_keyring(&mut state)?;
        }
        state.vaults.push(vault);
        if !state.config.folders.iter().any(|f| f == folder) {
            state.config.folders.push(folder.into());
            self.save_config(&state)?;
        }
        self.rescan(&mut state);
        self.cover(&mut state);
        drop(state);
        self.announce();
        Ok(id)
    }

    fn vault_name(name: &str) -> Result<String> {
        let name = name.trim();
        if name.is_empty() || name.contains('/') {
            bail!("Give the vault a name without slashes.");
        }
        Ok(name.into())
    }

    pub fn change_vault_password(&self, id: &str, new: &str) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        state.vault(id)?.set_password(new, &self.backups())
    }

    pub fn update_vault(&self, id: &str, name: &str, icon: Icon, access: Access, agents: BTreeMap<String, Access>) -> Result<()> {
        let name = Self::vault_name(name)?;
        icon.check()?;
        let mut state = self.lock_state();
        let old = state.contents(id)?;
        if (&old.access, &old.agents) != (&access, &agents) {
            state.needs_confirmation()?;
        }
        if state.vaults.iter().any(|v| v.file.id != id && v.name().eq_ignore_ascii_case(&name)) {
            bail!("Another vault is already named “{name}”.");
        }
        state.vault(id)?.change(&self.backups(), |contents| {
            contents.rename(&name);
            contents.icon = icon;
            contents.access = access;
            contents.agents = agents;
            contents.agents.retain(|_, access| !access.is_empty());
            contents.touch_info();
            Ok(())
        })?;
        drop(state);
        self.announce();
        Ok(())
    }

    pub fn move_vault(&self, id: &str, folder: &Path) -> Result<()> {
        let mut state = self.lock_state();
        state.vault(id)?.move_to(folder, &self.backups())?;
        if !state.config.folders.iter().any(|f| f == folder) {
            state.config.folders.push(folder.into());
            self.save_config(&state)?;
        }
        drop(state);
        self.announce();
        Ok(())
    }

    /// Returns where the last copy was put.
    pub fn delete_vault(&self, id: &str) -> Result<PathBuf> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        let kept = state.vault(id)?.delete(&self.backups())?;
        state.vaults.retain(|v| v.file.id != id);
        if let Some(keyring) = &mut state.keyring {
            keyring.contents.vaults.remove(id);
            self.save_keyring(&mut state)?;
        }
        drop(state);
        self.announce();
        Ok(kept)
    }

    pub fn add_folder(&self, folder: &Path) -> Result<()> {
        if !folder.is_dir() {
            bail!("That folder isn't there.");
        }
        let mut state = self.lock_state();
        if !state.config.folders.iter().any(|f| f == folder) {
            state.config.folders.push(folder.into());
            self.save_config(&state)?;
        }
        self.rescan(&mut state);
        drop(state);
        self.announce();
        Ok(())
    }

    /// Stops looking in a folder. Its files stay where they are.
    pub fn remove_folder(&self, folder: &Path) -> Result<()> {
        let mut state = self.lock_state();
        state.config.folders.retain(|f| f != folder);
        self.save_config(&state)?;
        self.rescan(&mut state);
        drop(state);
        self.announce();
        Ok(())
    }

    /// Creates or replaces an entry. Its earlier versions are kept.
    pub fn save_entry(&self, vault: &str, mut entry: Entry) -> Result<String> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        if entry.id.is_empty() {
            entry.id = new_id();
        }
        let id = entry.id.clone();
        state.vault(vault)?.change(&self.backups(), |contents| {
            // Tokens may have been renewed while the person was editing. The new ones are the good ones.
            if let Some(saved) = contents.entries.iter().find(|e| e.id == entry.id && e.changed != entry.changed)
                && let Some(renew) = &saved.renew
            {
                for field in saved.fields.iter().filter(|f| renew.save.contains_key(&f.name)) {
                    if let Some(edited) = entry.fields.iter_mut().find(|f| f.name == field.name) {
                        *edited = field.clone();
                    }
                }
            }
            contents.put(entry)
        })?;
        drop(state);
        self.announce();
        Ok(id)
    }

    pub fn delete_entry(&self, vault: &str, id: &str) -> Result<()> {
        let mut state = self.lock_state();
        state.vault(vault)?.change(&self.backups(), |contents| {
            contents.delete(id);
            Ok(())
        })?;
        drop(state);
        self.announce();
        Ok(())
    }

    /// The whole entry with its values, for the person.
    pub fn reveal(&self, vault: &str, id: &str) -> Result<Entry> {
        let state = self.lock_state();
        state.needs_confirmation()?;
        state.contents(vault)?.entries.iter().find(|e| e.id == id).cloned().ok_or_else(|| Error("That entry isn't here any more.".into()))
    }

    /// The current one-time code, for the person. A counter moves on.
    pub fn code(&self, vault: &str, id: &str, field: &str) -> Result<Code> {
        let entry = self.reveal(vault, id)?;
        let otp = Otp::parse(&entry.field(field)?.value)?;
        self.spend_codes(vault, &entry, |name| name == field)?;
        Ok(otp.code(now() / 1000))
    }

    /// Moves counters on after their code was used.
    fn spend_codes(&self, vault: &str, entry: &Entry, is_used: impl Fn(&str) -> bool) -> Result<()> {
        let next: Vec<_> = entry
            .fields
            .iter()
            .filter(|f| f.kind == FieldKind::Otp && is_used(&f.name))
            .filter_map(|f| Some(Field::new(&f.name, &Otp::parse(&f.value).ok()?.after_use()?, FieldKind::Otp)))
            .collect();
        if next.is_empty() { Ok(()) } else { self.keep(vault, &entry.id, &next) }
    }

    fn keep(&self, vault: &str, id: &str, fields: &[Field]) -> Result<()> {
        let mut state = self.lock_state();
        let vault = state.home_of(vault, id);
        state.vault(&vault)?.change(&self.backups(), |contents| contents.refresh(id, fields).map(|_| ()))?;
        drop(state);
        self.announce();
        Ok(())
    }

    // MARK: Checking and renewing

    /// Gets a new temporary token if the one it has is about to stop working. If the app only worked out how to get it, that
    /// happens when this use needs it.
    fn fresh(&self, vault: &str, entry: Entry, uses: &dyn Fn(&str) -> bool) -> Result<Entry> {
        let is_old = |entry: &Entry| {
            let soon = now() + MINUTE;
            let renew = entry.renew.as_ref();
            renew.is_some_and(|r| {
                r.save
                    .keys()
                    .filter(|name| !entry.is_completed || uses(name))
                    .any(|name| entry.fields.iter().find(|f| f.name == *name).is_none_or(|f| f.value.is_empty() || f.expires != 0 && f.expires < soon))
            })
        };
        if !is_old(&entry) {
            return Ok(entry);
        }
        let _one_at_a_time = self.renewing.lock().unwrap_or_else(|p| p.into_inner());
        let entry = self.entry(vault, &entry.id)?;
        if is_old(&entry) { self.renew_now(vault, &entry) } else { Ok(entry) }
    }

    fn entry(&self, vault: &str, id: &str) -> Result<Entry> {
        let state = self.lock_state();
        let entry = state.contents(vault)?.entries.iter().find(|e| e.id == id).ok_or_else(|| Error("That entry isn't here any more.".into()))?;
        Ok(completed(entry))
    }

    fn renew_now(&self, vault: &str, entry: &Entry) -> Result<Entry> {
        let renew = entry.renew.as_ref().ok_or_else(|| Error(format!("“{}” has no way to renew itself.", entry.name)))?;
        let result = sign_in::ask_for_tokens(&renew.request, entry).and_then(|answer| {
            let expires = sign_in::until(&answer, &renew.lasts);
            let mut fields = Vec::new();
            for (name, path) in &renew.save {
                // A service that doesn't send a new refresh token means the old one still works.
                let is_reused = Entry::mentions(&renew.request, name);
                match http::pick(&answer.body, path) {
                    Ok(value) => fields.push(Field::new(name, &value, FieldKind::Secret).until(if is_reused { 0 } else { expires })),
                    Err(_) if is_reused => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(fields)
        });
        let outcome = if result.is_ok() { "Renewed" } else { "Failed" };
        self.lock_state().record(APP, vault, &entry.name, "Got a new temporary token", outcome);
        let fields = result.map_err(|e| Error(format!("Couldn't renew “{}”: {}", entry.name, e.0.trim_start_matches("The request failed: "))))?;
        self.keep(vault, &entry.id, &fields)?;
        self.entry(vault, &entry.id)
    }

    pub fn renew(&self, vault: &str, id: &str) -> Result<()> {
        let _one_at_a_time = self.renewing.lock().unwrap_or_else(|p| p.into_inner());
        self.renew_now(vault, &self.entry(vault, id)?).map(|_| ())
    }

    /// Checks that an entry still works, and remembers the answer.
    pub fn test(&self, vault: &str, id: &str) -> Result<Tested> {
        let entry = self.entry(vault, id)?;
        let request = services::test_of(&entry);
        let fresh = self.fresh(vault, entry.clone(), &|field| request.as_ref().is_some_and(|r| Entry::mentions(r, field)));
        // Without an answer, nobody knows.
        let failed = |error: Error| Tested::new(if error.0.contains(": the service ") { Verdict::Fails } else { Verdict::Unsure }, error.0);
        let result = match fresh {
            Err(error) if request.is_some() => failed(error),
            fresh => match check(fresh.as_ref().unwrap_or(&entry), &self.user) {
                Some(tested) => tested,
                None if entry.is_expired(now()) => Tested::new(Verdict::Fails, "Expired"),
                None if is_renewable(&entry) => self.renew(vault, id).map_or_else(failed, |()| Tested::new(Verdict::Works, "Works, and it has a new token")),
                None => return Ok(Tested::unknown()),
            },
        };
        let mut state = self.lock_state();
        state.vault(vault)?.change(&self.backups(), |contents| {
            if let Some(entry) = contents.entries.iter_mut().find(|e| e.id == id) {
                entry.tested = Some(result.clone());
            }
            Ok(())
        })?;
        drop(state);
        self.announce();
        Ok(result)
    }

    /// Checks several at once. Returns the answers in the same order.
    pub fn test_all(&self, entries: &[(String, String)]) -> Vec<Result<Tested>> {
        const TOGETHER: usize = 8;
        let mut results = Vec::new();
        for some in entries.chunks(TOGETHER) {
            std::thread::scope(|scope| {
                let threads: Vec<_> = some.iter().map(|(vault, id)| scope.spawn(move || self.test(vault, id))).collect();
                results.extend(threads.into_iter().map(|t| t.join().unwrap_or_else(|_| Err(Error("The test failed.".into())))));
            });
        }
        results
    }

    /// Checks what hasn't been checked in a while, if the settings say so. Call this now and then.
    pub fn test_due(&self) {
        let due: Vec<_> = {
            let state = self.lock_state();
            let Some(days) = state.settings().test_days.filter(|_| state.keyring.is_some()) else { return };
            let before = now().saturating_sub(days as u64 * 24 * 60 * MINUTE);
            let is_due = |e: &&Entry| can_check(e) && e.tested.as_ref().is_none_or(|t| t.time < before);
            let entries =
                |v: &Vault| v.open.iter().flat_map(|o| &o.contents.entries).filter(is_due).map(|e| (v.file.id.clone(), e.clone())).collect::<Vec<_>>();
            state.vaults.iter().flat_map(entries).collect()
        };
        let ids: Vec<_> = due.iter().map(|(vault, entry)| (vault.clone(), entry.id.clone())).collect();
        let broken: Vec<_> = self
            .test_all(&ids)
            .into_iter()
            .zip(&due)
            .filter(|(result, (_, entry))| {
                result.as_ref().is_ok_and(|t| t.verdict == Verdict::Fails) && entry.tested.as_ref().is_none_or(|t| t.verdict != Verdict::Fails)
            })
            .map(|(_, (_, entry))| entry.name.clone())
            .collect();
        if !broken.is_empty() {
            let title = format!("{} stopped working", broken.join(", "));
            self.tell(&mut self.lock_state(), Notice::new(title, "Its service doesn't accept it any more.", "attention"));
        }
    }

    /// Looks for a newer version once a day, if the person hasn't turned it off. Call this now and then.
    pub fn update_due(&self) {
        {
            let mut state = self.lock_state();
            // While it's locked, there's no way to know if they have.
            let is_on = state.keyring.is_some() && state.settings().updates && paths::overridden().is_none();
            if !is_on || state.looked_for_update + DAY > now() {
                return;
            }
            state.looked_for_update = now();
        }
        if let Ok(update) = updates::look() {
            self.lock_state().update = update;
            self.announce();
        }
    }

    // MARK: Settings and activity

    pub fn set_settings(&self, mut settings: Settings) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        settings.request_minutes = settings.request_minutes.clamp(1, 24 * 60);
        settings.brake = settings.brake.map(|most| most.max(10));
        let keyring = state.keyring()?;
        keyring.log.trim(settings.activity)?;
        keyring.contents.settings = settings;
        self.save_keyring(&mut state)?;
        self.connect_ssh(&mut state)?;
        self.connect_git(&mut state)?;
        drop(state);
        self.announce();
        Ok(())
    }

    pub fn settings(&self) -> Settings {
        self.lock_state().settings()
    }

    pub fn set_paused(&self, paused: bool) {
        self.lock_state().paused = paused;
        self.announce();
    }

    pub fn activity(&self, search: &str, limit: usize) -> Result<(Vec<Record>, usize)> {
        Ok(self.lock_state().keyring()?.log.find(search, limit))
    }

    pub fn clear_activity(&self) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        state.keyring()?.log.clear()
    }

    // MARK: Answering agents' requests

    fn waiting(state: &mut State, id: &str) -> Result<Request> {
        let request = state.requests.iter().find(|r| r.id == id && r.state == RequestState::Waiting);
        request.cloned().ok_or_else(|| Error("That request was already answered or expired.".into()))
    }

    fn settle(&self, mut state: MutexGuard<'_, State>, id: &str, result: RequestState, message: String) {
        if let Some(request) = state.requests.iter_mut().find(|r| r.id == id) {
            request.state = result;
            request.message = message;
        }
        drop(state);
        self.emit(Event::Settled(id.into()));
        self.announce();
    }

    pub fn answer(&self, id: &str, answer: Answer) -> Result<()> {
        self.answer_from(id, answer, "")
    }

    /// `place` is what Activity adds to a refusal, if it wasn't at this computer.
    fn answer_from(&self, id: &str, answer: Answer, place: &str) -> Result<()> {
        let refused = format!("Refused{place}");
        let mut state = self.lock_state();
        let request = Self::waiting(&mut state, id)?;
        let is_number = matches!(request.kind, RequestKind::Number { .. });
        if is_number && answer.allow {
            state.needs_confirmation()?;
            let is_right = state.is_number(&request, answer.number);
            state.record(&request.agent, "", "", "Showed its number", if is_right { "Allowed" } else { "Refused" });
            if is_right {
                self.settle(state, id, RequestState::Approved, "The user chose your number. Repeat the same request now.".into());
                return Ok(());
            }
            let message = "The user chose another number, so it isn't you they're looking at. Don't ask again unless they tell you to.";
            state.refusals.push((request.digest.clone(), now() + REFUSAL_LASTS, message.into()));
            self.settle(state, id, RequestState::Refused, message.into());
            bail!("That isn’t the number {} has, so it was refused.", request.agent);
        }
        let note = if answer.message.trim().is_empty() { String::new() } else { format!(" They said: {}", answer.message.trim()) };
        if !answer.allow {
            let message = format!("The user said no.{note}");
            if !request.digest.is_empty() {
                state.refusals.push((request.digest.clone(), now() + REFUSAL_LASTS, message.clone()));
            }
            if let RequestKind::Access { vault, entry, entry_name, action, .. } = &request.kind {
                state.record(&request.agent, vault, entry_name, action, &refused);
                state.forget_allowed(&request.agent, entry.as_deref());
            }
            if let RequestKind::Credentials { request: wanted, .. } = &request.kind {
                state.record(&request.agent, "", &wanted.entry, "Asked for it to be filled in", &refused);
            }
            if is_number {
                state.record(&request.agent, "", "", "Showed its number", &refused);
            }
            if let RequestKind::Key { code, .. } = &request.kind {
                state.record(&request.agent, "", "", &format!("Asked which key is for {code}"), &refused);
            }
            if let RequestKind::Organize { steps } = &request.kind {
                state.record(&request.agent, "", "", &organize::described(steps), &refused);
            }
            if let RequestKind::Plan { reason, needs, .. } = &request.kind {
                state.record(&request.agent, "", "", &plan::text(reason, needs), &refused);
            }
            if let RequestKind::Share { host, .. } = &request.kind {
                state.record(&request.agent, "", "", &format!("Share the vault with {host}"), &refused);
            }
            self.settle(state, id, RequestState::Refused, message);
            return Ok(());
        }
        if let RequestKind::Brake { .. } = &request.kind {
            state.needs_confirmation()?;
            state.let_go_on(&request.agent);
            self.settle(state, id, RequestState::Approved, format!("The user says to go on.{note}"));
            return Ok(());
        }
        if let RequestKind::Organize { .. } | RequestKind::Share { .. } = &request.kind {
            state.needs_confirmation()?;
            let (agent, digest) = (request.agent.clone(), Some(request.digest.clone()));
            state.grants.push(Grant { agent, vault: String::new(), entry: None, capabilities: vec![], digest, until: now() + ONCE_LASTS, plan: None });
            let what = if matches!(request.kind, RequestKind::Organize { .. }) { " to the whole plan" } else { "" };
            self.settle(state, id, RequestState::Approved, format!("The user said yes{what}. Repeat the same request now.{note}"));
            return Ok(());
        }
        let RequestKind::Access { vault, entry, entry_name, capabilities, new_host, is_once, same, is_careful, outside, .. } = &request.kind else {
            bail!("Choose or fill it in instead.");
        };
        if *is_careful && (answer.lasts == Lasts::Always || answer.whole_vault) {
            bail!("“{entry_name}” is handled with care, so it goes on asking. Allow it for less.");
        }
        if outside.is_some() && (answer.lasts == Lasts::Always || answer.whole_vault) {
            bail!("This project doesn’t say it needs “{entry_name}”, so it goes on asking. Allow it for less.");
        }
        let answer = if *is_once { Answer { lasts: Lasts::Once, whole_vault: false, ..answer } } else { answer };
        let only = same.as_ref().zip(entry.as_ref()).filter(|_| answer.lasts == Lasts::Same);
        if answer.lasts == Lasts::Same && only.is_none() {
            bail!("There's no way to allow only this from now on.");
        }
        state.needs_confirmation()?;
        let agent = request.agent.clone();
        if let Some((what, id)) = only {
            let only = capabilities.iter().map(|c| Only { agent: agent.clone(), capability: *c, what: what.clone() });
            state.vault(vault)?.change(&self.backups(), |contents| contents.edit(id, |entry| entry.only.extend(only)))?;
        } else if answer.lasts == Lasts::Always || answer.whole_vault {
            state.forget_allowed(&agent, entry.as_deref());
        } else if new_host.is_none() && !is_once && outside.is_none() {
            state.note_allowed(&agent, entry.as_deref(), capabilities);
        }
        if answer.lasts == Lasts::Always {
            state.vault(vault)?.change(&self.backups(), |contents| {
                let position = contents.entries.iter().position(|e| Some(&e.id) == entry.as_ref());
                if let (Some(host), Some(position)) = (new_host, position) {
                    let mut changed = contents.entries[position].clone();
                    changed.hosts.extend(host.split(", ").map(String::from));
                    contents.put(changed)?;
                }
                let rules: Access = capabilities.iter().map(|c| (*c, Decision::Always)).collect();
                match entry.as_ref().filter(|_| !answer.whole_vault) {
                    Some(id) => contents.edit(id, |entry| entry.agents.entry(agent.clone()).or_default().extend(rules))?,
                    None if answer.whole_vault => {
                        contents.agents.entry(agent.clone()).or_default().extend(rules);
                        contents.touch_info();
                    }
                    None => {} // An entry that doesn't exist yet has nowhere to keep a rule.
                }
                Ok(())
            })?;
        }
        // This exact request always goes through, whatever else was decided.
        let mut grants = vec![(Some(request.digest.clone()), ONCE_LASTS, false)];
        match answer.lasts {
            Lasts::Hour => grants.push((None, 60 * MINUTE, answer.whole_vault)),
            Lasts::Session => grants.push((None, u64::MAX / 2, answer.whole_vault)),
            Lasts::Once | Lasts::Same | Lasts::Always => {}
        }
        for (digest, lasts, whole_vault) in grants {
            if digest.is_none() && entry.is_none() && !whole_vault {
                continue;
            }
            let entry = if whole_vault { None } else { entry.clone() };
            let (vault, capabilities) = (vault.clone(), capabilities.clone());
            state.grants.push(Grant { agent: agent.clone(), vault, entry, capabilities, digest, until: now() + lasts, plan: None });
        }
        self.settle(state, id, RequestState::Approved, format!("The user said yes. Repeat the same request now.{note}"));
        Ok(())
    }

    /// Saves what the person filled in and tells the agent. `entry` has the new values.
    pub fn fill(&self, id: &str, vault: &str, entry: Entry, message: &str) -> Result<()> {
        let mut state = self.lock_state();
        let request = Self::waiting(&mut state, id)?;
        if !matches!(request.kind, RequestKind::Credentials { .. }) {
            bail!("There's nothing to fill in.");
        }
        state.needs_confirmation()?;
        let mut entry = entry;
        if entry.id.is_empty() {
            entry.id = new_id();
        }
        let entry_id = entry.id.clone();
        state.vault(vault)?.change(&self.backups(), |contents| contents.put(entry))?;
        self.filled(state, &request, vault, &entry_id, message)
    }

    /// Tells the agent what the entry it asked for has now.
    fn filled(&self, mut state: MutexGuard<'_, State>, request: &Request, vault: &str, entry: &str, message: &str) -> Result<()> {
        let RequestKind::Credentials { request: wanted, sign_in, .. } = &request.kind else { bail!("There's nothing to fill in.") };
        let contents = state.contents(vault)?;
        let saved = contents.entries.iter().find(|e| e.id == entry).ok_or_else(|| Error("That entry isn't here any more.".into()))?;
        let filled: Vec<_> = saved.fields.iter().filter(|f| !f.value.is_empty()).map(|f| f.name.clone()).collect();
        // Not every service gives a secret to the apps of its users.
        let is_optional = |name: &str| sign_in.is_some() && name.ends_with(oauth::CLIENT_SECRET);
        let missing: Vec<_> = wanted.fields.iter().map(|f| field_name(&f.name)).filter(|n| !filled.contains(n) && !is_optional(n)).collect();
        let name = format!("{}/{}", contents.name, saved.name);
        let did = if sign_in.is_some() { format!("signed in to “{name}”, so its requests carry the token") } else { format!("filled in “{name}”") };
        let mut text = format!("The user {did}. It has: {}.", filled.join(", "));
        if !missing.is_empty() {
            text += &format!(" They left out: {}.", missing.join(", "));
        }
        if !message.trim().is_empty() {
            text += &format!(" They said: {}", message.trim());
        }
        let entry_name = saved.name.clone();
        let (asked, outcome) = if sign_in.is_some() { ("Asked them to sign in", "Signed in") } else { ("Asked for it to be filled in", "Filled in") };
        state.record(&request.agent, vault, &entry_name, asked, outcome);
        self.settle(state, &request.id, RequestState::Approved, text);
        Ok(())
    }

    // MARK: What the windows show

    pub fn view(&self) -> View {
        let state = self.lock_state();
        let linked = |id: &str| state.keyring.as_ref().is_some_and(|k| k.contents.vaults.contains_key(id));
        let vaults = state.vaults.iter().map(|vault| {
            let contents = vault.open.as_ref().map(|o| &o.contents);
            VaultView {
                id: vault.file.id.clone(),
                name: vault.name().into(),
                icon: contents.map_or(&vault.file.icon, |c| &c.icon).clone(),
                is_open: contents.is_some(),
                is_linked: linked(&vault.file.id),
                can_rescue: vault.file.can_be_rescued(),
                paths: vault.paths.clone(),
                problem: vault.problem.clone(),
                access: contents.map(|c| c.access.clone()).unwrap_or_default(),
                agents: contents.map(|c| c.agents.clone()).unwrap_or_default(),
                entries: contents.map(|c| c.entries.iter().map(EntryView::new).collect()).unwrap_or_default(),
                trash: contents.map(Deleted::all).unwrap_or_default(),
            }
        });
        View {
            phase: if state.locked_keyring.is_none() {
                "new"
            } else if state.keyring.is_none() {
                "locked"
            } else {
                "open"
            },
            paused: state.paused,
            vaults: if state.locked_keyring.is_some() { vaults.collect() } else { vec![] },
            requests: state.requests.iter().filter(|r| r.state == RequestState::Waiting).cloned().collect(),
            settings: state.settings(),
            folders: state.config.folders.clone(),
            suggested_folders: suggested_folders(&self.home),
            agents: state.known_agents(),
            connected: state.connected(),
            shares: state.shares(),
            phone: state.phone(),
            home: self.home.clone(),
            night: state.night().cloned(),
            plans: state.plans(),
            suggestions: self.suggestions(&state),
            guard: state.guard_view(&self.user),
            sheet: state.keyring.as_ref().map_or(0, |k| k.contents.rescue.made),
            can_rescue: state.locked_keyring.as_ref().is_some_and(|f| f.can_be_rescued()),
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct View {
    pub phase: &'static str,
    pub paused: bool,
    pub vaults: Vec<VaultView>,
    pub requests: Vec<Request>,
    pub settings: Settings,
    pub folders: Vec<PathBuf>,
    pub suggested_folders: Vec<paths::Suggestion>,
    pub agents: Vec<Known>,
    /// The programs whose number was right.
    pub connected: Vec<Connected>,
    /// The servers whose agents can ask.
    pub shares: Vec<Share>,
    pub phone: Option<Phone>,
    pub home: PathBuf,
    pub night: Option<night::Night>,
    /// What agents are doing now with a yes for all of it.
    pub plans: Vec<Plan>,
    pub suggestions: Vec<Suggestion>,
    pub guard: guard::GuardView,
    /// When this computer's rescue sheet was made, or 0.
    pub sheet: u64,
    pub can_rescue: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultView {
    pub id: String,
    pub name: String,
    pub icon: Icon,
    pub is_open: bool,
    pub is_linked: bool,
    /// The code of a rescue sheet opens it.
    pub can_rescue: bool,
    pub paths: Vec<PathBuf>,
    pub problem: Option<String>,
    pub access: Access,
    pub agents: BTreeMap<String, Access>,
    pub entries: Vec<EntryView>,
    /// What can still be put back, from the last one deleted.
    pub trash: Vec<Deleted>,
}

#[derive(Serialize)]
pub struct Deleted {
    pub id: String,
    pub name: String,
    pub icon: Icon,
    pub time: u64,
}

impl Deleted {
    fn all(contents: &Contents) -> Vec<Self> {
        let mut all: Vec<_> = contents.in_trash().map(|(e, time)| Deleted { id: e.id.clone(), name: e.name.clone(), icon: e.icon.clone(), time }).collect();
        all.sort_by(|a, b| b.time.cmp(&a.time).then_with(|| a.name.cmp(&b.name)));
        all
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryView {
    #[serde(flatten)]
    pub entry: Entry,
    /// There's a way to check that it still works.
    pub can_test: bool,
    /// The service it's for, if it's a known one.
    pub service: Option<&'static str>,
    /// Where the person makes a new key and revokes the old one, if it's known.
    pub keys_page: String,
    /// The same for its SSH key, and the lines that are only for that: the key, and its password if it needs one.
    pub ssh_page: String,
    pub ssh_fields: Vec<String>,
    /// One-time codes that change when they're used instead of with time, so they mustn't be read just to show them.
    pub counters: Vec<String>,
    /// It gets temporary tokens by itself, even if nobody said how.
    pub renews: bool,
    /// The private key stays in the app, which makes a signed token for each request.
    pub signs: bool,
    /// The public half of its SSH key, for the services that ask for it.
    pub public_key: Option<String>,
    /// Where the person signs in with the browser, and whether they have.
    pub sign_in: Option<oauth::About>,
    pub is_signed_in: bool,
    /// They have to register an app of their own first.
    pub lacks_client: bool,
}

impl EntryView {
    fn new(entry: &Entry) -> Self {
        let service = services::of_entry(entry);
        let is_counter = |f: &&Field| f.kind == FieldKind::Otp && Otp::parse(&f.value).is_ok_and(|otp| otp.after_use().is_some());
        EntryView {
            entry: without_values(entry),
            can_test: can_check(entry),
            service: service.map(|s| s.name),
            keys_page: change::page_of(entry),
            ssh_page: change::ssh_page_of(entry),
            ssh_fields: change::ssh_fields(entry),
            counters: entry.fields.iter().filter(is_counter).map(|f| f.name.clone()).collect(),
            renews: completed(entry).renew.is_some(),
            signs: services::sign_of(entry, "").is_some(),
            public_key: ssh::public_line(entry),
            sign_in: entry.oauth.as_ref().map(|oauth| oauth.about()),
            is_signed_in: oauth::is_signed_in(entry),
            lacks_client: entry.oauth.as_ref().is_some_and(|oauth| oauth.register.is_empty()) && !oauth::has_client(entry),
        }
    }
}

/// A service only gives new tokens to someone who's still welcome there, so that's a way to check it too.
fn is_renewable(entry: &Entry) -> bool {
    entry.oauth.is_some() && entry.renew.is_some() && oauth::is_signed_in(entry)
}

/// Where its SSH key logs in, unless the entry has its own way to check it.
fn login_of(entry: &Entry) -> Option<Login> {
    Login::of(entry).filter(|_| entry.test.is_none())
}

fn can_check(entry: &Entry) -> bool {
    services::test_of(entry).is_some() || login_of(entry).is_some() || is_renewable(entry)
}

fn ask_web(entry: &Entry) -> Option<Tested> {
    services::test_of(entry).map(|request| match http::prepare(&request.http(), entry, true).and_then(|ready| http::send(&ready)) {
        Ok(answer) => {
            let service = services::of_entry(entry).filter(|_| entry.test.is_none());
            let (verdict, detail) = service.map_or_else(|| services::judge(answer.status), |s| s.judge(&answer));
            Tested::new(verdict, detail)
        }
        Err(error) => Tested::new(Verdict::Unsure, error.0),
    })
}

/// `user` is the person's folder.
fn ask_login(entry: &Entry, user: &Path) -> Option<Tested> {
    login_of(entry).map(|login| login.check(entry, user))
}

/// Asks whoever an entry is for if its values still work, without changing anything.
fn check(entry: &Entry, user: &Path) -> Option<Tested> {
    worst(ask_web(entry), ask_login(entry, user))
}

/// With one of each, what matters is the one that's wrong.
fn worst(web: Option<Tested>, login: Option<Tested>) -> Option<Tested> {
    let (Some(web), Some(login)) = (&web, &login) else { return web.or(login) };
    let worst = [Verdict::Fails, Verdict::Unsure].into_iter().find(|verdict| [web, login].iter().any(|t| t.verdict == *verdict));
    let one = if worst == Some(web.verdict) { web } else { login };
    Some(Tested { account: login.account.clone(), ..one.clone() })
}

/// Secret values only reach a window when the person asks to see them.
fn without_values(entry: &Entry) -> Entry {
    let mut entry = entry.clone();
    let previous = entry.previous.iter_mut().flat_map(|v| &mut v.fields);
    for field in entry.fields.iter_mut().chain(previous).filter(|f| f.kind != FieldKind::Text) {
        field.value = String::new();
    }
    entry
}

/// An entry with what the app knows about its service. Never for saving.
fn completed(entry: &Entry) -> Entry {
    let mut entry = entry.clone();
    services::complete(&mut entry);
    entry
}

fn contents_name(state: &State, vault: &str) -> String {
    state.contents(vault).map(|c| c.name.clone()).unwrap_or_default()
}

fn refusal(capability: Capability, entry: &str) -> String {
    let what = match capability {
        Capability::Fetch => "be used in web requests",
        Capability::Send => "be used in web requests that change something",
        Capability::Delete => "be used in web requests that delete something",
        Capability::Elsewhere => "be sent to a host that isn't on its list",
        Capability::Pull => "be used to get code",
        Capability::Push => "be used to push code",
        Capability::Login => "be used to log in to other computers",
        Capability::Sign => "be used to sign",
        Capability::Run => "be used in commands. Try `akv http`",
        Capability::Code => "give out one-time codes",
        Capability::Change => "be changed",
        Capability::See => "be read directly. Try `akv http` or `akv run`",
    };
    format!("The user's settings say “{entry}” can't {what}.")
}

fn digest<T: Serialize>(what: &T) -> String {
    let hash = Sha256::digest(serde_json::to_vec(what).expect("plain data"));
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// A password or key that's hard to guess, made of letters and digits so it works everywhere.
pub fn random_text(length: usize) -> String {
    const LETTERS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut text = String::new();
    while text.len() < length {
        // Skip the last few values so every letter is equally likely.
        text.extend(crate::random::<64>().iter().filter(|b| **b < 248).map(|b| LETTERS[(b % 62) as usize] as char));
    }
    text.truncate(length);
    text
}

/// Text for the person to decide about, with the characters that nobody sees or that change the order of the others. With
/// them, a command could look like another one.
fn visible(text: &str) -> String {
    let is_hidden = |c: char| {
        let changes_order = matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        let is_nothing = matches!(c, '\u{ad}' | '\u{200b}' | '\u{2028}' | '\u{2029}' | '\u{2060}'..='\u{2064}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}');
        changes_order || is_nothing || c.is_control() && c != '\n' && c != '\t'
    };
    text.chars().map(|c| if is_hidden(c) { c.escape_unicode().to_string() } else { c.into() }).collect()
}

/// Writes an argument the way a shell would need it, so spaces and quotes are easy to see.
pub fn quoted(argument: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "_./:=@%+,-".contains(c);
    if !argument.is_empty() && argument.chars().all(is_plain) { argument.into() } else { format!("'{}'", argument.replace('\'', r"'\''")) }
}

#[cfg(test)]
mod tests;
