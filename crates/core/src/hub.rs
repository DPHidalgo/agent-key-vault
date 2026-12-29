//! The running app without its windows: open vaults, permissions, and requests waiting for the person.
//!
//! Agents come in through [`Hub::handle`]. The app calls the other methods and shows [`Hub::view`].

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{Condvar, Mutex, MutexGuard, mpsc::Sender},
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Error, Result,
    activity::{Limits, Log, Record},
    bail,
    crypto::{Key, LockedFile},
    http,
    model::{Access, Capability, Contents, Decision, Entry, Field, FieldKind, Icon, field_name},
    new_id, now,
    paths::{Suggestion, suggested_folders},
    policy::{decide, is_visible},
    proto::{Call, CredentialRequest, HttpRequest, Op, Reference, Reply, Summary},
    vault::{Vault, find_files, write_private},
};

const KEYRING: &str = "agent-key-vault-keyring";
const MINUTE: u64 = 60 * 1000;
/// How long a late “allow once” waits for the agent to try again.
const ONCE_LASTS: u64 = 15 * MINUTE;
/// How long a refusal answers the same request by itself, so an agent can't nag.
const REFUSAL_LASTS: u64 = MINUTE;
const CONFIRMATION_LASTS: u64 = MINUTE;
const LONGEST_WAIT: u64 = 60 * 60;
const MOST_WAITING: usize = 50;

pub enum Event {
    /// Something the windows show is different.
    Changed,
    /// An agent needs the person.
    Asked(Box<Request>),
    /// A request no longer needs an answer.
    Settled(String),
    /// These entries expire soon.
    Expiring(Vec<String>),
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
}

impl Default for Settings {
    fn default() -> Self {
        Settings { confirm: false, alert: Alert::default(), sound: true, activity: Limits::default(), request_minutes: 15 }
    }
}

/// What the main password opens: the keys of the vaults linked to it, and this computer's settings.
#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct Keyring {
    settings: Settings,
    activity_key: String,
    vaults: BTreeMap<String, String>,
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
    Unlock {
        vault: Option<String>,
        name: String,
    },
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
    },
    Credentials {
        request: CredentialRequest,
        vault: Option<String>,
        entry: Option<String>,
    },
}

#[derive(Serialize, Clone, Debug)]
pub struct Request {
    pub id: String,
    pub agent: String,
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

#[derive(Deserialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Lasts {
    Once,
    Hour,
    /// Until the vault is locked.
    Session,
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
}

struct State {
    config: Config,
    locked_keyring: Option<LockedFile>,
    keyring: Option<OpenKeyring>,
    vaults: Vec<Vault>,
    requests: Vec<Request>,
    grants: Vec<Grant>,
    refusals: Vec<(String, u64, String)>,
    confirmed_until: u64,
    paused: bool,
    expiry_checked: Option<time::Date>,
}

pub struct Hub {
    home: PathBuf,
    state: Mutex<State>,
    changed: Condvar,
    events: Mutex<Sender<Event>>,
}

/// Why an agent isn't getting what it asked for.
enum Stop {
    Error(Error),
    Waiting { id: String, message: String },
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Stop::Error(error)
    }
}

fn stop<T>(message: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Error(Error(message.into())))
}

/// One use of an entry that needs permission.
struct Need<'a> {
    entry: &'a str,
    capabilities: Vec<Capability>,
    action: &'a str,
    directory: Option<&'a str>,
    may_create: bool,
    digest: &'a str,
    /// Refuses what can never work, and returns a host that isn't on the entry's list.
    check: &'a dyn Fn(&Entry) -> Result<Option<String>>,
}

struct Permit {
    vault: String,
    entry: Entry,
}

struct Caller<'a> {
    agent: &'a str,
    deadline: Instant,
    is_connected: &'a dyn Fn() -> bool,
}

enum Found {
    Entry { vault: String, entry: Box<Entry> },
    Missing { vault: Option<String> },
    LockedVault { id: String, name: String },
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

    fn settings(&self) -> Settings {
        self.keyring.as_ref().map(|k| k.contents.settings.clone()).unwrap_or_default()
    }

    /// `name` is `Entry` or `Vault/Entry`.
    fn find(&self, name: &str, agent: &str) -> Result<Found> {
        let (vault_name, entry_name) = name.rsplit_once('/').map_or((None, name), |(v, e)| (Some(v.trim()), e));
        let entry_name = entry_name.trim();
        let vaults: Vec<_> = self.vaults.iter().filter(|v| vault_name.is_none_or(|n| v.name().eq_ignore_ascii_case(n))).collect();
        if let (Some(name), true) = (vault_name, vaults.is_empty()) {
            bail!("There's no vault named “{name}”.");
        }
        let mut found = Vec::new();
        for vault in &vaults {
            if let Some(open) = &vault.open {
                found.extend(open.contents.entries.iter().filter(|e| e.name.eq_ignore_ascii_case(entry_name)).map(|e| (vault, &open.contents, e)));
            }
        }
        found.retain(|(_, contents, entry)| is_visible(contents, entry, agent));
        match found[..] {
            [(vault, _, entry)] => Ok(Found::Entry { vault: vault.file.id.clone(), entry: Box::new(entry.clone()) }),
            [] => {
                let locked = vaults.iter().find(|v| v.open.is_none());
                if let (Some(locked), Some(_)) = (locked, vault_name) {
                    return Ok(Found::LockedVault { id: locked.file.id.clone(), name: locked.name().into() });
                }
                let open: Vec<_> = vaults.iter().filter(|v| v.open.is_some()).collect();
                Ok(Found::Missing { vault: if let [one] = open[..] { Some(one.file.id.clone()) } else { None } })
            }
            _ => {
                let names: Vec<_> = found.iter().map(|(v, _, e)| format!("{}/{}", v.name(), e.name)).collect();
                bail!("More than one entry is named “{entry_name}”. Say which: {}.", names.join(", "))
            }
        }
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
        self.grants.iter().any(|g| {
            g.agent == agent
                && g.vault == vault
                && g.until > now()
                && g.capabilities.contains(&capability)
                && g.entry.as_ref().is_none_or(|id| *id == entry.id)
                && g.digest.as_ref().is_none_or(|d| d == digest)
        })
    }

    fn record(&mut self, agent: &str, vault: &str, entry: &str, action: &str, outcome: &str) {
        let vault = self.vaults.iter().find(|v| v.file.id == vault).map(|v| v.name().to_string()).unwrap_or_default();
        if let Some(keyring) = &mut self.keyring {
            let record =
                Record { time: 0, agent: agent.into(), vault, entry: entry.into(), action: action.chars().take(2000).collect(), outcome: outcome.into() };
            keyring.log.add(record, keyring.contents.settings.activity);
        }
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
            refusals: vec![],
            confirmed_until: 0,
            paused: false,
            expiry_checked: None,
        };
        let hub = Hub { home: home.into(), state: Mutex::new(state), changed: Condvar::new(), events: Mutex::new(events) };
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

    /// Wakes waiting agents and redraws the windows.
    fn announce(&self) {
        self.changed.notify_all();
        self.emit(Event::Changed);
    }

    // MARK: Files

    /// Looks for changes in the vault folders and lets old requests expire. Call this every couple of seconds.
    pub fn refresh(&self) {
        let mut state = self.lock_state();
        let is_different = self.rescan(&mut state);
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
            if let RequestKind::Access { vault, entry_name, action, .. } = &request.kind {
                state.record(&request.agent, vault, entry_name, action, "No answer");
            }
        }
        state.requests.retain(|r| r.state == RequestState::Waiting || r.expires + 60 * MINUTE > time);
        state.grants.retain(|g| g.until > time);
        state.refusals.retain(|(_, until, _)| *until > time);
        let expiring = Self::check_expiry(&mut state);
        drop(state);
        for request in &expired {
            self.emit(Event::Settled(request.id.clone()));
        }
        if !expiring.is_empty() {
            self.emit(Event::Expiring(expiring));
        }
        if is_different || !expired.is_empty() {
            self.announce();
        }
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

    fn check_expiry(state: &mut State) -> Vec<String> {
        let today = time::OffsetDateTime::now_utc().date();
        if state.keyring.is_none() || state.expiry_checked == Some(today) {
            return vec![];
        }
        state.expiry_checked = Some(today);
        let soon = (today + time::Duration::days(7)).to_string();
        let entries = state.vaults.iter().filter_map(|v| v.open.as_ref()).flat_map(|o| &o.contents.entries);
        entries.filter(|e| !e.expires.is_empty() && e.expires <= soon).map(|e| e.name.clone()).collect()
    }

    fn save_config(&self, state: &State) -> Result<()> {
        Ok(write_private(&self.home.join("config.json"), &serde_json::to_vec_pretty(&state.config).expect("plain data"))?)
    }

    fn save_keyring(&self, state: &mut State) -> Result<()> {
        let keyring = state.keyring()?;
        keyring.file.write(&keyring.key, &keyring.contents);
        write_private(&self.home.join("keyring.json"), &keyring.file.to_bytes())?;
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
        let State { keyring, vaults, .. } = &mut *state;
        for vault in vaults {
            Self::open_linked(keyring.as_ref(), vault);
        }
        self.rescan(&mut state);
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
        let mut state = self.lock_state();
        state.keyring = None;
        state.grants.clear();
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
            contents.name = name;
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
        state.vault(vault)?.change(&self.backups(), |contents| contents.put(entry))?;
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

    // MARK: Settings and activity

    pub fn set_settings(&self, mut settings: Settings) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        settings.request_minutes = settings.request_minutes.clamp(1, 24 * 60);
        let keyring = state.keyring()?;
        keyring.log.trim(settings.activity)?;
        keyring.contents.settings = settings;
        self.save_keyring(&mut state)?;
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
        let mut state = self.lock_state();
        let request = Self::waiting(&mut state, id)?;
        let note = if answer.message.trim().is_empty() { String::new() } else { format!(" They said: {}", answer.message.trim()) };
        if !answer.allow {
            let message = format!("The user said no.{note}");
            if !request.digest.is_empty() {
                state.refusals.push((request.digest.clone(), now() + REFUSAL_LASTS, message.clone()));
            }
            if let RequestKind::Access { vault, entry_name, action, .. } = &request.kind {
                state.record(&request.agent, vault, entry_name, action, "Refused");
            }
            if let RequestKind::Credentials { request: wanted, .. } = &request.kind {
                state.record(&request.agent, "", &wanted.entry, "Asked for it to be filled in", "Refused");
            }
            self.settle(state, id, RequestState::Refused, message);
            return Ok(());
        }
        let RequestKind::Access { vault, entry, capabilities, new_host, .. } = &request.kind else {
            bail!("Fill it in instead.");
        };
        state.needs_confirmation()?;
        let agent = request.agent.clone();
        if answer.lasts == Lasts::Always {
            state.vault(vault)?.change(&self.backups(), |contents| {
                let position = contents.entries.iter().position(|e| Some(&e.id) == entry.as_ref());
                if let (Some(host), Some(position)) = (new_host, position) {
                    let mut changed = contents.entries[position].clone();
                    changed.hosts.push(host.clone());
                    contents.put(changed)?;
                }
                let rules: Access = capabilities.iter().map(|c| (*c, Decision::Always)).collect();
                match entry.as_ref().filter(|_| !answer.whole_vault) {
                    Some(id) => {
                        let mut changed = contents.entries.iter().find(|e| e.id == *id).cloned().ok_or_else(|| Error("The entry was deleted.".into()))?;
                        changed.agents.entry(agent.clone()).or_default().extend(rules);
                        contents.put(changed)?;
                    }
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
            Lasts::Once | Lasts::Always => {}
        }
        for (digest, lasts, whole_vault) in grants {
            if digest.is_none() && entry.is_none() && !whole_vault {
                continue;
            }
            let entry = if whole_vault { None } else { entry.clone() };
            state.grants.push(Grant { agent: agent.clone(), vault: vault.clone(), entry, capabilities: capabilities.clone(), digest, until: now() + lasts });
        }
        self.settle(state, id, RequestState::Approved, format!("The user said yes. Repeat the same request now.{note}"));
        Ok(())
    }

    /// Saves what the person filled in and tells the agent. `entry` has the new values.
    pub fn fill(&self, id: &str, vault: &str, entry: Entry, message: &str) -> Result<()> {
        let mut state = self.lock_state();
        let request = Self::waiting(&mut state, id)?;
        let RequestKind::Credentials { request: wanted, .. } = &request.kind else { bail!("There's nothing to fill in.") };
        state.needs_confirmation()?;
        let mut entry = entry;
        if entry.id.is_empty() {
            entry.id = new_id();
        }
        let entry_id = entry.id.clone();
        state.vault(vault)?.change(&self.backups(), |contents| contents.put(entry))?;
        let contents = state.contents(vault)?;
        let saved = contents.entries.iter().find(|e| e.id == entry_id).expect("just saved");
        let filled: Vec<_> = saved.fields.iter().filter(|f| !f.value.is_empty()).map(|f| f.name.clone()).collect();
        let missing: Vec<_> = wanted.fields.iter().map(|f| field_name(&f.name)).filter(|n| !filled.contains(n)).collect();
        let name = format!("{}/{}", contents.name, saved.name);
        let mut text = format!("The user filled in “{name}”. It has: {}.", filled.join(", "));
        if !missing.is_empty() {
            text += &format!(" They left out: {}.", missing.join(", "));
        }
        if !message.trim().is_empty() {
            text += &format!(" They said: {}", message.trim());
        }
        let entry_name = saved.name.clone();
        state.record(&request.agent, vault, &entry_name, "Asked for it to be filled in", "Filled in");
        self.settle(state, id, RequestState::Approved, text);
        Ok(())
    }

    // MARK: Agents

    pub fn handle(&self, call: Call, agent: &str, is_connected: &dyn Fn() -> bool) -> Reply {
        let caller = Caller { agent, deadline: Instant::now() + Duration::from_secs(call.wait.min(LONGEST_WAIT)), is_connected };
        let result = match call.op {
            Op::List => self.list(&caller),
            Op::Http { entry, request, save } => self.http(&caller, &entry, request, save),
            Op::Run { entries, references, command, directory } => self.run(&caller, &entries, &references, &command, &directory),
            Op::Get { entry, field } => self.get(&caller, &entry, &field),
            Op::Set { entry, field, value, length, kind } => self.set(&caller, &entry, &field, value, length, kind),
            Op::Request(request) => self.request(&caller, request),
            Op::Wait { id } => self.wait(&caller, &id),
        };
        match result {
            Ok(reply) => reply,
            Err(Stop::Error(error)) => Reply { error: Some(error.0), ..Default::default() },
            Err(Stop::Waiting { id, message }) => Reply { pending: Some(id), message: Some(message), ..Default::default() },
        }
    }

    /// Sleeps until something changes. Fails when the caller has waited long enough.
    fn pause<'a>(&self, state: MutexGuard<'a, State>, caller: &Caller, id: &str) -> Result<MutexGuard<'a, State>, Stop> {
        let left = caller.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let message = match state.requests.iter().find(|r| r.id == id).map(|r| &r.kind) {
                Some(RequestKind::Unlock { name, .. }) => format!("{name} is locked. The user was asked to unlock it."),
                Some(RequestKind::Credentials { .. }) => "The user was asked to fill it in.".into(),
                _ => "The user was asked for permission.".into(),
            };
            return Err(Stop::Waiting { id: id.into(), message });
        }
        if !(caller.is_connected)() {
            return stop("The agent stopped waiting.");
        }
        let (state, _) = self.changed.wait_timeout(state, left.min(Duration::from_millis(500))).unwrap_or_else(|p| p.into_inner());
        Ok(state)
    }

    /// Adds a request unless the same one is already waiting, and returns its ID.
    fn ask(&self, state: &mut State, agent: &str, kind: RequestKind, digest: String) -> Result<String, Stop> {
        if let Some(same) = state.requests.iter().find(|r| r.state == RequestState::Waiting && r.digest == digest) {
            return Ok(same.id.clone());
        }
        if state.requests.iter().filter(|r| r.state == RequestState::Waiting).count() >= MOST_WAITING {
            return stop("Too many requests are waiting for the user.");
        }
        let lasts = state.settings().request_minutes as u64 * MINUTE;
        let request = Request {
            id: new_id()[..10].into(),
            agent: agent.into(),
            created: now(),
            expires: now() + lasts,
            state: RequestState::Waiting,
            message: String::new(),
            kind,
            digest,
        };
        state.requests.push(request.clone());
        let id = request.id.clone();
        self.emit(Event::Asked(Box::new(request)));
        self.emit(Event::Changed);
        Ok(id)
    }

    /// Returns once the keyring, and `vault` if given, are open.
    fn wait_for_unlock<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        caller: &Caller,
        vault: Option<(String, String)>,
    ) -> Result<MutexGuard<'a, State>, Stop> {
        let mut asked: Option<String> = None;
        loop {
            if state.paused {
                return stop("The user paused access for agents.");
            }
            let is_open = match &vault {
                None => state.keyring.is_some(),
                Some((id, _)) => state.vaults.iter().any(|v| v.file.id == *id && v.open.is_some()),
            };
            if is_open {
                return Ok(state);
            }
            if state.locked_keyring.is_none() {
                return stop("Agent Key Vault isn't set up yet. Ask the user to open it.");
            }
            if let Some(request) = asked.as_ref().and_then(|id| state.requests.iter().find(|r| r.id == *id))
                && matches!(request.state, RequestState::Refused | RequestState::Expired)
            {
                return stop(request.message.clone());
            }
            let name = vault.as_ref().map_or("Agent Key Vault".into(), |(_, name)| format!("The vault “{name}”"));
            let id = vault.as_ref().map(|(id, _)| id.clone());
            let digest = format!("unlock:{}", id.as_deref().unwrap_or_default());
            if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| *d == digest && *until > now()) {
                return stop(message.clone());
            }
            let request = self.ask(&mut state, caller.agent, RequestKind::Unlock { vault: id, name }, digest)?;
            asked = Some(request.clone());
            state = self.pause(state, caller, &request)?;
        }
    }

    /// Waits until the agent may do this, asking the person if needed.
    fn authorize(&self, caller: &Caller, need: &Need) -> Result<Permit, Stop> {
        let agent = caller.agent;
        let mut asked: Option<String> = None;
        let mut state = self.lock_state();
        loop {
            if let Some(request) = asked.as_ref().and_then(|id| state.requests.iter().find(|r| r.id == *id))
                && matches!(request.state, RequestState::Refused | RequestState::Expired)
            {
                return stop(request.message.clone());
            }
            state = self.wait_for_unlock(state, caller, None)?;
            let (vault, entry, exists) = match state.find(need.entry, agent)? {
                Found::Entry { vault, entry } => (vault, *entry, true),
                Found::LockedVault { id, name } => {
                    state = self.wait_for_unlock(state, caller, Some((id, name)))?;
                    continue;
                }
                Found::Missing { vault: Some(vault) } if need.may_create => {
                    let name = need.entry.rsplit('/').next().unwrap_or_default().trim();
                    if state.contents(&vault)?.entries.iter().any(|e| e.name.eq_ignore_ascii_case(name)) {
                        return stop(format!("You can't use “{name}”."));
                    }
                    (vault, Entry { name: name.into(), ..Default::default() }, false)
                }
                Found::Missing { vault: None } if need.may_create => return stop("Say which vault: Vault/Entry."),
                Found::Missing { .. } => return Err(state.missing(need.entry).into()),
            };
            let new_host = (need.check)(&entry)?;
            let contents = state.contents(&vault)?;
            let mut to_ask = Vec::new();
            for capability in &need.capabilities {
                match decide(contents, &entry, agent, *capability) {
                    Decision::Never => return stop(refusal(*capability, &entry.name)),
                    Decision::Ask => to_ask.push(*capability),
                    Decision::Always if new_host.is_some() => to_ask.push(*capability),
                    Decision::Always => {}
                }
            }
            // A wider permission doesn't cover a host nobody has approved; only this exact request does.
            let exact = |g: &&Grant| {
                g.agent == agent
                    && g.vault == vault
                    && g.until > now()
                    && g.digest.as_deref() == Some(need.digest)
                    && (g.entry.is_none() || g.entry.as_deref() == Some(&entry.id))
            };
            to_ask.retain(|c| match new_host {
                Some(_) => !state.grants.iter().filter(exact).any(|g| g.capabilities.contains(c)),
                None => !state.has_grant(agent, &vault, &entry, *c, need.digest),
            });
            if to_ask.is_empty() {
                if !(caller.is_connected)() {
                    return stop("The agent stopped waiting.");
                }
                return Ok(Permit { vault, entry });
            }
            if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| d == need.digest && *until > now()) {
                return stop(message.clone());
            }
            let kind = RequestKind::Access {
                vault_name: contents_name(&state, &vault),
                vault,
                entry: exists.then(|| entry.id.clone()),
                entry_name: entry.name.clone(),
                icon: entry.icon.clone(),
                capabilities: to_ask,
                action: need.action.into(),
                directory: need.directory.map(String::from),
                new_host,
            };
            let id = self.ask(&mut state, agent, kind, need.digest.into())?;
            asked = Some(id.clone());
            state = self.pause(state, caller, &id)?;
        }
    }

    /// Writes down that it happened and uses up a “once”.
    fn used(&self, caller: &Caller, permits: &[Permit], action: &str, digest: &str, outcome: &str) {
        let mut state = self.lock_state();
        state.grants.retain(|g| !(g.agent == caller.agent && g.digest.as_deref() == Some(digest)));
        for permit in permits {
            state.record(caller.agent, &permit.vault, &permit.entry.name, action, outcome);
        }
        drop(state);
        self.emit(Event::Changed);
    }

    fn list(&self, caller: &Caller) -> Result<Reply, Stop> {
        let state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        let mut entries = Vec::new();
        for contents in state.vaults.iter().filter_map(|v| v.open.as_ref()).map(|o| &o.contents) {
            for entry in contents.entries.iter().filter(|e| is_visible(contents, e, caller.agent)) {
                use Capability::*;
                entries.push(Summary {
                    vault: contents.name.clone(),
                    name: entry.name.clone(),
                    notes: entry.notes.clone(),
                    fields: entry.fields.iter().map(|f| f.name.clone()).collect(),
                    hosts: entry.hosts.clone(),
                    expires: entry.expires.clone(),
                    access: [Fetch, Send, Run, Change, See].map(|c| (c, decide(contents, entry, caller.agent, c))).into(),
                });
            }
        }
        let locked = state.vaults.iter().filter(|v| v.open.is_none()).map(|v| v.name().to_string()).collect();
        Ok(Reply { entries: Some(entries), locked, ..Default::default() })
    }

    fn http(&self, caller: &Caller, name: &str, request: HttpRequest, save: BTreeMap<String, String>) -> Result<Reply, Stop> {
        let mut action = format!("{} {}", request.method.to_uppercase(), request.url);
        for (header, value) in &request.headers {
            action += &format!("\n{header}: {value}");
        }
        if !request.body.is_empty() {
            match std::str::from_utf8(&request.body) {
                Ok(text) if text.chars().count() <= 4000 => action += &format!("\n\n{text}"),
                Ok(text) => action += &format!("\n\n{}\n… ({} bytes in total)", text.chars().take(4000).collect::<String>(), text.len()),
                Err(_) => action += &format!("\n\n({} bytes that aren't text)", request.body.len()),
            }
        }
        let mut capabilities = vec![http::capability(&request.method)];
        if !save.is_empty() {
            capabilities.push(Capability::Change);
            let names: Vec<_> = save.keys().cloned().collect();
            action += &format!("\n\nSaves {} from the answer", names.join(", "));
        }
        let digest = digest(&(caller.agent, name, "http", &request, &save));
        let check = |entry: &Entry| http::prepare(&request, entry).map(|ready| (!ready.host_allowed).then_some(ready.host));
        let need = Need { entry: name, capabilities, action: &action, directory: None, may_create: false, digest: &digest, check: &check };
        let permit = self.authorize(caller, &need)?;
        let ready = http::prepare(&request, &permit.entry)?;
        let result = http::send(&ready);
        let outcome = match &result {
            Ok(answer) => format!("Allowed, answered {}", answer.status),
            Err(_) => "Allowed, but it failed".into(),
        };
        self.used(caller, std::slice::from_ref(&permit), &action, &digest, &outcome);
        let answer = result?;

        let mut reply = Reply::default();
        let mut saved = Vec::new();
        if !save.is_empty() && answer.status < 300 {
            let picked = save
                .iter()
                .map(|(field, path)| Ok(Field::new(&field_name(field), &http::pick(&answer.body, path)?, FieldKind::Secret)))
                .collect::<Result<Vec<_>>>();
            let result = picked.and_then(|fields| {
                saved = fields;
                self.store(&permit, &saved)
            });
            let names: Vec<_> = saved.iter().map(|f| f.name.as_str()).collect();
            reply.message = Some(match result {
                Ok(()) => format!("Saved {}.", names.join(", ")),
                Err(error) => error.0,
            });
        }
        reply.http = Some(http::hide(answer, &ready, &saved));
        Ok(reply)
    }

    fn store(&self, permit: &Permit, fields: &[Field]) -> Result<()> {
        let mut state = self.lock_state();
        state.vault(&permit.vault)?.change(&self.backups(), |contents| {
            let mut entry = match contents.entries.iter().find(|e| e.id == permit.entry.id) {
                Some(entry) => entry.clone(),
                None if permit.entry.id.is_empty() => Entry::new(&permit.entry.name),
                None => bail!("The entry was deleted, so nothing was saved."),
            };
            for field in fields {
                entry.set(&field.name, &field.value, field.kind);
            }
            contents.put(entry)
        })?;
        drop(state);
        self.announce();
        Ok(())
    }

    fn run(&self, caller: &Caller, entries: &[String], references: &[Reference], command: &[String], directory: &str) -> Result<Reply, Stop> {
        if command.is_empty() || entries.is_empty() && references.is_empty() {
            return stop("Name at least one entry and a command.");
        }
        let action = command.iter().map(|a| quoted(a)).collect::<Vec<_>>().join(" ");
        let digest = digest(&(caller.agent, "run", entries, references, command, directory));
        let mut permits: Vec<Permit> = Vec::new();
        let mut values: Vec<Field> = Vec::new();
        let mut add = |field: Field| {
            if values.iter().any(|f| f.name == field.name) {
                bail!("Two values are both named {}.", field.name);
            }
            values.push(field);
            Ok(())
        };
        let mut authorize = |name: &str, check: &dyn Fn(&Entry) -> Result<Option<String>>| -> Result<Entry, Stop> {
            let need = Need {
                entry: name,
                capabilities: vec![Capability::Run],
                action: &action,
                directory: Some(directory),
                may_create: false,
                digest: &digest,
                check,
            };
            let permit = self.authorize(caller, &need)?;
            let entry = permit.entry.clone();
            if !permits.iter().any(|p| p.entry.id == entry.id) {
                permits.push(permit);
            }
            Ok(entry)
        };
        for name in entries {
            for field in authorize(name, &|_| Ok(None))?.usable_fields()? {
                add(field)?;
            }
        }
        for reference in references {
            let entry = authorize(&reference.entry, &|entry| entry.field(&reference.field).map(|_| None))?;
            let mut field = entry.field(&reference.field)?.usable()?;
            field.name = reference.name.clone();
            add(field)?;
        }
        self.used(caller, &permits, &action, &digest, "Allowed");
        Ok(Reply { values: Some(values), ..Default::default() })
    }

    fn get(&self, caller: &Caller, name: &str, field: &str) -> Result<Reply, Stop> {
        let action = format!("Read {field}");
        let digest = digest(&(caller.agent, "get", name, field));
        let check = |entry: &Entry| entry.field(field).map(|_| None);
        let need =
            Need { entry: name, capabilities: vec![Capability::See], action: &action, directory: None, may_create: false, digest: &digest, check: &check };
        let permit = self.authorize(caller, &need)?;
        let value = permit.entry.field(field)?.usable()?;
        self.used(caller, &[permit], &action, &digest, "Allowed");
        Ok(Reply { values: Some(vec![value]), ..Default::default() })
    }

    fn set(&self, caller: &Caller, name: &str, field: &str, value: Option<String>, length: Option<usize>, kind: FieldKind) -> Result<Reply, Stop> {
        let field = field_name(field);
        if field.is_empty() || name.rsplit('/').next().is_none_or(|n| n.trim().is_empty()) {
            return stop("Name an entry and a field.");
        }
        let generated = value.is_none();
        let digest = digest(&(caller.agent, "set", name, &field, &value));
        let value = value.unwrap_or_else(|| random_text(length.unwrap_or(32).clamp(8, 1024)));
        if value.is_empty() {
            return stop("The value is empty, so nothing was saved.");
        }
        let action = if generated { format!("Save a random value in {field}") } else { format!("Save a new value in {field}") };
        let need = Need {
            entry: name,
            capabilities: vec![Capability::Change],
            action: &action,
            directory: None,
            may_create: true,
            digest: &digest,
            check: &|_| Ok(None),
        };
        let permit = self.authorize(caller, &need)?;
        self.store(&permit, &[Field::new(&field, &value, kind)])?;
        let message = format!("Saved {field} in “{}”.", permit.entry.name);
        self.used(caller, &[permit], &action, &digest, "Allowed");
        Ok(Reply { message: Some(message), ..Default::default() })
    }

    fn request(&self, caller: &Caller, mut wanted: CredentialRequest) -> Result<Reply, Stop> {
        let name = wanted.entry.rsplit('/').next().unwrap_or_default().trim().to_string();
        if name.is_empty() || wanted.fields.is_empty() || wanted.fields.len() > 50 {
            return stop("Name an entry and the fields you need.");
        }
        for field in &mut wanted.fields {
            field.name = field_name(&field.name);
        }
        wanted.hosts = wanted.hosts.iter().map(|h| http::clean_host(h)).collect::<Result<_>>()?;
        if !wanted.url.is_empty() && !url::Url::parse(&wanted.url).is_ok_and(|u| u.scheme() == "https") {
            return stop("The link must start with https://.");
        }
        let digest = digest(&(caller.agent, "request", &wanted.entry, &wanted.fields));
        let mut state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        let (vault, entry) = loop {
            match state.find(&wanted.entry, caller.agent)? {
                Found::Entry { vault, entry } => break (Some(vault), Some(entry.id)),
                Found::Missing { vault } => break (vault, None),
                Found::LockedVault { id, name } => state = self.wait_for_unlock(state, caller, Some((id, name)))?,
            }
        };
        if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| *d == digest && *until > now()) {
            return stop(message.clone());
        }
        wanted.entry = name;
        let id = self.ask(&mut state, caller.agent, RequestKind::Credentials { request: wanted, vault, entry }, digest)?;
        drop(state);
        self.wait(caller, &id)
    }

    fn wait(&self, caller: &Caller, id: &str) -> Result<Reply, Stop> {
        let mut state = self.lock_state();
        loop {
            let Some(request) = state.requests.iter().find(|r| r.id == id) else {
                return stop("There's no such request. It may have been answered a while ago.");
            };
            match request.state {
                RequestState::Waiting => state = self.pause(state, caller, id)?,
                RequestState::Approved => return Ok(Reply { message: Some(request.message.clone()), ..Default::default() }),
                RequestState::Refused | RequestState::Expired => return stop(request.message.clone()),
            }
        }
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
                paths: vault.paths.clone(),
                problem: vault.problem.clone(),
                access: contents.map(|c| c.access.clone()).unwrap_or_default(),
                agents: contents.map(|c| c.agents.clone()).unwrap_or_default(),
                entries: contents.map(|c| c.entries.iter().map(without_values).collect()).unwrap_or_default(),
            }
        });
        let mut agents = crate::peer::known_agents();
        agents.extend(state.keyring.as_ref().map(|k| k.log.agents()).unwrap_or_default());
        agents.sort();
        agents.dedup();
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
            agents,
            home: self.home.clone(),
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
    pub suggested_folders: Vec<Suggestion>,
    pub agents: Vec<String>,
    pub home: PathBuf,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultView {
    pub id: String,
    pub name: String,
    pub icon: Icon,
    pub is_open: bool,
    pub is_linked: bool,
    pub paths: Vec<PathBuf>,
    pub problem: Option<String>,
    pub access: Access,
    pub agents: BTreeMap<String, Access>,
    pub entries: Vec<Entry>,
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

fn contents_name(state: &State, vault: &str) -> String {
    state.contents(vault).map(|c| c.name.clone()).unwrap_or_default()
}

fn refusal(capability: Capability, entry: &str) -> String {
    let what = match capability {
        Capability::Fetch => "be used in web requests",
        Capability::Send => "be used in web requests that change something",
        Capability::Run => "be used in commands. Try `akv http`",
        Capability::Change => "be changed",
        Capability::See => "be read directly. Try `akv http` or `akv run`",
    };
    format!("The user's settings say “{entry}” can't {what}.")
}

fn digest<T: Serialize>(what: &T) -> String {
    let hash = Sha256::digest(serde_json::to_vec(what).expect("plain data"));
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

fn random_text(length: usize) -> String {
    const LETTERS: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut text = String::new();
    while text.len() < length {
        // Skip the last few values so every letter is equally likely.
        text.extend(crate::random::<64>().iter().filter(|b| **b < 248).map(|b| LETTERS[(b % 62) as usize] as char));
    }
    text.truncate(length);
    text
}

/// Writes an argument the way a shell would need it, so spaces and quotes are easy to see.
fn quoted(argument: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "_./:=@%+,-".contains(c);
    if !argument.is_empty() && argument.chars().all(is_plain) { argument.into() } else { format!("'{}'", argument.replace('\'', r"'\''")) }
}

#[cfg(test)]
#[path = "hub_tests.rs"]
mod tests;
