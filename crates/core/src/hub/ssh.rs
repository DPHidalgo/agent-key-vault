//! The keys that Git and SSH use, and the permission each signature needs.

use std::time::Instant;

use super::{
    agents::{Caller, Line, Look, Need, Stop},
    *,
};
use crate::{
    peer::Peer,
    proto::Reply,
    repos,
    sign::{self, Key as PrivateKey},
    ssh::{self, Purpose, Search},
    when,
};

/// Servers close the door after two minutes. If the person says yes later, it counts for when Git tries again.
const PATIENCE: Duration = Duration::from_secs(100);
/// How many times that Git or SSH wanted a key are remembered, and how many are told at once.
const MOST_STORIES: usize = 20;
const MOST_TOLD: usize = 5;

/// The keys a server gets to see.
#[derive(Debug, Default)]
pub(crate) struct Offer {
    /// The public half of each one, and the name of its entry.
    pub keys: Vec<(Vec<u8>, String)>,
    /// Why those, or why none.
    pub why: String,
}

/// What happened one time that Git or SSH wanted a key. The program that asks only hears yes or no.
#[derive(Clone, Debug, Default)]
pub(crate) struct Story {
    id: String,
    time: u64,
    pub agent: String,
    /// What it was for.
    pub action: String,
    /// Why it was those keys and not others.
    pub why: String,
    pub outcome: String,
    /// It was for some code, and it got a key.
    is_code: bool,
    pub has_key: bool,
}

impl Story {
    /// What there is to say from when the server sees the keys until it takes one. `names` are the ones of their entries.
    pub fn offered(&mut self, search: Option<&Search>, keys: &[(Vec<u8>, String)], names: String, why: String) {
        let purpose = search.and_then(|search| search.purpose.as_ref());
        self.is_code = search.is_some_and(|search| search.code.is_some());
        self.action = match (search, purpose) {
            (_, Some(purpose)) => purpose.action.clone(),
            (Some(search), None) => format!("Log in to {} with SSH", search.host),
            (None, None) => "Log in with SSH, and the app can't tell where".into(),
        };
        let is_for_others = search.is_some_and(|search| search.is_only && !keys.iter().any(|(key, _)| search.named.contains(key)));
        self.outcome = if keys.is_empty() {
            why.clone()
        } else if is_for_others {
            "The command or the SSH settings only let it use the keys they name (IdentitiesOnly), and those aren't in the vault.".into()
        } else {
            format!("It offered {names}, and the server took none. Their public half has to be registered there, and `akv show ENTRY` has it. {why}")
        };
        self.why = why;
        if self.is_code && purpose.is_none() {
            self.why += " Its options or the SSH settings could do more than Git needs, so it counts as logging in.";
        }
    }

    fn text(&self) -> String {
        let action: String = self.action.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(200).collect();
        format!(
            "{action}, {}:
  {}",
            when::ago(self.time),
            self.outcome.trim()
        )
    }
}

/// The public half of an entry's SSH key, for services that ask for it.
pub(super) fn public_line(entry: &Entry) -> Option<String> {
    let (field, password) = entry.ssh_key()?;
    sign::public_line(&field.text(), password, &entry.name)
}

fn public(entry: &Entry) -> Option<Vec<u8>> {
    let (field, password) = entry.ssh_key()?;
    sign::public_of(&field.text(), password)
}

/// The same for every signature that's for the same thing. `name` is `Vault/Entry`.
fn purpose_digest(agent: &str, name: &str, purpose: &Purpose) -> String {
    digest(&(agent, "ssh", name, purpose.capability, &purpose.host, &purpose.action))
}

/// Whether an entry is for a server. If it says no port, any will do.
fn is_for(entry: &Entry, server: &str) -> bool {
    http::is_for(entry, server) || server.rsplit_once(':').is_some_and(|(host, _)| http::is_for(entry, host))
}

/// Where SSH can go with the key of an entry, without ports.
fn servers_of(entry: &Entry) -> impl Iterator<Item = &str> {
    entry.hosts.iter().map(|host| if host == "api.github.com" { "github.com" } else { host.split(':').next().unwrap_or_default() })
}

fn text_of(stop: Stop) -> String {
    match stop {
        Stop::Error(error) => error.0,
        Stop::Waiting { message, .. } => format!("{message} They haven't answered yet. Once they do, run the same command again."),
    }
}

impl State {
    /// The SSH keys an agent can use: the ones for a server, if there are any, because servers only let try a few.
    fn ssh_keys(&self, agent: &str, host: Option<&str>) -> Vec<(PossibleKey, Entry, Vec<u8>)> {
        let mut found = Vec::new();
        for vault in &self.vaults {
            let Some(contents) = vault.open.as_ref().map(|open| &open.contents) else { continue };
            for entry in contents.entries.iter().filter(|e| self.is_visible(contents, e, agent)) {
                let Some(public) = public(entry) else { continue };
                let key = PossibleKey {
                    vault: vault.file.id.clone(),
                    vault_name: contents.name.clone(),
                    entry: entry.id.clone(),
                    name: entry.name.clone(),
                    icon: entry.icon.clone(),
                    account: entry.tested.as_ref().map(|tested| tested.account.clone()).unwrap_or_default(),
                };
                found.push((key, entry.clone(), public));
            }
        }
        let is_right = |entry: &Entry| host.is_some_and(|host| is_for(entry, host));
        if found.iter().any(|(_, entry, _)| is_right(entry)) {
            found.retain(|(_, entry, _)| is_right(entry));
        }
        found
    }
}

impl Hub {
    fn ssh_caller<'a>(&self, who: &'a Agent, line: &'a dyn Line) -> Caller<'a> {
        Caller { who, agent: &who.name, deadline: Instant::now() + PATIENCE, line, is_mute: true }
    }

    /// The keys whoever asks could use, with only their public half. The one for that code, or the ones for that server, if
    /// there are any. If only the person knows which one it is, they're asked once.
    pub(crate) fn ssh_keys(&self, peer: &Peer, search: Option<&Search>, directory: &str, line: &dyn Line) -> Offer {
        self.touch();
        let who = peer.agent(&self.lock_state().settings().programs);
        let mut state = match self.wait_for_unlock(self.lock_state(), &self.ssh_caller(&who, line), None) {
            Ok(state) => state,
            Err(stop) => return Offer { why: text_of(stop), ..Default::default() },
        };
        let who = peer.agent(&state.settings().programs);
        let caller = self.ssh_caller(&who, line);
        let (mut has_looked, mut asked) = (false, None::<String>);
        loop {
            let mut keys = state.ssh_keys(&who.name, search.map(|search| search.host.as_str()));
            let offer = |keys: Vec<(PossibleKey, Entry, Vec<u8>)>, why: &str| Offer {
                keys: keys.into_iter().map(|(key, _, public)| (public, key.name)).collect(),
                why: why.into(),
            };
            if keys.is_empty() {
                return offer(keys, "None of the entries you can use has an SSH key.");
            }
            let Some(search) = search else { return offer(keys, "") };
            // Someone already chose one, in the settings or in the command.
            if keys.iter().any(|(.., public)| search.named.contains(public)) {
                keys.retain(|(.., public)| search.named.contains(public));
                return offer(keys, "The command or the SSH settings name it.");
            }
            let Some((capability, path)) = search.code.as_ref().filter(|_| !search.is_only) else { return offer(keys, "") };
            let address = repos::address(&search.host, path);
            let (chosen, is_sure) = repos::choose(&keys.iter().map(|(_, entry, _)| entry).collect::<Vec<_>>(), &address);
            let is_alone = keys.len() == 1;
            let mut position = 0..;
            keys.retain(|_| chosen.contains(&position.next().unwrap_or_default()));
            if is_sure {
                let why = if is_alone { "It's the only key you can use there.".into() } else { format!("It's the one for {address}.") };
                return offer(keys, &why);
            }
            let unknown = format!("Nobody has said which key is for {address}, so it was all of them.");
            if !has_looked {
                has_looked = true;
                if *capability == Capability::Pull && ssh::knows(&search.host) {
                    let is_known = state.public_code.contains(&address);
                    drop(state);
                    if is_known || repos::is_public(&address) {
                        self.lock_state().public_code.insert(address);
                        return offer(keys, "Anyone can get that code, so any key will do.");
                    }
                } else {
                    drop(state);
                }
                self.ask_whose(&keys);
                state = self.lock_state();
                continue;
            }
            let digest = digest(&(&who.name, "key", &address));
            if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| *d == digest && *until > now()) {
                return offer(vec![], &format!("It asked which key is for {address}. {message}"));
            }
            let is_waiting = |id: &String| state.requests.iter().any(|r| r.id == *id && r.state == RequestState::Waiting);
            // With nobody there, the server takes the first one it knows, whoever it belongs to.
            if state.is_quiet() || asked.as_ref().is_some_and(|id| !is_waiting(id)) {
                return offer(keys, &unknown);
            }
            let kind = RequestKind::Key {
                owner: repos::owner(&address).into(),
                code: address,
                action: search.purpose.as_ref().map_or_else(|| format!("Use {path} at {}", search.host), |purpose| purpose.action.clone()),
                directory: Some(directory.into()),
                keys: keys.iter().map(|(key, ..)| key.clone()).collect(),
                purpose: search.purpose.clone().filter(|purpose| !purpose.is_fake),
            };
            let Ok(id) = self.ask(&mut state, &who, kind, digest) else { return offer(keys, &unknown) };
            state = match self.pause(state, &caller, &id) {
                Ok(state) => state,
                Err(_) => return offer(keys, &unknown),
            };
            asked = Some(id);
        }
    }

    /// Logs in with the ones nobody has checked yet, because the server says whose each one is.
    fn ask_whose(&self, keys: &[(PossibleKey, Entry, Vec<u8>)]) {
        let is_unknown = |entry: &Entry| entry.tested.as_ref().is_none_or(|tested| tested.account.is_empty()) && can_check(entry);
        let mut state = self.lock_state();
        let new: Vec<_> = keys.iter().filter(|(_, entry, _)| is_unknown(entry) && state.asked_whose.insert(entry.id.clone())).collect();
        drop(state);
        self.test_all(&new.into_iter().map(|(key, entry, _)| (key.vault.clone(), entry.id.clone())).collect::<Vec<_>>());
    }

    /// The person says which key is for some code, or for everything of its owner. That's also a yes to what was asked.
    pub fn choose_key(&self, id: &str, entry: &str, is_for_all: bool) -> Result<()> {
        let mut state = self.lock_state();
        let request = Self::waiting(&mut state, id)?;
        let RequestKind::Key { code, owner, keys, purpose, .. } = &request.kind else { bail!("There's no key to choose.") };
        let chosen = keys.iter().find(|key| key.entry == entry).ok_or_else(|| Error("That key isn't one of them.".into()))?;
        state.needs_confirmation()?;
        let address = if is_for_all { owner } else { code };
        for key in keys {
            state.vault(&key.vault)?.change(&self.backups(), |contents| {
                let Some(mut changed) = contents.entries.iter().find(|e| e.id == key.entry).cloned() else { return Ok(()) };
                let before = changed.repos.clone();
                changed.repos.retain(|repo| !repo.eq_ignore_ascii_case(address));
                if key.entry == chosen.entry {
                    changed.repos.push(address.clone());
                }
                if changed.repos == before { Ok(()) } else { contents.put(changed) }
            })?;
        }
        if let Some(purpose) = purpose {
            let digest = purpose_digest(&request.agent, &format!("{}/{}", contents_name(&state, &chosen.vault), chosen.name), purpose);
            state.grants.push(Grant {
                agent: request.agent.clone(),
                vault: chosen.vault.clone(),
                entry: Some(chosen.entry.clone()),
                capabilities: vec![purpose.capability],
                digest: Some(digest),
                until: now() + ONCE_LASTS,
            });
        }
        self.settle(state, id, RequestState::Approved, format!("The user chose “{}”.", chosen.name));
        Ok(())
    }

    /// Whether the person wants Git and SSH to use the keys. It's known even while the app is locked.
    pub(crate) fn serves_ssh(&self) -> bool {
        self.lock_state().config.ssh
    }

    pub(crate) fn user(&self) -> &std::path::Path {
        &self.user
    }

    pub(crate) fn has_ssh_key(&self, key: &[u8]) -> bool {
        self.lock_state().entries().any(|(_, entry)| public(entry).is_some_and(|public| public == key))
    }

    /// The entries some keys are from, and the account of each one if a server has said it.
    pub(crate) fn whose(&self, agent: &str, keys: &[&[u8]]) -> String {
        let found = self.lock_state().ssh_keys(agent, None).into_iter().filter(|(.., public)| keys.contains(&&public[..]));
        let name = |key: PossibleKey| {
            let account = if key.account.is_empty() { String::new() } else { format!(" ({})", key.account) };
            format!("{}/{}{account}", key.vault_name, key.name)
        };
        found.map(|(key, ..)| name(key)).collect::<Vec<_>>().join(", ")
    }

    pub(crate) fn new_story(&self, peer: &Peer) -> Story {
        Story { id: new_id(), time: now(), agent: peer.agent(&self.lock_state().settings().programs).name, ..Default::default() }
    }

    /// Remembers how a story goes on, until the app closes.
    pub(crate) fn keep_story(&self, story: &Story) {
        let mut state = self.lock_state();
        state.stories.retain(|old| old.id != story.id);
        state.stories.push(story.clone());
        let extra = state.stories.len().saturating_sub(MOST_STORIES);
        state.stories.drain(..extra);
    }

    #[cfg(test)]
    pub(crate) fn stories(&self) -> Vec<(String, String)> {
        self.lock_state().stories.iter().map(|story| (story.action.clone(), story.outcome.clone())).collect()
    }

    /// What happened the last times that Git and SSH wanted a key for this agent, and what they need to get one.
    pub(super) fn why(&self, caller: &Caller) -> Reply {
        let state = self.lock_state();
        let reply = |text: &str| Reply { message: Some(text.into()), ..Default::default() };
        if !state.config.ssh {
            return reply("Git and SSH don't use the keys in the vault, because that's off in the app's settings. The user can turn it on there.");
        } else if state.paused {
            return reply("The user paused access for agents, so there are no keys for Git and SSH.");
        } else if state.keyring.is_none() {
            return reply("Agent Key Vault is locked, so there are no keys for Git and SSH until the user unlocks it.");
        }
        let told: Vec<_> = state.stories.iter().rev().filter(|story| story.agent == caller.agent).take(MOST_TOLD).collect();
        let mut lines: Vec<_> = told.iter().map(|story| story.text()).collect();
        if told.is_empty() {
            lines.push("Neither Git nor SSH has asked the app for a key yet. Git only does it for addresses like git@github.com:OWNER/CODE.git.".into());
        }
        if told.iter().any(|story| story.is_code && story.has_key) {
            lines.push(
                "If a server says that some code doesn't exist, the account of that key can't see it. Say which key is for it with                  `akv edit ENTRY --repo github.com/OWNER`, or ask the user."
                    .into(),
            );
        }
        let keys = state.ssh_keys(caller.agent, None);
        let servers: BTreeSet<_> = keys.iter().flat_map(|(_, entry, _)| servers_of(entry)).collect();
        if keys.is_empty() {
            lines.push("None of the entries you can use has an SSH key.".into());
        } else if !servers.is_empty() {
            lines.push(format!("They ask the app for a key when they go to: {}.", servers.into_iter().collect::<Vec<_>>().join(", ")));
        }
        let lost: Vec<_> = keys.iter().filter(|(_, entry, _)| entry.hosts.is_empty()).map(|(key, ..)| format!("{}/{}", key.vault_name, key.name)).collect();
        if !lost.is_empty() {
            lines.push(format!(
                "Nobody has said which server these are for, so they aren't used: {}. Add it with `akv edit ENTRY --host HOST`.",
                lost.join(", ")
            ));
        }
        reply(&lines.join(
            "
",
        ))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign_for_ssh(
        &self,
        key: &[u8],
        data: &[u8],
        flags: u32,
        purpose: &Purpose,
        directory: &str,
        peer: &Peer,
        line: &dyn Line,
    ) -> Result<Vec<u8>> {
        let state = self.lock_state();
        let who = peer.agent(&state.settings().programs);
        // Whoever asks can hear about this later, so the names of the others stay out.
        let found = state.ssh_keys(&who.name, None).into_iter().find(|(.., public)| public == key);
        let name = found.map(|(key, ..)| format!("{}/{}", key.vault_name, key.name)).ok_or_else(|| Error("That key is in an entry you can't use.".into()))?;
        drop(state);
        let digest = purpose_digest(&who.name, &name, purpose);
        let check = |entry: &Entry| {
            let (host, _) = purpose.host.rsplit_once(':').unwrap_or((&purpose.host, ""));
            let is_known = purpose.capability == Capability::Sign || is_for(entry, &purpose.host);
            let new_host = match host {
                _ if purpose.is_fake => Some(format!("a server that says it’s {host} but has another key")),
                _ if is_known => None,
                "" => Some("an unknown server".into()),
                _ => Some(purpose.host.clone()),
            };
            let has_rules = purpose.capability.has_address();
            let exception = has_rules.then(|| http::exception(entry, "POST", host, &purpose.path, purpose.capability)).flatten();
            Ok(Look { new_host, exception, is_nameless: purpose.is_fake || host.is_empty() })
        };
        let need = Need {
            entry: &name,
            capabilities: vec![purpose.capability],
            action: &purpose.action,
            directory: Some(directory),
            may_create: false,
            digest: &digest,
            check: &check,
        };
        let caller = self.ssh_caller(&who, line);
        let result = self.authorize(&caller, &need).and_then(|permit| {
            self.begin(&caller, std::slice::from_ref(&permit), &digest)?;
            let (field, password) = permit.entry.ssh_key().ok_or_else(|| Error("The entry has no key any more.".into()))?;
            let signature = PrivateKey::parse(&field.text(), password)?.sign_for_ssh(data, flags)?;
            self.used(&caller, &[permit], &purpose.action, "Allowed");
            Ok(signature)
        });
        result.map_err(|stop| Error(text_of(stop)))
    }

    /// Keeps the person's SSH settings up to date with the entries, if they want Git and SSH to use them.
    pub(super) fn connect_ssh(&self, state: &mut State) -> Result<()> {
        if state.keyring.is_none() {
            return Ok(());
        }
        let is_wanted = state.settings().ssh;
        if state.config.ssh != is_wanted {
            state.config.ssh = is_wanted;
            self.save_config(state)?;
        }
        let mut hosts: Vec<String> = Vec::new();
        if is_wanted {
            for (_, entry) in state.entries().filter(|(_, e)| e.ssh_key().is_some()) {
                hosts.extend(servers_of(entry).map(String::from));
            }
            hosts.sort();
            hosts.dedup();
        }
        // The person can give a server another name at any time.
        let now = Some((hosts.clone(), ssh::changed(&self.user)));
        if state.ssh == now {
            return Ok(());
        }
        state.ssh = now;
        ssh::set_config(&self.user, &self.home, &hosts)
    }
}
