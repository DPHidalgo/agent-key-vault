//! The keys that Git and SSH use, and the permission each signature needs.

use std::time::Instant;

use super::{
    agents::{Caller, Line, Look, Need, Stop},
    *,
};
use crate::{
    peer::Peer,
    repos,
    sign::{self, Key as PrivateKey},
    ssh::{self, Purpose, Search},
};

/// Servers close the door after two minutes. If the person says yes later, it counts for when Git tries again.
const PATIENCE: Duration = Duration::from_secs(100);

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
    pub(crate) fn ssh_keys(&self, peer: &Peer, search: Option<&Search>, directory: &str, line: &dyn Line) -> Vec<(Vec<u8>, String)> {
        self.touch();
        let who = peer.agent(&self.lock_state().settings().programs);
        let Ok(mut state) = self.wait_for_unlock(self.lock_state(), &self.ssh_caller(&who, line), None) else { return vec![] };
        let who = peer.agent(&state.settings().programs);
        let caller = self.ssh_caller(&who, line);
        let (mut has_looked, mut asked) = (false, None::<String>);
        loop {
            let mut keys = state.ssh_keys(&who.name, search.map(|search| search.host.as_str()));
            let known = |keys: Vec<(PossibleKey, Entry, Vec<u8>)>| keys.into_iter().map(|(key, _, public)| (public, key.name)).collect();
            let Some(search) = search else { return known(keys) };
            // Someone already chose one, in the settings or in the command.
            if keys.iter().any(|(.., public)| search.named.contains(public)) {
                keys.retain(|(.., public)| search.named.contains(public));
                return known(keys);
            }
            let Some((capability, path)) = search.code.as_ref().filter(|_| !search.is_only) else { return known(keys) };
            let address = repos::address(&search.host, path);
            let (chosen, is_sure) = repos::choose(&keys.iter().map(|(_, entry, _)| entry).collect::<Vec<_>>(), &address);
            let mut position = 0..;
            keys.retain(|_| chosen.contains(&position.next().unwrap_or_default()));
            if is_sure {
                return known(keys);
            }
            if !has_looked {
                has_looked = true;
                if *capability == Capability::Pull && ssh::knows(&search.host) {
                    let is_known = state.public_code.contains(&address);
                    drop(state);
                    if is_known || repos::is_public(&address) {
                        self.lock_state().public_code.insert(address);
                        return known(keys);
                    }
                } else {
                    drop(state);
                }
                self.ask_whose(&keys);
                state = self.lock_state();
                continue;
            }
            let digest = digest(&(&who.name, "key", &address));
            if state.refusals.iter().any(|(d, until, _)| *d == digest && *until > now()) {
                return vec![];
            }
            let is_waiting = |id: &String| state.requests.iter().any(|r| r.id == *id && r.state == RequestState::Waiting);
            // With nobody there, the server takes the first one it knows, whoever it belongs to.
            if state.is_quiet() || asked.as_ref().is_some_and(|id| !is_waiting(id)) {
                return known(keys);
            }
            let kind = RequestKind::Key {
                owner: repos::owner(&address).into(),
                code: address,
                action: search.purpose.as_ref().map_or_else(|| format!("Use {path} at {}", search.host), |purpose| purpose.action.clone()),
                directory: Some(directory.into()),
                keys: keys.iter().map(|(key, ..)| key.clone()).collect(),
                purpose: search.purpose.clone().filter(|purpose| !purpose.is_fake),
            };
            let Ok(id) = self.ask(&mut state, &who, kind, digest) else { return known(keys) };
            state = match self.pause(state, &caller, &id) {
                Ok(state) => state,
                Err(_) => return known(keys),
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
        let found = state.entries().find(|(_, entry)| public(entry).is_some_and(|public| public == key));
        let name = found.map(|(vault, entry)| format!("{}/{}", vault.name(), entry.name)).ok_or_else(|| Error("That key isn't in the vault.".into()))?;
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
        result.map_err(|stop| match stop {
            Stop::Error(error) => error,
            Stop::Waiting { message, .. } => Error(message),
        })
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
                let host = |host: &String| if host == "api.github.com" { "github.com" } else { host.split(':').next().unwrap_or_default() }.to_string();
                hosts.extend(entry.hosts.iter().map(host));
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
