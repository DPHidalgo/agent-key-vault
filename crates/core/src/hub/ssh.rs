//! The keys that Git and SSH use, and the permission each signature needs.

use std::time::Instant;

use super::{
    agents::{Caller, Line, Look, Need, Stop},
    *,
};
use crate::{
    peer::Peer,
    sign::{self, Key as PrivateKey},
    ssh::{self, Purpose},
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

impl Hub {
    fn ssh_caller<'a>(&self, who: &'a Agent, line: &'a dyn Line) -> Caller<'a> {
        Caller { who, agent: &who.name, deadline: Instant::now() + PATIENCE, line, is_mute: true }
    }

    /// The keys whoever asks could use, with only their public half. The ones for `host`, if there are any.
    pub(crate) fn ssh_keys(&self, peer: &Peer, host: Option<&str>, line: &dyn Line) -> Vec<(Vec<u8>, String)> {
        self.touch();
        let who = peer.agent(&self.lock_state().settings().programs);
        let Ok(state) = self.wait_for_unlock(self.lock_state(), &self.ssh_caller(&who, line), None) else { return vec![] };
        let who = peer.agent(&state.settings().programs);
        let mut found = Vec::new();
        for contents in state.vaults.iter().filter_map(|v| v.open.as_ref()).map(|o| &o.contents) {
            for entry in contents.entries.iter().filter(|e| state.is_visible(contents, e, &who.name)) {
                if let Some(key) = public(entry) {
                    found.push((host.is_some_and(|host| http::is_for(entry, host)), key, entry.name.clone()));
                }
            }
        }
        // Servers only let try a few.
        let has_right = found.iter().any(|(is_right, ..)| *is_right);
        found.into_iter().filter(|(is_right, ..)| *is_right || !has_right).map(|(_, key, name)| (key, name)).collect()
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
        let digest = digest(&(&who.name, "ssh", &name, purpose.capability, &purpose.host, &purpose.action));
        let check = |entry: &Entry| {
            let (host, _) = purpose.host.rsplit_once(':').unwrap_or((&purpose.host, ""));
            let is_known = purpose.capability == Capability::Sign || http::is_for(entry, host) || http::is_for(entry, &purpose.host);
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
