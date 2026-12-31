//! Suggestions: what would save the person clicks, or keys nobody needs. Nothing happens unless they say so.

use super::*;
use crate::updates::Update;

/// How many times in a row they allow something before the app offers to stop asking.
const ENOUGH: u32 = 5;
const UNUSED: u64 = 90 * 24 * 60 * MINUTE;

#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub(super) struct Allowed {
    capabilities: BTreeSet<Capability>,
    count: u32,
}

#[derive(Serialize, Clone, Debug)]
#[serde(tag = "kind", rename_all = "lowercase", rename_all_fields = "camelCase")]
pub enum Suggestion {
    /// The brake stopped this agent.
    Stopped {
        id: String,
        agent: String,
        reason: String,
        since: u64,
    },
    Night {
        id: String,
        report: NightReport,
    },
    /// Keys in `.env` files.
    Loose {
        id: String,
        files: Vec<guard::Loose>,
    },
    /// An old key that still has to be revoked.
    Revoke {
        id: String,
        vault: String,
        entry: String,
        name: String,
        since: u64,
        pages: Vec<String>,
    },
    /// Something the person always allows.
    Allow {
        id: String,
        agent: String,
        vault: String,
        entry: String,
        name: String,
        capabilities: Vec<Capability>,
        count: u32,
    },
    /// A mistake with it can cost money, and some agent can use it without asking.
    Careful {
        id: String,
        vault: String,
        entry: String,
        name: String,
    },
    Unused {
        id: String,
        vault: String,
        entry: String,
        name: String,
        since: u64,
    },
    /// There's a newer version of the app.
    Update {
        id: String,
        #[serde(flatten)]
        update: Update,
    },
    /// There's no rescue sheet yet.
    Sheet {
        id: String,
    },
}

fn key(agent: &str, entry: &str) -> String {
    format!("{agent}/{entry}")
}

impl State {
    /// What the person has allowed this agent again and again, and still asks. They may have changed it by hand since.
    fn asks(&self, agent: &str, entry: &str) -> Vec<Capability> {
        let allowed = self.notes().and_then(|n| n.allowed.get(&key(agent, entry)));
        let (Some(allowed), Some((vault, entry))) = (allowed, self.entry(entry)) else { return vec![] };
        let contents = &vault.open.as_ref().expect("it has entries").contents;
        let still_asks = |c: &Capability| self.decide(contents, entry, agent, Trust::Verified, *c) == Decision::Ask;
        // What's handled with care would go on asking.
        allowed.capabilities.iter().copied().filter(|c| !(entry.is_careful() && c.needs_care()) && still_asks(c)).collect()
    }

    /// Whether some agent can do harm with it without asking.
    fn is_loose(&self, vault: &Vault, entry: &Entry) -> bool {
        let contents = &vault.open.as_ref().expect("it has entries").contents;
        let rules = self.settings().rules;
        let mut agents = [&entry.agents, &contents.agents, &rules.agents].into_iter().flat_map(|a| a.keys().map(String::as_str)).chain([""]);
        let is_free = |agent: &str, c: Capability| crate::policy::decide(&rules, contents, entry, agent, Trust::Verified, c) == Decision::Always;
        agents.any(|agent| Capability::ALL.iter().any(|c| c.needs_care() && is_free(agent, *c)))
    }

    pub(super) fn allowed(&self, agent: &str, entry: &str) -> u32 {
        self.notes().and_then(|n| n.allowed.get(&key(agent, entry))).map_or(0, |a| a.count)
    }

    pub(super) fn note_allowed(&mut self, agent: &str, entry: Option<&str>, capabilities: &[Capability]) {
        // What can't be undone goes on asking, unless the person looks for the setting.
        let lasting: Vec<_> = capabilities.iter().filter(|c| **c != Capability::Delete).collect();
        if let (Some(entry), Some(notes), false) = (entry, self.notes_mut(), lasting.is_empty()) {
            let allowed = notes.allowed.entry(key(agent, entry)).or_default();
            allowed.capabilities.extend(lasting);
            allowed.count += 1;
        }
    }

    pub(super) fn forget_allowed(&mut self, agent: &str, entry: Option<&str>) {
        if let (Some(entry), Some(notes)) = (entry, self.notes_mut()) {
            notes.allowed.remove(&key(agent, entry));
        }
    }

    /// An empty `agent` is the person.
    pub(super) fn note_use(&mut self, agent: &str, entry: &str) {
        if let Some(notes) = self.notes_mut() {
            notes.uses.entry(entry.into()).or_default().insert(agent.into(), now());
        }
    }

    /// Remembers since when each entry is here, and forgets the ones that are gone.
    pub(super) fn note_new_entries(&mut self) {
        let ids: BTreeSet<_> = self.entries().map(|(_, e)| e.id.clone()).collect();
        let Some(notes) = self.notes() else { return };
        let new: Vec<_> = ids.iter().filter(|id| !notes.since.contains_key(*id)).cloned().collect();
        // An entry in a vault that's locked, or on a disk that's off, isn't gone.
        let is_open = |id: &String| self.vaults.iter().any(|v| v.file.id == *id && v.open.is_some());
        let is_whole = self.vaults.iter().all(|v| v.open.is_some()) && self.keyring.iter().flat_map(|k| k.contents.vaults.keys()).all(is_open);
        let has_gone = is_whole && notes.since.keys().any(|id| !ids.contains(id));
        if new.is_empty() && !has_gone {
            return;
        }
        let notes = self.notes_mut().expect("checked above");
        notes.since.extend(new.into_iter().map(|id| (id, now())));
        if has_gone {
            notes.since.retain(|id, _| ids.contains(id));
            notes.uses.retain(|id, _| ids.contains(id));
            notes.revoke.retain(|id, _| ids.contains(id));
            notes.allowed.retain(|key, _| key.rsplit('/').next().is_some_and(|id| ids.contains(id)));
        }
    }
}

impl Hub {
    pub(super) fn suggestions(&self, state: &State) -> Vec<Suggestion> {
        let Some(notes) = state.notes() else { return vec![] };
        let mut found: Vec<Suggestion> = state
            .stopped
            .iter()
            .map(|(agent, s)| Suggestion::Stopped { id: format!("stopped:{agent}"), agent: agent.clone(), reason: s.reason.clone(), since: s.since })
            .collect();
        found.extend(notes.last_night.iter().map(|report| Suggestion::Night { id: "night".into(), report: report.clone() }));
        found.extend(state.update.iter().filter_map(|update| {
            let id = format!("update:{}", update.version);
            (!notes.dismissed.contains_key(&id)).then(|| Suggestion::Update { id, update: update.clone() })
        }));
        let files = state.loose(&self.user);
        if !files.is_empty() {
            found.push(Suggestion::Loose { id: "loose".into(), files });
        }
        for (entry, old) in &notes.revoke {
            if let Some((vault, e)) = state.entry(entry) {
                let (id, vault, name) = (format!("revoke:{entry}"), vault.file.id.clone(), e.name.clone());
                found.push(Suggestion::Revoke { id, vault, entry: entry.clone(), name, since: old.since, pages: state.pages_to_revoke(e) });
            }
        }
        let was_dismissed = |id: &str| notes.dismissed.get(id).copied().unwrap_or_default();
        for (key, allowed) in notes.allowed.iter().filter(|(_, a)| a.count >= ENOUGH) {
            let Some((agent, entry)) = key.rsplit_once('/') else { continue };
            let Some((vault, e)) = state.entry(entry) else { continue };
            let asks = state.asks(agent, entry);
            let id = format!("allow:{key}");
            if !asks.is_empty() && was_dismissed(&id) == 0 {
                let (agent, vault, name) = (agent.to_string(), vault.file.id.clone(), e.name.clone());
                found.push(Suggestion::Allow { id, agent, vault, entry: entry.into(), name, capabilities: asks, count: allowed.count });
            }
        }
        for (vault, entry) in state.entries() {
            if entry.careful.is_none() && services::is_costly(entry) && state.is_loose(vault, entry) {
                let (id, vault, name) = (format!("careful:{}", entry.id), vault.file.id.clone(), entry.name.clone());
                found.push(Suggestion::Careful { id, vault, entry: entry.id.clone(), name });
            }
            let id = format!("unused:{}", entry.id);
            let last = notes.uses.get(&entry.id).and_then(|agents| agents.values().max()).copied().unwrap_or_default();
            let since = last.max(notes.since.get(&entry.id).copied().unwrap_or(u64::MAX - UNUSED));
            if since.max(was_dismissed(&id)) + UNUSED < now() {
                found.push(Suggestion::Unused { id, vault: vault.file.id.clone(), entry: entry.id.clone(), name: entry.name.clone(), since });
            }
        }
        let has_sheet = state.keyring.as_ref().is_some_and(|k| k.contents.rescue.made > 0);
        if !has_sheet && state.entries().next().is_some() && was_dismissed("sheet") == 0 {
            found.push(Suggestion::Sheet { id: "sheet".into() });
        }
        found
    }

    /// “No, thanks”. Some come back after a long time.
    pub fn dismiss(&self, id: &str) -> Result<()> {
        let mut state = self.lock_state();
        state.keyring()?;
        if id == "loose" {
            state.leave_loose(None);
        }
        let notes = state.notes_mut().expect("it's open");
        match id.split_once(':') {
            _ if id == "night" => notes.last_night = None,
            Some(("revoke", entry)) => _ = notes.revoke.remove(entry),
            _ if id == "loose" => {}
            _ => _ = notes.dismissed.insert(id.into(), now()),
        }
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(())
    }

    /// Stops asking about what the person always allows.
    pub fn always_allow(&self, agent: &str, vault: &str, entry: &str) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        let asks = state.asks(agent, entry);
        if asks.is_empty() {
            bail!("It doesn't ask for anything there any more.");
        }
        let rules = asks.iter().map(|c| (*c, Decision::Always));
        state.vault(vault)?.change(&self.backups(), |contents| contents.edit(entry, |e| e.agents.entry(agent.into()).or_default().extend(rules)))?;
        state.forget_allowed(agent, Some(entry));
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(())
    }

    /// Whether an entry is handled with care. Once they've said, it isn't suggested any more.
    pub fn set_careful(&self, vault: &str, entry: &str, is_careful: bool) -> Result<()> {
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        state.vault(vault)?.change(&self.backups(), |contents| contents.edit(entry, |e| e.careful = Some(is_careful)))?;
        drop(state);
        self.announce();
        Ok(())
    }

    /// The person copied a value or a code, which counts as using it.
    pub fn used_by_person(&self, entry: &str) {
        self.lock_state().note_use("", entry);
    }
}
