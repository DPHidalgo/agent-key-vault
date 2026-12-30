//! The brake: stops an agent that's in a loop, or that suddenly goes through keys it never uses.

use std::collections::VecDeque;

use super::*;

const WINDOW: u64 = MINUTE;
/// An agent that uses this many entries for the first time in a few minutes, without the person approving them, is
/// looking for something.
const MOST_NEW: usize = 6;
const NEW_WINDOW: u64 = 5 * MINUTE;
/// How long it's left alone after the person says it's fine.
const TRUST_LASTS: u64 = 60 * MINUTE;

#[derive(Default)]
pub(super) struct Pace {
    uses: VecDeque<(u64, String)>,
    /// Entries it had never used: when, ID and name.
    new: VecDeque<(u64, String, String)>,
    trusted_until: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct Stopped {
    pub reason: String,
    pub since: u64,
    /// What the person was asked.
    #[serde(skip)]
    pub(super) request: String,
}

impl State {
    /// Counts one more use, and says what's wrong if there have been too many. `by_hand` is one the person just approved.
    /// Without an entry, it's something that needs no permission.
    pub(super) fn too_much(&mut self, agent: &str, entry: Option<&Entry>, digest: &str, by_hand: bool) -> Option<String> {
        let most = self.settings().brake? as usize;
        let has_used = |entry: &Entry| self.notes().is_some_and(|n| n.uses.get(&entry.id).is_some_and(|agents| agents.contains_key(agent)));
        let new = entry.filter(|e| !by_hand && !has_used(e));
        let time = now();
        let pace = self.paces.entry(agent.into()).or_default();
        if pace.trusted_until > time {
            return None;
        }
        while pace.uses.front().is_some_and(|(when, _)| when + WINDOW < time) {
            pace.uses.pop_front();
        }
        while pace.new.front().is_some_and(|(when, ..)| when + NEW_WINDOW < time) {
            pace.new.pop_front();
        }
        pace.uses.push_back((time, digest.into()));
        if let Some(entry) = new.filter(|e| !pace.new.iter().any(|(_, id, _)| *id == e.id)) {
            pace.new.push_back((time, entry.id.clone(), entry.name.clone()));
        }
        if pace.uses.len() > most {
            let same = pace.uses.iter().filter(|(_, d)| d == digest).count();
            return Some(if same * 5 >= most * 4 {
                format!("It repeated the same request{} {same} times in a minute.", entry.map(|e| format!(" with {}", e.name)).unwrap_or_default())
            } else {
                format!("It used the vault {} times in a minute.", pace.uses.len())
            });
        }
        (pace.new.len() >= MOST_NEW).then(|| {
            let names: Vec<_> = pace.new.iter().map(|(.., name)| name.as_str()).collect();
            format!("In a few minutes it used {} entries it had never used: {}.", names.len(), names.join(", "))
        })
    }

    pub(super) fn let_go_on(&mut self, agent: &str) {
        self.stopped.remove(agent);
        self.paces.insert(agent.into(), Pace { trusted_until: now() + TRUST_LASTS, ..Default::default() });
    }
}

impl Hub {
    /// Lets an agent that was stopped use the vault again.
    pub fn resume(&self, agent: &str) -> Result<()> {
        let mut state = self.lock_state();
        let request = state.stopped.get(agent).map(|s| s.request.clone());
        if let Some(id) = request.filter(|id| Self::waiting(&mut state, id).is_ok()) {
            drop(state);
            return self.answer(&id, Answer { allow: true, lasts: Lasts::Once, whole_vault: false, message: String::new(), number: None });
        }
        state.needs_confirmation()?;
        state.let_go_on(agent);
        drop(state);
        self.announce();
        Ok(())
    }
}
