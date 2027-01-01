//! Everything a task needs, asked at once. The person takes out what they don't like before it starts, and it ends by
//! itself, after a while or after so many uses.

use super::agents::{Caller, Stop, stop};
use super::*;
use crate::proto::{Reply, Task};

/// How many minutes a task takes and how many times it uses something, if its agent doesn't say.
const USUAL: (u64, u32) = (60, 100);
/// In minutes.
const LONGEST: u64 = 12 * 60;
const MOST_USES: u32 = 1000;
const MOST_ENTRIES: usize = 50;

/// What a task needs from an entry.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Needed {
    pub vault: String,
    pub vault_name: String,
    pub entry: String,
    pub entry_name: String,
    pub icon: Icon,
    pub capabilities: Vec<Capability>,
    /// The ones to think about twice, because the person handles this entry with care.
    pub careful: Vec<Capability>,
    /// Its project says what it needs, and this isn't there.
    pub outside: bool,
}

/// What has to be asked, and what's already allowed.
type Needs<'a> = (MutexGuard<'a, State>, Vec<Needed>, Vec<Needed>);

/// A plan the person said yes to, while it lasts.
#[derive(Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub id: String,
    pub agent: String,
    pub reason: String,
    pub until: u64,
    pub used: u32,
    pub most: u32,
    pub needs: Vec<Needed>,
    #[serde(skip)]
    digest: String,
    /// What its agent was told.
    #[serde(skip)]
    message: String,
}

impl Plan {
    fn is_on(&self) -> bool {
        self.until > now() && self.used < self.most
    }
}

/// `Stripe (read, run), GitHub (push)`
pub(super) fn described(needs: &[Needed]) -> String {
    let words = |capabilities: &[Capability]| capabilities.iter().filter_map(|c| c.word()).collect::<Vec<_>>().join(", ");
    needs.iter().map(|need| format!("{} ({})", need.entry_name, words(&need.capabilities))).collect::<Vec<_>>().join(", ")
}

/// What stays written about it.
pub(super) fn text(reason: &str, needs: &[Needed]) -> String {
    format!("Planned “{reason}”: {}", described(needs))
}

/// `1 hour`, or `90 minutes`.
pub(super) fn long(minutes: u64) -> String {
    match minutes {
        60 => "1 hour".into(),
        _ if minutes.is_multiple_of(60) => format!("{} hours", minutes / 60),
        _ => format!("{minutes} minutes"),
    }
}

/// Puts what's for the same entry together.
fn add(all: &mut Vec<Needed>, need: Needed) {
    if need.capabilities.is_empty() {
        return;
    }
    let at = all.iter().position(|n| n.entry == need.entry).unwrap_or(all.len());
    if at == all.len() {
        all.push(Needed { capabilities: vec![], careful: vec![], ..need.clone() });
    }
    let known = &mut all[at];
    known.capabilities.extend(need.capabilities);
    known.careful.extend(need.careful);
    for list in [&mut known.capabilities, &mut known.careful] {
        list.sort();
        list.dedup();
    }
}

impl State {
    pub(super) fn plans(&self) -> Vec<Plan> {
        self.plans.iter().filter(|p| p.is_on()).cloned().collect()
    }

    /// What covers a use, if something does. A plan only counts when nothing else would do.
    pub(super) fn covered(&self, agent: &str, vault: &str, entry: &Entry, capability: Capability, digest: &str, is_apart: bool) -> Option<&Grant> {
        let is_on = |g: &&Grant| g.plan.as_ref().is_none_or(|id| self.plans.iter().any(|p| p.id == *id && p.is_on()));
        self.grants_for(agent, vault, entry, capability, digest, is_apart).filter(is_on).min_by_key(|g| g.plan.is_some())
    }

    /// True if any is over.
    pub(super) fn end_plans(&mut self) -> bool {
        let before = self.plans.len();
        self.plans.retain(Plan::is_on);
        let plans = &self.plans;
        self.grants.retain(|g| g.plan.as_ref().is_none_or(|id| plans.iter().any(|p| p.id == *id)));
        self.plans.len() < before
    }

    /// False if it's over.
    pub(super) fn count_plan_use(&mut self, id: &str) -> bool {
        let Some(plan) = self.plans.iter_mut().find(|p| p.id == id && p.is_on()) else { return false };
        plan.used += 1;
        true
    }
}

impl Hub {
    pub(super) fn plan(&self, caller: &Caller, task: Task) -> Result<Reply, Stop> {
        let said = |message: String| Ok(Reply { message: Some(message), ..Default::default() });
        if task.items.is_empty() || task.items.iter().any(|item| item.capabilities.is_empty()) {
            return stop("Say what the task needs, and what for.");
        }
        if task.reason.trim().is_empty() {
            return stop("Say what the task is, with a reason the user can read.");
        }
        if task.items.len() > MOST_ENTRIES {
            return stop(format!("That's too much to look at in one go. A plan can have {MOST_ENTRIES} entries at most."));
        }
        self.know(caller)?;
        let agent = caller.agent;
        let digest = digest(&(agent, "plan", &task));
        let (minutes, uses) =
            (if task.minutes == 0 { USUAL.0 } else { task.minutes.min(LONGEST) }, if task.uses == 0 { USUAL.1 } else { task.uses.min(MOST_USES) });
        let mut asked: Option<String> = None;
        let mut state = self.lock_state();
        loop {
            if let Some(request) = asked.as_ref().and_then(|id| state.requests.iter().find(|r| r.id == *id))
                && matches!(request.state, RequestState::Refused | RequestState::Expired)
            {
                return stop(request.message.clone());
            }
            state = self.wait_for_unlock(state, caller, None)?;
            state = self.wait_while_stopped(state, caller)?;
            if let Some(plan) = state.plans.iter().find(|p| p.agent == agent && p.digest == digest && p.is_on()) {
                return said(plan.message.clone());
            }
            if matches!(state.trust(caller.who), Trust::Guess | Trust::Doubtful) {
                return stop("The app can't tell for sure who you are, so the user has to decide about each request. Go on without a plan.");
            }
            let (needs, free);
            (state, needs, free) = self.needs_of(state, caller, &task)?;
            if needs.is_empty() {
                return said("You can already do all of that without asking.".into());
            }
            if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| *d == digest && *until > now()) {
                return stop(message.clone());
            }
            let kind = RequestKind::Plan { reason: task.reason.trim().into(), needs, minutes, uses, free };
            let id = self.ask(&mut state, caller.who, kind, digest.clone())?;
            asked = Some(id.clone());
            state = self.pause(state, caller, &id)?;
        }
    }

    /// Asks the person to unlock whatever it needs.
    fn needs_of<'a>(&'a self, mut state: MutexGuard<'a, State>, caller: &Caller, task: &Task) -> Result<Needs<'a>, Stop> {
        let (mut needs, mut free) = (Vec::new(), Vec::new());
        for item in &task.items {
            let (vault, entry) = loop {
                match state.find(&item.entry, caller.agent)? {
                    Found::Entry { vault, entry } => break (vault, entry),
                    Found::LockedVault { id, name } => state = self.wait_for_unlock(state, caller, Some((id, name)))?,
                    Found::Missing { .. } => return Err(state.missing(&item.entry).into()),
                }
            };
            let contents = state.contents(&vault)?;
            let trust = state.trust(caller.who);
            let outside = state.is_outside(caller, &entry);
            let (mut asks, mut is_free) = (Vec::new(), Vec::new());
            for capability in &item.capabilities {
                if capability.word().is_none() {
                    return stop("Deleting, sending a value somewhere new and reading values always ask on their own. Leave them out of the plan.");
                }
                match state.decide(contents, &entry, caller.agent, trust, *capability) {
                    // Better now than halfway.
                    Decision::Never => return stop(refusal(*capability, &entry.name)),
                    Decision::Always if !outside => is_free.push(*capability),
                    Decision::Always | Decision::Ask => asks.push(*capability),
                }
            }
            let need = |capabilities: Vec<Capability>| Needed {
                vault: vault.clone(),
                vault_name: contents.name.clone(),
                entry: entry.id.clone(),
                entry_name: entry.name.clone(),
                icon: entry.icon.clone(),
                careful: capabilities.iter().filter(|c| entry.is_careful() && c.needs_care()).copied().collect(),
                capabilities,
                outside,
            };
            add(&mut needs, need(asks));
            add(&mut free, need(is_free));
        }
        Ok((state, needs, free))
    }

    /// The person's yes. `chosen` is what they left in, by entry.
    pub fn allow_plan(&self, id: &str, chosen: &BTreeMap<String, Vec<Capability>>, minutes: u64, uses: u32, message: &str) -> Result<()> {
        let mut state = self.lock_state();
        let request = Self::waiting(&mut state, id)?;
        let RequestKind::Plan { reason, needs, free, .. } = &request.kind else { bail!("There's no plan to allow.") };
        if !(1..=LONGEST).contains(&minutes) || !(1..=MOST_USES).contains(&uses) {
            bail!("A plan can last up to {} and {MOST_USES} uses.", long(LONGEST));
        }
        let some = |is_in: bool| -> Vec<Needed> {
            let mut some = needs.clone();
            for need in &mut some {
                need.capabilities.retain(|c| chosen.get(&need.entry).is_some_and(|all| all.contains(c)) == is_in);
            }
            some.retain(|need| !need.capabilities.is_empty());
            some
        };
        let (yes, no) = (some(true), some(false));
        if yes.is_empty() {
            bail!("Leave something in the plan, or refuse it.");
        }
        state.needs_confirmation()?;
        let mut text = format!("The user said yes, for {} and up to {uses} uses: {}.", long(minutes), described(&yes));
        if !free.is_empty() {
            text += &format!(" You didn't need to ask for {}.", described(free));
        }
        if !no.is_empty() {
            text += &format!(" They took out {}, so you'll have to ask if you still need it.", described(&no));
        }
        text += " Deleting, new places and what has its own rule still ask.";
        if !message.trim().is_empty() {
            text += &format!(" They said: {}", message.trim());
        }
        let until = now() + minutes * MINUTE;
        let agent = request.agent.clone();
        state.record(&agent, "", "", &self::text(reason, &yes), "Allowed");
        for need in &yes {
            let (vault, entry, capabilities) = (need.vault.clone(), Some(need.entry.clone()), need.capabilities.clone());
            state.grants.push(Grant { agent: agent.clone(), vault, entry, capabilities, digest: None, until, plan: Some(id.into()) });
        }
        let (reason, digest) = (reason.clone(), request.digest.clone());
        state.plans.push(Plan { id: id.into(), agent, reason, until, used: 0, most: uses, needs: yes, digest, message: text.clone() });
        self.settle(state, id, RequestState::Approved, text);
        Ok(())
    }

    /// From now on it asks, as before.
    pub fn end_plan(&self, id: &str) {
        let mut state = self.lock_state();
        state.plans.retain(|p| p.id != id);
        state.grants.retain(|g| g.plan.as_deref() != Some(id));
        drop(state);
        self.announce();
    }
}
