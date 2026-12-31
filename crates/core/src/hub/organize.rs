//! Tidying up: other names, other vaults, and getting rid of what isn't needed. An agent brings the whole plan and the
//! person decides about it once. Links go on working, and nobody can do more with an entry than before.

use super::agents::{Caller, Permit, Stop, stop};
use super::*;
use crate::{
    policy,
    proto::{Action, Reply, Step},
};

const MOST_STEPS: usize = 300;

/// A step of a plan, once it's known what it's about.
#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Planned {
    pub action: Action,
    pub vault: String,
    pub vault_name: String,
    pub entry: String,
    pub entry_name: String,
    pub icon: Icon,
    /// Its new name, or the ID of its new vault.
    pub to: String,
    pub to_name: String,
}

/// An entry on its way to another vault.
struct Moving<'a> {
    step: &'a Planned,
    was: Entry,
    will_be: Entry,
    /// Its old key, if it should still be revoked.
    old: Vec<Vec<Field>>,
}

impl Planned {
    fn new(action: Action, vault: &Vault, entry: &Entry, to: String, to_name: String) -> Self {
        Planned {
            action,
            vault: vault.file.id.clone(),
            vault_name: vault.name().into(),
            entry: entry.id.clone(),
            entry_name: entry.name.clone(),
            icon: entry.icon.clone(),
            to,
            to_name,
        }
    }

    fn is_done(&self) -> bool {
        match self.action {
            Action::Rename => self.to == self.entry_name,
            Action::Move => self.to == self.vault,
            Action::Delete => false,
        }
    }

    fn text(&self) -> String {
        let Planned { vault_name, entry_name, to_name, .. } = self;
        match self.action {
            Action::Rename => format!("Rename “{entry_name}” to “{to_name}”"),
            Action::Move => format!("Move “{entry_name}” from “{vault_name}” to “{to_name}”"),
            Action::Delete => format!("Delete “{entry_name}”"),
        }
    }
}

/// The whole plan, for reading.
pub(super) fn described(plan: &[Planned]) -> String {
    plan.iter().map(Planned::text).collect::<Vec<_>>().join("\n")
}

/// `renamed 2, moved 1 and deleted 1`
fn count(plan: &[Planned]) -> String {
    let actions = [(Action::Rename, "renamed"), (Action::Move, "moved"), (Action::Delete, "deleted")];
    let many = |action| plan.iter().filter(|s| s.action == action).count();
    let parts: Vec<_> = actions.into_iter().filter(|(a, _)| many(*a) > 0).map(|(a, word)| format!("{word} {}", many(a))).collect();
    match &parts[..] {
        [first @ .., last] if !first.is_empty() => format!("{} and {last}", first.join(", ")),
        _ => parts.concat(),
    }
}

impl State {
    /// Says what's wrong with a plan before anything changes.
    fn check(&self, plan: &[Planned]) -> Result<()> {
        if plan.is_empty() {
            bail!("Everything is like that already.");
        }
        for (index, step) in plan.iter().enumerate() {
            // An entry can get a name and a vault in the same plan, but nothing else.
            let is_twice =
                |other: &Planned| other.entry == step.entry && (other.action == step.action || [other.action, step.action].contains(&Action::Delete));
            if plan[..index].iter().any(is_twice) {
                bail!("“{}” is in the plan more than once.", step.entry_name);
            }
            if !self.contents(&step.vault)?.entries.iter().any(|e| e.id == step.entry) {
                bail!("“{}” isn't where it was. Look again and make another plan.", step.entry_name);
            }
            if step.action == Action::Rename {
                Entry { name: step.to.clone(), ..Default::default() }.clean()?;
            }
            for vault in [&step.vault].into_iter().chain((step.action == Action::Move).then_some(&step.to)) {
                let name = &self.contents(vault)?.name;
                if !self.vaults.iter().any(|v| v.file.id == *vault && v.paths.iter().any(|p| p.exists())) {
                    bail!("The file of “{name}” isn't there now. It may be on a disk or a cloud drive that's off.");
                }
            }
        }
        // Two can swap their names, but not have the same one. What was already like that stays.
        let mut places = Vec::new();
        for (vault, entry) in self.entries() {
            let step = |action| plan.iter().find(|s| s.entry == entry.id && s.action == action);
            if step(Action::Delete).is_none() {
                let (name, home) = (step(Action::Rename), step(Action::Move));
                let (place, name) = (home.map_or(&vault.file.id, |s| &s.to), name.map_or(&entry.name, |s| &s.to));
                places.push((place, name.trim().to_ascii_lowercase(), step(Action::Rename).or(home).is_some()));
            }
        }
        places.sort();
        if let Some([(vault, name, _), _]) = places.array_windows().find(|[a, b]| (a.0, &a.1) == (b.0, &b.1) && (a.2 || b.2)) {
            bail!("Two entries would be named “{name}” in “{}”. Choose another name.", self.contents(vault)?.name);
        }
        Ok(())
    }

    /// What was allowed or is being asked about an entry goes with it to its new vault.
    pub(super) fn follow_moves(&mut self) {
        let homes: HashMap<_, _> = self.entries().map(|(vault, entry)| (entry.id.clone(), (vault.file.id.clone(), vault.name().to_string()))).collect();
        for grant in &mut self.grants {
            if let Some((home, _)) = grant.entry.as_ref().and_then(|id| homes.get(id)) {
                grant.vault = home.clone();
            }
        }
        let follow = |need: &mut Needed| {
            if let Some(home) = homes.get(&need.entry) {
                (need.vault, need.vault_name) = home.clone();
            }
        };
        self.plans.iter_mut().flat_map(|p| &mut p.needs).for_each(follow);
        for request in &mut self.requests {
            match &mut request.kind {
                RequestKind::Plan { needs, .. } => needs.iter_mut().for_each(follow),
                RequestKind::Access { vault, vault_name, entry: Some(entry), .. } => {
                    if let Some(home) = homes.get(entry) {
                        (*vault, *vault_name) = home.clone();
                    }
                }
                RequestKind::Credentials { vault, entry: Some(entry), .. } => *vault = homes.get(entry).map(|(home, _)| home.clone()).or(vault.take()),
                RequestKind::Key { keys, .. } => {
                    for key in keys {
                        if let Some(home) = homes.get(&key.entry) {
                            (key.vault, key.vault_name) = home.clone();
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

impl Hub {
    /// What the person tidies up in the app. Entries and vaults go by their ID.
    pub fn organize(&self, steps: &[Step]) -> Result<()> {
        let mut state = self.lock_state();
        if steps.iter().any(|s| s.action != Action::Delete) {
            state.needs_confirmation()?;
        }
        let mut plan = Vec::new();
        for Step { action, entry, to } in steps {
            let (vault, entry) = state.entry(entry).ok_or_else(|| Error("That entry isn't here any more.".into()))?;
            let to_name = if *action == Action::Move { state.contents(to)?.name.clone() } else { to.clone() };
            plan.push(Planned::new(*action, vault, entry, to.clone(), to_name));
        }
        plan.retain(|step| !step.is_done());
        if !plan.is_empty() {
            self.carry_out(&mut state, &plan)?;
        }
        drop(state);
        self.announce();
        Ok(())
    }

    /// Returns the name it has now.
    pub fn restore_entry(&self, vault: &str, id: &str) -> Result<String> {
        let mut state = self.lock_state();
        let name = state.vault(vault)?.change(&self.backups(), |contents| contents.restore(id))?;
        drop(state);
        self.announce();
        Ok(name)
    }

    /// Nobody can put it back any more, except from a backup.
    pub fn forget_entry(&self, vault: &str, id: &str) -> Result<()> {
        self.lock_state().vault(vault)?.change(&self.backups(), |contents| {
            contents.forget(id);
            Ok(())
        })?;
        self.announce();
        Ok(())
    }

    pub(super) fn organize_for(&self, caller: &Caller, steps: &[Step]) -> Result<Reply, Stop> {
        if steps.is_empty() {
            return stop("Say what to rename, move or delete.");
        }
        if steps.len() > MOST_STEPS {
            return stop(format!("That's too much to look at in one go. A plan can have {MOST_STEPS} steps at most."));
        }
        let plan = self.plan_for(caller, steps)?;
        let digest = digest(&(caller.agent, "organize", plan.iter().map(|s| (s.action, &s.entry, &s.to)).collect::<Vec<_>>()));
        let by_hand = self.agree(caller, &plan, &digest)?;
        // However long the plan is, it's one use. If the person has just said yes, it isn't even that.
        let first = &plan[0];
        let entry = Entry { id: if by_hand { String::new() } else { first.entry.clone() }, name: first.entry_name.clone(), ..Default::default() };
        self.begin(caller, &[Permit { vault: first.vault.clone(), entry, by_hand, by_night: false, by_plan: None }], &digest)?;
        let mut state = self.lock_state();
        self.carry_out(&mut state, &plan)?;
        for step in &plan {
            let home = if step.action == Action::Move { &step.to } else { &step.vault };
            state.record(caller.agent, home, &step.entry_name, &step.text(), "Saved");
        }
        drop(state);
        self.announce();
        let mut message = format!("Done: {}. Links and names from before go on working.", count(&plan));
        if plan.iter().any(|s| s.action == Action::Delete) {
            message += " The user can put back what was deleted for 30 days, in the app.";
        }
        Ok(Reply { message: Some(message), ..Default::default() })
    }

    /// Finds what each step is about, and asks the person to unlock whatever it needs.
    fn plan_for(&self, caller: &Caller, steps: &[Step]) -> Result<Vec<Planned>, Stop> {
        let mut state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        let mut plan = Vec::new();
        for step in steps {
            let id = loop {
                match state.find(&step.entry, caller.agent)? {
                    Found::Entry { entry, .. } => break entry.id.clone(),
                    Found::LockedVault { id, name } => state = self.wait_for_unlock(state, caller, Some((id, name)))?,
                    Found::Missing { .. } => return Err(state.missing(&step.entry).into()),
                }
            };
            let to = step.to.trim();
            let (to, to_name) = match step.action {
                Action::Rename => (to.to_string(), to.to_string()),
                Action::Delete => Default::default(),
                Action::Move => {
                    let found = match state.vaults_named(to)[..] {
                        [vault] => (vault.file.id.clone(), vault.name().to_string()),
                        [] => return Err(state.no_vault(to).into()),
                        _ => return stop(format!("More than one vault is named “{to}”. The user can change their names in the app.")),
                    };
                    state = self.wait_for_unlock(state, caller, Some(found.clone()))?;
                    found
                }
            };
            let Some((vault, entry)) = state.entry(&id) else { return stop(format!("“{}” isn't there any more.", step.entry)) };
            plan.push(Planned::new(step.action, vault, entry, to, to_name));
        }
        plan.retain(|step| !step.is_done());
        state.check(&plan)?;
        Ok(plan)
    }

    /// Returns once the agent may do all of it: true if the person has said yes to exactly this.
    fn agree(&self, caller: &Caller, plan: &[Planned], digest: &str) -> Result<bool, Stop> {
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
            state = self.wait_while_stopped(state, caller)?;
            let trust = state.trust(caller.who);
            let must_show_number = matches!(trust, Trust::Guess | Trust::Doubtful);
            let mut must_ask = false;
            for step in plan {
                let contents = state.contents(&step.vault)?;
                let Some(entry) = contents.entries.iter().find(|e| e.id == step.entry) else {
                    return stop(format!("“{}” isn't where it was. Look again and make another plan.", step.entry_name));
                };
                let may_change = |contents: &Contents, entry: &Entry| state.decide(contents, entry, agent, trust, Capability::Change);
                let decision = may_change(contents, entry);
                if decision == Decision::Never {
                    return stop(refusal(Capability::Change, &entry.name));
                }
                if step.action == Action::Move && may_change(state.contents(&step.to)?, &Entry::default()) == Decision::Never {
                    return stop(format!("The user's settings say you can't add anything to “{}”.", step.to_name));
                }
                // A name is easy to change back. Anything else is always for the person to say, whatever they allowed.
                let is_granted = !must_show_number && state.has_grant(agent, &step.vault, entry, Capability::Change, digest);
                must_ask |= step.action != Action::Rename || decision == Decision::Ask && !is_granted;
            }
            let is_agreed = state.grants.iter().any(|g| g.agent == agent && g.digest.as_deref() == Some(digest) && g.until > now());
            let program = caller.who.program.filter(|_| must_show_number && !caller.is_mute);
            if !must_ask || is_agreed && program.is_none() {
                return if caller.line.is_connected() { Ok(is_agreed) } else { stop("The agent stopped waiting.") };
            }
            if let Some(program) = program {
                return Err(self.ask_for_number(&mut state, caller, program));
            }
            if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| d == digest && *until > now()) {
                return stop(message.clone());
            }
            let id = self.ask(&mut state, caller.who, RequestKind::Organize { steps: plan.to_vec() }, digest.into())?;
            asked = Some(id.clone());
            state = self.pause(state, caller, &id)?;
        }
    }

    /// Does the whole plan, or says why it can't before anything changes.
    fn carry_out(&self, state: &mut State, plan: &[Planned]) -> Result<()> {
        // What other computers have just changed counts too.
        self.rescan(state);
        state.check(plan)?;
        let rules = state.settings().rules;
        let mut names: BTreeMap<&str, &str> = plan.iter().filter(|s| s.action == Action::Rename).map(|s| (s.entry.as_str(), s.to.as_str())).collect();
        let mut moves = Vec::new();
        for step in plan.iter().filter(|s| s.action == Action::Move) {
            let (from, to) = (state.contents(&step.vault)?, state.contents(&step.to)?);
            let was = from.entries.iter().find(|e| e.id == step.entry).expect("just checked").clone();
            let mut will_be = policy::moved(&rules, from, to, &was);
            will_be.leave(from);
            if let Some(name) = names.remove(step.entry.as_str()) {
                will_be.rename(name);
            }
            let old = state.old_versions(&step.entry).into_iter().map(|(_, fields)| fields).collect();
            moves.push(Moving { step, was, will_be, old });
        }
        self.save_plan(state, plan, &names, &moves)?;
        // Nobody thought of these when they allowed everything in the vault they go to.
        state.grants.retain(|g| g.entry.is_some() || g.digest.is_some() || !moves.iter().any(|m| m.step.to == g.vault));
        state.follow_moves();
        for moving in &moves {
            state.keep_old(&moving.step.entry, &moving.old);
        }
        // It has already happened. If this can't be saved now, it will be later.
        let _ = self.save_keyring(state);
        Ok(())
    }

    /// What moves is saved in its new vault before it leaves the old one, so nothing is lost if something goes wrong.
    fn save_plan(&self, state: &mut State, plan: &[Planned], names: &BTreeMap<&str, &str>, moves: &[Moving]) -> Result<()> {
        let backups = self.backups();
        let vaults: BTreeSet<_> = plan.iter().map(|s| &s.vault).chain(moves.iter().map(|m| &m.step.to)).collect();
        let mut arrived: Vec<&Planned> = Vec::new();
        let mut save = || {
            for vault in &vaults {
                let arriving = || moves.iter().filter(|m| m.step.to == **vault);
                state.vault(vault)?.change(&backups, |contents| {
                    contents.rename_entries(names);
                    arriving().for_each(|m| contents.receive(m.will_be.clone()));
                    Ok(())
                })?;
                arrived.extend(arriving().map(|m| m.step));
            }
            for vault in &vaults {
                state.vault(vault)?.change(&backups, |contents| {
                    for moving in moves.iter().filter(|m| m.step.vault == **vault) {
                        if contents.take(&moving.step.entry).as_ref() != Some(&moving.was) {
                            bail!("Someone else has just changed “{}”.", moving.was.name);
                        }
                    }
                    plan.iter().filter(|s| s.action == Action::Delete && s.vault == **vault).for_each(|s| contents.delete(&s.entry));
                    Ok(())
                })?;
                arrived.retain(|step| step.vault != **vault);
            }
            Ok(())
        };
        let Err(Error(problem)) = save() else { return Ok(()) };
        // Whatever couldn't leave its vault stays only there.
        for step in arrived {
            let _ = state.vault(&step.to).and_then(|vault| {
                vault.change(&backups, |contents| {
                    contents.take(&step.entry);
                    Ok(())
                })
            });
        }
        bail!("{problem} Look at how everything is before trying again.")
    }

    /// Another computer may have changed an entry where it was, without knowing that it had moved. Then it's in two vaults,
    /// and the last change goes to where it is now. True if there was any.
    pub(super) fn join_moved(&self, state: &mut State) -> bool {
        let mut found: BTreeMap<&str, Vec<(&Vault, &Entry)>> = BTreeMap::new();
        for (vault, entry) in state.entries() {
            found.entry(&entry.id).or_default().push((vault, entry));
        }
        let mut twins = Vec::new();
        for pair in found.values_mut().filter(|places| places.len() == 2) {
            // Each move leaves one more vault behind.
            pair.sort_by_key(|(_, entry)| entry.homes.len());
            let [(old_vault, old), (new_vault, new)] = pair[..] else { continue };
            let [Some(from), Some(to)] = [old_vault, new_vault].map(|v| v.open.as_ref().map(|o| &o.contents)) else { continue };
            if old.homes.len() == new.homes.len() || !std::iter::once(&from.name).chain(&from.former).any(|name| new.was_in(name)) {
                continue;
            }
            let latest = (old.changed > new.changed).then(|| {
                let moved = policy::moved(&state.settings().rules, from, to, old);
                Entry { name: new.name.clone(), careful: old.careful.or(new.careful), ..moved }
            });
            twins.push((old_vault.file.id.clone(), new_vault.file.id.clone(), new.id.clone(), latest));
        }
        let backups = self.backups();
        let mut has_joined = false;
        for (from, to, id, latest) in twins {
            let saved = latest.map_or(Ok(()), |latest| state.vault(&to)?.change(&backups, |contents| contents.put(latest)));
            has_joined |= saved.and_then(|_| state.vault(&from)?.change(&backups, |contents| Ok(contents.take(&id)))).is_ok();
        }
        has_joined
    }
}
