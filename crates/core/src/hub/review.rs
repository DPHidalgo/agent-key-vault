//! Going over the vaults: what doesn't work, what's repeated, what nobody uses and what lets agents do too much. It only
//! says so. Agents hear about the entries they can see, and nothing that would let them find out a value.

use super::{
    agents::{Caller, Stop},
    who::at_most,
    *,
};
use crate::proto::{Finding, Flagged, Problem, Reply};

const UNCHECKED: u64 = 30 * DAY;

/// The files and secrets of an entry that have something in them.
fn hidden(entry: &Entry) -> impl Iterator<Item = &Field> {
    entry.fields.iter().filter(|f| f.kind != FieldKind::Text && !f.value.is_empty())
}

/// When it stops working, if it has already or will soon, and the lines that did. What renews itself can wait.
fn expiry(entry: &Entry, soon: u64) -> Option<(u64, Vec<String>)> {
    if completed(entry).renew.is_some() || entry.delete_expired {
        return None;
    }
    // Lines with their own date have temporary tokens, which are always about to expire.
    let over: Vec<_> = entry.fields.iter().filter(|f| f.expires != 0 && f.expires <= now()).collect();
    let own = entry.is_expired(soon).then_some(entry.expires);
    let time = over.iter().map(|f| f.expires).chain(own).min()?;
    Some((time, over.into_iter().map(|f| f.name.clone()).collect()))
}

/// The keys of an entry in a way that they can be compared, with their lines.
fn keys_of(entry: &Entry, is_agent: bool) -> Vec<(String, String)> {
    let is_address = |value: &str| value.split_once('@').is_some_and(|(name, host)| host.contains('.') && !name.contains([':', '/', ' ']));
    let mut keys = Vec::new();
    for field in hidden(entry) {
        // Many files that aren't text have a key inside, such as a `.p12`.
        let Some(text) = field.plain_copy() else {
            if field.kind == FieldKind::File && String::from_utf8(field.bytes()).is_err() {
                keys.push((digest(&field.value), field.name.clone()));
            }
            continue;
        };
        let text = text.trim();
        // An agent could save its guesses in an entry, and see here if one of them is right.
        if leaks::is_distinctive(text) && !is_address(text) && !(is_agent && leaks::can_be_guessed(text)) {
            keys.push((digest(&text), field.name.clone()));
        }
    }
    // The same SSH key can be written in several ways.
    if let (Some(public), Some((field, _))) = (ssh::public(entry), entry.ssh_key()) {
        keys.push((digest(&public), field.name.clone()));
    }
    keys
}

/// Whether it has something that goes somewhere, and nobody has said where. Most files don't go anywhere, and neither do
/// private keys unless they're for SSH or for signing requests.
fn has_no_place(entry: &Entry) -> bool {
    let signs = || entry.ssh_key().is_some() || services::sign_of(entry, "").is_some() || completed(entry).renew.is_some();
    entry.hosts.is_empty() && hidden(entry).any(|f| if f.is_private_key() { signs() } else { f.kind == FieldKind::Secret })
}

/// Where the service that it seems to be for lives.
fn places_for(entry: &Entry) -> Vec<String> {
    if entry.ssh_key().is_some() {
        return crate::ssh::named(&entry.name).map(String::from).into_iter().collect();
    }
    let by_value = |f: &Field| services::recognize(&f.value, "").or_else(|| services::recognize("", &format!("{} {}", entry.name, f.name)));
    let known = services::of_entry(entry).or_else(|| hidden(entry).find_map(by_value));
    known.iter().flat_map(|s| s.hosts).map(|host| host.to_string()).collect()
}

/// Whether Git or SSH could use it.
fn has_git(entry: &Entry) -> bool {
    entry.ssh_key().is_some() || entry.hosts.iter().any(|host| ["git", "bitbucket", "codeberg", "azure"].iter().any(|word| host.contains(word)))
}

impl State {
    /// The agents with permissions of their own for an entry.
    fn agents_of(&self, contents: &Contents, entry: &Entry) -> BTreeSet<String> {
        [&entry.agents, &contents.agents, &self.settings().rules.agents].into_iter().flat_map(|agents| agents.keys().cloned()).collect()
    }

    /// What an agent can do without asking that could do harm. An empty `agent` is anyone.
    fn harm(&self, contents: &Contents, entry: &Entry, agent: &str, trust: Trust) -> Vec<Capability> {
        let is_free = |c: Capability| self.decide(contents, entry, agent, trust, c) == Decision::Always;
        if hidden(entry).next().is_none() {
            return vec![];
        }
        // Whoever can read the key can do everything else with it.
        if is_free(Capability::See) {
            return vec![Capability::See];
        }
        Capability::ALL.into_iter().filter(|c| c.needs_care() && (!c.is_git() || has_git(entry)) && is_free(*c)).collect()
    }

    /// Whether some agent can do harm with it without asking.
    pub(super) fn is_loose(&self, vault: &Vault, entry: &Entry) -> bool {
        let contents = &vault.open.as_ref().expect("it has entries").contents;
        let mut agents = self.agents_of(contents, entry).into_iter().chain([String::new()]);
        agents.any(|agent| !self.harm(contents, entry, &agent, at_most(&agent)).is_empty())
    }
}

/// What whoever wants to know can see.
struct Review<'a> {
    state: &'a State,
    /// Nil for the person, who sees everything.
    who: Option<&'a Agent>,
    seen: Vec<(&'a Contents, &'a Entry)>,
}

/// The entries something is true for, by their position, each with the lines it's about.
type Places = BTreeMap<usize, BTreeSet<String>>;

impl<'a> Review<'a> {
    fn new(state: &'a State, who: Option<&'a Agent>) -> Self {
        let open = state.vaults.iter().filter_map(|v| v.open.as_ref()).map(|o| &o.contents);
        let seen = open.flat_map(|contents| contents.entries.iter().map(move |entry| (contents, entry)));
        Review { state, who, seen: seen.filter(|(contents, entry)| who.is_none_or(|who| state.is_visible(contents, entry, &who.name))).collect() }
    }

    fn flag(&self, position: usize) -> Flagged {
        let (contents, entry) = self.seen[position];
        let id = if self.who.is_none() { entry.id.clone() } else { String::new() };
        Flagged { vault: contents.name.clone(), name: entry.name.clone(), id, ..Default::default() }
    }

    /// The entries where `look` finds something, and what it says about them.
    fn each(&self, problem: Problem, look: impl Fn(&Entry) -> Option<Flagged>) -> Finding {
        let entries = self.seen.iter().enumerate().filter_map(|(position, (_, entry))| {
            let Flagged { vault, name, id, .. } = self.flag(position);
            Some(Flagged { vault, name, id, ..look(entry)? })
        });
        Finding { problem, agent: String::new(), capabilities: vec![], entries: entries.collect() }
    }

    fn copies(&self) -> impl Iterator<Item = Finding> {
        let mut places = BTreeMap::<String, Places>::new();
        for (position, (_, entry)) in self.seen.iter().enumerate() {
            for (key, field) in keys_of(entry, self.who.is_some()) {
                places.entry(key).or_default().entry(position).or_default().insert(field);
            }
        }
        // A login with several lines is one thing that's repeated, not one for each line.
        let mut copies = BTreeMap::<Vec<usize>, Places>::new();
        for place in places.into_values().filter(|place| place.len() > 1) {
            let same = copies.entry(place.keys().copied().collect()).or_default();
            for (position, fields) in place {
                same.entry(position).or_default().extend(fields);
            }
        }
        copies.into_values().map(|same| {
            let flagged = |(position, fields): (usize, BTreeSet<String>)| {
                let time = self.state.last_use(&self.seen[position].1.id).unwrap_or_default();
                Flagged { fields: fields.into_iter().collect(), time, ..self.flag(position) }
            };
            Finding { problem: Problem::Same, agent: String::new(), capabilities: vec![], entries: same.into_iter().map(flagged).collect() }
        })
    }

    /// The person hears about anyone, and about what some agents can do besides. An agent, only about itself.
    fn loose(&self) -> impl Iterator<Item = Finding> {
        let mut loose = BTreeMap::<(String, Vec<Capability>), Vec<Flagged>>::new();
        for (position, (contents, entry)) in self.seen.iter().enumerate() {
            let mut add = |agent: String, harm: Vec<Capability>| {
                if !harm.is_empty() {
                    loose.entry((agent, harm)).or_default().push(self.flag(position));
                }
            };
            if let Some(who) = self.who {
                add(String::new(), self.state.harm(contents, entry, &who.name, self.state.trust(who)));
                continue;
            }
            let anyone = self.state.harm(contents, entry, "", Trust::Verified);
            if !anyone.contains(&Capability::See) {
                for agent in self.state.agents_of(contents, entry) {
                    let mut harm = self.state.harm(contents, entry, &agent, at_most(&agent));
                    harm.retain(|c| !anyone.contains(c));
                    add(agent, harm);
                }
            }
            add(String::new(), anyone);
        }
        loose.into_iter().map(|((agent, capabilities), entries)| Finding { problem: Problem::Loose, agent, capabilities, entries })
    }

    fn findings(&self) -> Vec<Finding> {
        let soon = now() + self.state.settings().expiry_days as u64 * DAY;
        let checked = |entry: &Entry| entry.tested.as_ref().map_or(0, |tested| tested.time);
        let refused = |entry: &Entry| entry.tested.clone().filter(|tested| tested.verdict == Verdict::Fails);
        let is_empty = |entry: &Entry| entry.fields.iter().all(|f| f.value.is_empty());
        let is_old = |entry: &Entry| can_check(entry) && refused(entry).is_none() && checked(entry) + UNCHECKED < now();
        let is_unclear = |entry: &Entry| entry.description.trim().is_empty() && entry.instructions.trim().is_empty();
        let nothing = Flagged::default;

        let mut findings = vec![
            self.each(Problem::Refused, |e| refused(e).map(|tested| Flagged { time: tested.time, detail: tested.detail, ..nothing() })),
            self.each(Problem::Expired, |e| expiry(e, soon).map(|(time, fields)| Flagged { time, fields, ..nothing() })),
        ];
        findings.extend(self.copies());
        findings.extend(self.loose());
        findings.extend([
            self.each(Problem::Nowhere, |e| has_no_place(e).then(|| Flagged { hosts: places_for(e), ..nothing() })),
            self.each(Problem::Unused, |e| self.state.unused_since(&e.id).filter(|_| !is_empty(e)).map(|time| Flagged { time, ..nothing() })),
            self.each(Problem::Undescribed, |e| is_unclear(e).then(nothing)),
            self.each(Problem::Empty, |e| is_empty(e).then(nothing)),
            self.each(Problem::Unchecked, |e| is_old(e).then(|| Flagged { time: checked(e), ..nothing() })),
        ]);
        findings.retain(|finding| !finding.entries.is_empty());
        findings
    }
}

impl Hub {
    /// What could be better in the vaults that are open.
    pub fn review(&self) -> Result<Vec<Finding>> {
        let mut state = self.lock_state();
        state.keyring()?;
        Ok(Review::new(&state, None).findings())
    }

    pub(super) fn review_for(&self, caller: &Caller, all: bool) -> Result<Reply, Stop> {
        let state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        let mut review = Review::new(&state, Some(caller.who));
        let seen = review.seen.len();
        if let Some(needed) = state.needed_by(caller).filter(|_| !all) {
            review.seen.retain(|(_, entry)| needed.contains(entry.id.as_str()));
        }
        let outside = seen - review.seen.len();
        Ok(Reply { findings: Some(review.findings()), locked: state.locked(), outside, ..Default::default() })
    }
}
