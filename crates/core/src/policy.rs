//! Decides whether an agent may do something. The most exact choice wins:
//!
//! 1. This agent with this entry.
//! 2. What the entry says, or what the vault says about this agent. If both do, the stricter.
//! 3. What the vault says for everyone, or what the settings say about this agent. If both do, the stricter.
//! 4. What the settings say for everyone.
//! 5. Ask, except reading values directly, which is off until someone turns it on. The permissions that came later follow
//!    the ones there were: deleting is off if sending is, and Git and SSH are off if commands can't have the key. Whoever
//!    may read the key can do anything with it, so it isn't asked, and neither is bringing code if it may read.
//!
//! What's always allowed to one agent is only for whoever is known to be that agent. What's always allowed to everyone is
//! only for this computer: an agent in a server asks, unless the person allowed it to that server.
//!
//! In an entry that's handled with care, whatever could do harm asks where this says “always”. What the person allowed by
//! its address or exactly as it is still goes through.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::{
    model::{Access, Capability, Contents, Decision, Entry},
    peer::{Trust, claimed, unverified},
};

/// What applies to every vault that doesn't say otherwise.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Rules {
    pub access: Access,
    /// Exceptions for one agent, by name.
    pub agents: BTreeMap<String, Access>,
}

pub fn decide(rules: &Rules, vault: &Contents, entry: &Entry, agent: &str, trust: Trust, capability: Capability) -> Decision {
    let decision = choice(rules, vault, entry, agent, trust, capability);
    if entry.is_careful() && capability.needs_care() { stricter(decision, Decision::Ask) } else { decision }
}

fn choice(rules: &Rules, vault: &Contents, entry: &Entry, agent: &str, trust: Trust, capability: Capability) -> Decision {
    let all = |access: &Access| access.get(&capability).copied();
    let everyone = |access: &Access| all(access).map(|decision| if trust == Trust::Remote { stricter(decision, Decision::Ask) } else { decision });
    let is_sure = is_sure(trust, capability);
    let one = |agents: &BTreeMap<String, Access>| {
        // Whoever says it's an agent and can't prove it gets its limits, but not its freedom.
        let limits = || agents.get(claimed(agent)?).and_then(all).filter(|limit| *limit != Decision::Always);
        let own = agents.get(agent).and_then(all).map(|own| if is_sure { own } else { stricter(own, Decision::Ask) });
        own.or_else(limits)
    };
    let either = |a: Option<Decision>, b: Option<Decision>| a.zip(b).map(|(a, b)| stricter(a, b)).or(a).or(b);
    one(&entry.agents)
        .or_else(|| either(everyone(&entry.access), one(&vault.agents)))
        .or_else(|| either(everyone(&vault.access), one(&rules.agents)))
        .or_else(|| everyone(&rules.access))
        .unwrap_or_else(|| {
            let now = |other: Capability| decide(rules, vault, entry, agent, trust, other);
            let wider = match capability {
                Capability::Delete => Capability::Send,
                git if git.is_git() => Capability::Run,
                Capability::See => return Decision::Never,
                _ => return Decision::Ask,
            };
            if now(wider) == Decision::Never {
                Decision::Never
            } else if now(Capability::See) == Decision::Always || capability == Capability::Pull && now(Capability::Fetch) == Decision::Always {
                Decision::Always
            } else {
                Decision::Ask
            }
        })
}

/// Whether what's always allowed to one agent is for whoever this is.
pub fn is_sure(trust: Trust, capability: Capability) -> bool {
    match trust {
        Trust::Verified => true,
        // Someone could still get into a program that lets others in, or into a server, so it has to ask for the values themselves.
        Trust::Confirmed | Trust::Remote => capability != Capability::See,
        Trust::Doubtful | Trust::Guess => false,
        // Any program with that name, and the person was told.
        Trust::Unknown => true,
    }
}

/// Whether the person said that an agent can always do exactly this, where it would have to ask.
pub fn allows_only(entry: &Entry, agent: &str, trust: Trust, capability: Capability, what: &str) -> bool {
    is_sure(trust, capability) && entry.only.iter().any(|only| only.agent == agent && only.capability == capability && only.what == what)
}

/// Someone turned this off for this agent in particular, so what the entry says about some requests isn't for it.
pub fn is_barred(rules: &Rules, vault: &Contents, entry: &Entry, agent: &str, capability: Capability) -> bool {
    [&entry.agents, &vault.agents, &rules.agents].iter().any(|agents| {
        let access = agents.get(agent).or_else(|| agents.get(claimed(agent)?));
        access.is_some_and(|access| access.get(&capability) == Some(&Decision::Never))
    })
}

/// Entries an agent can't use in any way aren't mentioned to it.
pub fn is_visible(rules: &Rules, vault: &Contents, entry: &Entry, agent: &str) -> bool {
    Capability::ALL.iter().filter(|c| **c != Capability::Elsewhere).any(|c| decide(rules, vault, entry, agent, Trust::Verified, *c) != Decision::Never)
}

/// An entry as it has to be in another vault so that nobody can do more with it there, or less.
pub fn moved(rules: &Rules, from: &Contents, to: &Contents, entry: &Entry) -> Entry {
    use Capability::*;
    // The person may stop handling it with care later, and nobody should be able to do more then either.
    let before = [None, entry.careful].map(|careful| Entry { access: entry.access.clone(), agents: entry.agents.clone(), careful, ..Default::default() });
    let mut moved = before.clone();
    let named = [&entry.agents, &from.agents, &to.agents, &rules.agents].into_iter().flat_map(|agents| agents.keys());
    let agents: BTreeSet<_> = named.flat_map(|name| [name.clone(), unverified(name)]).collect();
    // First everyone, who is whoever has no rules of its own. And in this order, because some permissions follow others.
    for agent in std::iter::once("").chain(agents.iter().map(String::as_str)) {
        for capability in [See, Fetch, Send, Run, Delete, Elsewhere, Pull, Push, Login, Sign, Code, Change] {
            let decisions = |vault, entries: &[Entry; 2]| {
                let trusts = [Trust::Verified, Trust::Confirmed, Trust::Guess, Trust::Remote];
                entries.each_ref().map(|entry| trusts.map(|trust| decide(rules, vault, entry, agent, trust, capability)))
            };
            let wanted = decisions(from, &before);
            let usual = wanted[0][0];
            // Some can only do it because they can read the key. That isn't for everyone, so if it has to be said, it asks.
            for decision in [usual, wanted.as_flattened().iter().fold(usual, |a, b| stricter(a, *b))] {
                if decisions(to, &moved) == wanted {
                    break;
                }
                for entry in &mut moved {
                    let access = if agent.is_empty() { &mut entry.access } else { entry.agents.entry(agent.into()).or_default() };
                    access.insert(capability, decision);
                }
            }
        }
    }
    let [Entry { access, agents, .. }, _] = moved;
    Entry { access, agents, ..entry.clone() }
}

fn stricter(a: Decision, b: Decision) -> Decision {
    use Decision::*;
    match (a, b) {
        (Never, _) | (_, Never) => Never,
        (Ask, _) | (_, Ask) => Ask,
        _ => Always,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Access, Capability::*};
    use Decision::*;

    #[test]
    fn the_most_exact_choice_wins() {
        let access = |d: Option<Decision>| d.map(|d| Access::from([(Run, d)])).unwrap_or_default();
        // vault, vault + agent, entry, entry + agent => result
        for (vault_all, vault_agent, entry_all, entry_agent, expected) in [
            (None, None, None, None, Ask),
            (Some(Always), None, None, None, Always),
            (Some(Never), None, Some(Always), None, Always),
            (Some(Never), Some(Always), None, None, Always),
            (Some(Always), Some(Never), Some(Always), None, Never),
            (Some(Always), Some(Always), Some(Never), None, Never),
            (Some(Always), Some(Always), Some(Ask), None, Ask),
            (Some(Never), Some(Never), Some(Never), Some(Always), Always),
            (Some(Always), Some(Always), Some(Always), Some(Never), Never),
        ] {
            let mut vault = Contents::new("V");
            let mut entry = Entry::new("E");
            vault.access = access(vault_all);
            vault.agents.insert("Codex".into(), access(vault_agent));
            entry.access = access(entry_all);
            entry.agents.insert("Codex".into(), access(entry_agent));
            assert_eq!(decide(&Rules::default(), &vault, &entry, "Codex", Trust::Verified, Run), expected);
        }
        for (allowed, expected) in [(Always, Ask), (Ask, Ask), (Never, Never)] {
            let (vault, mut entry) = (Contents::new("V"), Entry::new("E"));
            entry.agents.insert("Codex".into(), access(Some(allowed)));
            assert_eq!(decide(&Rules::default(), &vault, &entry, "Codex (unverified)", Trust::Confirmed, Run), expected);
            entry.agents.insert("Codex (unverified)".into(), access(Some(Always)));
            assert_eq!(decide(&Rules::default(), &vault, &entry, "Codex (unverified)", Trust::Confirmed, Run), Always);
        }
        // “Always” needs to know who it is, and nobody else loses anything.
        let (vault, mut entry) = (Contents::new("V"), Entry::new("E"));
        entry.agents = [("Gemini".into(), Access::from([(Run, Always), (See, Always), (Send, Never)]))].into();
        entry.access = access(Some(Always));
        for (agent, trust, expected) in [
            ("Gemini", Trust::Guess, [Ask, Ask, Never]),
            ("Gemini", Trust::Confirmed, [Always, Ask, Never]),
            ("Gemini", Trust::Verified, [Always, Always, Never]),
            ("node", Trust::Unknown, [Always, Never, Ask]),
        ] {
            assert_eq!([Run, See, Send].map(|c| decide(&Rules::default(), &vault, &entry, agent, trust, c)), expected, "{agent} {trust:?}");
        }
        // What everyone can do in this computer isn't for those in another one, and what they can't do is.
        let (vault, mut entry) = (Contents::new("V"), Entry::new("E"));
        let rules = Rules { access: [(See, Always), (Sign, Always)].into(), ..Default::default() };
        let mut far = Contents { access: [(Fetch, Always), (Send, Never)].into(), ..Contents::new("V") };
        entry.access = access(Some(Always));
        let now = |vault: &Contents, entry: &Entry, c| decide(&rules, vault, entry, "my-server", Trust::Remote, c);
        assert_eq!([Run, Fetch, Send, See, Sign, Pull].map(|c| now(&far, &entry, c)), [Ask, Ask, Never, Ask, Ask, Ask]);
        entry.agents.insert("my-server".into(), [(Run, Always), (See, Always)].into());
        far.agents.insert("my-server".into(), [(Sign, Always)].into());
        assert_eq!([Run, See, Fetch, Sign].map(|c| now(&far, &entry, c)), [Always, Ask, Ask, Always]);

        entry = Entry::new("E");
        assert_eq!(decide(&Rules::default(), &vault, &entry, "Codex", Trust::Verified, See), Never);
        assert!(is_visible(&Rules::default(), &vault, &entry, "Codex"));
        // Deleting always asks until someone says something about it, but not if it can't even send.
        entry.access = [(Send, Always), (Run, Always)].into();
        let now = |entry: &Entry, c| decide(&Rules::default(), &vault, entry, "Codex", Trust::Verified, c);
        assert_eq!([Send, Delete, Pull, Push].map(|c| now(&entry, c)), [Always, Ask, Ask, Ask]);
        entry.access.insert(Fetch, Always);
        assert_eq!([Delete, Pull, Push, Login, Sign].map(|c| now(&entry, c)), [Ask, Always, Ask, Ask, Ask]);
        entry.access.insert(See, Always);
        assert_eq!([Delete, Pull, Push, Login, Sign].map(|c| now(&entry, c)), [Always; 5]);
        entry.access = [Fetch, Send, Run, Change, Code].map(|c| (c, Never)).into();
        assert_eq!([Delete, Push, Login, Sign].map(|c| now(&entry, c)), [Never; 4]);
        assert!(!is_visible(&Rules::default(), &vault, &entry, "Codex"));
    }

    #[test]
    fn moving_changes_nothing() {
        // Always the same numbers, so it fails every time or never.
        let mut seed = 7u64;
        let mut roll = |sides: u64| {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) % sides
        };
        let names = ["Codex", "Codex (unverified)", "Gemini", "node"];
        let (mut same, mut stricter_now) = (0, 0);
        for round in 0..3000 {
            let mut access =
                |most: u64| -> Access { (0..roll(most)).map(|_| (Capability::ALL[roll(12) as usize], [Ask, Always, Never][roll(3) as usize])).collect() };
            let agents = |access: &mut dyn FnMut(u64) -> Access| -> BTreeMap<String, Access> { names.map(|n| (n.to_string(), access(3))).into() };
            let rules = Rules { access: access(5), agents: agents(&mut access) };
            let mut vault = |name: &str| Contents { access: access(5), agents: agents(&mut access), ..Contents::new(name) };
            let (from, to) = (vault("From"), vault("To"));
            let entry = Entry { access: access(4), agents: agents(&mut access), careful: [None, Some(true)][round % 2], ..Entry::new("E") };
            let after = moved(&rules, &from, &to, &entry);
            assert_eq!(after.careful, entry.careful);
            let without_care = |entry: &Entry| Entry { careful: None, ..entry.clone() };
            for (entry, after) in [(without_care(&entry), without_care(&after)), (entry, after)] {
                for agent in names.iter().chain(&["", "Gemini (unverified)", "Someone else"]) {
                    for capability in Capability::ALL {
                        let trusts = [Trust::Verified, Trust::Confirmed, Trust::Unknown, Trust::Guess, Trust::Doubtful];
                        let [was, is] =
                            [(&from, &entry), (&to, &after)].map(|(vault, entry)| trusts.map(|trust| decide(&rules, vault, entry, agent, trust, capability)));
                        assert!(was.iter().zip(&is).all(|(was, is)| stricter(*was, *is) == *is), "{round} {agent} {capability:?}: {was:?} {is:?}");
                        (same, stricter_now) = (same + u32::from(was == is), stricter_now + u32::from(was != is));
                    }
                }
            }
        }
        assert!(stricter_now * 100 < same, "{stricter_now} of {same}");
        // It says nothing that the new vault already says.
        let (mut from, to, entry) = (Contents::new("From"), Contents::new("To"), Entry::new("E"));
        assert_eq!(moved(&Rules::default(), &from, &to, &entry), entry);
        from.access = [(Run, Never)].into();
        assert_eq!(moved(&Rules::default(), &from, &to, &entry).access, [(Run, Never)].into(), "the rest follows");
    }

    #[test]
    fn what_needs_care_always_asks() {
        let vault = Contents::new("V");
        let mut entry = Entry::new("E");
        let decisions = |entry: &Entry| Capability::ALL.map(|c| decide(&Rules::default(), &vault, entry, "Codex", Trust::Verified, c));
        for (is_careful, everything) in [(false, [Always; 12]), (true, [Always, Ask, Ask, Ask, Always, Ask, Ask, Ask, Ask, Always, Always, Ask])] {
            entry.careful = Some(is_careful);
            entry.access = Capability::ALL.map(|c| (c, Always)).into();
            assert_eq!(decisions(&entry), everything);
            // It doesn't allow anything that wasn't.
            entry.access = Capability::ALL.map(|c| (c, Never)).into();
            assert_eq!(decisions(&entry), [Never; 12]);
        }
        // Whoever may read the key can do anything with it, but here that asks too.
        entry.access = [(See, Always)].into();
        assert_eq!([Pull, Push, See].map(|c| decide(&Rules::default(), &vault, &entry, "Codex", Trust::Verified, c)), [Ask; 3]);
        entry.agents = [("Codex".into(), [(Send, Always), (Fetch, Always)].into())].into();
        assert_eq!([Fetch, Send, Delete].map(|c| decide(&Rules::default(), &vault, &entry, "Codex", Trust::Verified, c)), [Always, Ask, Ask]);
    }
}
