//! Decides whether an agent may do something. The most exact choice wins:
//!
//! 1. This agent with this entry.
//! 2. What the entry says, or what the vault says about this agent. If both do, the stricter.
//! 3. What the vault says for everyone, or what the settings say about this agent. If both do, the stricter.
//! 4. What the settings say for everyone.
//! 5. Ask, except reading values directly, which is off until someone turns it on.
//!
//! What's always allowed to one agent is only for whoever is known to be that agent.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    model::{Access, Capability, Contents, Decision, Entry},
    peer::{Trust, claimed},
};

/// What applies to every vault that doesn't say otherwise.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Rules {
    pub access: Access,
    /// Exceptions for one agent, by name.
    pub agents: BTreeMap<String, Access>,
}

pub fn default_for(capability: Capability) -> Decision {
    if capability == Capability::See { Decision::Never } else { Decision::Ask }
}

pub fn decide(rules: &Rules, vault: &Contents, entry: &Entry, agent: &str, trust: Trust, capability: Capability) -> Decision {
    let all = |access: &Access| access.get(&capability).copied();
    let is_sure = match trust {
        Trust::Verified => true,
        // Someone could still get into a program that lets others in, so it has to ask for the values themselves.
        Trust::Confirmed => capability != Capability::See,
        Trust::Doubtful | Trust::Guess => false,
        // Any program with that name, and the person was told.
        Trust::Unknown => true,
    };
    let one = |agents: &BTreeMap<String, Access>| {
        // Whoever says it's an agent and can't prove it gets its limits, but not its freedom.
        let limits = || agents.get(claimed(agent)?).and_then(all).filter(|limit| *limit != Decision::Always);
        let own = agents.get(agent).and_then(all).map(|own| if is_sure { own } else { stricter(own, Decision::Ask) });
        own.or_else(limits)
    };
    let either = |a: Option<Decision>, b: Option<Decision>| a.zip(b).map(|(a, b)| stricter(a, b)).or(a).or(b);
    one(&entry.agents)
        .or_else(|| either(all(&entry.access), one(&vault.agents)))
        .or_else(|| either(all(&vault.access), one(&rules.agents)))
        .or_else(|| all(&rules.access))
        .unwrap_or_else(|| default_for(capability))
}

/// Entries an agent can't use in any way aren't mentioned to it.
pub fn is_visible(rules: &Rules, vault: &Contents, entry: &Entry, agent: &str) -> bool {
    Capability::ALL.iter().filter(|c| **c != Capability::Elsewhere).any(|c| decide(rules, vault, entry, agent, Trust::Verified, *c) != Decision::Never)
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
        let (vault, mut entry) = (Contents::new("V"), Entry::new("E"));
        assert_eq!(decide(&Rules::default(), &vault, &entry, "Codex", Trust::Verified, See), Never);
        assert!(is_visible(&Rules::default(), &vault, &entry, "Codex"));
        entry.access = [Fetch, Send, Run, Change, Code].map(|c| (c, Never)).into();
        assert!(!is_visible(&Rules::default(), &vault, &entry, "Codex"));
    }
}
