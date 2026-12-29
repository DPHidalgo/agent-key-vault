//! Decides whether an agent may do something. The most exact choice wins:
//!
//! 1. This agent with this entry.
//! 2. The stricter of what the entry says and what the vault says about this agent, if both do.
//! 3. Whichever of those two is set.
//! 4. What the vault says for everyone.
//! 5. Ask, except reading values directly, which is off until someone turns it on.

use crate::model::{Capability, Contents, Decision, Entry};

pub fn default_for(capability: Capability) -> Decision {
    if capability == Capability::See { Decision::Never } else { Decision::Ask }
}

pub fn decide(vault: &Contents, entry: &Entry, agent: &str, capability: Capability) -> Decision {
    if let Some(decision) = entry.agents.get(agent).and_then(|a| a.get(&capability)) {
        return *decision;
    }
    let for_entry = entry.access.get(&capability).copied();
    let for_agent = vault.agents.get(agent).and_then(|a| a.get(&capability)).copied();
    match (for_entry, for_agent) {
        (Some(a), Some(b)) => stricter(a, b),
        (Some(one), None) | (None, Some(one)) => one,
        (None, None) => vault.access.get(&capability).copied().unwrap_or_else(|| default_for(capability)),
    }
}

/// Entries an agent can't use in any way aren't mentioned to it.
pub fn is_visible(vault: &Contents, entry: &Entry, agent: &str) -> bool {
    use Capability::*;
    [Fetch, Send, Run, Change, See].iter().any(|c| decide(vault, entry, agent, *c) != Decision::Never)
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
            assert_eq!(decide(&vault, &entry, "Codex", Run), expected);
        }
        let (vault, mut entry) = (Contents::new("V"), Entry::new("E"));
        assert_eq!(decide(&vault, &entry, "Codex", See), Never);
        assert!(is_visible(&vault, &entry, "Codex"));
        entry.access = [Fetch, Send, Run, Change].map(|c| (c, Never)).into();
        assert!(!is_visible(&vault, &entry, "Codex"));
    }
}
