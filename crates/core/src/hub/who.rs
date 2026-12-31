//! Knowing who is asking. Some agents prove it with their signature. The others show a number, and the person says which
//! one they see: a script that only uses an agent's name has no chat to show it in.

use super::*;
use crate::{
    peer::{Added, best_trust, check_name, is_away, known_agents},
    programs::{self, Candidate},
    proof::Program,
};

/// Also ends when the program closes and when the app is locked.
const SESSION_LASTS: u64 = 12 * 60 * MINUTE;
const MOST_STRANGERS: usize = 10;

/// A program that the person has said is an agent.
pub(super) struct Session {
    agent: String,
    file: String,
    program: Program,
    since: u64,
    until: u64,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Connected {
    pub agent: String,
    pub file: String,
    pub since: u64,
    pub until: u64,
}

/// The name of an agent, and the most that can be known about whoever uses it.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Known {
    pub name: String,
    pub trust: Trust,
}

/// The most that whoever has this name could prove.
pub(super) fn at_most(agent: &str) -> Trust {
    if is_away(agent) { Trust::Remote } else { Trust::Verified }
}

impl State {
    fn is_confirmed(&self, who: &Agent) -> bool {
        who.program.is_some_and(|program| self.sessions.iter().any(|s| s.program == program && s.agent == who.name && s.until > now()))
    }

    /// How sure it is right now that an agent is who it says.
    pub(super) fn trust(&self, who: &Agent) -> Trust {
        match who.trust {
            Trust::Verified if !self.settings().check_all || self.is_confirmed(who) => Trust::Verified,
            Trust::Unknown => Trust::Unknown,
            _ if self.is_confirmed(who) => Trust::Confirmed,
            Trust::Verified => Trust::Guess,
            other => other,
        }
    }

    /// Remembers programs that aren't agents, in case the person wants to say that one is.
    pub(super) fn note_stranger(&mut self, who: &Agent) {
        if who.trust == Trust::Unknown && !who.file.is_empty() && self.strangers.first() != Some(&who.file) {
            self.strangers.retain(|file| *file != who.file);
            self.strangers.insert(0, who.file.clone());
            self.strangers.truncate(MOST_STRANGERS);
        }
    }

    /// Whether any of them was over.
    pub(super) fn end_sessions(&mut self) -> bool {
        let before = self.sessions.len();
        self.sessions.retain(|s| s.until > now() && s.program.is_running());
        before != self.sessions.len()
    }

    pub(super) fn connected(&self) -> Vec<Connected> {
        let view = |s: &Session| Connected { agent: s.agent.clone(), file: s.file.clone(), since: s.since, until: s.until };
        self.sessions.iter().map(view).collect()
    }

    /// Everyone who could be asking, for choosing what each one may do.
    pub(super) fn known_agents(&self) -> Vec<Known> {
        let added = self.settings().programs;
        let mut names = known_agents();
        names.extend(added.iter().map(|a| a.name.clone()));
        names.extend(self.keyring.as_ref().map(|k| k.log.agents()).unwrap_or_default());
        names.sort();
        names.dedup();
        names.into_iter().map(|name| Known { trust: best_trust(&name, &added), name }).collect()
    }

    /// The person chose a number. Returns whether it was the right one.
    pub(super) fn is_number(&mut self, request: &Request, chosen: Option<u8>) -> bool {
        let RequestKind::Number { right, program, .. } = &request.kind else { return false };
        let is_right = chosen == Some(*right);
        if let (true, Some(program)) = (is_right, *program) {
            let (agent, file) = (request.agent.clone(), request.file.clone());
            self.sessions.push(Session { agent, file, program, since: now(), until: now() + SESSION_LASTS });
        }
        is_right
    }
}

/// Three different numbers of two digits, and one of them.
pub(super) fn numbers() -> ([u8; 3], u8) {
    loop {
        let numbers = crate::random::<3>().map(|byte| 10 + byte % 90);
        if numbers[0] != numbers[1] && numbers[1] != numbers[2] && numbers[0] != numbers[2] {
            return (numbers, numbers[crate::random::<1>()[0] as usize % 3]);
        }
    }
}

impl Hub {
    /// Every agent the app knows of that's on this computer. It looks in many folders, so it isn't part of [`Hub::view`].
    pub fn agents(&self) -> Vec<Candidate> {
        let state = self.lock_state();
        let (added, connected) = (state.settings().programs, state.connected());
        drop(state);
        let mut found = programs::installed(&self.user);
        let others = added.into_iter().map(|a| (a.name, a.file, true)).chain(connected.into_iter().map(|c| (c.agent, c.file, false)));
        for (name, file, is_added) in others {
            found.retain(|f| !(is_added && f.name == name));
            if !found.iter().any(|f| f.name == name) {
                let trust = best_trust(&name, &[Added { name: name.clone(), file: String::new() }]);
                found.push(Candidate { name, file, trust, is_added, has_asked: false });
            }
        }
        found.sort_by_cached_key(|f| f.name.to_lowercase());
        found
    }

    /// The programs that could be an agent: first the ones that have asked for something, and then what's open.
    pub fn programs(&self) -> Vec<Candidate> {
        let (strangers, added) = {
            let state = self.lock_state();
            (state.strangers.clone(), state.settings().programs)
        };
        let mut found: Vec<_> = strangers.iter().map(|file| Candidate { has_asked: true, ..Candidate::at(file) }).collect();
        for open in programs::open() {
            if !found.iter().any(|f| f.file == open.file) {
                found.push(open);
            }
        }
        found.retain(|f| f.trust == Trust::Unknown && !added.iter().any(|a| a.file == f.file));
        found
    }

    /// From now on, this program is an agent with its own name. What it was waiting for, it has to ask again as itself.
    pub fn add_agent(&self, name: &str, file: &str) -> Result<()> {
        let name = name.trim();
        check_name(name)?;
        if !Path::new(file).exists() {
            bail!("That program isn't there.");
        }
        let mut state = self.lock_state();
        state.needs_confirmation()?;
        let programs = &mut state.keyring()?.contents.settings.programs;
        if programs.iter().any(|a| a.name.eq_ignore_ascii_case(name) && a.file != file) {
            bail!("Another agent is already named “{name}”.");
        }
        programs.retain(|a| a.file != file);
        programs.push(Added { name: name.into(), file: file.into() });
        state.strangers.retain(|f| f != file);
        self.save_keyring(&mut state)?;
        let mut settled = Vec::new();
        for request in state.requests.iter_mut().filter(|r| r.state == RequestState::Waiting && r.file == file) {
            request.state = RequestState::Refused;
            request.message = "The user has just told the app which agent you are. Repeat the same request now.".into();
            settled.push(request.id.clone());
        }
        drop(state);
        for id in settled {
            self.emit(Event::Settled(id));
        }
        self.announce();
        Ok(())
    }

    /// Forgets an agent the person added. What it was allowed to do stays, in case it comes back.
    pub fn remove_agent(&self, name: &str) -> Result<()> {
        let mut state = self.lock_state();
        state.keyring()?.contents.settings.programs.retain(|a| a.name != name);
        state.sessions.retain(|s| s.agent != name);
        self.save_keyring(&mut state)?;
        drop(state);
        self.announce();
        Ok(())
    }

    /// It has to show a number again.
    pub fn disconnect(&self, agent: &str) {
        self.lock_state().sessions.retain(|s| s.agent != agent);
        self.announce();
    }
}
