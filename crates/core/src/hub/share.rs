//! Agents in other computers. `akv share` opens a way for the ones in a server to ask this app, through SSH. Nobody can tell
//! from here which program is asking there, so they're all one agent with the name of the server, and it has to ask for
//! what everyone in this computer may do.

use std::sync::atomic::AtomicBool;

use super::{
    agents::{Caller, Stays, Stop, stop},
    *,
};
use crate::{
    peer::{Peer, away},
    proto::{Op, Reply},
    ssh::{Purpose, habit},
};

const LONGEST_NAME: usize = 100;

/// A server whose agents can ask, for as long as whoever opened the way is there.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct Share {
    pub id: String,
    pub host: String,
    /// Where that name goes, if it's another one.
    pub address: String,
    /// The agent that opened it.
    pub by: String,
    pub since: u64,
}

impl Share {
    /// What its agents are called. If someone takes that name somewhere else, what the person allowed doesn't go with it.
    fn name(&self) -> String {
        away(&if self.address.is_empty() { self.host.clone() } else { format!("{} at {}", self.host, self.address) })
    }
}

/// One that's open, and what ends it from here.
pub(super) struct Open {
    share: Share,
    is_over: Arc<AtomicBool>,
    /// The `akv` that keeps it, and where it goes, if that's known.
    program: Option<Program>,
    server: Option<String>,
}

/// Goes away with the connection that keeps it open.
struct Kept {
    hub: Arc<Hub>,
    id: String,
    is_over: Arc<AtomicBool>,
}

impl Stays for Kept {
    fn is_over(&self) -> bool {
        self.is_over.load(Ordering::Relaxed)
    }
}

impl Drop for Kept {
    fn drop(&mut self) {
        self.hub.stop_share(&self.id);
    }
}

/// What only makes sense in the computer where the app is, and why.
pub(super) fn only_here(op: &Op) -> Option<&'static str> {
    match op {
        Op::Login { .. } => Some("The app can only log in to websites in a browser of its own computer."),
        Op::Leaks { .. } | Op::Clean { .. } => Some("The app can only look at files of its own computer."),
        Op::Doctor { .. } | Op::Why => Some("That's about the computer with the app. Run it there."),
        Op::Share { .. } => Some("Only the computer with the app can share the vault."),
        _ => None,
    }
}

impl State {
    /// Whoever asks through a share.
    pub(super) fn guest(&self, id: &str) -> Result<Agent> {
        let open =
            self.shares.iter().find(|open| open.share.id == id).ok_or_else(|| Error("The user isn't sharing the vault with this computer any more.".into()))?;
        Ok(Agent { name: open.share.name(), trust: Trust::Remote, file: String::new(), program: None })
    }

    /// Whether it's the login that a share needs. The person has already said yes to that one, and the connection can be lost
    /// many times.
    pub(super) fn is_to_share(&self, peer: &Peer, purpose: &Purpose) -> bool {
        let is_it = |open: &Open| open.program.is_some() && open.program == peer.parent() && open.server.as_ref() == Some(&purpose.host);
        purpose.capability == Capability::Login && !purpose.is_fake && self.shares.iter().any(is_it)
    }

    pub(super) fn shares(&self) -> Vec<Share> {
        self.shares.iter().map(|open| open.share.clone()).collect()
    }
}

impl Hub {
    pub(super) fn share(self: &Arc<Self>, caller: &Caller, peer: &Peer, host: &str) -> Result<Reply, Stop> {
        // It goes to `ssh` as it is.
        if host.is_empty() || host.len() > LONGEST_NAME || host.starts_with('-') || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return stop("Name one server, as you would to `ssh`: my-server or me@server.example.com.");
        }
        self.know(caller)?;
        // The settings of SSH can call any server anything.
        let server = habit(host, &self.user).map(|habit| habit.host);
        let plain = host.strip_prefix("ssh://").unwrap_or(host).rsplit('@').next().unwrap_or_default();
        let address = server.clone().map(|server| if server.eq_ignore_ascii_case(plain) { String::new() } else { server });
        let digest = digest(&(caller.agent, "share", host, &address));
        let action = format!("Share the vault with {host}");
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
            // A yes is for one time.
            let yes = state.grants.iter().position(|g| g.agent == caller.agent && g.digest.as_ref() == Some(&digest) && g.until > now());
            if let Some(position) = yes.filter(|_| caller.line.is_connected()) {
                state.grants.remove(position);
                break;
            }
            if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| *d == digest && *until > now()) {
                return stop(message.clone());
            }
            let id = self.ask(&mut state, caller.who, RequestKind::Share { host: host.into(), address: address.clone() }, digest.clone())?;
            state = self.pause(state, caller, &id)?;
            asked = Some(id);
        }
        let share = Share { id: new_id(), host: host.into(), address: address.unwrap_or_default(), by: caller.agent.into(), since: now() };
        let is_over = Arc::new(AtomicBool::new(false));
        let kept = Kept { hub: self.clone(), id: share.id.clone(), is_over: is_over.clone() };
        let reply = Reply { share: Some(share.id.clone()), ..Default::default() };
        state.record(caller.agent, "", "", &action, "Allowed");
        state.shares.push(Open { share, is_over, program: peer.program(), server });
        drop(state);
        self.announce();
        // If it can't stay, it's over.
        caller.line.stay(Box::new(kept))?;
        Ok(reply)
    }

    /// Nobody there can ask any more, and what they were waiting for is over.
    pub fn stop_share(&self, id: &str) {
        let mut state = self.lock_state();
        let Some(position) = state.shares.iter().position(|open| open.share.id == id) else { return };
        let Open { share, is_over, .. } = state.shares.remove(position);
        is_over.store(true, Ordering::Relaxed);
        state.record(&share.by, "", "", &format!("Share the vault with {}", share.host), "Stopped");
        let mut settled = Vec::new();
        let agent = share.name();
        if !state.shares.iter().any(|open| open.share.name() == agent) {
            for request in state.requests.iter_mut().filter(|r| r.state == RequestState::Waiting && r.agent == agent) {
                request.state = RequestState::Refused;
                request.message = "The user isn't sharing the vault with this computer any more.".into();
                settled.push(request.id.clone());
            }
        }
        drop(state);
        for id in settled {
            self.emit(Event::Settled(id));
        }
        self.announce();
    }
}
