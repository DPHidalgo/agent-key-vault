//! What agents can ask for, and the permission each thing needs.

use std::{collections::BTreeMap, io::Read, sync::MutexGuard, time::Instant};

use super::who::numbers;
use super::*;
use crate::{
    peer::Peer,
    policy,
    proto::{Call, Changes, FieldSummary, HttpRequest, Op, Outcome, Piece, Project, Reference, Reply, Save, Sighting, SignIn, Summary},
    repos, scan, when,
};

/// Why an agent isn't getting what it asked for.
pub(super) enum Stop {
    Error(Error),
    Waiting { id: String, message: String, number: Option<u8> },
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Stop::Error(error)
    }
}

pub(super) fn stop<T>(message: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Error(Error(message.into())))
}

/// One use of an entry that needs permission.
pub(super) struct Need<'a> {
    pub entry: &'a str,
    pub capabilities: Vec<Capability>,
    pub action: &'a str,
    pub directory: Option<&'a str>,
    pub may_create: bool,
    pub digest: &'a str,
    /// What stays the same each time it's done, for whoever wants to allow only that. Nothing if it's never the same.
    pub same: Option<&'a str>,
    /// Refuses what can never work, and says what's special about this use.
    pub check: &'a dyn Fn(&Entry) -> Result<Look>,
}

/// What an entry has to say about one use.
#[derive(Default)]
pub(super) struct Look {
    /// A host that isn't on the entry's list.
    pub new_host: Option<String>,
    /// What the entry decided for requests like this one.
    pub exception: Option<Decision>,
    /// Nobody knows which host that is, so the person can only say yes to this request.
    pub is_nameless: bool,
    /// Anyone can do it without the entry, so there's nothing to ask.
    pub is_free: bool,
    /// The website where its browser is.
    pub site: Option<String>,
}

/// If a service doesn't give an entry its tokens any more, only the person can do something about it.
fn sign_in_again(error: Error, entry: &Entry) -> Error {
    if entry.oauth.is_none() || !error.0.contains(": the service ") {
        return error;
    }
    Error(format!("{}. The user may have to sign in again. Ask them with {}.", error.0.trim_end_matches('.'), oauth::how_to_ask(entry)))
}

const TOO_LATE: &str = "Another use got there first. Repeat the same request to ask the user.";

/// A request that was allowed and is being answered.
pub(super) struct Sent {
    pub opened: http::Opened,
    pub ready: http::Prepared,
    pub permit: Permit,
}

/// A request, as the person reads it.
pub(super) fn described(request: &HttpRequest) -> String {
    let mut text = format!("{} {}", request.method.to_uppercase(), request.url);
    for (header, value) in &request.headers {
        text += &format!("\n{header}: {value}");
    }
    if let Some(file) = &request.upload {
        text += &format!("\n\nSends {}{}", file.name, if file.size == u64::MAX { String::new() } else { format!(" ({})", size(file.size)) });
    }
    if !request.body.is_empty() {
        match std::str::from_utf8(&request.body) {
            Ok(body) if body.chars().count() <= 4000 => text += &format!("\n\n{body}"),
            Ok(body) => text += &format!("\n\n{}\n… ({} bytes in total)", body.chars().take(4000).collect::<String>(), body.len()),
            Err(_) => text += &format!("\n\n({} bytes that aren't text)", request.body.len()),
        }
    }
    text
}

fn size(bytes: u64) -> String {
    match bytes {
        0..1000 => format!("{bytes} bytes"),
        1000..1_000_000 => format!("{} KB", bytes / 1000),
        _ => format!("{:.1} MB", bytes as f64 / 1e6),
    }
}

pub(super) struct Permit {
    pub vault: String,
    pub entry: Entry,
    /// The person said yes to exactly this.
    pub by_hand: bool,
    /// Night mode did, so it counts as one of its uses.
    pub by_night: bool,
    /// They said yes to this plan, so it's one of its uses.
    pub by_plan: Option<String>,
}

/// Whoever is waiting at the other end.
pub trait Line {
    fn is_connected(&self) -> bool;

    /// The file it wants to send, once the app is ready for it.
    fn upload(&self) -> Result<Box<dyn Read + '_>> {
        bail!("Files only go through `akv`.")
    }

    /// Sends this after the reply. Not everyone can take it.
    fn follow_with(&self, body: Box<dyn Read + Send>) -> std::result::Result<(), Box<dyn Read + Send>> {
        Err(body)
    }

    /// Keeps the connection, and this with it, until the other end closes it.
    fn stay(&self, _: Box<dyn Stays>) -> Result<()> {
        bail!("That only works through `akv`.")
    }
}

/// Something that's only there for as long as whoever asked for it.
pub trait Stays: Send {
    /// It ended by itself, so the other end has nothing to wait for.
    fn is_over(&self) -> bool {
        false
    }
}

impl<F: Fn() -> bool> Line for F {
    fn is_connected(&self) -> bool {
        self()
    }
}

pub(super) struct Caller<'a> {
    pub who: &'a Agent,
    /// Its name.
    pub agent: &'a str,
    pub deadline: Instant,
    pub line: &'a dyn Line,
    /// There's no way to tell it a number, so the person decides each time.
    pub is_mute: bool,
    /// The project it's in, if it says what it needs.
    pub project: Option<&'a Project>,
}

impl State {
    /// What each name in the project of an agent is for.
    fn project_of<'a>(&'a self, caller: &Caller<'a>) -> Option<BTreeMap<&'a str, Vec<(&'a Vault, &'a Entry)>>> {
        let names = caller.project?.entries.iter();
        Some(names.map(|name| (name.as_str(), self.named(name, caller.agent))).collect())
    }

    /// The entries that the project of an agent needs, by their ID. Nil if it doesn't say.
    pub(super) fn needed_by<'a>(&'a self, caller: &Caller<'a>) -> Option<BTreeSet<&'a str>> {
        Some(self.project_of(caller)?.values().flatten().map(|(_, entry)| entry.id.as_str()).collect())
    }

    /// Whether the project of an agent says what it needs, and it isn't this.
    pub(super) fn is_outside(&self, caller: &Caller, entry: &Entry) -> bool {
        self.needed_by(caller).is_some_and(|needed| !needed.contains(entry.id.as_str()))
    }
}

impl Hub {
    pub fn handle(self: &Arc<Self>, call: Call, peer: &Peer, line: &dyn Line) -> Reply {
        self.touch();
        let deadline = Instant::now() + Duration::from_secs(call.wait.min(LONGEST_WAIT));
        self.result(call, peer, deadline, line).unwrap_or_else(|stop| match stop {
            Stop::Error(error) => Reply { error: Some(error.0), ..Default::default() },
            Stop::Waiting { id, message, number } => Reply { pending: Some(id), message: Some(message), number, ..Default::default() },
        })
    }

    fn result(self: &Arc<Self>, call: Call, peer: &Peer, deadline: Instant, line: &dyn Line) -> Result<Reply, Stop> {
        let (op, from) = (call.op, call.from);
        let mut state = self.lock_state();
        let who_is = |state: &State| from.as_ref().map_or_else(|| Ok(peer.agent(&state.settings().programs)), |share| state.guest(share));
        let mut who = who_is(&state)?;
        if let Some(reason) = share::only_here(&op).filter(|_| from.is_some()) {
            return stop(reason);
        }
        // A commit can't wait for anyone, and the doctor says that it's locked.
        if state.keyring.is_none() && !matches!(op, Op::Wait { .. } | Op::Why | Op::Doctor { .. } | Op::Leaks { is_commit: true, .. }) {
            state = self.wait_for_unlock(state, &Caller { who: &who, agent: &who.name, deadline, line, is_mute: false, project: None }, None)?;
            // The names the person gives to programs are locked away too.
            who = who_is(&state)?;
        }
        state.note_stranger(&who);
        drop(state);
        let caller = Caller { who: &who, agent: &who.name, deadline, line, is_mute: false, project: call.project.as_ref() };
        match op {
            Op::List { search, all } => self.list(&caller, &search, all),
            Op::Review { all } => self.review_for(&caller, all),
            Op::Http { entry, request, save, stream } => self.http(&caller, &entry, request, save, stream),
            Op::Run { entries, references, command, directory } => self.run(&caller, &entries, &references, &command, &directory),
            Op::Fake { entries, references, command, directory } => self.fake(&caller, &entries, &references, &command, &directory),
            Op::Login { entry, browser, spots, stay } => self.log_in(&caller, &entry, &browser, &spots, stay),
            Op::Get { entry, field } => self.get(&caller, &entry, &field),
            Op::Set { entry, field, value, length, kind, expires, file } => {
                let field = field_name(&field);
                let is_random = value.is_none();
                let value = value.unwrap_or_else(|| random_text(length.unwrap_or(32).clamp(8, 1024)));
                let mut field = Field::new(&field, &value, kind).until(expires);
                field.file = file;
                self.set(&caller, &entry, field, is_random)
            }
            Op::Edit { entry, changes } => self.edit(&caller, &entry, *changes),
            Op::Organize { steps } => self.organize_for(&caller, &steps),
            Op::Plan(task) => self.plan(&caller, task),
            Op::Test { entries, all } => self.test_for(&caller, &entries, all),
            Op::Renew { entry } => self.renew_for(&caller, &entry),
            Op::Import { vault, found, save } => self.import(&caller, vault.as_deref(), found, save),
            Op::Leaks { paths, pieces, is_commit } => self.leaks_for(&caller, paths, &pieces, is_commit),
            Op::Clean { path, vault } => self.clean_for(&caller, &path, vault.as_deref()),
            Op::Request(request) => self.request(&caller, request),
            Op::Wait { id } => self.wait(&caller, &id),
            Op::Share { host } => self.share(&caller, peer, &host),
            Op::Why => Ok(self.why(&caller)),
            Op::Doctor { code } => Ok(self.doctor_for(&caller, &code)),
        }
    }

    /// Sleeps until something changes. Fails when the caller has waited long enough.
    pub(super) fn pause<'a>(&self, state: MutexGuard<'a, State>, caller: &Caller, id: &str) -> Result<MutexGuard<'a, State>, Stop> {
        let left = caller.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let message = match state.requests.iter().find(|r| r.id == id).map(|r| &r.kind) {
                Some(RequestKind::Unlock { name, .. }) => format!("{name} is locked. The user was asked to unlock it."),
                Some(RequestKind::Credentials { .. }) => "The user was asked to fill it in.".into(),
                Some(RequestKind::Brake { reason }) => format!("Agent Key Vault stopped you. {reason} The user was asked if you can go on."),
                Some(RequestKind::Organize { .. } | RequestKind::Plan { .. }) => "The user was asked about the whole plan.".into(),
                _ => "The user was asked for permission.".into(),
            };
            return Err(Stop::Waiting { id: id.into(), message, number: None });
        }
        if !caller.line.is_connected() {
            return stop("The agent stopped waiting.");
        }
        let (state, _) = self.changed.wait_timeout(state, left.min(Duration::from_millis(500))).unwrap_or_else(|p| p.into_inner());
        Ok(state)
    }

    /// Adds a request unless the same one is already waiting, and returns its ID.
    pub(super) fn ask(&self, state: &mut State, who: &Agent, kind: RequestKind, digest: String) -> Result<String, Stop> {
        if let Some(same) = state.requests.iter().find(|r| r.state == RequestState::Waiting && r.digest == digest) {
            return Ok(same.id.clone());
        }
        if state.requests.iter().filter(|r| r.state == RequestState::Waiting).count() >= MOST_WAITING {
            return stop("Too many requests are waiting for the user.");
        }
        let mut kind = kind;
        if let RequestKind::Access { action: text, .. } | RequestKind::Key { action: text, .. } | RequestKind::Plan { reason: text, .. } = &mut kind {
            *text = visible(text);
        }
        let lasts = state.settings().request_minutes as u64 * MINUTE;
        let request = Request {
            id: new_id()[..10].into(),
            agent: who.name.clone(),
            // What a number is for is the rest, so it says what's known without it.
            trust: if matches!(kind, RequestKind::Number { .. }) { who.trust } else { state.trust(who) },
            file: who.file.clone(),
            created: now(),
            expires: now() + lasts,
            state: RequestState::Waiting,
            message: String::new(),
            kind,
            digest,
        };
        state.requests.push(request.clone());
        let id = request.id.clone();
        self.emit(Event::Asked(Box::new(request)));
        self.emit(Event::Changed);
        Ok(id)
    }

    /// Returns once the keyring, and `vault` if given, are open.
    pub(super) fn wait_for_unlock<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        caller: &Caller,
        vault: Option<(String, String)>,
    ) -> Result<MutexGuard<'a, State>, Stop> {
        let mut asked: Option<String> = None;
        loop {
            if state.paused {
                return stop("The user paused access for agents.");
            }
            let is_open = match &vault {
                None => state.keyring.is_some(),
                Some((id, _)) => state.vaults.iter().any(|v| v.file.id == *id && v.open.is_some()),
            };
            if is_open {
                return Ok(state);
            }
            if state.locked_keyring.is_none() {
                return stop("Agent Key Vault isn't set up yet. Ask the user to open it.");
            }
            if let Some(request) = asked.as_ref().and_then(|id| state.requests.iter().find(|r| r.id == *id))
                && matches!(request.state, RequestState::Refused | RequestState::Expired)
            {
                return stop(request.message.clone());
            }
            let name = vault.as_ref().map_or("Agent Key Vault".into(), |(_, name)| format!("The vault “{name}”"));
            let id = vault.as_ref().map(|(id, _)| id.clone());
            let digest = format!("unlock:{}", id.as_deref().unwrap_or_default());
            if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| *d == digest && *until > now()) {
                return stop(message.clone());
            }
            let request = self.ask(&mut state, caller.who, RequestKind::Unlock { vault: id, name }, digest)?;
            asked = Some(request.clone());
            state = self.pause(state, caller, &request)?;
        }
    }

    /// Returns at once unless the brake stopped the agent.
    pub(super) fn wait_while_stopped<'a>(&'a self, mut state: MutexGuard<'a, State>, caller: &Caller) -> Result<MutexGuard<'a, State>, Stop> {
        while let Some(stopped) = state.stopped.get(caller.agent) {
            let id = stopped.request.clone();
            if Self::waiting(&mut state, &id).is_err() {
                return stop(format!("Agent Key Vault stopped you. {} The user can let you go on from the app.", state.stopped[caller.agent].reason));
            }
            state = self.pause(state, caller, &id)?;
        }
        Ok(state)
    }

    /// The last thing before something happens. Counts it, and stops an agent that's out of control.
    pub(super) fn begin(&self, caller: &Caller, permits: &[Permit], digest: &str) -> Result<(), Stop> {
        let mut state = self.lock_state();
        // Several at the same time may have been told yes for the same reason, which is only good for one.
        let is_this = |g: &Grant| g.agent == caller.agent && g.digest.as_deref() == Some(digest);
        let is_used = permits.iter().any(|p| p.by_hand) && !state.grants.iter().any(is_this);
        let is_over = |p: &Permit| !p.by_hand && p.entry.per_day != 0 && state.uses_today(&p.entry.id) >= p.entry.per_day;
        if is_used || permits.iter().any(is_over) {
            return stop(TOO_LATE);
        }
        let (once, others) = std::mem::take(&mut state.grants).into_iter().partition(is_this);
        state.grants = others;
        if permits.iter().any(|p| p.by_night) && !state.count_night_use() {
            return stop("Night mode has just ended. Repeat the same request to ask the user.");
        }
        // One thing with several entries is one use.
        let plans: BTreeSet<_> = permits.iter().filter_map(|p| p.by_plan.as_ref()).collect();
        if !plans.into_iter().all(|id| state.count_plan_use(id)) {
            return stop(TOO_LATE);
        }
        for permit in permits.iter().filter(|p| p.entry.per_day != 0) {
            state.count_day_use(&permit.entry.id);
        }
        let uses: Vec<_> = permits.iter().filter(|p| !p.entry.id.is_empty()).map(|p| (Some(&p.entry), p.by_hand)).collect();
        let counted = self.count(state, caller, &uses, digest).map(|_| ());
        if counted.is_err() {
            // It didn't happen, so it still can.
            let once: Vec<Grant> = once;
            self.lock_state().grants.extend(once);
        }
        counted
    }

    /// For what needs no permission, which can also get out of control.
    pub(super) fn begin_freely<'a>(&'a self, state: MutexGuard<'a, State>, caller: &Caller, digest: &str) -> Result<MutexGuard<'a, State>, Stop> {
        let state = self.wait_while_stopped(state, caller)?;
        self.count(state, caller, &[(None, true)], digest)
    }

    fn count<'a>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        caller: &Caller,
        uses: &[(Option<&Entry>, bool)],
        digest: &str,
    ) -> Result<MutexGuard<'a, State>, Stop> {
        let mut reason = None;
        for (entry, by_hand) in uses {
            reason = reason.or(state.too_much(caller.agent, *entry, digest, *by_hand));
        }
        if let Some(reason) = reason.filter(|_| !state.stopped.contains_key(caller.agent)) {
            let request = self.ask(&mut state, caller.who, RequestKind::Brake { reason: reason.clone() }, format!("brake:{}", caller.agent));
            state.record(caller.agent, "", "", &format!("Stopped by the brake. {reason}"), "Stopped");
            state.stopped.insert(caller.agent.into(), brake::Stopped { reason, since: now(), request: request.unwrap_or_default() });
            self.emit(Event::Changed);
        }
        self.wait_while_stopped(state, caller)
    }

    /// Waits until the agent may do this, asking the person if needed.
    pub(super) fn authorize(&self, caller: &Caller, need: &Need) -> Result<Permit, Stop> {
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
            // The person may rename the vault or the entry while this waits.
            let name = asked.as_ref().and_then(|id| state.name_now(id)).unwrap_or_else(|| need.entry.into());
            let (vault, entry, exists) = match state.find(&name, agent)? {
                Found::Entry { vault, entry } => (vault, *entry, true),
                Found::LockedVault { id, name } => {
                    state = self.wait_for_unlock(state, caller, Some((id, name)))?;
                    continue;
                }
                Found::Missing { vault: Some(vault) } if need.may_create => {
                    let name = name.rsplit('/').next().unwrap_or_default().trim();
                    if state.contents(&vault)?.entries.iter().any(|e| e.name.eq_ignore_ascii_case(name)) {
                        return stop(format!("You can't use “{name}”."));
                    }
                    (vault, Entry { name: name.into(), ..Default::default() }, false)
                }
                Found::Missing { vault: None } if need.may_create => return stop("Say which vault: Vault/Entry."),
                Found::Missing { .. } => return Err(state.missing(&name).into()),
            };
            let trust = state.trust(caller.who);
            let contents = state.contents(&vault)?;
            let is_outside = exists && state.is_outside(caller, &entry);
            let Look { new_host, exception, is_nameless, is_free, site } = (need.check)(&entry)?;
            let has_address = need.capabilities.iter().any(|c| c.has_address());
            if exception == Some(Decision::Never) {
                return stop(format!("The user's settings say “{}” can't be used in requests like this one.", entry.name));
            }
            let new_host = match new_host {
                Some(host) => match state.decide(contents, &entry, agent, trust, Capability::Elsewhere) {
                    Decision::Never => {
                        return stop(format!("The user's settings say “{}” can't be sent to {host}, only to: {}.", entry.name, entry.hosts.join(", ")));
                    }
                    Decision::Ask => Some(host),
                    Decision::Always => None,
                },
                None => None,
            };
            let is_allowed = |capability| need.same.is_some_and(|what| policy::allows_only(&entry, agent, trust, capability, what));
            let mut to_ask = Vec::new();
            let used = (entry.per_day != 0).then(|| state.uses_today(&entry.id)).filter(|used| *used >= entry.per_day);
            for capability in &need.capabilities {
                // What's fine for everyone is only for this computer.
                let is_free_for = |capability| trust != Trust::Remote && !state.is_barred(contents, &entry, agent, capability);
                let decision = match exception {
                    Some(Decision::Ask) if capability.has_address() => Some(Decision::Ask),
                    Some(Decision::Always) if capability.has_address() && is_free_for(*capability) => Some(Decision::Always),
                    _ => None,
                };
                match decision.unwrap_or_else(|| state.decide(contents, &entry, agent, trust, *capability)) {
                    Decision::Never => return stop(refusal(*capability, &entry.name)),
                    Decision::Ask if exception.is_none() && new_host.is_none() && used.is_none() && (is_free || is_allowed(*capability)) => {}
                    Decision::Ask => to_ask.push(*capability),
                    Decision::Always if new_host.is_some() || used.is_some() => to_ask.push(*capability),
                    // The person allowed it for the projects that need it.
                    Decision::Always if is_outside && !is_free && !is_allowed(*capability) => to_ask.push(*capability),
                    Decision::Always => {}
                }
            }
            // Someone who only uses the name of an agent doesn't get what the person allowed to the real one.
            let must_show_number = matches!(trust, Trust::Guess | Trust::Doubtful);
            // A wider permission doesn't cover a host nobody has approved; only this exact request does.
            let exact = |g: &&Grant| {
                g.agent == agent
                    && g.vault == vault
                    && g.until > now()
                    && g.digest.as_deref() == Some(need.digest)
                    && (g.entry.is_none() || g.entry.as_deref() == Some(&entry.id))
            };
            let can_show_number = must_show_number && caller.who.program.is_some() && !caller.is_mute;
            // The person wants to hear about each one of these.
            let is_once =
                used.is_some() || is_nameless && new_host.is_some() || has_address && exception == Some(Decision::Ask) || must_show_number && caller.is_mute;
            let mut by_plan = None;
            to_ask.retain(|c| match new_host {
                _ if can_show_number => true,
                None if !must_show_number && !is_once => {
                    let grant = state.covered(agent, &vault, &entry, *c, need.digest, is_outside);
                    by_plan = by_plan.take().or(grant.and_then(|g| g.plan.clone()));
                    grant.is_none()
                }
                _ => !state.grants.iter().filter(exact).any(|g| g.capabilities.contains(c)),
            });
            let can_be_night = new_host.is_none() && !is_once && !is_outside && trust != Trust::Remote;
            let by_night = !to_ask.is_empty() && can_be_night && to_ask.iter().all(|c| state.night_covers(&entry, *c));
            if to_ask.is_empty() || by_night {
                if !caller.line.is_connected() {
                    return stop("The agent stopped waiting.");
                }
                let by_hand = state.grants.iter().any(|g| exact(&g));
                return Ok(Permit { vault, entry, by_hand, by_night, by_plan });
            }
            if can_show_number && let Some(program) = caller.who.program {
                return Err(self.ask_for_number(&mut state, caller, program));
            }
            if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| d == need.digest && *until > now()) {
                return stop(message.clone());
            }
            let kind = RequestKind::Access {
                is_careful: entry.is_careful() && to_ask.iter().any(|c| c.needs_care()),
                vault_name: contents_name(&state, &vault),
                allowed: state.allowed(agent, &entry.id),
                vault,
                entry: exists.then(|| entry.id.clone()),
                entry_name: entry.name.clone(),
                icon: entry.icon.clone(),
                capabilities: to_ask,
                action: need.action.into(),
                directory: need.directory.map(String::from),
                same: need
                    .same
                    .filter(|_| exists && new_host.is_none() && !is_once && need.capabilities.iter().all(|c| policy::is_sure(trust, *c)))
                    .map(String::from),
                new_host,
                is_once,
                used,
                outside: caller.project.filter(|_| is_outside).map(|project| project.folder.clone()),
                site,
            };
            let id = self.ask(&mut state, caller.who, kind, need.digest.into())?;
            asked = Some(id.clone());
            state = self.pause(state, caller, &id)?;
        }
    }

    /// For what goes on later without a way to talk to the agent: makes it show its number now if it has to.
    pub(super) fn know(&self, caller: &Caller) -> Result<(), Stop> {
        let mut state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        match (state.trust(caller.who), caller.who.program) {
            (Trust::Guess | Trust::Doubtful, Some(program)) => Err(self.ask_for_number(&mut state, caller, program)),
            _ => Ok(()),
        }
    }

    /// An entry the agent can use, and the name of its vault. Asks the person to unlock it if needed.
    pub(super) fn find_for(&self, caller: &Caller, name: &str) -> Result<(String, Entry), Stop> {
        let mut state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        loop {
            match state.find(name, caller.agent)? {
                Found::Entry { vault, entry } => return Ok((contents_name(&state, &vault), *entry)),
                Found::LockedVault { id, name } => state = self.wait_for_unlock(state, caller, Some((id, name)))?,
                Found::Missing { .. } => return Err(state.missing(name).into()),
            }
        }
    }

    /// Doesn't wait, because the agent can't show its number while it does.
    pub(super) fn ask_for_number(&self, state: &mut State, caller: &Caller, program: Program) -> Stop {
        let digest = format!("number:{}:{program:?}", caller.agent);
        if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| *d == digest && *until > now()) {
            return Stop::Error(Error(message.clone()));
        }
        let (numbers, right) = numbers();
        let id = match self.ask(state, caller.who, RequestKind::Number { numbers, right, program: Some(program) }, digest) {
            Ok(id) => id,
            Err(stop) => return stop,
        };
        let number = state.requests.iter().find(|r| r.id == id).and_then(|r| if let RequestKind::Number { right, .. } = r.kind { Some(right) } else { None });
        let message = format!(
            "The user has to check that it's you, because your program can't prove it. Tell them now, in your reply: “My number for Agent Key Vault is {}.” They choose it in the app.",
            number.unwrap_or(right)
        );
        Stop::Waiting { id, message, number }
    }

    /// Writes down that it happened.
    pub(super) fn used(&self, caller: &Caller, permits: &[Permit], action: &str, outcome: &str) {
        let mut state = self.lock_state();
        for permit in permits {
            state.record(caller.agent, &permit.vault, &permit.entry.name, action, outcome);
            if !permit.entry.id.is_empty() {
                state.note_use(caller.agent, &permit.entry.id);
            }
        }
        drop(state);
        self.emit(Event::Changed);
    }

    fn list(&self, caller: &Caller, search: &str, all: bool) -> Result<Reply, Stop> {
        let state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        let trust = state.trust(caller.who);
        let words: Vec<_> = search.to_lowercase().split_whitespace().map(String::from).collect();
        let needed = state.needed_by(caller);
        let (mut entries, mut left_out) = (Vec::new(), 0);
        for contents in state.vaults.iter().filter_map(|v| v.open.as_ref()).map(|o| &o.contents) {
            for entry in contents.entries.iter().filter(|e| state.is_visible(contents, e, caller.agent)) {
                let scopes = entry.scopes.text();
                let fields: Vec<_> = entry.fields.iter().map(|f| f.name.as_str()).collect();
                let text = [&contents.name, &entry.name, &entry.description, &entry.instructions].map(|t| t.as_str()).join(" ");
                let text = [text, entry.hosts.join(" "), entry.repos.join(" "), fields.join(" "), scopes.join(" ")].join(" ").to_lowercase();
                if !words.iter().all(|w| text.contains(w)) {
                    continue;
                }
                let outside = needed.as_ref().is_some_and(|needed| !needed.contains(entry.id.as_str()));
                if outside && !all {
                    left_out += 1;
                    continue;
                }
                let decide = |capability| match state.decide(contents, entry, caller.agent, trust, capability) {
                    Decision::Always if outside => Decision::Ask,
                    decision => decision,
                };
                let whole = completed(entry);
                entries.push(Summary {
                    vault: contents.name.clone(),
                    name: entry.name.clone(),
                    description: entry.description.clone(),
                    instructions: entry.instructions.clone(),
                    docs: entry.docs.clone(),
                    fields: whole
                        .fields
                        .iter()
                        .map(|f| FieldSummary { name: f.name.clone(), kind: f.kind, expires: f.expires, file: f.file.clone() })
                        .collect(),
                    hosts: entry.hosts.clone(),
                    scopes,
                    expires: entry.expires,
                    tested: entry.tested.clone(),
                    renews: whole.renew.is_some(),
                    sign_in: entry.oauth.as_ref().map(|o| SignIn { place: o.about().name, scopes: o.scopes.clone(), done: oauth::is_signed_in(entry) }),
                    signs: services::sign_of(entry, "").is_some(),
                    auth: services::auth_for(&whole),
                    ssh: super::ssh::public_line(entry).unwrap_or_default(),
                    repos: entry.repos.clone(),
                    exceptions: entry.exceptions.clone(),
                    only: entry.only.iter().filter(|o| policy::allows_only(entry, caller.agent, trust, o.capability, &o.what)).cloned().collect(),
                    per_day: entry.per_day,
                    careful: entry.is_careful(),
                    outside,
                    access: Capability::ALL.map(|c| (c, decide(c))).into(),
                });
            }
        }
        let places = |found: Vec<(&Vault, &Entry)>| found.iter().map(|(v, e)| format!("{}/{}", v.name(), e.name)).collect();
        let project = state.project_of(caller).map(|names| names.into_iter().map(|(name, found)| (name.into(), places(found))).collect());
        Ok(Reply { entries: Some(entries), locked: state.locked(), project, outside: left_out, ..Default::default() })
    }

    fn http(&self, caller: &Caller, name: &str, mut request: HttpRequest, save: BTreeMap<String, String>, stream: bool) -> Result<Reply, Stop> {
        let (_, entry) = self.find_for(caller, name)?;
        http::sign_in(&mut request, &entry)?;
        let mut action = described(&request);
        let mut capabilities = vec![http::capability(&request)];
        if !save.is_empty() {
            capabilities.push(Capability::Change);
            let names: Vec<_> = save.keys().cloned().collect();
            action += &format!("\n\nSaves {} from the answer", names.join(", "));
        }
        let digest = digest(&(caller.agent, name, "http", &request, &save));
        let mut upload = || Ok(http::checked(caller.line.upload()?, request.upload.as_ref().expect("only if there's one")));
        let has_file = request.upload.is_some();
        let sent = self.send_for(caller, name, &request, &action, capabilities, &digest, None, has_file.then_some(&mut upload))?;
        let mut reply = Reply::default();
        if stream && save.is_empty() && sent.opened.status < 400 {
            let (head, body) = http::hide_as_it_comes(sent.opened, &sent.ready);
            if caller.line.follow_with(Box::new(body)).is_err() {
                return stop("Whoever asked can't receive files.");
            }
            (reply.http, reply.has_more) = (Some(head), true);
            return Ok(reply);
        }
        let answer = http::read_all(sent.opened, &sent.ready)?;
        let mut saved = Vec::new();
        if !save.is_empty() && answer.status < 300 {
            let picked = save
                .iter()
                .map(|(field, path)| Ok(Field::new(&field_name(field), &http::pick(&answer.body, path)?, FieldKind::Secret)))
                .collect::<Result<Vec<_>>>();
            let result = picked.and_then(|fields| {
                saved = fields;
                self.store(&sent.permit, &saved)
            });
            let names: Vec<_> = saved.iter().map(|f| f.name.as_str()).collect();
            reply.message = Some(match result {
                Ok(()) => format!("Saved {}.", names.join(", ")),
                Err(error) => error.0,
            });
        }
        if [401, 403].contains(&answer.status) && !http::is_signed_in(&request, &entry) {
            reply.message = services::guess(&entry).map(|auth| {
                format!(
                    "None of the values of “{}” were in the request, and the app doesn't know where this service wants them. Its documentation does. In many it's {}.",
                    entry.name,
                    auth.parts().join(", ")
                )
            });
        }
        reply.http = Some(http::hide(answer, &sent.ready, &saved));
        Ok(reply)
    }

    /// Everything between an agent wanting a request and its answer starting to come.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    pub(super) fn send_for<'a>(
        &self,
        caller: &Caller,
        name: &str,
        request: &HttpRequest,
        action: &str,
        capabilities: Vec<Capability>,
        digest: &str,
        directory: Option<&str>,
        upload: Option<&mut dyn FnMut() -> Result<Box<dyn Read + 'a>>>,
    ) -> Result<Sent, Stop> {
        // Expired tokens are renewed later, so an empty one is fine for now.
        let expected = capabilities.first().copied();
        let check = |entry: &Entry| {
            oauth::check_signed_in(entry, |field| http::mentions(request, field))?;
            let ready = http::prepare(request, entry, false)?;
            // The person would decide about something else.
            if Some(ready.capability) != expected {
                bail!("A value of “{}” changes what this request does. Write that part in the request itself.", entry.name);
            }
            Ok(Look { new_host: (!ready.host_allowed).then_some(ready.host), exception: ready.exception, ..Default::default() })
        };
        // More than one permission is something else too, such as saving part of the answer.
        let same = http::same(request).filter(|_| capabilities.len() == 1);
        let need = Need { entry: name, capabilities, action, directory, may_create: false, digest, same: same.as_deref(), check: &check };
        let mut permit = loop {
            let permit = self.authorize(caller, &need)?;
            match self.begin(caller, std::slice::from_ref(&permit), digest) {
                Ok(()) => break permit,
                Err(Stop::Error(error)) if error.0 == TOO_LATE => {}
                Err(stop) => return Err(stop),
            }
        };
        self.freshen(&mut permit, &|field| http::mentions(request, field))?;
        let ready = http::prepare(request, &permit.entry, false)?;
        let mut file = upload.map(|get| get()).transpose()?;
        let result = http::open(&ready, file.as_mut().map(|f| &mut **f as &mut dyn Read));
        self.spend_codes(&permit.vault, &permit.entry, |field| http::mentions(request, field))?;
        let outcome = match &result {
            Ok(answer) => format!("Allowed, answered {}", answer.status),
            Err(_) => "Allowed, but it failed".into(),
        };
        self.used(caller, std::slice::from_ref(&permit), action, &outcome);
        Ok(Sent { opened: result?, ready, permit })
    }

    /// Gets a new token if this use needs one. If the service doesn't want to give it, only the person can do something.
    fn freshen(&self, permit: &mut Permit, uses: &dyn Fn(&str) -> bool) -> Result<()> {
        permit.entry = self.fresh(&permit.vault, permit.entry.clone(), uses).map_err(|error| sign_in_again(error, &permit.entry))?;
        Ok(())
    }

    fn store(&self, permit: &Permit, fields: &[Field]) -> Result<()> {
        let mut state = self.lock_state();
        let vault = state.home_of(&permit.vault, &permit.entry.id);
        state.vault(&vault)?.change(&self.backups(), |contents| {
            let mut entry = match contents.entries.iter().find(|e| e.id == permit.entry.id) {
                Some(entry) => entry.clone(),
                None if permit.entry.id.is_empty() => Entry::new(&permit.entry.name),
                None => bail!("The entry was deleted, so nothing was saved."),
            };
            for field in fields {
                entry.set_field(field);
            }
            contents.put(entry)
        })?;
        drop(state);
        self.announce();
        Ok(())
    }

    fn run(&self, caller: &Caller, entries: &[String], references: &[Reference], command: &[String], directory: &str) -> Result<Reply, Stop> {
        if command.is_empty() || entries.is_empty() && references.is_empty() {
            return stop("Name at least one entry and a command.");
        }
        let action = command.iter().map(|a| quoted(a)).collect::<Vec<_>>().join(" ");
        let digest = digest(&(caller.agent, "run", entries, references, command, directory));
        // In another computer, nobody can tell if that's really the command.
        let same = (caller.who.trust != Trust::Remote).then(|| format!("{action}\nin {directory}"));
        let mut permits: Vec<Permit> = Vec::new();
        let mut values: Vec<Field> = Vec::new();
        let mut add = |field: Field| {
            if values.iter().any(|f| f.name == field.name) {
                bail!("Two values are both named {}.", field.name);
            }
            values.push(field);
            Ok(())
        };
        let mut authorize = |name: &str, field: Option<&str>| -> Result<Entry, Stop> {
            let check = |entry: &Entry| {
                oauth::check_signed_in(entry, |name| field.is_none_or(|field| field == name))?;
                field.map_or(Ok(()), |field| entry.field(field).map(|_| ())).map(|_| Look::default())
            };
            let need = Need {
                entry: name,
                capabilities: vec![Capability::Run],
                action: &action,
                directory: Some(directory),
                may_create: false,
                digest: &digest,
                same: same.as_deref(),
                check: &check,
            };
            let mut permit = self.authorize(caller, &need)?;
            self.freshen(&mut permit, &|name| field == Some(name))?;
            let mut entry = permit.entry.clone();
            // A token the app could get isn't there until someone needs it.
            entry.fields.retain(|f| !(entry.is_completed && f.value.is_empty() && field != Some(&f.name)));
            if !permits.iter().any(|p| p.entry.id == entry.id) {
                permits.push(permit);
            }
            Ok(entry)
        };
        for name in entries {
            for field in authorize(name, None)?.usable_fields()? {
                add(field)?;
            }
        }
        for reference in references {
            let entry = authorize(&reference.entry, Some(&reference.field))?;
            let mut field = entry.field(&reference.field)?.usable()?;
            field.name = reference.name.clone();
            add(field)?;
        }
        self.begin(caller, &permits, &digest)?;
        for permit in &permits {
            let is_whole = entries.iter().any(|name| name.rsplit('/').next().is_some_and(|n| n.trim().eq_ignore_ascii_case(&permit.entry.name)));
            self.spend_codes(&permit.vault, &permit.entry, |name| is_whole || references.iter().any(|r| r.field == name))?;
        }
        self.used(caller, &permits, &action, "Allowed");
        Ok(Reply { values: Some(values), ..Default::default() })
    }

    /// Reads a value, or the current code of a one-time code. An empty `field` means the entry's only code.
    fn get(&self, caller: &Caller, name: &str, field: &str) -> Result<Reply, Stop> {
        let find = |entry: &Entry| match field {
            "" => {
                let codes: Vec<_> = entry.fields.iter().filter(|f| f.kind == FieldKind::Otp).collect();
                match codes[..] {
                    [code] => Ok(code.clone()),
                    [] => bail!("“{}” has no one-time code.", entry.name),
                    _ => bail!("“{}” has several codes. Say which: {}.", entry.name, codes.iter().map(|f| f.name.as_str()).collect::<Vec<_>>().join(", ")),
                }
            }
            _ => entry.field(field).cloned(),
        };
        // Which permission it needs depends on the kind of field, so look first.
        let is_code = {
            let state = self.wait_for_unlock(self.lock_state(), caller, None)?;
            match state.find(name, caller.agent)? {
                Found::Entry { entry, .. } => find(&entry)?.kind == FieldKind::Otp,
                _ => field.is_empty(),
            }
        };
        let (capability, action) =
            if is_code { (Capability::Code, "Read the current one-time code".into()) } else { (Capability::See, format!("Read {field}")) };
        let digest = digest(&(caller.agent, "get", name, field, is_code));
        let check = |entry: &Entry| match find(entry)?.kind == FieldKind::Otp {
            same if same == is_code => oauth::check_signed_in(entry, |name| name == field).map(|()| Look::default()),
            _ => bail!("“{}” just changed. Try again.", entry.name),
        };
        let need = Need {
            entry: name,
            capabilities: vec![capability],
            action: &action,
            directory: None,
            may_create: false,
            digest: &digest,
            same: Some(if field.is_empty() { "Its code" } else { field }),
            check: &check,
        };
        let mut permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        self.freshen(&mut permit, &|name| name == field)?;
        let field = find(&permit.entry)?;
        let mut reply = Reply { values: Some(vec![field.usable()?]), ..Default::default() };
        if is_code && let Some(left) = Otp::parse(&field.value)?.code(now() / 1000).remaining {
            reply.message = Some(format!("It works for {left} more seconds."));
        }
        self.spend_codes(&permit.vault, &permit.entry, |name| name == field.name)?;
        self.used(caller, &[permit], &action, "Allowed");
        Ok(reply)
    }

    fn set(&self, caller: &Caller, name: &str, field: Field, is_random: bool) -> Result<Reply, Stop> {
        if field.name.is_empty() || name.rsplit('/').next().is_none_or(|n| n.trim().is_empty()) {
            return stop("Name an entry and a field.");
        }
        let digest = digest(&(caller.agent, "set", name, &field.name, (!is_random).then_some(&field.value)));
        if field.value.is_empty() {
            return stop("The value is empty, so nothing was saved.");
        }
        if field.kind == FieldKind::Otp {
            Otp::parse(&field.value)?;
        }
        let action = match (&field.file[..], is_random) {
            (_, true) => format!("Save a random value in {}", field.name),
            ("", _) => format!("Save a new value in {}", field.name),
            (file, _) => format!("Save the file {file} in {}", field.name),
        };
        let same = format!("Save {}", field.name);
        let check = |entry: &Entry| {
            let mut after = entry.clone();
            after.set_field(&field);
            after.clean()?;
            // An old certificate would take the rest with it.
            if entry.delete_expired && after.expires != 0 && (entry.expires == 0 || after.expires < entry.expires) {
                bail!("That certificate would make “{}” go away sooner, and only the user can choose when it gets deleted.", entry.name);
            }
            Ok(Look::default())
        };
        let need = Need {
            entry: name,
            capabilities: vec![Capability::Change],
            action: &action,
            directory: None,
            may_create: true,
            digest: &digest,
            same: Some(&same),
            check: &check,
        };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        let message = format!("Saved {} in “{}”.", field.name, permit.entry.name);
        self.store(&permit, &[field])?;
        self.used(caller, &[permit], &action, "Allowed");
        Ok(Reply { message: Some(message), ..Default::default() })
    }

    /// Describes an entry, or creates one without values. Where its values may go is still up to the person.
    fn edit(&self, caller: &Caller, name: &str, mut changes: Changes) -> Result<Reply, Stop> {
        changes.hosts = changes.hosts.iter().map(|h| http::clean_host(h)).collect::<Result<_>>()?;
        changes.repos = changes.repos.iter().map(|r| repos::clean(r)).collect::<Result<_>>()?;
        if changes == Changes::default() {
            return stop("There's nothing to change.");
        }
        if changes.careful == Some(false) {
            return stop("Only the user can stop handling an entry with care, in the app.");
        }
        let mut lines = Vec::new();
        let mut line = |what: &str, value: Option<String>| lines.extend(value.map(|v| format!("{what}: {v}")));
        let request = |r: &WebRequest| {
            let headers: String = r.headers.iter().map(|(name, value)| format!("\n  {name}: {value}")).collect();
            format!("{} {}{headers}{}{}", r.method, r.url, if r.body.is_empty() { "" } else { "\n  " }, r.body)
        };
        line("Description", changes.description.clone());
        line("Instructions", changes.instructions.clone());
        line("Documentation", changes.docs.as_ref().map(|d| d.join(", ")));
        line("Can be sent to", (!changes.hosts.is_empty()).then(|| changes.hosts.join(", ")));
        line("Its SSH key is for", (!changes.repos.is_empty()).then(|| changes.repos.join(", ")));
        line("Expires", changes.expires.map(|ms| if ms == 0 { "never".into() } else { when::date(ms) }));
        line("Delete it when it expires", changes.delete_expired.map(|d| if d { "yes" } else { "no" }.into()));
        line("Scopes", changes.scopes.as_ref().map(|s| s.text().join("; ")));
        line("Check it with", changes.test.as_ref().map(request));
        line("Renew it with", changes.renew.as_ref().map(|r| request(&r.request)));
        line("Handle it with care", changes.careful.map(|_| "yes, so it asks before anything that could do harm".into()));
        line("Sign tokens with", changes.sign.as_ref().map(|s| format!("{}\n  {}", s.key, serde_json::json!({ "header": s.header, "claims": s.claims }))));
        let action = lines.join("\n");
        let digest = digest(&(caller.agent, "edit", name, &changes));
        let applied = |entry: &Entry| {
            let mut entry = entry.clone();
            let Changes { description, instructions, docs, hosts, repos, expires, delete_expired, scopes, test, renew, sign, careful } = changes.clone();
            entry.description = description.unwrap_or(entry.description);
            entry.instructions = instructions.unwrap_or(entry.instructions);
            entry.docs = docs.unwrap_or(entry.docs);
            entry.hosts.extend(hosts);
            entry.repos.extend(repos);
            entry.expires = expires.unwrap_or(entry.expires);
            entry.delete_expired = delete_expired.unwrap_or(entry.delete_expired);
            entry.scopes = scopes.unwrap_or(entry.scopes);
            entry.test = test.or(entry.test);
            entry.renew = renew.or(entry.renew);
            entry.sign = sign.or(entry.sign);
            entry.careful = careful.or(entry.careful);
            entry
        };
        // An agent mustn't be able to choose new places for the values without the person noticing.
        let check = |entry: &Entry| {
            let mut new: Vec<String> = changes.hosts.iter().filter(|h| !entry.hosts.contains(h)).cloned().collect();
            for request in [changes.test.as_ref(), changes.renew.as_ref().map(|r| &r.request)].into_iter().flatten() {
                let url = url::Url::parse(&request.url).ok().filter(|u| u.scheme() == "https" || u.host_str() == Some("localhost"));
                let host = url.as_ref().and_then(|u| u.host_str()).filter(|h| !h.contains("{{"));
                let host = host.ok_or_else(|| Error("The request needs a whole https:// URL, with no placeholder in the host.".into()))?;
                let host = http::clean_host(&url.as_ref().and_then(|u| u.port()).map_or(host.to_string(), |p| format!("{host}:{p}")))?;
                if !http::is_allowed(&entry.hosts, &host) && !new.contains(&host) {
                    new.push(host);
                }
            }
            let mut after = applied(entry);
            after.clean()?;
            let is_new_date = (after.expires, after.delete_expired) != (entry.expires, entry.delete_expired);
            // Without a date too: a certificate that's saved later could bring one.
            if after.delete_expired && is_new_date && !entry.fields.is_empty() {
                bail!("Only the user can choose when “{}” gets deleted. Set when it expires without deleting it.", entry.name);
            }
            Ok(Look { new_host: (!new.is_empty()).then(|| new.join(", ")), ..Default::default() })
        };
        // These requests will be sent later without asking, so they need the same permission as sending them now.
        let requests = [changes.test.as_ref(), changes.renew.as_ref().map(|r| &r.request)];
        let mut capabilities = vec![Capability::Change];
        capabilities.extend(requests.into_iter().flatten().map(|r| http::capability(&r.http())));
        capabilities.dedup();
        let need = Need { entry: name, capabilities, action: &action, directory: None, may_create: true, digest: &digest, same: None, check: &check };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        self.lock_state().vault(&permit.vault)?.change(&self.backups(), |contents| {
            let entry = contents.entries.iter().find(|e| e.id == permit.entry.id).cloned();
            contents.put(applied(&entry.unwrap_or_else(|| Entry::new(&permit.entry.name))))
        })?;
        self.announce();
        let message = format!("Changed “{}”.", permit.entry.name);
        self.used(caller, &[permit], &action, "Allowed");
        Ok(Reply { message: Some(message), ..Default::default() })
    }

    /// Needs no permission: the requests are ones the person or the app chose, and the agent only hears if they worked.
    fn test_for(&self, caller: &Caller, names: &[String], all: bool) -> Result<Reply, Stop> {
        let (mut entries, mut left_out) = (Vec::new(), 0);
        {
            let state = self.wait_for_unlock(self.lock_state(), caller, None)?;
            let mut state = self.begin_freely(state, caller, &digest(&("test", names)))?;
            for name in names {
                match state.find(name, caller.agent)? {
                    Found::Entry { vault, entry } => entries.push((vault, *entry)),
                    _ => return Err(state.missing(name).into()),
                }
            }
            if names.is_empty() {
                for vault in &state.vaults {
                    let Some(contents) = vault.open.as_ref().map(|o| &o.contents) else { continue };
                    let visible = contents.entries.iter().filter(|e| state.is_visible(contents, e, caller.agent));
                    entries.extend(visible.map(|e| (vault.file.id.clone(), e.clone())));
                }
                if let Some(needed) = state.needed_by(caller).filter(|_| !all) {
                    let seen = entries.len();
                    entries.retain(|(_, e)| needed.contains(e.id.as_str()));
                    left_out = seen - entries.len();
                }
            }
            let what = if names.is_empty() { "Checked that everything still works" } else { "Checked that it still works" };
            let (vault, entry) = if let [(vault, entry)] = &entries[..] { (vault.clone(), entry.name.clone()) } else { Default::default() };
            state.record(caller.agent, &vault, &entry, what, "Allowed");
        }
        let ids: Vec<_> = entries.iter().map(|(vault, entry)| (vault.clone(), entry.id.clone())).collect();
        let results = self.test_all(&ids);
        let state = self.lock_state();
        let outcomes = results.into_iter().zip(entries).map(|(result, (vault, entry))| {
            let (verdict, detail) = result.map_or_else(|e| (Verdict::Unsure, e.0), |t| (t.verdict, t.detail));
            Outcome { name: format!("{}/{}", contents_name(&state, &vault), entry.name), verdict, detail, fields: vec![], sources: vec![], saved: None }
        });
        Ok(Reply { outcomes: Some(outcomes.collect()), outside: left_out, ..Default::default() })
    }

    fn renew_for(&self, caller: &Caller, name: &str) -> Result<Reply, Stop> {
        let action = "Get a new temporary token";
        let digest = digest(&(caller.agent, "renew", name));
        let check = |entry: &Entry| if entry.renew.is_some() { Ok(Look::default()) } else { bail!("“{}” has no way to renew itself.", entry.name) };
        let need = Need {
            entry: name,
            capabilities: vec![Capability::Change],
            action,
            directory: None,
            may_create: false,
            digest: &digest,
            same: Some(action),
            check: &check,
        };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        self.renew(&permit.vault, &permit.entry.id).map_err(|error| sign_in_again(error, &permit.entry))?;
        let message = format!("“{}” has a new token.", permit.entry.name);
        self.used(caller, &[permit], action, "Allowed");
        Ok(Reply { message: Some(message), ..Default::default() })
    }

    /// Checks what `akv scan` found with the services it belongs to, and saves it if asked.
    fn import(&self, caller: &Caller, vault: Option<&str>, mut found: Vec<scan::Found>, save: Save) -> Result<Reply, Stop> {
        const MOST: usize = 500;
        if found.is_empty() || found.len() > MOST {
            return stop("There's nothing to save.");
        }
        for item in &mut found {
            item.fields.retain(|f| !f.value.is_empty());
        }
        let digest = digest(&(caller.agent, "import", vault, save, &found));
        drop(self.begin_freely(self.wait_for_unlock(self.lock_state(), caller, None)?, caller, &digest)?);
        let computer = if caller.who.trust == Trust::Remote { "that computer" } else { "this computer" };
        let mut outcomes = self.check_found_for(caller.agent, &mut found);
        let wanted: Vec<usize> = (0..found.len())
            .filter(|i| outcomes[*i].saved.is_none())
            .filter(|i| match save {
                Save::Nothing => false,
                Save::Working => outcomes[*i].verdict == Verdict::Works,
                Save::Unrefused => outcomes[*i].verdict != Verdict::Fails,
            })
            .collect();
        if wanted.is_empty() {
            self.lock_state().record(caller.agent, "", "", &format!("Checked {} credentials it found on {computer}", found.len()), "Allowed");
            return Ok(Reply { outcomes: Some(outcomes), ..Default::default() });
        }

        let title = if let [one] = wanted[..] { found[one].name.clone() } else { format!("{} credentials", wanted.len()) };
        let name = vault.map_or(title.clone(), |v| format!("{v}/{title}"));
        let lines: Vec<_> = wanted
            .iter()
            .map(|i| {
                let (item, fields) = (&found[*i], outcomes[*i].fields.join(", "));
                let hosts = if item.hosts.is_empty() { String::new() } else { format!(" for {}", item.hosts.join(", ")) };
                format!("{} ({fields}){hosts} from {}", item.name, item.sources.join(", "))
            })
            .collect();
        let action = format!("Save what it found on {computer}:\n{}", lines.join("\n"));
        let need = Need {
            entry: &name,
            capabilities: vec![Capability::Change],
            action: &action,
            directory: None,
            may_create: true,
            digest: &digest,
            same: None,
            check: &|_| Ok(Look::default()),
        };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        self.save_found(&permit.vault, &found, &mut outcomes, &wanted)?;
        self.used(caller, &[permit], &action, "Saved");
        Ok(Reply { outcomes: Some(outcomes), ..Default::default() })
    }

    /// Needs no permission: it says where the copies are, never what they are. An entry the agent can't use has no name.
    /// A password that could be guessed isn't mentioned, because the agent may have written the file to find it out.
    fn leaks_for(&self, caller: &Caller, paths: Vec<PathBuf>, pieces: &[Piece], is_commit: bool) -> Result<Reply, Stop> {
        let mut state = self.lock_state();
        if is_commit && (state.paused || state.keyring.is_none()) {
            return Ok(Reply { message: Some("Agent Key Vault is locked.".into()), ..Default::default() });
        }
        state = self.wait_for_unlock(state, caller, None)?;
        if !is_commit {
            state = self.begin_freely(state, caller, &digest(&("leaks", &paths)))?;
        }
        if paths.is_empty() && pieces.is_empty() && !is_commit || paths.iter().any(|p| !p.exists()) {
            return stop("Name a file or a folder that exists.");
        }
        let mut secrets = state.secrets();
        drop(state);
        let before = secrets.len();
        secrets.retain(|s| !leaks::can_be_guessed(&s.value));
        let mut notes = Vec::new();
        if secrets.len() < before {
            notes.push("Passwords that could be guessed aren't in this list. The leak guard in the app looks for them too.".to_string());
        }
        let is_everything = paths.iter().any(|p| *p == self.user || fs::canonicalize(&self.user).is_ok_and(|user| *p == user));
        let mut found = Vec::new();
        if paths.is_empty() {
            // Without holding up everyone else, because a commit can be long.
            let finder = leaks::Finder::new(secrets);
            found.extend(finder.iter().flat_map(|finder| pieces.iter().flat_map(|piece| guard::leaks_in_text(finder, piece))));
        } else {
            let goes_on = || caller.line.is_connected() && Instant::now() < caller.deadline;
            let is_whole = if is_everything { self.look_for_leaks(false)? } else { self.look_in(&paths, &goes_on)? };
            if !is_whole {
                notes.push(
                    if is_everything { "Someone stopped the search." } else { "There was too much to read, so it stopped early. Name a smaller folder." }
                        .into(),
                );
            }
        }
        state = self.lock_state();
        if state.keyring.is_none() {
            return stop("Agent Key Vault was locked before it finished.");
        }
        if !paths.is_empty() {
            found = state.without_guesses(self.leaks_in(&state, if is_everything { &[] } else { &paths }));
        }
        let skipped = state.notes().map(|n| n.guard.skipped.join(", ")).filter(|s| is_everything && !s.is_empty());
        notes.extend(skipped.map(|folders| format!("It didn't look in {folders}. Name them to look there too.")));
        let mut sightings = Vec::new();
        for leak in found {
            let Some((vault, entry)) = state.entry(&leak.entry) else { continue };
            let contents = &vault.open.as_ref().expect("it has entries").contents;
            let is_visible = state.is_visible(contents, entry, caller.agent);
            let (entry, field) = if is_visible { (format!("{}/{}", contents.name, entry.name), leak.field) } else { Default::default() };
            sightings.push(Sighting { entry, field, path: leak.path, line: leak.line, count: leak.count, place: leak.place, is_old: leak.is_old });
        }
        let what = match (is_commit, paths.first()) {
            (true, _) if sightings.is_empty() => String::new(), // Every commit would be too much to read.
            (true, _) => "Stopped a commit with a key in it".into(),
            (_, Some(first)) => format!("Looked for keys in plain text in {}", scan::short(first, &self.user)),
            _ => "Looked for keys in what's about to be committed".into(),
        };
        if !what.is_empty() {
            state.record(caller.agent, "", "", &what, "Allowed");
        }
        Ok(Reply { leaks: Some(sightings), message: (!notes.is_empty()).then(|| notes.join(" ")), ..Default::default() })
    }

    fn clean_for(&self, caller: &Caller, path: &Path, vault: Option<&str>) -> Result<Reply, Stop> {
        if !path.is_absolute() {
            return stop("Give the whole path of the file.");
        }
        let plan = {
            let state = self.wait_for_unlock(self.lock_state(), caller, None)?;
            self.wait_while_stopped(state, caller)?.plan(path, &self.user, caller.agent)?
        };
        let hidden = plan.hidden().join(", ");
        let Some((known_vault, title)) = plan.title() else {
            return stop(match &plan.stuck[..] {
                _ if !hidden.is_empty() => format!("The keys in that file belong to entries you can't use: {hidden}."),
                [] => "There are no keys in plain text in that file.".into(),
                stuck => format!("A link only works in the environment of a command, so these keys have to stay: {}.", stuck.join(", ")),
            });
        };
        let (vault, title) = {
            let state = self.lock_state();
            let vault = known_vault.or(vault.map(String::from)).or_else(|| state.usual_vault_name());
            let place = vault.as_ref().and_then(|v| state.goes_to(&plan, v, caller.agent));
            (vault, place.unwrap_or(title))
        };
        let name = vault.map_or(title.clone(), |v| format!("{v}/{title}"));
        let short = scan::short(path, &self.user);
        let is_env = scan::is_env_file(path);
        let what = if is_env { "and leave links in their place" } else { "leave links in their place, and start those servers with akv" };
        let action = format!("Move the keys in {short} to the vault, {what}:\n{}", guard::list(&plan.names));
        let digest = digest(&(caller.agent, "clean", path, &name, &plan.names));
        let need = Need {
            entry: &name,
            capabilities: vec![Capability::Change],
            action: &action,
            directory: None,
            may_create: true,
            digest: &digest,
            same: None,
            check: &|_| Ok(Look::default()),
        };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        // The person may have taken a while, so look at the file again.
        let mut plan = self.lock_state().plan(path, &self.user, caller.agent)?;
        let stuck = std::mem::take(&mut plan.stuck).join(", ");
        let cleaned = self.clean(plan, &permit.vault, caller.agent)?;
        self.used(caller, &[permit], &action, "Saved");
        let next = if is_env {
            format!("so start the program with `akv run --env-file {} -- COMMAND`", path.file_name().unwrap_or_default().to_string_lossy())
        } else {
            "and akv starts those servers from the next session on, once the user allows each one".into()
        };
        let (names, entries) = (guard::list(&cleaned.names), guard::list(&cleaned.entries));
        let mut message = format!("{names} moved to {entries}. {short} has links now, {next}. The user can undo it in the app.");
        if !stuck.is_empty() {
            message += &format!(" Still in plain text, because a link only works in the environment of a command: {stuck}.");
        }
        if !hidden.is_empty() {
            message += &format!(" Still in plain text, because they belong to entries you can't use: {hidden}.");
        }
        Ok(Reply { message: Some(message), ..Default::default() })
    }

    fn request(&self, caller: &Caller, mut wanted: CredentialRequest) -> Result<Reply, Stop> {
        let name = wanted.entry.rsplit('/').next().unwrap_or_default().trim().to_string();
        if name.is_empty() || wanted.fields.is_empty() && wanted.oauth.is_none() || wanted.fields.len() > 50 {
            return stop("Name an entry and the fields you need.");
        }
        for field in &mut wanted.fields {
            field.name = field_name(&field.name);
        }
        wanted.hosts = wanted.hosts.iter().map(|h| http::clean_host(h)).collect::<Result<_>>()?;
        if !wanted.url.is_empty() && !url::Url::parse(&wanted.url).is_ok_and(|u| u.scheme() == "https") {
            return stop("The link must start with https://.");
        }
        let digest = digest(&(caller.agent, "request", &wanted.entry, &wanted.fields, &wanted.oauth));
        let state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        let mut state = self.wait_while_stopped(state, caller)?;
        let (vault, entry) = loop {
            match state.find(&wanted.entry, caller.agent)? {
                Found::Entry { vault, entry } => break (Some(vault), Some(entry)),
                Found::Missing { vault } => break (vault, None),
                Found::LockedVault { id, name } => state = self.wait_for_unlock(state, caller, Some((id, name)))?,
            }
        };
        if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| *d == digest && *until > now()) {
            return stop(message.clone());
        }
        wanted.entry = name;
        let sign_in = sign_in::prepare_request(&mut wanted, entry.as_deref())?;
        let id = self.ask(&mut state, caller.who, RequestKind::Credentials { request: wanted, vault, entry: entry.map(|e| e.id), sign_in }, digest)?;
        drop(state);
        self.wait(caller, &id)
    }

    fn wait(&self, caller: &Caller, id: &str) -> Result<Reply, Stop> {
        let mut state = self.lock_state();
        loop {
            let Some(request) = state.requests.iter().find(|r| r.id == id) else {
                return stop("There's no such request. It may have been answered a while ago.");
            };
            match request.state {
                RequestState::Waiting => state = self.pause(state, caller, id)?,
                RequestState::Approved => return Ok(Reply { message: Some(request.message.clone()), ..Default::default() }),
                RequestState::Refused | RequestState::Expired => return stop(request.message.clone()),
            }
        }
    }
}
