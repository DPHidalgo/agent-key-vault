//! What agents can ask for, and the permission each thing needs.

use std::{collections::BTreeMap, sync::MutexGuard, time::Instant};

use super::who::numbers;
use super::*;
use crate::{
    peer::Peer,
    proto::{Call, Changes, FieldSummary, HttpRequest, Op, Outcome, Piece, Reference, Reply, Save, Sighting, Summary},
    scan, when,
};

/// Why an agent isn't getting what it asked for.
enum Stop {
    Error(Error),
    Waiting { id: String, message: String, number: Option<u8> },
}

impl From<Error> for Stop {
    fn from(error: Error) -> Self {
        Stop::Error(error)
    }
}

fn stop<T>(message: impl Into<String>) -> Result<T, Stop> {
    Err(Stop::Error(Error(message.into())))
}

/// One use of an entry that needs permission.
struct Need<'a> {
    entry: &'a str,
    capabilities: Vec<Capability>,
    action: &'a str,
    directory: Option<&'a str>,
    may_create: bool,
    digest: &'a str,
    /// Refuses what can never work, and returns a host that isn't on the entry's list.
    check: &'a dyn Fn(&Entry) -> Result<Option<String>>,
}

struct Permit {
    vault: String,
    entry: Entry,
    /// The person said yes to exactly this.
    by_hand: bool,
    /// Night mode did, so it counts as one of its uses.
    by_night: bool,
}

struct Caller<'a> {
    who: &'a Agent,
    /// Its name.
    agent: &'a str,
    deadline: Instant,
    is_connected: &'a dyn Fn() -> bool,
}

impl Hub {
    pub fn handle(&self, call: Call, peer: &Peer, is_connected: &dyn Fn() -> bool) -> Reply {
        self.touch();
        let deadline = Instant::now() + Duration::from_secs(call.wait.min(LONGEST_WAIT));
        self.result(call.op, peer, deadline, is_connected).unwrap_or_else(|stop| match stop {
            Stop::Error(error) => Reply { error: Some(error.0), ..Default::default() },
            Stop::Waiting { id, message, number } => Reply { pending: Some(id), message: Some(message), number, ..Default::default() },
        })
    }

    fn result(&self, op: Op, peer: &Peer, deadline: Instant, is_connected: &dyn Fn() -> bool) -> Result<Reply, Stop> {
        let mut state = self.lock_state();
        let mut who = peer.agent(&state.settings().programs);
        // A commit can't wait for anyone.
        if state.keyring.is_none() && !matches!(op, Op::Wait { .. } | Op::Leaks { is_commit: true, .. }) {
            state = self.wait_for_unlock(state, &Caller { who: &who, agent: &who.name, deadline, is_connected }, None)?;
            // The names the person gives to programs are locked away too.
            who = peer.agent(&state.settings().programs);
        }
        state.note_stranger(&who);
        drop(state);
        let caller = Caller { who: &who, agent: &who.name, deadline, is_connected };
        match op {
            Op::List { search } => self.list(&caller, &search),
            Op::Http { entry, request, save } => self.http(&caller, &entry, request, save),
            Op::Run { entries, references, command, directory } => self.run(&caller, &entries, &references, &command, &directory),
            Op::Get { entry, field } => self.get(&caller, &entry, &field),
            Op::Set { entry, field, value, length, kind, expires } => self.set(&caller, &entry, &field, value, length, kind, expires),
            Op::Edit { entry, changes } => self.edit(&caller, &entry, *changes),
            Op::Test { entries } => self.test_for(&caller, &entries),
            Op::Renew { entry } => self.renew_for(&caller, &entry),
            Op::Import { vault, found, save } => self.import(&caller, vault.as_deref(), found, save),
            Op::Leaks { paths, pieces, is_commit } => self.leaks_for(&caller, paths, &pieces, is_commit),
            Op::Clean { path, vault } => self.clean_for(&caller, &path, vault.as_deref()),
            Op::Request(request) => self.request(&caller, request),
            Op::Wait { id } => self.wait(&caller, &id),
        }
    }

    /// Sleeps until something changes. Fails when the caller has waited long enough.
    fn pause<'a>(&self, state: MutexGuard<'a, State>, caller: &Caller, id: &str) -> Result<MutexGuard<'a, State>, Stop> {
        let left = caller.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            let message = match state.requests.iter().find(|r| r.id == id).map(|r| &r.kind) {
                Some(RequestKind::Unlock { name, .. }) => format!("{name} is locked. The user was asked to unlock it."),
                Some(RequestKind::Credentials { .. }) => "The user was asked to fill it in.".into(),
                Some(RequestKind::Brake { reason }) => format!("Agent Key Vault stopped you. {reason} The user was asked if you can go on."),
                _ => "The user was asked for permission.".into(),
            };
            return Err(Stop::Waiting { id: id.into(), message, number: None });
        }
        if !(caller.is_connected)() {
            return stop("The agent stopped waiting.");
        }
        let (state, _) = self.changed.wait_timeout(state, left.min(Duration::from_millis(500))).unwrap_or_else(|p| p.into_inner());
        Ok(state)
    }

    /// Adds a request unless the same one is already waiting, and returns its ID.
    fn ask(&self, state: &mut State, who: &Agent, kind: RequestKind, digest: String) -> Result<String, Stop> {
        if let Some(same) = state.requests.iter().find(|r| r.state == RequestState::Waiting && r.digest == digest) {
            return Ok(same.id.clone());
        }
        if state.requests.iter().filter(|r| r.state == RequestState::Waiting).count() >= MOST_WAITING {
            return stop("Too many requests are waiting for the user.");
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
    fn wait_for_unlock<'a>(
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
    fn wait_while_stopped<'a>(&'a self, mut state: MutexGuard<'a, State>, caller: &Caller) -> Result<MutexGuard<'a, State>, Stop> {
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
    fn begin(&self, caller: &Caller, permits: &[Permit], digest: &str) -> Result<(), Stop> {
        let mut state = self.lock_state();
        if permits.iter().any(|p| p.by_night) && !state.count_night_use() {
            return stop("Night mode has just ended. Repeat the same request to ask the user.");
        }
        let uses: Vec<_> = permits.iter().filter(|p| !p.entry.id.is_empty()).map(|p| (Some(&p.entry), p.by_hand)).collect();
        self.count(state, caller, &uses, digest).map(|_| ())
    }

    /// For what needs no permission, which can also get out of control.
    fn begin_freely<'a>(&'a self, state: MutexGuard<'a, State>, caller: &Caller, digest: &str) -> Result<MutexGuard<'a, State>, Stop> {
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
    fn authorize(&self, caller: &Caller, need: &Need) -> Result<Permit, Stop> {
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
            let new_host = match (need.check)(&entry)? {
                Some(host) => match state.decide(contents, &entry, agent, trust, Capability::Elsewhere) {
                    Decision::Never => {
                        return stop(format!("The user's settings say “{}” can't be sent to {host}, only to: {}.", entry.name, entry.hosts.join(", ")));
                    }
                    Decision::Ask => Some(host),
                    Decision::Always => None,
                },
                None => None,
            };
            let mut to_ask = Vec::new();
            for capability in &need.capabilities {
                match state.decide(contents, &entry, agent, trust, *capability) {
                    Decision::Never => return stop(refusal(*capability, &entry.name)),
                    Decision::Ask => to_ask.push(*capability),
                    Decision::Always if new_host.is_some() => to_ask.push(*capability),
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
            to_ask.retain(|c| match new_host {
                _ if must_show_number && caller.who.program.is_some() => true,
                None if !must_show_number => !state.has_grant(agent, &vault, &entry, *c, need.digest),
                _ => !state.grants.iter().filter(exact).any(|g| g.capabilities.contains(c)),
            });
            let by_night = !to_ask.is_empty() && new_host.is_none() && to_ask.iter().all(|c| state.night_covers(&entry, *c));
            if to_ask.is_empty() || by_night {
                if !(caller.is_connected)() {
                    return stop("The agent stopped waiting.");
                }
                let by_hand = state.grants.iter().any(|g| exact(&g));
                return Ok(Permit { vault, entry, by_hand, by_night });
            }
            if must_show_number && let Some(program) = caller.who.program {
                return Err(self.ask_for_number(&mut state, caller, program));
            }
            if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| d == need.digest && *until > now()) {
                return stop(message.clone());
            }
            let kind = RequestKind::Access {
                vault_name: contents_name(&state, &vault),
                allowed: state.allowed(agent, &entry.id),
                vault,
                entry: exists.then(|| entry.id.clone()),
                entry_name: entry.name.clone(),
                icon: entry.icon.clone(),
                capabilities: to_ask,
                action: need.action.into(),
                directory: need.directory.map(String::from),
                new_host,
            };
            let id = self.ask(&mut state, caller.who, kind, need.digest.into())?;
            asked = Some(id.clone());
            state = self.pause(state, caller, &id)?;
        }
    }

    /// Doesn't wait, because the agent can't show its number while it does.
    fn ask_for_number(&self, state: &mut State, caller: &Caller, program: Program) -> Stop {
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

    /// Writes down that it happened and uses up a “once”.
    fn used(&self, caller: &Caller, permits: &[Permit], action: &str, digest: &str, outcome: &str) {
        let mut state = self.lock_state();
        state.grants.retain(|g| !(g.agent == caller.agent && g.digest.as_deref() == Some(digest)));
        for permit in permits {
            state.record(caller.agent, &permit.vault, &permit.entry.name, action, outcome);
            if !permit.entry.id.is_empty() {
                state.note_use(caller.agent, &permit.entry.id);
            }
        }
        drop(state);
        self.emit(Event::Changed);
    }

    fn list(&self, caller: &Caller, search: &str) -> Result<Reply, Stop> {
        let state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        let trust = state.trust(caller.who);
        let words: Vec<_> = search.to_lowercase().split_whitespace().map(String::from).collect();
        let mut entries = Vec::new();
        for contents in state.vaults.iter().filter_map(|v| v.open.as_ref()).map(|o| &o.contents) {
            for entry in contents.entries.iter().filter(|e| state.is_visible(contents, e, caller.agent)) {
                let scopes = entry.scopes.text();
                let fields: Vec<_> = entry.fields.iter().map(|f| f.name.as_str()).collect();
                let text = [&contents.name, &entry.name, &entry.description, &entry.instructions].map(|t| t.as_str()).join(" ");
                let text = [text, entry.hosts.join(" "), fields.join(" "), scopes.join(" ")].join(" ").to_lowercase();
                if !words.iter().all(|w| text.contains(w)) {
                    continue;
                }
                entries.push(Summary {
                    vault: contents.name.clone(),
                    name: entry.name.clone(),
                    description: entry.description.clone(),
                    instructions: entry.instructions.clone(),
                    docs: entry.docs.clone(),
                    fields: entry.fields.iter().map(|f| FieldSummary { name: f.name.clone(), kind: f.kind, expires: f.expires }).collect(),
                    hosts: entry.hosts.clone(),
                    scopes,
                    expires: entry.expires,
                    tested: entry.tested.clone(),
                    renews: entry.renew.is_some(),
                    access: Capability::ALL.map(|c| (c, state.decide(contents, entry, caller.agent, trust, c))).into(),
                });
            }
        }
        let locked = state.vaults.iter().filter(|v| v.open.is_none()).map(|v| v.name().to_string()).collect();
        Ok(Reply { entries: Some(entries), locked, ..Default::default() })
    }

    fn http(&self, caller: &Caller, name: &str, request: HttpRequest, save: BTreeMap<String, String>) -> Result<Reply, Stop> {
        let mut action = format!("{} {}", request.method.to_uppercase(), request.url);
        for (header, value) in &request.headers {
            action += &format!("\n{header}: {value}");
        }
        if !request.body.is_empty() {
            match std::str::from_utf8(&request.body) {
                Ok(text) if text.chars().count() <= 4000 => action += &format!("\n\n{text}"),
                Ok(text) => action += &format!("\n\n{}\n… ({} bytes in total)", text.chars().take(4000).collect::<String>(), text.len()),
                Err(_) => action += &format!("\n\n({} bytes that aren't text)", request.body.len()),
            }
        }
        let mut capabilities = vec![http::capability(&request.method)];
        if !save.is_empty() {
            capabilities.push(Capability::Change);
            let names: Vec<_> = save.keys().cloned().collect();
            action += &format!("\n\nSaves {} from the answer", names.join(", "));
        }
        let digest = digest(&(caller.agent, name, "http", &request, &save));
        // Expired tokens are renewed later, so an empty one is fine for now.
        let check = |entry: &Entry| http::prepare(&request, entry, false).map(|ready| (!ready.host_allowed).then_some(ready.host));
        let need = Need { entry: name, capabilities, action: &action, directory: None, may_create: false, digest: &digest, check: &check };
        let mut permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        permit.entry = self.fresh(&permit.vault, permit.entry)?;
        let ready = http::prepare(&request, &permit.entry, false)?;
        let result = http::send(&ready);
        let text = format!("{} {} {}", request.url, request.headers.values().cloned().collect::<Vec<_>>().join(" "), String::from_utf8_lossy(&request.body));
        self.spend_codes(&permit.vault, &permit.entry, |name| text.contains(&format!("{{{{{name}}}}}")))?;
        let outcome = match &result {
            Ok(answer) => format!("Allowed, answered {}", answer.status),
            Err(_) => "Allowed, but it failed".into(),
        };
        self.used(caller, std::slice::from_ref(&permit), &action, &digest, &outcome);
        let answer = result?;

        let mut reply = Reply::default();
        let mut saved = Vec::new();
        if !save.is_empty() && answer.status < 300 {
            let picked = save
                .iter()
                .map(|(field, path)| Ok(Field::new(&field_name(field), &http::pick(&answer.body, path)?, FieldKind::Secret)))
                .collect::<Result<Vec<_>>>();
            let result = picked.and_then(|fields| {
                saved = fields;
                self.store(&permit, &saved)
            });
            let names: Vec<_> = saved.iter().map(|f| f.name.as_str()).collect();
            reply.message = Some(match result {
                Ok(()) => format!("Saved {}.", names.join(", ")),
                Err(error) => error.0,
            });
        }
        reply.http = Some(http::hide(answer, &ready, &saved));
        Ok(reply)
    }

    fn store(&self, permit: &Permit, fields: &[Field]) -> Result<()> {
        let mut state = self.lock_state();
        state.vault(&permit.vault)?.change(&self.backups(), |contents| {
            let mut entry = match contents.entries.iter().find(|e| e.id == permit.entry.id) {
                Some(entry) => entry.clone(),
                None if permit.entry.id.is_empty() => Entry::new(&permit.entry.name),
                None => bail!("The entry was deleted, so nothing was saved."),
            };
            for field in fields {
                entry.set(&field.name, &field.value, field.kind, field.expires);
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
        let mut permits: Vec<Permit> = Vec::new();
        let mut values: Vec<Field> = Vec::new();
        let mut add = |field: Field| {
            if values.iter().any(|f| f.name == field.name) {
                bail!("Two values are both named {}.", field.name);
            }
            values.push(field);
            Ok(())
        };
        let mut authorize = |name: &str, check: &dyn Fn(&Entry) -> Result<Option<String>>| -> Result<Entry, Stop> {
            let need = Need {
                entry: name,
                capabilities: vec![Capability::Run],
                action: &action,
                directory: Some(directory),
                may_create: false,
                digest: &digest,
                check,
            };
            let mut permit = self.authorize(caller, &need)?;
            permit.entry = self.fresh(&permit.vault, permit.entry)?;
            let entry = permit.entry.clone();
            if !permits.iter().any(|p| p.entry.id == entry.id) {
                permits.push(permit);
            }
            Ok(entry)
        };
        for name in entries {
            for field in authorize(name, &|_| Ok(None))?.usable_fields()? {
                add(field)?;
            }
        }
        for reference in references {
            let entry = authorize(&reference.entry, &|entry| entry.field(&reference.field).map(|_| None))?;
            let mut field = entry.field(&reference.field)?.usable()?;
            field.name = reference.name.clone();
            add(field)?;
        }
        self.begin(caller, &permits, &digest)?;
        for permit in &permits {
            let is_whole = entries.iter().any(|name| name.rsplit('/').next().is_some_and(|n| n.trim().eq_ignore_ascii_case(&permit.entry.name)));
            self.spend_codes(&permit.vault, &permit.entry, |name| is_whole || references.iter().any(|r| r.field == name))?;
        }
        self.used(caller, &permits, &action, &digest, "Allowed");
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
            same if same == is_code => Ok(None),
            _ => bail!("“{}” just changed. Try again.", entry.name),
        };
        let need = Need { entry: name, capabilities: vec![capability], action: &action, directory: None, may_create: false, digest: &digest, check: &check };
        let mut permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        permit.entry = self.fresh(&permit.vault, permit.entry)?;
        let field = find(&permit.entry)?;
        let mut reply = Reply { values: Some(vec![field.usable()?]), ..Default::default() };
        if is_code && let Some(left) = Otp::parse(&field.value)?.code(now() / 1000).remaining {
            reply.message = Some(format!("It works for {left} more seconds."));
        }
        self.spend_codes(&permit.vault, &permit.entry, |name| name == field.name)?;
        self.used(caller, &[permit], &action, &digest, "Allowed");
        Ok(reply)
    }

    #[allow(clippy::too_many_arguments)]
    fn set(
        &self,
        caller: &Caller,
        name: &str,
        field: &str,
        value: Option<String>,
        length: Option<usize>,
        kind: FieldKind,
        expires: u64,
    ) -> Result<Reply, Stop> {
        let field = field_name(field);
        if field.is_empty() || name.rsplit('/').next().is_none_or(|n| n.trim().is_empty()) {
            return stop("Name an entry and a field.");
        }
        let generated = value.is_none();
        let digest = digest(&(caller.agent, "set", name, &field, &value));
        let value = value.unwrap_or_else(|| random_text(length.unwrap_or(32).clamp(8, 1024)));
        if value.is_empty() {
            return stop("The value is empty, so nothing was saved.");
        }
        if kind == FieldKind::Otp {
            Otp::parse(&value)?;
        }
        let action = if generated { format!("Save a random value in {field}") } else { format!("Save a new value in {field}") };
        let need = Need {
            entry: name,
            capabilities: vec![Capability::Change],
            action: &action,
            directory: None,
            may_create: true,
            digest: &digest,
            check: &|_| Ok(None),
        };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        self.store(&permit, &[Field::new(&field, &value, kind).until(expires)])?;
        let message = format!("Saved {field} in “{}”.", permit.entry.name);
        self.used(caller, &[permit], &action, &digest, "Allowed");
        Ok(Reply { message: Some(message), ..Default::default() })
    }

    /// Describes an entry, or creates one without values. Where its values may go is still up to the person.
    fn edit(&self, caller: &Caller, name: &str, mut changes: Changes) -> Result<Reply, Stop> {
        changes.hosts = changes.hosts.iter().map(|h| http::clean_host(h)).collect::<Result<_>>()?;
        if changes == Changes::default() {
            return stop("There's nothing to change.");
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
        line("Expires", changes.expires.map(|ms| if ms == 0 { "never".into() } else { when::date(ms) }));
        line("Delete it when it expires", changes.delete_expired.map(|d| if d { "yes" } else { "no" }.into()));
        line("Scopes", changes.scopes.as_ref().map(|s| s.text().join("; ")));
        line("Check it with", changes.test.as_ref().map(request));
        line("Renew it with", changes.renew.as_ref().map(|r| request(&r.request)));
        let action = lines.join("\n");
        let digest = digest(&(caller.agent, "edit", name, &changes));
        let applied = |entry: &Entry| {
            let mut entry = entry.clone();
            let Changes { description, instructions, docs, hosts, expires, delete_expired, scopes, test, renew } = changes.clone();
            entry.description = description.unwrap_or(entry.description);
            entry.instructions = instructions.unwrap_or(entry.instructions);
            entry.docs = docs.unwrap_or(entry.docs);
            entry.hosts.extend(hosts);
            entry.expires = expires.unwrap_or(entry.expires);
            entry.delete_expired = delete_expired.unwrap_or(entry.delete_expired);
            entry.scopes = scopes.unwrap_or(entry.scopes);
            entry.test = test.or(entry.test);
            entry.renew = renew.or(entry.renew);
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
            if after.delete_expired && after.expires != 0 && is_new_date && !entry.fields.is_empty() {
                bail!("Only the user can choose when “{}” gets deleted. Set when it expires without deleting it.", entry.name);
            }
            Ok((!new.is_empty()).then(|| new.join(", ")))
        };
        // These requests will be sent later without asking, so they need the same permission as sending them now.
        let requests = [changes.test.as_ref(), changes.renew.as_ref().map(|r| &r.request)];
        let mut capabilities = vec![Capability::Change];
        capabilities.extend(requests.into_iter().flatten().map(|r| http::capability(&r.http().method)));
        capabilities.dedup();
        let need = Need { entry: name, capabilities, action: &action, directory: None, may_create: true, digest: &digest, check: &check };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        self.lock_state().vault(&permit.vault)?.change(&self.backups(), |contents| {
            let entry = contents.entries.iter().find(|e| e.id == permit.entry.id).cloned();
            contents.put(applied(&entry.unwrap_or_else(|| Entry::new(&permit.entry.name))))
        })?;
        self.announce();
        let message = format!("Changed “{}”.", permit.entry.name);
        self.used(caller, &[permit], &action, &digest, "Allowed");
        Ok(Reply { message: Some(message), ..Default::default() })
    }

    /// Needs no permission: the requests are ones the person or the app chose, and the agent only hears if they worked.
    fn test_for(&self, caller: &Caller, names: &[String]) -> Result<Reply, Stop> {
        let mut entries = Vec::new();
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
        Ok(Reply { outcomes: Some(outcomes.collect()), ..Default::default() })
    }

    fn renew_for(&self, caller: &Caller, name: &str) -> Result<Reply, Stop> {
        let action = "Get a new temporary token";
        let digest = digest(&(caller.agent, "renew", name));
        let check = |entry: &Entry| if entry.renew.is_some() { Ok(None) } else { bail!("“{}” has no way to renew itself.", entry.name) };
        let need = Need { entry: name, capabilities: vec![Capability::Change], action, directory: None, may_create: false, digest: &digest, check: &check };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        self.renew(&permit.vault, &permit.entry.id)?;
        let message = format!("“{}” has a new token.", permit.entry.name);
        self.used(caller, &[permit], action, &digest, "Allowed");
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
        let mut outcomes = self.check_found_for(caller.agent, &found);
        let wanted: Vec<usize> = (0..found.len())
            .filter(|i| outcomes[*i].saved.is_none())
            .filter(|i| match save {
                Save::Nothing => false,
                Save::Working => outcomes[*i].verdict == Verdict::Works,
                Save::Unrefused => outcomes[*i].verdict != Verdict::Fails,
            })
            .collect();
        if wanted.is_empty() {
            self.lock_state().record(caller.agent, "", "", &format!("Checked {} credentials it found on this computer", found.len()), "Allowed");
            return Ok(Reply { outcomes: Some(outcomes), ..Default::default() });
        }

        let title = if let [one] = wanted[..] { found[one].name.clone() } else { format!("{} credentials", wanted.len()) };
        let name = vault.map_or(title.clone(), |v| format!("{v}/{title}"));
        let lines: Vec<_> =
            wanted.iter().map(|i| format!("{} ({}) from {}", found[*i].name, outcomes[*i].fields.join(", "), found[*i].sources.join(", "))).collect();
        let action = format!("Save what it found on this computer:\n{}", lines.join("\n"));
        let need = Need {
            entry: &name,
            capabilities: vec![Capability::Change],
            action: &action,
            directory: None,
            may_create: true,
            digest: &digest,
            check: &|_| Ok(None),
        };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        self.save_found(&permit.vault, &found, &mut outcomes, &wanted)?;
        self.used(caller, &[permit], &action, &digest, "Saved");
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
            let goes_on = || (caller.is_connected)() && Instant::now() < caller.deadline;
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
            return stop(if hidden.is_empty() {
                "There are no keys in plain text in that file.".into()
            } else {
                format!("The keys in that file belong to entries you can't use: {hidden}.")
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
        let action = format!("Move the keys in {short} to the vault, and leave links in their place:\n{}", guard::list(&plan.names()));
        let digest = digest(&(caller.agent, "clean", path, &name, plan.names()));
        let need = Need {
            entry: &name,
            capabilities: vec![Capability::Change],
            action: &action,
            directory: None,
            may_create: true,
            digest: &digest,
            check: &|_| Ok(None),
        };
        let permit = self.authorize(caller, &need)?;
        self.begin(caller, std::slice::from_ref(&permit), &digest)?;
        // The person may have taken a while, so look at the file again.
        let plan = self.lock_state().plan(path, &self.user, caller.agent)?;
        let cleaned = self.clean(plan, &permit.vault, caller.agent)?;
        self.used(caller, &[permit], &action, &digest, "Saved");
        let mut message = format!(
            "{} moved to {}. {short} has links now, so start the program with `akv run --env-file {} -- COMMAND`. The user can undo it in the app.",
            guard::list(&cleaned.names),
            guard::list(&cleaned.entries),
            path.file_name().unwrap_or_default().to_string_lossy()
        );
        if !hidden.is_empty() {
            message += &format!(" Still in plain text, because they belong to entries you can't use: {hidden}.");
        }
        Ok(Reply { message: Some(message), ..Default::default() })
    }

    fn request(&self, caller: &Caller, mut wanted: CredentialRequest) -> Result<Reply, Stop> {
        let name = wanted.entry.rsplit('/').next().unwrap_or_default().trim().to_string();
        if name.is_empty() || wanted.fields.is_empty() || wanted.fields.len() > 50 {
            return stop("Name an entry and the fields you need.");
        }
        for field in &mut wanted.fields {
            field.name = field_name(&field.name);
        }
        wanted.hosts = wanted.hosts.iter().map(|h| http::clean_host(h)).collect::<Result<_>>()?;
        if !wanted.url.is_empty() && !url::Url::parse(&wanted.url).is_ok_and(|u| u.scheme() == "https") {
            return stop("The link must start with https://.");
        }
        let digest = digest(&(caller.agent, "request", &wanted.entry, &wanted.fields));
        let state = self.wait_for_unlock(self.lock_state(), caller, None)?;
        let mut state = self.wait_while_stopped(state, caller)?;
        let (vault, entry) = loop {
            match state.find(&wanted.entry, caller.agent)? {
                Found::Entry { vault, entry } => break (Some(vault), Some(entry.id)),
                Found::Missing { vault } => break (vault, None),
                Found::LockedVault { id, name } => state = self.wait_for_unlock(state, caller, Some((id, name)))?,
            }
        };
        if let Some((_, _, message)) = state.refusals.iter().find(|(d, until, _)| *d == digest && *until > now()) {
            return stop(message.clone());
        }
        wanted.entry = name;
        let id = self.ask(&mut state, caller.who, RequestKind::Credentials { request: wanted, vault, entry }, digest)?;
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
