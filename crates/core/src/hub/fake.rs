//! Fake values: a command gets some that look real, and the real ones go in on the way to their service. It can print
//! them, send them somewhere else or leave them in a file, and nothing is lost.

use std::io::Read;

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

use super::{
    agents::{Caller, Look, Need, Permit, Stays, Stop, described, stop},
    *,
};
use crate::{
    proto::{HttpRequest, Project, Proxy, Reference, Reply},
    proxy::{self, Answer, LARGEST_BODY, Running, Service},
};

const SHORTEST: usize = 24;
/// Programs wait less than people, so a yes that comes later counts for when they try again.
const PATIENCE: Duration = Duration::from_secs(10 * 60);

struct Fake {
    /// `Vault/Entry`.
    entry: String,
    /// The line with the real value.
    field: String,
    value: String,
}

/// Something shaped like the real value: some programs refuse keys that don't look like theirs.
fn fake_of(value: &str) -> String {
    let start = services::start_of(value);
    let length = value.len().clamp(SHORTEST, 256);
    format!("{start}{}", random_text(length.max(start.len() + SHORTEST) - start.len()))
}

/// Whether the service gets this value as it is, so a fake one can stand for it.
fn can_be_faked(field: &Field) -> bool {
    field.kind == FieldKind::Secret && !field.value.contains('\n')
}

/// What one command can use.
struct Faked {
    hub: Arc<Hub>,
    who: Agent,
    /// `Vault/Entry` of each one.
    entries: Vec<String>,
    /// The same ones, only with where they can be used.
    hosts: Mutex<Vec<(String, Entry)>>,
    fakes: Vec<Fake>,
    command: String,
    directory: String,
    project: Option<Project>,
}

impl Stays for Running {}

impl Hub {
    pub(super) fn fake(
        self: &Arc<Self>,
        caller: &Caller,
        entries: &[String],
        references: &[Reference],
        command: &[String],
        directory: &str,
    ) -> Result<Reply, Stop> {
        if command.is_empty() || entries.is_empty() && references.is_empty() {
            return stop("Name at least one entry and a command.");
        }
        let action = command.iter().map(|a| quoted(a)).collect::<Vec<_>>().join(" ");
        let digest = digest(&(caller.agent, "fake", entries, references, command, directory));
        // Later there's no way to show it a number.
        self.know(caller)?;
        let mut faked = Faked {
            hub: self.clone(),
            who: caller.who.clone(),
            entries: vec![],
            hosts: Mutex::default(),
            fakes: vec![],
            command: action.clone(),
            directory: directory.into(),
            project: caller.project.cloned(),
        };
        let mut values: Vec<Field> = Vec::new();
        let mut left_out = Vec::new();
        let mut permits: Vec<Permit> = Vec::new();
        let wanted = entries.iter().map(|name| (name, None)).chain(references.iter().map(|r| (&r.entry, Some(r))));
        for (name, reference) in wanted {
            let (vault, entry) = self.find_for(caller, name)?;
            if entry.hosts.is_empty() {
                return stop(format!("The app doesn't know where “{}” can be used, so fake values wouldn't work. Add its hosts first.", entry.name));
            }
            let place = format!("{vault}/{}", entry.name);
            let fields = match reference {
                None => entry.fields.iter().collect(),
                Some(reference) => vec![entry.field(&reference.field)?],
            };
            let plain: Vec<_> = fields.iter().filter(|f| f.kind == FieldKind::Text).map(|f| f.name.as_str()).collect();
            if !plain.is_empty() {
                // Whoever may read from the service with the key could find these out there, and commands may already have them.
                let is_free = self.lock_state().is_free(&place, caller.who, Capability::Run);
                let capability = if is_free { Capability::Run } else { Capability::Fetch };
                let action = format!("{action}\n\nThe values are fake, except for {}", plain.join(", "));
                let check = |_: &Entry| Ok(Look::default());
                let (capabilities, directory) = (vec![capability], Some(directory));
                let need = Need { entry: &place, capabilities, action: &action, directory, may_create: false, digest: &digest, same: None, check: &check };
                let permit = self.authorize(caller, &need)?;
                if !permits.iter().any(|p| p.entry.id == permit.entry.id) {
                    permits.push(permit);
                }
            }
            for field in fields {
                let name = reference.map_or(&field.name, |r| &r.name).clone();
                if values.iter().any(|f| f.name == name) {
                    return stop(format!("Two values are both named {name}."));
                }
                let mut value = field.value.clone();
                if can_be_faked(field) {
                    value = fake_of(&value);
                    faked.fakes.push(Fake { entry: place.clone(), field: field.name.clone(), value: value.clone() });
                } else if field.kind != FieldKind::Text {
                    left_out.push(name);
                    continue;
                }
                values.push(Field::new(&name, &value, if field.kind == FieldKind::Text { FieldKind::Text } else { FieldKind::Secret }));
            }
            if !faked.entries.contains(&place) {
                faked.hosts.get_mut().unwrap_or_else(|p| p.into_inner()).push((place.clone(), Entry { hosts: entry.hosts.clone(), ..Default::default() }));
                faked.entries.push(place);
            }
        }
        if faked.fakes.is_empty() {
            return stop("None of its values can be fake: a command needs files, private keys and one-time codes as they are.");
        }
        if !permits.is_empty() {
            self.begin(caller, &permits, &digest)?;
            self.used(caller, &permits, &action, "Started with fake values");
        }
        let mut state = self.lock_state();
        state = self.begin_freely(state, caller, &digest)?;
        for name in faked.entries.iter().filter(|name| !permits.iter().any(|p| name.split_once('/').is_some_and(|(_, entry)| entry == p.entry.name))) {
            let (vault, entry) = name.split_once('/').unwrap_or_default();
            let vault = state.vaults.iter().find(|v| v.name() == vault).map(|v| v.file.id.clone()).unwrap_or_default();
            state.record(caller.agent, &vault, entry, &action, "Started with fake values");
        }
        drop(state);
        // Whoever is in another computer has to know what goes through this one.
        let hosts = if faked.is_away() { faked.all_hosts() } else { vec![] };
        let running = proxy::start(Box::new(faked))?;
        let proxy = Some(Proxy { hosts, ..running.proxy.clone() });
        caller.line.stay(Box::new(running))?;
        let message = (!left_out.is_empty()).then(|| format!("Left out, because the command would need the real one: {}.", left_out.join(", ")));
        Ok(Reply { values: Some(values), proxy, message, ..Default::default() })
    }
}

impl Service for Faked {
    fn reads(&self, host: &str) -> bool {
        self.hosts.lock().unwrap_or_else(|p| p.into_inner()).iter_mut().any(|(name, known)| {
            // The person may have added some since it started. While it's locked, the ones there were.
            if let Ok(Found::Entry { entry, .. }) = self.hub.lock_state().find(name, &self.who.name) {
                known.hosts = entry.hosts;
            }
            http::is_for(known, host)
        })
    }

    fn lets_through(&self) -> bool {
        !self.is_away()
    }

    fn answer(&self, mut request: HttpRequest, upload: Option<&mut dyn Read>, is_connected: &dyn Fn() -> bool) -> Answer {
        let used = match self.put_placeholders(&mut request) {
            // A command in this computer could do it without the app. From another one, it's a way into this network.
            Ok(None) if self.is_away() => self.entry_at(&request.url),
            Ok(used) => used,
            Err(error) => return Answer::text(403, &error.0),
        };
        let result = match used {
            Some(entry) => self.send(&entry, &request, upload, is_connected),
            None => http::as_it_is(request).and_then(|ready| Ok((http::open(&ready, upload)?, ready))).map_err(Stop::Error),
        };
        let (opened, ready) = match result {
            Ok(sent) => sent,
            Err(Stop::Waiting { message, .. }) => return Answer::text(403, &format!("{message} Run the command again when they say yes.")),
            Err(Stop::Error(error)) if error.0.starts_with("The request failed") => return Answer::text(502, &error.0),
            Err(Stop::Error(error)) => return Answer::text(403, &error.0),
        };
        let cookies: Vec<_> = opened.cookies.iter().map(|cookie| ("set-cookie".to_string(), http::hide_text(cookie, &ready))).collect();
        let (head, body) = http::hide_as_it_comes(opened, &ready);
        let mut headers: Vec<_> = head.headers.into_iter().filter(|(name, _)| name != "set-cookie").collect();
        headers.extend(cookies);
        Answer { status: head.status, headers, body: Box::new(body) }
    }
}

impl Faked {
    fn send(
        &self,
        entry: &str,
        request: &HttpRequest,
        upload: Option<&mut dyn Read>,
        is_connected: &dyn Fn() -> bool,
    ) -> Result<(http::Opened, http::Prepared), Stop> {
        let shown = HttpRequest {
            headers: request.headers.iter().filter(|(name, _)| !is_boring(name)).map(|(n, v)| (n.clone(), v.clone())).collect(),
            ..request.clone()
        };
        let action = format!("{}\n\nFrom {}", described(&shown), self.command);
        let size = request.upload.as_ref().map(|u| u.size);
        let capability = http::capability(request);
        // What changes each time isn't part of it, or saying yes would only be good for the past.
        let digest = digest(&(&self.who.name, entry, "fake", capability, &shown.url, &shown.method, &shown.headers, &shown.body, size));
        let deadline = std::time::Instant::now() + PATIENCE;
        let line = is_connected;
        let caller = Caller { who: &self.who, agent: &self.who.name, deadline, line: &line, is_mute: true, project: self.project.as_ref() };
        let mut upload = upload;
        let mut file =
            || -> Result<Box<dyn Read + '_>> { Ok(Box::new(upload.take().map(|u| u as &mut dyn Read).ok_or_else(|| Error("There's no body.".into()))?)) };
        let is_large = request.upload.is_some();
        let sent = self.hub.send_for(&caller, entry, request, &action, vec![capability], &digest, Some(&self.directory), is_large.then_some(&mut file))?;
        Ok((sent.opened, sent.ready))
    }

    /// Puts placeholders where the fake values are. Returns the entry they're from, if there are any.
    fn put_placeholders(&self, request: &mut HttpRequest) -> Result<Option<String>> {
        let mut used: Option<&String> = None;
        let mut swap = |text: &str| -> Result<Option<String>> {
            let mut text = text.to_string();
            let mut has_changed = false;
            for fake in self.fakes.iter().filter(|f| !f.value.is_empty()) {
                if text.contains(&fake.value) {
                    if used.is_some_and(|entry| *entry != fake.entry) {
                        bail!("one request can't use the values of two entries.");
                    }
                    (used, has_changed) = (Some(&fake.entry), true);
                    text = text.replace(&fake.value, &format!("{{{{{}}}}}", fake.field));
                }
            }
            Ok(has_changed.then_some(text))
        };
        if let Some(url) = swap(&request.url)? {
            request.url = url;
        }
        for (name, value) in &mut request.headers {
            if let Some(filled) = swap(value)? {
                *value = filled;
            } else if name.eq_ignore_ascii_case("authorization")
                && let Some(pair) =
                    value.split_once(' ').filter(|(kind, _)| kind.eq_ignore_ascii_case("basic")).and_then(|(_, pair)| BASE64.decode(pair.trim()).ok())
                && let Some((user, password)) = String::from_utf8(pair).ok().as_deref().and_then(|p| p.split_once(':'))
            {
                let parts = [swap(user)?, swap(password)?];
                if parts.iter().any(Option::is_some) {
                    // `{{KEY}}` is `KEY` in there, and what isn't one of ours goes as it is.
                    let part = |filled: &Option<String>, plain: &str| match filled {
                        Some(filled) => filled.trim_start_matches("{{").trim_end_matches("}}").to_string(),
                        None => format!("'{plain}'"),
                    };
                    let pair = format!("{}:{}", part(&parts[0], user), part(&parts[1], password));
                    if pair.contains(['{', '}']) || user.contains(char::is_whitespace) {
                        bail!("that user and password can't be filled in.");
                    }
                    *value = format!("Basic {{{{basic {pair}}}}}");
                }
            }
        }
        let body = if request.body.len() <= LARGEST_BODY { std::str::from_utf8(&request.body).ok().map(&mut swap).transpose()?.flatten() } else { None };
        request.is_literal = body.is_none();
        if let Some(body) = body {
            request.body = body.into_bytes();
        }
        if let Some(entry) = used {
            return Ok(Some(entry.clone()));
        }
        Ok(self.sign_in_git(request))
    }

    fn is_away(&self) -> bool {
        self.who.trust == Trust::Remote
    }

    fn all_hosts(&self) -> Vec<String> {
        self.hosts.lock().unwrap_or_else(|p| p.into_inner()).iter().flat_map(|(_, entry)| entry.hosts.clone()).collect()
    }

    /// The entry that a request without any of its values is for.
    fn entry_at(&self, url: &str) -> Option<String> {
        let host = http::host_of(url)?;
        let hosts = self.hosts.lock().unwrap_or_else(|p| p.into_inner());
        hosts.iter().find(|(_, entry)| http::is_for(entry, &host)).map(|(name, _)| name.clone())
    }

    /// Git starts without saying who it is, and then asks the person for a password. It never gets that far.
    fn sign_in_git(&self, request: &mut HttpRequest) -> Option<String> {
        http::is_git(request).then_some(())?;
        if request.headers.keys().any(|name| name.eq_ignore_ascii_case("authorization")) {
            return None;
        }
        let host = url::Url::parse(&request.url).ok()?.host_str()?.to_string();
        let state = self.hub.lock_state();
        let (name, key) = self.entries.iter().find_map(|name| match state.find(name, &self.who.name).ok()? {
            Found::Entry { entry, .. } if http::is_for(&entry, &host) => Some((name, services::key_of(&entry)?)),
            _ => None,
        })?;
        request.headers.insert("Authorization".into(), format!("Basic {{{{basic 'x-access-token':{key}}}}}"));
        Some(name.clone())
    }
}

/// Headers that say nothing to the person and are different each time.
fn is_boring(name: &str) -> bool {
    let name = name.to_lowercase();
    let known =
        ["user-agent", "accept", "accept-language", "cache-control", "pragma", "priority", "date", "idempotency-key", "traceparent", "tracestate", "baggage"];
    known.contains(&name.as_str()) || ["x-stainless-", "sec-", "x-request-id", "x-client-request-id", "sentry-"].iter().any(|start| name.starts_with(start))
}
