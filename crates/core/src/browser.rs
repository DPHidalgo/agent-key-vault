//! Logs in to websites in the browser of an agent, through the port that Chrome and its relatives open for whoever
//! controls them (DevTools). The values go straight from the app to the page, and only if it's one of the entry's sites.
//! The agent doesn't hear them. It controls that browser, so it could still read them in the page: that's why it needs the
//! same permission as a command that receives them.

use std::{
    collections::{HashMap, HashSet},
    io::{Read, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    path::Path,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    Error, Result, bail, http,
    model::{Entry, Field, FieldKind},
    now,
    otp::Otp,
    random,
};

/// The one that everyone uses if they don't choose another.
const USUAL_PORT: u16 = 9222;
/// The page never sees anything of this world, not even its name.
const WORLD: &str = "Agent Key Vault";
const IN_PAGE: &str = include_str!("browser.js");
/// How long the browser has to answer. A tab with a dialog doesn't.
const ANSWER: Duration = Duration::from_secs(5);
/// The answers are short, and whoever listens there may not be a browser.
const LARGEST: usize = 16 * 1024 * 1024;
/// A code that's about to change could be too late when it gets there.
const TOO_LATE: u64 = 3;

/// The made-up pages of the tests don't make anyone wait.
#[cfg(test)]
pub(crate) static SECOND: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(60);

fn second() -> Duration {
    #[cfg(test)]
    return Duration::from_millis(SECOND.load(std::sync::atomic::Ordering::Relaxed));
    #[cfg(not(test))]
    Duration::from_secs(1)
}

/// What a login page asks for.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Part {
    User,
    Password,
    Code,
    /// Where the agent said.
    Spot,
}

impl Part {
    pub fn name(self) -> &'static str {
        match self {
            Part::User => "the user name",
            Part::Password => "the password",
            Part::Code => "the one-time code",
            Part::Spot => "what you said",
        }
    }
}

/// The words that say what a field is, the best ones first. With a `=` it's a whole word: a passport isn't a password.
const USERS: &[&str] = &["USER", "LOGIN", "MAIL", "ACCOUNT", "PHONE", "USUARIO", "CORREO", "CUENTA", "=DNI", "=NIF"];
/// Some keep the user name hidden too.
const HIDDEN_USERS: &[&str] = &["=USER", "=USERNAME", "=LOGIN", "=EMAIL", "=MAIL"];
const PASSWORDS: &[&str] = &["PASSWORD", "PASSWD", "PASSCODE", "=PASS", "=PWD", "CONTRASENA", "=CLAVE", "=PIN"];
/// The end of the names that say something else, such as `LOGIN_URL` or `MAIL_API_KEY`.
const OTHERS: &[&str] = &["URL", "HOST", "SERVER", "DOMAIN", "PORT", "AGENT", "KEY", "TOKEN", "SECRET"];

/// The names of the fields that a login page asks for.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Login {
    /// The page decides, because some want an email and others don't.
    pub users: Vec<String>,
    pub password: Option<String>,
    pub code: Option<String>,
}

impl Login {
    pub fn of<'a>(fields: impl Iterator<Item = (&'a str, FieldKind)>) -> Self {
        let fields: Vec<_> = fields.map(|(name, kind)| (name, name.to_uppercase(), kind)).collect();
        let place = |name: &str, words: &[&str]| {
            let is_it = |word: &&str| word.strip_prefix('=').map_or(name.contains(word), |word| name.split('_').any(|part| part == word));
            words.iter().position(is_it)
        };
        let named = |kind: FieldKind, words: &[&str], is_right: &dyn Fn(&str) -> bool| -> Vec<String> {
            let all = fields.iter().filter(|(_, name, k)| *k == kind && is_right(name));
            let mut found: Vec<_> = all.filter_map(|(own, name, _)| Some((place(name, words)?, name.len(), own))).collect();
            found.sort();
            found.into_iter().map(|(_, _, own)| own.to_string()).collect()
        };
        // `USER_PASSWORD` is a password, and the author of the commits isn't who logs in.
        let is_user = |name: &str| place(name, PASSWORDS).is_none() && !name.starts_with("GIT_") && !OTHERS.iter().any(|end| name.ends_with(end));
        Login {
            users: [named(FieldKind::Text, USERS, &is_user), named(FieldKind::Secret, HIDDEN_USERS, &is_user)].concat(),
            password: named(FieldKind::Secret, PASSWORDS, &|_| true).into_iter().next(),
            code: fields.iter().find(|(_, _, kind)| *kind == FieldKind::Otp).map(|(name, ..)| name.to_string()),
        }
    }

    pub fn of_entry(entry: &Entry) -> Self {
        Self::of(entry.fields.iter().filter(|f| !f.value.is_empty()).map(|f| (f.name.as_str(), f.kind)))
    }

    pub fn has(&self, part: Part) -> bool {
        match part {
            Part::User => !self.users.is_empty(),
            Part::Password => self.password.is_some(),
            Part::Code => self.code.is_some(),
            Part::Spot => false,
        }
    }

    pub fn is_empty(&self) -> bool {
        ![Part::User, Part::Password, Part::Code].iter().any(|part| self.has(*part))
    }
}

/// A value, or the code there is at this moment.
fn value_of(field: &Field) -> Result<Zeroizing<String>> {
    if field.kind == FieldKind::Otp
        && let Some(left) = Otp::parse(&field.value)?.code(now() / 1000).remaining.filter(|left| *left < TOO_LATE)
    {
        std::thread::sleep(Duration::from_secs(left));
    }
    Ok(Zeroizing::new(field.usable()?.value.clone()))
}

/// Where a browser listens to whoever controls it.
#[derive(Clone, Debug, PartialEq)]
struct Address {
    port: u16,
    /// The browser says it if nobody else does.
    path: String,
}

impl Address {
    /// A port, or an address such as `http://localhost:9222` or `ws://127.0.0.1:9222/devtools/browser/ID`.
    fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        if let Ok(port) = text.parse() {
            return Ok(Address { port, path: String::new() });
        }
        let url = if text.contains("://") { Url::parse(text) } else { Url::parse(&format!("http://{text}")) };
        let url = url.map_err(|_| Error(format!("“{text}” isn't a port or an address. Use something like 9222.")))?;
        if !url.host_str().is_some_and(http::is_local) {
            bail!("The browser has to be on this computer. In any other, someone else could read the values.");
        }
        let path = if url.path().starts_with("/devtools/") { url.path().to_string() } else { String::new() };
        Ok(Address { port: url.port_or_known_default().unwrap_or(USUAL_PORT), path })
    }

    /// The port that a browser chose by itself. It writes it in the folder where it keeps everything.
    fn chosen(folder: &Path) -> Option<Self> {
        let file = folder.join("DevToolsActivePort");
        let text = file.is_file().then(|| std::fs::read_to_string(file).ok()).flatten()?;
        let mut lines = text.lines().map(str::trim);
        Some(Address { port: lines.next()?.parse().ok()?, path: lines.next().unwrap_or_default().into() })
    }

    /// What a program was started with, if it's a browser that others can control.
    fn of(arguments: &[String]) -> Option<Self> {
        let value = |name: &str| arguments.iter().find_map(|a| a.strip_prefix(name));
        // The parts of a browser get some of its arguments.
        if value("--type=").is_some() {
            return None;
        }
        match value("--remote-debugging-port=")?.parse().ok()? {
            0 => Self::chosen(Path::new(value("--user-data-dir=")?)),
            port => Some(Address { port, path: String::new() }),
        }
    }

    /// The ones that are open now. The usual one comes last, because something else could be there.
    fn all() -> Vec<Self> {
        let mut found = Vec::new();
        if let Ok(mut system) = System::new() {
            system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing().with_cmd(UpdateKind::Always));
            let arguments = |process: &sysinfo::Process| process.cmd().iter().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>();
            found.extend(system.processes().values().filter_map(|process| Self::of(&arguments(process))));
            found.sort_by_key(|address| address.port);
            found.dedup_by_key(|address| address.port);
        }
        if !found.iter().any(|address| address.port == USUAL_PORT) {
            found.push(Address { port: USUAL_PORT, path: String::new() });
        }
        found
    }
}

/// Asks for something, and reads the start of the answer: its first lines and what has come after them.
fn ask(port: u16, path: &str, more: &str) -> Result<(TcpStream, String, Vec<u8>)> {
    let both = [SocketAddr::from((Ipv4Addr::LOCALHOST, port)), SocketAddr::from((Ipv6Addr::LOCALHOST, port))];
    let mut stream = TcpStream::connect(&both[..])?;
    stream.set_nodelay(true)?;
    stream.set_write_timeout(Some(ANSWER))?;
    stream.set_read_timeout(Some(ANSWER))?;
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{more}\r\n").as_bytes())?;
    let mut read = Vec::new();
    let mut piece = [0; 4096];
    loop {
        if let Some(end) = read.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = read.split_off(end + 4);
            return Ok((stream, String::from_utf8_lossy(&read).into_owned(), rest));
        }
        match stream.read(&mut piece)? {
            count if count > 0 && read.len() < 64 * 1024 => read.extend(&piece[..count]),
            _ => bail!("That isn't a browser."),
        }
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().filter_map(|line| line.split_once(':')).find(|(own, _)| own.eq_ignore_ascii_case(name)).map(|(_, value)| value.trim())
}

/// As much of a WebSocket (RFC 6455) as a browser on this computer needs.
struct Socket {
    stream: TcpStream,
    /// What has arrived and hasn't been read yet.
    read: Vec<u8>,
    /// A message that comes in several parts.
    message: Vec<u8>,
}

impl Socket {
    fn open(port: u16, path: &str) -> Result<Self> {
        if !path.starts_with('/') || !path.bytes().all(|b| b.is_ascii_graphic()) {
            bail!("That isn't a browser.");
        }
        let key = BASE64.encode(random::<16>());
        let more = format!("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\n");
        let (stream, head, read) = ask(port, path, &more)?;
        let expected = BASE64.encode(Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        if head.split(' ').nth(1) != Some("101") || header(&head, "Sec-WebSocket-Accept") != Some(&expected) {
            bail!("The browser doesn't let anyone control it.");
        }
        Ok(Socket { stream, read, message: vec![] })
    }

    fn write(&mut self, kind: u8, body: &[u8]) -> Result<()> {
        let mask = random::<4>();
        let mut frame = Zeroizing::new(vec![0x80 | kind]);
        match body.len() {
            short @ 0..126 => frame.push(0x80 | short as u8),
            medium @ 126..=0xffff => {
                frame.push(0x80 | 126);
                frame.extend((medium as u16).to_be_bytes());
            }
            long => {
                frame.push(0x80 | 127);
                frame.extend((long as u64).to_be_bytes());
            }
        }
        frame.extend(mask);
        frame.extend(body.iter().zip(mask.iter().cycle()).map(|(byte, mask)| byte ^ mask));
        Ok(self.stream.write_all(&frame)?)
    }

    /// The next message. What has arrived stays here if the rest doesn't come in time.
    fn next(&mut self, until: Instant) -> Result<String> {
        loop {
            let Some((start, length)) = size_of(&self.read)?.filter(|(start, length)| self.read.len() >= start + length) else {
                self.more(until)?;
                continue;
            };
            let first = self.read[0];
            let body: Vec<u8> = self.read.drain(..start + length).skip(start).collect();
            match first & 15 {
                0 | 1 => {
                    self.message.extend(body);
                    if self.message.len() > LARGEST {
                        bail!("The browser said too much.");
                    }
                    if first & 0x80 != 0 {
                        return String::from_utf8(std::mem::take(&mut self.message)).map_err(|_| Error("That isn't a browser.".into()));
                    }
                }
                8 => bail!("The browser closed."),
                9 => self.write(10, &body)?,
                _ => {}
            }
        }
    }

    fn more(&mut self, until: Instant) -> Result<()> {
        let late = || Error("The browser didn't answer. If one of its tabs shows a dialog, close it.".into());
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(late());
        }
        self.stream.set_read_timeout(Some(left))?;
        let mut piece = [0; 16 * 1024];
        match self.stream.read(&mut piece) {
            Ok(0) => bail!("The browser closed."),
            Ok(count) => self.read.extend(&piece[..count]),
            Err(error) => match error.kind() {
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => return Err(late()),
                std::io::ErrorKind::Interrupted => {}
                _ => bail!("The browser closed."),
            },
        }
        Ok(())
    }
}

/// Where the content of the next part starts and how long it is, once enough of it is here.
fn size_of(read: &[u8]) -> Result<Option<(usize, usize)>> {
    let [_, second, rest @ ..] = read else { return Ok(None) };
    let (start, length) = match (second, rest) {
        (0..126, _) => (2, *second as u64),
        (126, [a, b, ..]) => (4, u16::from_be_bytes([*a, *b]) as u64),
        (127, [a, b, c, d, e, f, g, h, ..]) => (10, u64::from_be_bytes([*a, *b, *c, *d, *e, *f, *g, *h])),
        (126 | 127, _) => return Ok(None),
        // Only what goes to the browser is masked.
        _ => bail!("That isn't a browser."),
    };
    if length > LARGEST as u64 {
        bail!("The browser said too much.");
    }
    Ok(Some((start, length as usize)))
}

#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct Target {
    target_id: String,
    #[serde(rename = "type")]
    kind: String,
    url: String,
    #[serde(default)]
    parent_id: String,
}

/// One of the documents in a tab. A login is often in one of its own.
#[derive(Clone, Debug)]
struct Frame {
    tab: String,
    session: String,
    id: String,
    /// Where it's from, as the page itself says it.
    origin: String,
    host: String,
}

/// What a page has at this moment.
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(rename_all = "camelCase", default)]
struct Look {
    asks: Vec<Part>,
    /// What has been filled in and is still there.
    left: Vec<Part>,
    is_ready: bool,
    /// It has sent the form, and the next page hasn't arrived yet.
    is_going: bool,
    is_front: bool,
}

struct Browser {
    socket: Socket,
    last: u64,
    /// The one with each of its tabs.
    sessions: HashMap<String, String>,
    /// The tabs that don't answer, such as one with a dialog.
    stuck: HashSet<String>,
    /// How long each answer can take.
    patience: Duration,
}

impl Browser {
    fn connect(address: &Address) -> Result<Self> {
        let mut path = address.path.clone();
        if path.is_empty() {
            let (mut stream, head, mut body) = ask(address.port, "/json/version", "Connection: close\r\n")?;
            let length = header(&head, "Content-Length").and_then(|text| text.parse::<u64>().ok()).unwrap_or_default().min(64 * 1024);
            (&mut stream).take(length.saturating_sub(body.len() as u64)).read_to_end(&mut body)?;
            let about: Value = serde_json::from_slice(&body).map_err(|_| Error("That isn't a browser.".into()))?;
            // Whatever it says, it's the one at this port.
            path = Url::parse(about["webSocketDebuggerUrl"].as_str().unwrap_or_default()).map(|url| url.path().into()).unwrap_or_default();
        }
        Ok(Browser { socket: Socket::open(address.port, &path)?, last: 0, sessions: HashMap::new(), stuck: HashSet::new(), patience: ANSWER })
    }

    fn call(&mut self, session: Option<&str>, method: &str, params: Value) -> Result<Value> {
        self.last += 1;
        let mut message = json!({ "id": self.last, "method": method, "params": params });
        if let Some(session) = session {
            message["sessionId"] = session.into();
        }
        self.socket.write(1, Zeroizing::new(message.to_string()).as_bytes())?;
        let until = Instant::now() + self.patience;
        loop {
            let mut answer: Value = serde_json::from_str(&self.socket.next(until)?).map_err(|_| Error("That isn't a browser.".into()))?;
            // It also tells what happens in its tabs, and an answer can come when nobody waits for it any more.
            if answer["id"] != self.last {
                continue;
            }
            return match answer["error"]["message"].as_str() {
                Some(error) => Err(Error(format!("The browser said: {error}"))),
                None => Ok(answer["result"].take()),
            };
        }
    }

    /// Its documents from some sites, and the sites of the rest. Without a tab, the ones at other sites only count if
    /// there's nothing better: they can still have a frame from there.
    fn frames(&mut self, hosts: &[String], tab: Option<&str>) -> Result<(Vec<Frame>, Vec<String>)> {
        let targets = self.call(None, "Target.getTargets", json!({}))?["targetInfos"].take();
        let targets: Vec<Target> = serde_json::from_value(targets).map_err(|_| Error("That isn't a browser.".into()))?;
        let host = |url: &str| http::host_of(url.split('#').next().unwrap_or_default());
        let mut pages: Vec<_> = targets
            .iter()
            .filter(|target| ["page", "iframe", "webview"].contains(&target.kind.as_str()) && !self.stuck.contains(&target.target_id))
            .map(|target| (!host(&target.url).is_some_and(|host| http::is_allowed(hosts, &host)), target))
            .collect();
        pages.sort_by_key(|(is_other, _)| *is_other);
        let (mut frames, mut others) = (Vec::new(), Vec::new());
        for (is_other, target) in pages {
            let mut root = target;
            while let Some(parent) = targets.iter().find(|t| root.kind == "iframe" && t.target_id == root.parent_id) {
                root = parent;
            }
            if tab.map_or(is_other && !frames.is_empty(), |tab| tab != root.target_id) {
                continue;
            }
            self.patience = if is_other && tab.is_none() { second() } else { ANSWER };
            let started = Instant::now();
            let tree = self.tree(&target.target_id);
            let is_stuck = started.elapsed() >= self.patience;
            self.patience = ANSWER;
            let Ok((session, tree)) = tree else {
                self.sessions.remove(&target.target_id);
                if is_stuck {
                    self.stuck.insert(target.target_id.clone());
                }
                continue;
            };
            let mut left = vec![&tree["frameTree"]];
            while let Some(branch) = left.pop() {
                left.extend(branch["childFrames"].as_array().into_iter().flatten());
                let text = |name: &str| branch["frame"][name].as_str().unwrap_or_default().to_string();
                let origin = text("securityOrigin");
                match host(&origin) {
                    Some(host) if http::is_allowed(hosts, &host) => {
                        frames.push(Frame { tab: root.target_id.clone(), session: session.clone(), id: text("id"), origin, host });
                    }
                    Some(host) if !others.contains(&host) => others.push(host),
                    _ => {}
                }
            }
        }
        Ok((frames, others))
    }

    fn tree(&mut self, target: &str) -> Result<(String, Value)> {
        let session = match self.sessions.get(target) {
            Some(session) => session.clone(),
            None => {
                let answer = self.call(None, "Target.attachToTarget", json!({ "targetId": target, "flatten": true }))?;
                let session = answer["sessionId"].as_str().unwrap_or_default().to_string();
                self.sessions.insert(target.into(), session.clone());
                session
            }
        };
        let tree = self.call(Some(&session), "Page.getFrameTree", json!({}))?;
        Ok((session, tree))
    }

    /// Does one step in a page, unless it isn't where it was any more.
    fn run(&mut self, frame: &Frame, step: &str, mut input: Value) -> Result<Value> {
        let gone = || Error("The page went somewhere else.".into());
        let world = self.call(Some(&frame.session), "Page.createIsolatedWorld", json!({ "frameId": frame.id, "worldName": WORLD })).map_err(|_| gone())?;
        input["origin"] = frame.origin.as_str().into();
        let arguments = json!([{ "value": step }, { "value": input }]);
        let params = json!({
            "functionDeclaration": IN_PAGE, "executionContextId": world["executionContextId"], "arguments": arguments, "returnByValue": true,
        });
        let mut answer = self.call(Some(&frame.session), "Runtime.callFunctionOn", params)?;
        if let Some(error) = answer.get("exceptionDetails") {
            let error = error["exception"]["description"].as_str().unwrap_or("something failed");
            bail!("The page couldn't be filled in: {}", error.lines().next().unwrap_or_default());
        }
        let result = answer["result"]["value"].take();
        if result["isGone"] == true { Err(gone()) } else { Ok(result) }
    }

    fn look(&mut self, frame: &Frame, digits: usize) -> Option<Look> {
        self.run(frame, "look", json!({ "digits": digits })).ok().and_then(|look| serde_json::from_value(look).ok())
    }

    /// Like someone who presses it. Pages that don't have a button listen to it.
    fn enter(&mut self, frame: &Frame) -> Result<()> {
        let key = json!({ "type": "keyDown", "key": "Enter", "code": "Enter", "text": "\r", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13 });
        self.call(Some(&frame.session), "Input.dispatchKeyEvent", key)?;
        let key = json!({ "type": "keyUp", "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13 });
        self.call(Some(&frame.session), "Input.dispatchKeyEvent", key).map(|_| ())
    }
}

/// A field of the entry, and the place in the page that the agent says it goes in.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Spot {
    pub field: String,
    /// A CSS selector.
    pub selector: String,
}

/// What happened with a login page.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Done {
    pub given: Vec<Part>,
    /// What it still wants, even if it already had it.
    pub asks: Vec<Part>,
    /// Something was still on the page a while later, so it was taken out.
    pub was_left: bool,
}

/// A tab of one of the browsers.
type Tab = (usize, String);
/// The documents of some sites, each one with its browser, and the sites of the rest.
type Documents = (Vec<(usize, Frame)>, Vec<String>);

/// The browsers that an agent may be using.
pub struct Browsers {
    all: Vec<Browser>,
    second: Duration,
}

impl Browsers {
    /// `address` is a port or an address, or nothing to look for them.
    pub fn open(address: &str) -> Result<Self> {
        let all: Vec<_> = if address.is_empty() {
            Address::all().iter().filter_map(|address| Browser::connect(address).ok()).collect()
        } else {
            let address = Address::parse(address)?;
            vec![Browser::connect(&address).map_err(|error| Error(format!("There's no browser to control at port {}. {error}", address.port)))?]
        };
        if all.is_empty() {
            bail!(
                "No browser on this computer lets others control it. Start Chrome, Edge or Chromium with --remote-debugging-port={USUAL_PORT} --user-data-dir=FOLDER, or tell your browser tool to. If it does and the app didn't find it, say its port: --browser PORT."
            );
        }
        Ok(Browsers { all, second: second() })
    }

    /// The documents from some sites that are open, in one tab or in any, and the sites of the rest.
    fn frames(&mut self, hosts: &[String], place: Option<&Tab>) -> Result<Documents> {
        let (mut frames, mut others, mut error) = (Vec::new(), Vec::new(), None);
        let mut is_open = false;
        for (index, browser) in self.all.iter_mut().enumerate().filter(|(index, _)| place.is_none_or(|(own, _)| own == index)) {
            match browser.frames(hosts, place.map(|(_, tab)| tab.as_str())) {
                Ok((own, rest)) => {
                    is_open = true;
                    frames.extend(own.into_iter().map(|frame| (index, frame)));
                    others.extend(rest);
                }
                Err(closed) => error = Some(closed),
            }
        }
        match error {
            Some(error) if !is_open => Err(error),
            _ => Ok((frames, others)),
        }
    }

    /// Waits for a page of these sites that asks for something, and says which site it is.
    pub fn find(&mut self, hosts: &[String], digits: usize, is_any: bool) -> Result<String> {
        let until = Instant::now() + self.second * 5;
        loop {
            let (frames, mut others) = self.frames(hosts, None)?;
            let are_there = !frames.is_empty();
            let mut found = None;
            for (index, frame) in frames {
                if let Some(look) = self.all[index].look(&frame, digits).filter(|look| is_any || !look.asks.is_empty()) {
                    found = better(found, (look, frame));
                }
            }
            if let Some((_, frame)) = found {
                return Ok(frame.host);
            }
            if Instant::now() > until {
                if are_there {
                    bail!("The page at {} isn't asking for a user name, a password or a code.", hosts.join(", "));
                }
                // What else is open is nobody's business.
                others.retain(|host| hosts.iter().any(|known| domain(known) == domain(host)));
                others.dedup();
                let others = if others.is_empty() { String::new() } else { format!(" It's at {}.", others.join(", ")) };
                bail!("The browser isn't at {}.{others}", hosts.join(", "));
            }
            std::thread::sleep(self.second / 5);
        }
    }

    /// Fills in the login page of one of these sites, and the ones that come after it.
    pub fn log_in(&mut self, host: &str, hosts: &[String], entry: &Entry, stay: bool, is_waiting: &dyn Fn() -> bool) -> Result<Done> {
        let login = Login::of_entry(entry);
        let digits = match &login.code {
            Some(name) => Otp::parse(&entry.field(name)?.value)?.code(now() / 1000).text.len(),
            None => 0,
        };
        let mut done = Done::default();
        let mut place: Option<Tab> = None;
        let mut until = Instant::now() + self.second * 5;
        // How long the page may stay as it is, and since when it is like that.
        let mut patience: (Option<u32>, Instant) = (None, Instant::now());
        let mut is_last = false;
        loop {
            if !is_waiting() {
                bail!("The agent stopped waiting.");
            }
            let mut found = None;
            let (mut left, mut is_ready, mut is_going) = (false, true, false);
            for (index, frame) in self.frames(hosts, place.as_ref())?.0 {
                // The first page is the one the person said yes to, and the rest come after it in the same tab.
                if place.is_none() && frame.host != host {
                    continue;
                }
                let Some(look) = self.all[index].look(&frame, digits) else { continue };
                left |= look.left.iter().any(|part| *part != Part::User);
                is_ready &= look.is_ready;
                is_going |= look.is_going;
                if !look.asks.is_empty() {
                    found = better(found, (look, (index, frame)));
                }
            }
            let asks = found.as_ref().map(|(look, _)| look.asks.clone()).unwrap_or_default();
            let new: Vec<_> = asks.iter().copied().filter(|part| login.has(*part) && !done.given.contains(part)).collect();
            if let Some((_, (index, frame))) = found.filter(|_| !new.is_empty()) {
                let filled = self.all[index].fill(&frame, entry, &login, &new)?;
                if filled.is_empty() {
                    continue;
                }
                done.given.extend(filled);
                place = Some((index, frame.tab.clone()));
                if stay {
                    return Ok(done);
                }
                self.press(index, &frame, new.contains(&Part::Code));
                // After the last one, only to know if the page liked it.
                is_last = ![Part::User, Part::Password, Part::Code].iter().any(|part| login.has(*part) && !done.given.contains(part));
                until = Instant::now() + self.second * 10;
                continue;
            }
            // Pages take a moment to go from one step to the next.
            let seconds = match (left, asks.is_empty()) {
                _ if done.given.is_empty() || is_going || !is_ready => None,
                (true, _) => Some(5),
                (false, false) => Some(2),
                (false, true) => Some(if is_last { 1 } else { 3 }),
            };
            if seconds != patience.0 {
                patience = (seconds, Instant::now());
            }
            if seconds.is_some_and(|seconds| patience.1.elapsed() > self.second * seconds) || Instant::now() > until {
                if left {
                    for (index, frame) in self.frames(hosts, place.as_ref())?.0 {
                        done.was_left |= self.all[index].run(&frame, "clear", json!({})).is_ok();
                    }
                }
                done.asks = asks;
                return Ok(done);
            }
            std::thread::sleep(self.second / 5);
        }
    }

    /// Puts some fields where the agent says, and nothing else.
    pub fn place(&mut self, host: &str, entry: &Entry, spots: &[Spot]) -> Result<()> {
        let mut values = Vec::new();
        for spot in spots {
            values.push(json!({ "selector": spot.selector, "value": value_of(entry.field(&spot.field)?)?.as_str() }));
        }
        let mut missing = Error(format!("The page at {host} has gone."));
        for (index, frame) in self.frames(&[host.to_string()], None)?.0 {
            match self.all[index].run(&frame, "place", json!({ "spots": values })) {
                Ok(result) => match result["missing"].as_u64().and_then(|index| spots.get(index as usize)) {
                    Some(spot) => missing = Error(format!("The page at {host} has no text box at {}, so nothing was filled in.", spot.selector)),
                    None => return Ok(()),
                },
                Err(error) => missing = error,
            }
        }
        Err(missing)
    }

    /// The button that goes on, or Enter if there's none. Some buttons only work once the page has seen what was typed.
    fn press(&mut self, index: usize, frame: &Frame, has_code: bool) {
        let browser = &mut self.all[index];
        // Many go on by themselves after the last digit.
        std::thread::sleep(if has_code { self.second } else { self.second / 10 });
        let until = Instant::now() + self.second * 2;
        loop {
            let Ok(result) = browser.run(frame, "press", json!({})) else { return };
            if result["isOff"] != true || Instant::now() > until {
                if result["isPressed"] != true {
                    let _ = browser.enter(frame);
                }
                return;
            }
            std::thread::sleep(self.second / 5);
        }
    }
}

impl Browser {
    fn fill(&mut self, frame: &Frame, entry: &Entry, login: &Login, parts: &[Part]) -> Result<Vec<Part>> {
        let value = |name: &String| value_of(entry.field(name)?);
        let mut values = json!({});
        let mut digits = 0;
        for part in parts {
            match part {
                Part::User => {
                    let users = login.users.iter().map(|name| Ok(value(name)?.as_str().into())).collect::<Result<Vec<Value>>>()?;
                    values["user"] = users.into();
                }
                Part::Password => values["password"] = login.password.as_ref().map(value).transpose()?.as_ref().map(|v| v.as_str()).into(),
                Part::Code => {
                    let code = login.code.as_ref().map(value).transpose()?;
                    digits = code.as_ref().map_or(0, |code| code.len());
                    values["code"] = code.as_ref().map(|v| v.as_str()).into();
                }
                Part::Spot => {}
            }
        }
        let mut result = match self.run(frame, "fill", json!({ "values": values, "digits": digits })) {
            Ok(result) => result,
            // The next look says what there is now.
            Err(error) if error.0.starts_with("The page went") => return Ok(vec![]),
            Err(error) => return Err(error),
        };
        serde_json::from_value(result["done"].take()).map_err(|_| Error("That isn't a browser.".into()))
    }
}

/// The end of a name, which says whose it is.
fn domain(host: &str) -> Vec<&str> {
    let name = host.split(':').next().unwrap_or_default();
    name.rsplit('.').take(2).collect()
}

/// The one that asks for more. If they're the same, the one in front, and then the first one.
fn better<T>(best: Option<(Look, T)>, other: (Look, T)) -> Option<(Look, T)> {
    let score = |look: &Look| (look.asks.contains(&Part::Password), look.asks.len(), look.is_front);
    match best {
        Some(best) if score(&best.0) >= score(&other.0) => Some(best),
        _ => Some(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_who_logs_in() {
        use FieldKind::{File, Otp, Secret, Text};
        type Case<'a> = (&'a [(&'a str, FieldKind)], &'a [&'a str], &'a str, &'a str);
        let cases: &[Case] = &[
            (&[("USER", Text), ("PASSWORD", Secret), ("CODE", Otp)], &["USER"], "PASSWORD", "CODE"),
            // The page says which one it wants.
            (&[("EMAIL", Text), ("Username", Text), ("pass", Secret)], &["Username", "EMAIL"], "pass", ""),
            // The password never goes where the user name does, where everyone can see it.
            (&[("USER_PASSWORD", Secret), ("USER", Text)], &["USER"], "USER_PASSWORD", ""),
            (&[("LOGIN_PASSWORD", Text), ("LOGIN", Secret)], &["LOGIN"], "", ""),
            (&[("DB_PASSWORD", Secret), ("PASSWORD", Secret), ("USER_EMAIL", Secret)], &["USER_EMAIL"], "PASSWORD", ""),
            // What only sounds like it.
            (&[("GIT_AUTHOR_EMAIL", Text), ("LOGIN_URL", Text), ("USER_AGENT", Text), ("MAIL_HOST", Text)], &[], "", ""),
            (&[("PASSPORT", Secret), ("SPINNER", Secret), ("API_KEY", Secret), ("MAILER_KEY", Secret), ("USER_TOKEN", Secret)], &[], "", ""),
            (&[("PASSWORD", File), ("CORREO", Text), ("CLAVE", Secret)], &["CORREO"], "CLAVE", ""),
        ];
        for (fields, users, password, code) in cases {
            let login = Login::of(fields.iter().copied());
            let own = (login.password.as_deref().unwrap_or_default(), login.code.as_deref().unwrap_or_default());
            assert_eq!((login.users, own), (users.iter().map(|user| user.to_string()).collect(), (*password, *code)), "{fields:?}");
        }
    }

    #[test]
    fn only_controls_browsers_of_this_computer() {
        let id = "/devtools/browser/some-id";
        let good = [
            (" 9333 ", 9333, ""),
            ("localhost:9333", 9333, ""),
            ("http://127.0.0.1:9333/json", 9333, ""),
            ("http://[::1]:9333", 9333, ""),
            ("ws://localhost:9333/devtools/browser/some-id", 9333, id),
        ];
        for (text, port, path) in good {
            assert_eq!(Address::parse(text).unwrap(), Address { port, path: path.into() }, "{text}");
        }
        for text in ["example.com:9222", "ws://localhost.example.com:9222", "http://localhost@example.com:9222", "http://10.0.0.2:9222", "not a port", "99999"]
        {
            assert!(Address::parse(text).is_err(), "{text}");
        }

        let folder = tempfile::tempdir().unwrap();
        let own = format!("--user-data-dir={}", folder.path().display());
        let of = |arguments: &[&str]| Address::of(&arguments.iter().map(|a| a.to_string()).collect::<Vec<_>>()).map(|address| (address.port, address.path));
        assert_eq!(of(&["chrome", "--remote-debugging-port=9333"]), Some((9333, String::new())));
        // Only the browser itself listens, not each of its parts.
        assert_eq!(of(&["chrome", "--type=renderer", "--remote-debugging-port=9333"]), None);
        assert_eq!(of(&["chrome", "--remote-debugging-pipe"]), None);
        assert_eq!(of(&["chrome", "--remote-debugging-port=0"]), None);
        assert_eq!(of(&["chrome", "--remote-debugging-port=0", &own]), None, "it hasn't written it yet");
        std::fs::write(folder.path().join("DevToolsActivePort"), format!("9444\n{id}")).unwrap();
        assert_eq!(of(&["chrome", "--remote-debugging-port=0", &own]), Some((9444, id.into())));
    }

    #[test]
    fn waits_for_enough_of_a_message() {
        let cases = [
            (&[][..], None),
            (&[0x81], None),
            (&[0x81, 5], Some((2, 5))),
            (&[0x81, 126, 1], None),
            (&[0x81, 126, 1, 2], Some((4, 0x102))),
            (&[0x81, 127, 0, 0, 0, 0, 0, 1, 2], None),
            (&[0x81, 127, 0, 0, 0, 0, 0, 1, 2, 3], Some((10, 0x10203))),
        ];
        for (read, expected) in cases {
            assert_eq!(size_of(read).unwrap(), expected, "{read:?}");
        }
        // Too long, or masked.
        for read in [&[0x81, 127, 0xff, 0, 0, 0, 0, 0, 0, 0][..], &[0x81, 0x85]] {
            assert!(size_of(read).is_err(), "{read:?}");
        }
    }
}
