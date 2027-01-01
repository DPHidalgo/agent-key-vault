//! Lets Git and SSH use the keys in the vault without reading them. It speaks the language of `ssh-agent`, and asks the
//! person before each thing that isn't allowed yet: getting code isn't the same as pushing it.
//!
//! What's going to happen is read from the `ssh` program that asks, because the server's question only says who wants in.
//! Nothing in the signature itself says it, so someone who writes a program for that could still use one for another thing.

mod config;
mod login;
mod servers;

use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::{
    Error, Result,
    hub::{Hub, Offer, Story},
    ipc::{self, Stream},
    model::Capability,
    paths,
    peer::{self, Peer},
    repos,
    sign::{Reader, put},
};

pub use config::{changed, set_config};
pub(crate) use config::{names, runs_something, uses};
pub(crate) use login::Login;
pub use login::is_git;
pub(crate) use servers::{has_visited, is_known as knows, named, page_of, visited};

const LARGEST_MESSAGE: usize = 256 * 1024;
/// The `ssh` that came with the system. Any other could say one thing and do another.
const PROGRAMS: &[&str] = if cfg!(windows) { &[r"C:\Windows\System32\OpenSSH\ssh.exe"] } else { &["/usr/bin/ssh", "/bin/ssh"] };

/// The one of this computer, if there is one.
pub fn program() -> Option<&'static str> {
    PROGRAMS.iter().find(|program| Path::new(program).exists()).copied()
}

// What messages are called in the protocol.
const FAILURE: u8 = 5;
const SUCCESS: u8 = 6;
const LIST: u8 = 11;
const LISTED: u8 = 12;
const SIGN: u8 = 13;
const SIGNED: u8 = 14;
const EXTENSION: u8 = 27;

/// The program that's asking, which is `ssh` or `ssh-keygen`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Tool {
    pub pid: u32,
    pub file: String,
    pub arguments: Vec<String>,
    pub directory: String,
}

impl Tool {
    fn of(stream: &Stream) -> Option<Self> {
        let id = peer::pid(stream)?;
        let pid = Pid::from_u32(id);
        let mut system = System::new().ok()?;
        let wanted = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always).with_cwd(UpdateKind::Always);
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, wanted);
        let process = system.process(pid)?;
        let text = |path: Option<&Path>| path.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        Some(Tool {
            pid: id,
            file: text(process.exe()),
            arguments: process.cmd().iter().skip(1).map(|a| a.to_string_lossy().into_owned()).collect(),
            directory: text(process.cwd()),
        })
    }

    fn is_ssh(&self) -> bool {
        PROGRAMS.iter().any(|path| self.file.eq_ignore_ascii_case(path))
    }
}

/// What a signature is for.
#[derive(Clone, Debug, PartialEq)]
pub struct Purpose {
    pub capability: Capability,
    /// Where it logs in, unless it's to sign something or nobody knows.
    pub host: String,
    pub action: String,
    /// The address of the code, as if it went over the web, so the rules of an entry are the same for both.
    pub path: String,
    /// The server has shown a key that isn't the one of `host`.
    pub is_fake: bool,
    /// What to call it if the person only wants to allow this: `github.com/me/code`. Nothing if it could do more than it says.
    pub same: Option<String>,
}

/// What `ssh` says about the connection before anything else: the key of the server, and what makes this session unique.
#[derive(Default)]
pub struct Bound {
    key: Vec<u8>,
    session: Vec<u8>,
}

/// The real server and options after reading the person's SSH settings, where any name can stand for another.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Route {
    pub host: String,
    pub port: String,
    /// The connection does what was asked and closes. Nothing else can use it.
    pub is_plain: bool,
    /// The keys the settings name, unless they say nothing about them.
    pub files: Vec<String>,
    /// It doesn't try any other.
    pub is_only: bool,
}

/// Which key `ssh` needs.
#[derive(Clone, Debug, Default)]
pub struct Search {
    pub host: String,
    /// What it wants with some code, and which.
    pub code: Option<(Capability, String)>,
    /// What it will ask the app to sign, if that's all it does.
    pub purpose: Option<Purpose>,
    /// The public keys someone chose in the settings or in the command.
    pub named: Vec<Vec<u8>>,
    /// And it won't try any other.
    pub is_only: bool,
}

/// What `ssh` was told: `ssh -p 22 git@github.com "git-upload-pack 'me/code.git'"`.
#[derive(Debug, Default, PartialEq)]
pub struct Order {
    destination: String,
    /// The options that say where it goes.
    options: Vec<String>,
    command: String,
    /// None of its other options could take it somewhere else.
    is_known: bool,
    /// Only with options that don't change what happens.
    is_plain: bool,
    /// It would go in even if the server isn't the one it was, so its key has to prove it.
    needs_proof: bool,
    /// The keys it names, and whether it's only for those.
    files: Vec<String>,
    is_only: bool,
}

impl Order {
    fn and_run(&self) -> String {
        if self.command.is_empty() { String::new() } else { format!("\n\nand run: {}", self.command) }
    }
}

impl Route {
    /// The port matters when it isn't the usual one.
    fn address(&self) -> String {
        if ["", "22"].contains(&self.port.as_str()) { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }
}

/// Options that need something else, right after or in the next argument.
const WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";
/// Settings that don't change where it goes.
const STAYS: [&str; 31] = [
    "addkeystoagent",
    "addressfamily",
    "batchmode",
    "clearallforwardings",
    "compression",
    "connectionattempts",
    "connecttimeout",
    "controlmaster",
    "controlpath",
    "controlpersist",
    "exitonforwardfailure",
    "forwardagent",
    "forwardx11",
    "globalknownhostsfile",
    "identitiesonly",
    "identityagent",
    "identityfile",
    "ipqos",
    "kbdinteractiveauthentication",
    "loglevel",
    "passwordauthentication",
    "permitlocalcommand",
    "preferredauthentications",
    "pubkeyauthentication",
    "requesttty",
    "sendenv",
    "serveralivecountmax",
    "serveraliveinterval",
    "stricthostkeychecking",
    "tcpkeepalive",
    "userknownhostsfile",
];
/// And don't change anything else either. Choosing a key only says which one Git asks for.
const HARMLESS: [&str; 18] = [
    "addressfamily",
    "batchmode",
    "compression",
    "connectionattempts",
    "connecttimeout",
    "identitiesonly",
    "identityagent",
    "identityfile",
    "ipqos",
    "kbdinteractiveauthentication",
    "loglevel",
    "passwordauthentication",
    "preferredauthentications",
    "pubkeyauthentication",
    "sendenv",
    "serveralivecountmax",
    "serveraliveinterval",
    "tcpkeepalive",
];
/// The same, for the ones that are a letter. `-i` says which key.
const HARMLESS_LETTERS: &str = "46CTaikqvx";

fn read_order(arguments: &[String]) -> Option<Order> {
    let mut order = Order { is_known: true, is_plain: true, ..Default::default() };
    let mut left = arguments.iter();
    while let Some(argument) = left.next() {
        // Nothing after `--` is an option, but `ssh` reads more of them after the server.
        let is_end = argument == "--";
        let argument = if is_end { left.next()? } else { argument };
        let Some(option) = argument.strip_prefix('-').filter(|o| !o.is_empty() && !is_end) else {
            order.is_plain &= !is_end;
            if order.destination.is_empty() {
                // `ssh` refuses the ones that look like an option.
                order.is_known &= !argument.starts_with('-');
                order.destination = argument.clone();
                continue;
            }
            order.command = std::iter::once(argument).chain(left).cloned().collect::<Vec<_>>().join(" ");
            break;
        };
        // `ssh` also reads the options after the server.
        order.is_plain &= order.destination.is_empty();
        let at = option.find(|c| WITH_VALUE.contains(c));
        let flags = &option[..at.unwrap_or(option.len())];
        order.is_plain &= flags.chars().all(|c| HARMLESS_LETTERS.contains(c));
        order.options.extend(flags.chars().filter(|c| "46".contains(*c)).map(|c| format!("-{c}")));
        let Some(at) = at else { continue };
        let value = if option.len() > at + 1 { option[at + 1..].to_string() } else { left.next()?.clone() };
        let is_space = |c: char| c == '=' || c.is_whitespace();
        let (setting, rest) = value.split_at(value.find(is_space).unwrap_or(value.len()));
        let (setting, rest) = (setting.to_lowercase(), rest.trim_matches(is_space));
        match &option[at..=at] {
            letter @ ("p" | "l") => {
                order.options.extend([format!("-{letter}"), value]);
                order.is_plain &= letter == "p";
            }
            "i" => order.files.push(value),
            "o" if setting == "user" => {
                let user = rest.strip_prefix('"').and_then(|r| r.strip_suffix('"')).unwrap_or(rest);
                order.is_known &= !user.contains(|c: char| ['"', '\'', '\\'].contains(&c) || c.is_whitespace());
                order.options.extend(["-l".into(), user.into()]);
                order.is_plain = false;
            }
            // Any other would be something nobody reads about.
            "o" if setting == "remotecommand" && rest.eq_ignore_ascii_case("none") => order.is_plain = false,
            "o" => {
                order.is_known &= STAYS.contains(&setting.as_str());
                match setting.as_str() {
                    "identityfile" => order.files.push(rest.trim_matches('"').into()),
                    "identitiesonly" => order.is_only |= rest == "yes",
                    "stricthostkeychecking" => order.needs_proof |= !["yes", "ask", "accept-new"].contains(&rest),
                    "userknownhostsfile" | "globalknownhostsfile" => order.needs_proof = true,
                    setting => order.is_plain &= HARMLESS.contains(&setting),
                }
            }
            letter => {
                order.is_known &= !["F", "P"].contains(&letter);
                order.is_plain &= HARMLESS_LETTERS.contains(letter);
            }
        }
    }
    (!order.destination.is_empty()).then_some(order)
}

/// The part of the command after `git-upload-pack`, if that's all it does.
fn git_command(command: &str) -> Option<(Capability, String)> {
    let is_simple = |path: &str| !path.is_empty() && !path.contains(['\'', '"', '\n', '\\']);
    for (name, capability) in [("git-upload-pack", Capability::Pull), ("git-receive-pack", Capability::Push)] {
        if let Some(path) = command.strip_prefix(name).and_then(|rest| rest.trim().strip_prefix('\'')?.strip_suffix('\'')) {
            return is_simple(path).then(|| (capability, path.trim_start_matches('/').into()));
        }
    }
    // Large files travel on their own.
    let (path, way) = command.strip_prefix("git-lfs-authenticate ")?.rsplit_once(' ')?;
    let path = path.trim().trim_matches('\'');
    let capability = if way == "download" { Capability::Pull } else { Capability::Push };
    (["download", "upload"].contains(&way) && is_simple(path) && !path.contains([' ', ';', '&', '|', '$', '`']))
        .then(|| (capability, path.trim_start_matches('/').into()))
}

/// `find` asks SSH where it really goes, and `bound` is where it says it is.
pub fn purpose(data: &[u8], tool: &Tool, bound: Option<&Bound>, find: &dyn Fn(&Order) -> Option<Route>) -> Result<Purpose> {
    if let Some(signed) = data.strip_prefix(b"SSHSIG") {
        let kind = String::from_utf8_lossy(Reader(signed).text().unwrap_or_default()).into_owned();
        let action = if kind == "git" { "Sign a Git commit or tag".into() } else { format!("Sign something for “{kind}”") };
        let same = Some(action.clone());
        return Ok(Purpose { capability: Capability::Sign, host: String::new(), action, path: String::new(), is_fake: false, same });
    }
    let (session, user) = read_login(data).ok_or_else(|| Error("That isn't something the app signs.".into()))?;
    let order = if tool.is_ssh() { read_order(&tool.arguments) } else { None };
    let route = order.as_ref().and_then(find);
    let then = order.as_ref().map(Order::and_run).unwrap_or_default();
    let (Some(order), Some(route)) = (order, route) else {
        let action = format!("Log in as {user} with SSH.\nThe app can't tell where.{then}");
        return Ok(Purpose { capability: Capability::Login, host: String::new(), action, path: String::new(), is_fake: false, same: None });
    };
    Ok(aim(&user, &order, &route, bound.filter(|bound| bound.session == session)))
}

/// What logging in is for.
fn aim(user: &str, order: &Order, route: &Route, bound: Option<&Bound>) -> Purpose {
    // Old versions of `ssh` don't say which server it is.
    let is_real = bound.and_then(|bound| servers::is_real(&route.host, &bound.key));
    let is_fake = is_real == Some(false);
    let is_plain = order.is_plain && route.is_plain && (is_real == Some(true) || !order.needs_proof);
    let host = route.address();
    if let Some((capability, path)) = git_command(&order.command).filter(|_| is_plain) {
        let (what, service) = if capability == Capability::Pull { ("Get code from", "git-upload-pack") } else { ("Push code to", "git-receive-pack") };
        let same = Some(repos::address(&host, &path));
        return Purpose { capability, action: format!("{what} {path}\nat {host}"), path: format!("/{path}/{service}"), host, is_fake, same };
    }
    let then = order.and_run();
    let same = is_plain.then(|| format!("{user}@{host}{then}"));
    Purpose { capability: Capability::Login, action: format!("Log in to {user}@{host} with SSH{then}"), host, path: String::new(), is_fake, same }
}

/// In which session, and as whom, if the data is to log in.
fn read_login(data: &[u8]) -> Option<(&[u8], String)> {
    let mut reader = Reader(data);
    let session = reader.text()?;
    let kind = reader.take(1)?[0];
    let user = reader.text()?;
    let (service, method) = (reader.text()?, reader.text()?);
    (kind == 50 && service == b"ssh-connection" && method.starts_with(b"publickey")).then(|| (session, String::from_utf8_lossy(user).into_owned()))
}

/// Asks the system's own SSH, which knows how to read its settings. Only with what says where it goes: whoever asks could
/// name settings of its own, and SSH runs what they say.
fn find_route(program: &str, order: &Order, user: &Path) -> Option<Route> {
    if !order.is_known || config::runs_something(user) {
        return None;
    }
    let mut command = std::process::Command::new(program);
    // SSH always reads the settings of whoever runs it, and tests have their own.
    if user != paths::user_home() {
        command.arg("-F").arg(Some(config::file(user)).filter(|file| file.exists()).unwrap_or_else(|| "none".into()));
    }
    command.arg("-G").args(&order.options).arg("--").arg(&order.destination).stdin(std::process::Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    let output = command.output().ok().filter(|o| o.status.success())?;
    Some(read_route(&String::from_utf8_lossy(&output.stdout)))
}

/// What the person's settings say about going to a server.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct Habit {
    /// The real one, with its port.
    pub host: String,
    /// The keys they name, and the public half of the ones that are there.
    pub files: Vec<String>,
    pub named: Vec<Vec<u8>>,
    /// It doesn't try any other.
    pub is_only: bool,
}

/// Asks SSH what it would do, without going anywhere. Nil if it would have to run something to know.
pub(crate) fn habit(host: &str, user: &Path) -> Option<Habit> {
    let route = find_route(program()?, &Order { destination: host.into(), is_known: true, ..Default::default() }, user)?;
    let named = route.files.iter().filter_map(|file| key_in(file, user, user)).collect();
    Some(Habit { host: route.address(), named, is_only: route.is_only, files: route.files })
}

fn read_route(settings: &str) -> Route {
    let get = |name: &str| settings.lines().find_map(|line| line.split_once(' ').filter(|(n, _)| *n == name)).map(|(_, value)| value.trim());
    let is_off = |name: &str| get(name).is_none_or(|value| ["no", "false", "none"].contains(&value));
    // Another session could go through this one, or the server could use it to sign more things.
    let is_plain = ["controlmaster", "forwardagent", "permitlocalcommand", "localforward", "remoteforward", "dynamicforward"].into_iter().all(is_off);
    let (host, port) = (get("hostname").unwrap_or_default().to_lowercase(), get("port").unwrap_or_default());
    let (host, port) = servers::main_name(&host, port).map_or((host, port), |name| (name.into(), "22"));
    let mut files: Vec<String> = settings.lines().filter_map(|line| line.strip_prefix("identityfile ")).map(String::from).collect();
    // When nobody has chosen one, it names all the usual ones.
    if files.len() > 3 && files.iter().all(|file| file.starts_with("~/.ssh/id_")) {
        files.clear();
    }
    Route { host, port: port.into(), is_plain, files, is_only: !is_off("identitiesonly") }
}

/// Starts answering `ssh` in the background.
pub fn serve(endpoint: &Path, hub: Arc<Hub>) -> Result<()> {
    let accept = ipc::listen(endpoint).map_err(|e| Error(format!("Couldn't open the connection for SSH: {e}")))?;
    let own = endpoint.to_path_buf();
    std::thread::spawn(move || {
        loop {
            match accept() {
                Ok(stream) => {
                    let (hub, own) = (hub.clone(), own.clone());
                    std::thread::spawn(move || talk(stream, &hub, &own));
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    });
    Ok(())
}

fn read_message(stream: &mut Stream) -> Option<Vec<u8>> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).ok()?;
    let length = u32::from_be_bytes(length) as usize;
    if length == 0 || length > LARGEST_MESSAGE {
        return None;
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).ok()?;
    Some(body)
}

fn write_message(stream: &mut Stream, body: &[u8]) -> Option<()> {
    let mut message = Vec::new();
    put(&mut message, body);
    stream.write_all(&message).ok()
}

/// The agent the person already had. Its keys keep working, and the app has nothing to say about them.
struct Other(Option<Stream>);

impl Other {
    fn connect(own: &Path) -> Self {
        let path = if cfg!(windows) { Some(r"\\.\pipe\openssh-ssh-agent".into()) } else { std::env::var_os("SSH_AUTH_SOCK") };
        Other(path.filter(|path| Path::new(path) != own && !path.is_empty()).and_then(|path| ipc::connect(Path::new(&path)).ok()))
    }

    fn ask(&mut self, message: &[u8]) -> Option<Vec<u8>> {
        let stream = self.0.as_mut()?;
        write_message(stream, message)?;
        read_message(stream)
    }
}

fn talk(mut stream: Stream, hub: &Arc<Hub>, own: &Path) -> Option<()> {
    if !hub.serves_ssh() {
        return None;
    }
    let first = Tool::of(&stream);
    let mut other = Other::connect(own);
    let (mut is_forwarded, mut bound, mut story) = (false, None, None::<Story>);
    loop {
        let message = read_message(&mut stream)?;
        let reply = match message[0] {
            LIST => Some(list(&stream, hub, bound.as_ref(), other.ask(&message), &mut story)),
            SIGN => match read_request(&message[1..]).filter(|(key, ..)| hub.has_ssh_key(key)) {
                Some(request) => {
                    let story = story.get_or_insert_with(|| hub.new_story(&Peer::of(&stream)));
                    // Someone in another computer, through a session that's open.
                    let signed = if is_forwarded {
                        Err(Error("Another computer asked for it through `ssh -A`, and the app doesn't sign for those.".into()))
                    } else {
                        sign(&stream, hub, first.as_ref(), bound.as_ref(), request, story)
                    };
                    // `ssh` only hears yes or no.
                    story.outcome = match &signed {
                        Ok(_) => format!("It used {}. {}", hub.whose(&story.agent, &[request.0]), story.why),
                        Err(error) => error.0.clone(),
                    };
                    story.has_key = signed.is_ok();
                    hub.keep_story(story);
                    signed.ok()
                }
                None => {
                    if let Some(story) = &mut story {
                        story.outcome = "It used a key that isn't in the vault, from the SSH agent the user already had.".into();
                        hub.keep_story(story);
                    }
                    other.ask(&message)
                }
            },
            EXTENSION => {
                let mut reader = Reader(&message[1..]);
                if reader.text() == Some(b"session-bind@openssh.com") {
                    let (key, session, _signature) = (reader.text().unwrap_or_default(), reader.text().unwrap_or_default(), reader.text());
                    bound = Some(Bound { key: key.into(), session: session.into() });
                    is_forwarded |= reader.take(1).is_none_or(|flag| flag != [0]);
                    let _ = other.ask(&message);
                    Some(vec![SUCCESS])
                } else {
                    other.ask(&message)
                }
            }
            _ => other.ask(&message),
        };
        write_message(&mut stream, &reply.unwrap_or_else(|| vec![FAILURE]))?;
    }
}

fn read_request(message: &[u8]) -> Option<(&[u8], &[u8], u32)> {
    let mut reader = Reader(message);
    Some((reader.text()?, reader.text()?, reader.number()?))
}

/// The public key in a file, or in the one next to it with the public half. `folder` is where the command runs.
fn key_in(file: &str, folder: &Path, user: &Path) -> Option<Vec<u8>> {
    const LARGEST: u64 = 64 * 1024;
    let file = file.strip_prefix("~/").or(file.strip_prefix("%d/")).map_or_else(|| folder.join(file), |rest| user.join(rest));
    let public = PathBuf::from(format!("{}.pub", file.display()));
    [public, file].iter().filter(|file| std::fs::metadata(file).is_ok_and(|about| about.is_file() && about.len() < LARGEST)).find_map(|file| {
        let text = std::fs::read_to_string(file).ok()?;
        BASE64.decode(text.split_whitespace().nth(1)?).ok()
    })
}

fn list(stream: &Stream, hub: &Arc<Hub>, bound: Option<&Bound>, others: Option<Vec<u8>>, story: &mut Option<Story>) -> Vec<u8> {
    let tool = Tool::of(stream).unwrap_or_default();
    let order = if tool.is_ssh() { read_order(&tool.arguments) } else { None };
    let route = order.as_ref().and_then(|order| find_route(&tool.file, order, hub.user()));
    let search = order.zip(route).map(|(order, route)| {
        let purpose = Some(aim("", &order, &route, bound)).filter(|purpose| !purpose.path.is_empty());
        let named = order.files.iter().chain(&route.files).filter_map(|file| key_in(file, Path::new(&tool.directory), hub.user())).collect();
        Search { host: route.address(), code: git_command(&order.command), purpose, named, is_only: order.is_only || route.is_only }
    });
    let peer = Peer::of(stream);
    let Offer { keys: ours, why } = hub.ssh_keys(&peer, search.as_ref(), &tool.directory, &|| ipc::is_connected(stream));
    if tool.is_ssh() {
        let story = story.get_or_insert_with(|| hub.new_story(&peer));
        story.offered(search.as_ref(), &ours, hub.whose(&story.agent, &ours.iter().map(|(key, _)| &key[..]).collect::<Vec<_>>()), why);
        hub.keep_story(story);
    }
    let mut others = others.as_deref().and_then(|m| m.strip_prefix(&[LISTED])).unwrap_or_default();
    let count = Reader(others).number().unwrap_or(0);
    others = others.get(4..).unwrap_or_default();
    let mut reply = vec![LISTED];
    reply.extend((ours.len() as u32 + count).to_be_bytes());
    for (key, name) in ours {
        put(&mut reply, &key);
        // If the signature fails, `ssh` shows this and nothing else.
        put(&mut reply, if tool.is_ssh() { format!("{name} (if it fails, run: akv why)") } else { name }.as_bytes());
    }
    reply.extend(others);
    reply
}

fn sign(
    stream: &Stream,
    hub: &Arc<Hub>,
    first: Option<&Tool>,
    bound: Option<&Bound>,
    (key, data, flags): (&[u8], &[u8], u32),
    story: &mut Story,
) -> Result<Vec<u8>> {
    // The two kinds of RSA signature. With anything else there, it isn't SSH who wrote this.
    if ![0, 2, 4].contains(&flags) {
        return Err(Error("That isn't something the app signs.".into()));
    }
    // Someone could open the connection, write in it and then leave it to the real `ssh`.
    let tool = Tool::of(stream).filter(|tool| Some(tool) == first).unwrap_or_default();
    let purpose = purpose(data, &tool, bound, &|order| find_route(&tool.file, order, hub.user()))?;
    story.action = purpose.action.clone();
    story.outcome = "The user may have to say yes, and it's waiting for that.".into();
    hub.keep_story(story);
    let signature = hub.sign_for_ssh(key, data, flags, &purpose, &tool.directory, &Peer::of(stream), &|| ipc::is_connected(stream))?;
    let mut reply = vec![SIGNED];
    put(&mut reply, &signature);
    Ok(reply)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn login(user: &str) -> Vec<u8> {
        let mut data = Vec::new();
        put(&mut data, &[7; 32]);
        data.push(50);
        for part in [user, "ssh-connection", "publickey"] {
            put(&mut data, part.as_bytes());
        }
        data
    }

    #[test]
    fn knows_what_a_signature_is_for() {
        use Capability::*;
        let route = |plain| Route { host: "github.com".into(), port: "22".into(), is_plain: plain, ..Default::default() };
        let ssh = if cfg!(windows) { r"C:\Windows\System32\OpenSSH\ssh.exe" } else { "/usr/bin/ssh" };
        let is = |file: &str, arguments: &[&str], plain| {
            let tool = Tool { file: file.into(), arguments: arguments.iter().map(|a| a.to_string()).collect(), ..Default::default() };
            purpose(&login("git"), &tool, None, &|order| order.is_known.then(|| route(plain))).unwrap()
        };
        let pull = "git-upload-pack 'me/code.git'";
        let found = is(ssh, &["-o", "SendEnv=GIT_PROTOCOL", "git@github.com", pull], true);
        let (action, same) = ("Get code from me/code.git\nat github.com".into(), Some("github.com/me/code".into()));
        let path = "/me/code.git/git-upload-pack".into();
        assert_eq!(found, Purpose { capability: Pull, host: "github.com".into(), action, path, is_fake: false, same });
        // Only what says all it does can be allowed from now on without allowing anything else.
        for (arguments, expected) in [
            (&["git@github.com", "uptime"][..], Some("git@github.com\n\nand run: uptime")),
            (&["-v", "git@github.com"], Some("git@github.com")),
            (&["-L", "8080:db:5432", "git@github.com", "uptime"], None),
            (&["-A", "git@github.com", pull], None),
        ] {
            assert_eq!(is(ssh, arguments, true).same.as_deref(), expected, "{arguments:?}");
        }
        assert_eq!(is(ssh, &["git@github.com", "uptime"], false).same, None);
        for (arguments, expected) in [
            (&["git@github.com", "git-receive-pack 'me/code.git'"][..], Push),
            (&["-p", "443", "git@github.com", "git-receive-pack '/me/code.git'"], Push),
            (&["git@github.com", "git-lfs-authenticate me/code.git download"], Pull),
            (&["git@github.com", "git-lfs-authenticate me/code.git upload"], Push),
            // Neither choosing a key nor saying more about it changes what it does.
            (&["-v", "git@github.com", pull], Pull),
            (&["-Cvvi", "~/.ssh/me.pub", "git@github.com", pull], Pull),
            (&["-i", "~/.ssh/me", "-o", "IdentitiesOnly=yes", "-oIdentityAgent=/a", "git@github.com", pull], Pull),
            (&["-o", "IdentityFile ~/.ssh/me", "-oLogLevel=ERROR", "-oStrictHostKeyChecking=accept-new", "git@github.com", pull], Pull),
            // Anything that isn't exactly that could do more.
            (&["git@github.com"], Login),
            (&["-A", "git@github.com", pull], Login),
            (&["-i", "a", "-A", "git@github.com", pull], Login),
            (&["-oStrictHostKeyChecking=no", "git@github.com", pull], Login),
            (&["-oUserKnownHostsFile=/dev/null", "git@github.com", pull], Login),
            (&["-oControlMaster=auto", "git@github.com", pull], Login),
            (&["-l", "me", "github.com", pull], Login),
            (&["--", "git@github.com", pull], Login),
            (&["-oUser=git", "github.com", pull], Login),
            (&["-F", "/tmp/config", "git@github.com", pull], Login),
            (&["-oProxyCommand=/tmp/x", "git@github.com", pull], Login),
            (&["-o", "LocalCommand=x", "git@github.com", pull], Login),
            (&["-TNL", "80:a:80", "git@github.com", pull], Login),
            (&["git@github.com", "-A", pull], Login),
            (&["git@github.com", "git-upload-pack 'me/code.git'; rm -rf 'x'"], Login),
            (&["git@github.com", "git-upload-pack 'me/code.git' && 'x'"], Login),
            (&["git@github.com", "git-upload-pack-x 'me/code.git'"], Login),
            (&["git@github.com", "git-lfs-authenticate $(x) download"], Login),
        ] {
            assert_eq!(is(ssh, arguments, true).capability, expected, "{arguments:?}");
        }
        assert_eq!(is(ssh, &["git@github.com", pull], false).capability, Login);
        // A server that shows its key doesn't need anyone else to say it's the one.
        let real = BASE64.decode("AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl").unwrap();
        for (key, session, options, expected) in [
            (&real[..], 7, "-oStrictHostKeyChecking=no", (Pull, false)),
            (&real, 7, "-oUserKnownHostsFile=/dev/null", (Pull, false)),
            (&real, 7, "-oControlMaster=auto", (Login, false)),
            (&real, 8, "-oStrictHostKeyChecking=no", (Login, false)),
            (b"another", 7, "-oStrictHostKeyChecking=no", (Login, true)),
            (b"another", 7, "-v", (Pull, true)),
        ] {
            let tool = Tool { file: ssh.into(), arguments: [options, "git@github.com", pull].map(String::from).into(), ..Default::default() };
            let bound = Bound { key: key.into(), session: vec![session; 32] };
            let found = purpose(&login("git"), &tool, Some(&bound), &|_| Some(route(true))).unwrap();
            assert_eq!((found.capability, found.is_fake), expected, "{options} {session}");
        }
        // What could take it somewhere else, wherever it's written.
        for (arguments, is_known) in [
            (&["-i", "~/.ssh/a", "-tL", "80:a:80", "-o", "StrictHostKeyChecking=no", "a"][..], true),
            (&["a", "-p", "23", "uptime"], true),
            (&["a", "uptime", "-F", "x"], true),
            (&["-F", "/tmp/config", "a"], false),
            (&["-4F/tmp/config", "a"], false),
            (&["a", "-o", "HostName=b"], false),
            (&["-oHostName=b", "a"], false),
            (&["-o", " hostname b", "a"], false),
            (&["-o", "ProxyCommand=x", "a"], false),
            (&["-P", "work", "a"], false),
            (&["a", "--", "-F", "x"], true),
            (&["--", "-Fx"], false),
            (&["-oUser=me", "-o", "IPQoS=none", "a"], true),
            (&["-o", "User=\"me\"", "-oKbdInteractiveAuthentication=no", "a"], true),
            (&["-o", "User=\"m\"e", "a"], false),
            (&["-o", "RemoteCommand=rm -rf x", "a"], false),
            // What `scp` and `sftp` say.
            (&["-oForwardX11 no", "-oPermitLocalCommand no", "-oClearAllForwardings yes", "-l", "me", "-s", "--", "a", "sftp"], true),
            (&["-x", "-oPermitLocalCommand=no", "-oClearAllForwardings=yes", "-oRemoteCommand=none", "-l", "me", "-s", "--", "a", "sftp"], true),
        ] {
            let found = is(ssh, arguments, true);
            assert_eq!((found.capability, found.host.is_empty()), (Login, !is_known), "{arguments:?}");
        }
        let order = read_order(&["-4p23", "-oUser=me", "-i", "x", "--", "a", "-v", "uptime", "-a"].map(String::from)).unwrap();
        assert_eq!((order.options.join(" ").as_str(), order.destination.as_str(), order.command.as_str()), ("-4 -p 23 -l me", "a", "uptime -a"));
        let other = is("/tmp/ssh", &["git@github.com", pull], true);
        assert_eq!((other.capability, other.host.as_str()), (Login, ""));

        let mut signed = b"SSHSIG".to_vec();
        put(&mut signed, b"git");
        assert_eq!(purpose(&signed, &Tool::default(), None, &|_| None).unwrap().capability, Sign);
        assert!(purpose(b"anything else", &Tool::default(), None, &|_| None).is_err());
    }

    #[test]
    fn finds_the_keys_a_command_names() {
        let folder = tempfile::tempdir().unwrap();
        let (user, here) = (folder.path().join("user"), folder.path().join("here"));
        std::fs::create_dir_all(user.join(".ssh")).unwrap();
        std::fs::create_dir_all(&here).unwrap();
        std::fs::write(user.join(".ssh/me.pub"), "ssh-ed25519 bWU= me@example.com\n").unwrap();
        std::fs::write(here.join("private"), "-----BEGIN OPENSSH PRIVATE KEY-----\nbm8=\n-----END OPENSSH PRIVATE KEY-----\n").unwrap();
        for (file, expected) in [
            ("~/.ssh/me", Some("me")),
            ("~/.ssh/me.pub", Some("me")),
            ("%d/.ssh/me", Some("me")),
            ("../user/.ssh/me", Some("me")),
            ("private", None),
            ("missing", None),
            ("/dev/zero", None),
            ("", None),
        ] {
            assert_eq!(key_in(file, &here, &user).as_deref(), expected.map(str::as_bytes), "{file}");
        }
        let order = read_order(&["-i", "a", "-oIdentityFile=\"b c\"", "-o", "IdentitiesOnly yes", "git@github.com"].map(String::from)).unwrap();
        assert_eq!((order.files, order.is_only), (vec!["a".to_string(), "b c".to_string()], true));
    }

    #[test]
    fn reads_what_ssh_says() {
        let text = "host work\nhostname GitHub.com\nport 22\ncontrolmaster false\nforwardagent no\npermitlocalcommand no\n";
        assert_eq!(read_route(text), Route { host: "github.com".into(), port: "22".into(), is_plain: true, ..Default::default() });
        assert!(!read_route(&text.replace("controlmaster false", "controlmaster auto")).is_plain);
        // Naming the usual keys is what it does when nobody has chosen one.
        let keys = |files: &[&str]| files.iter().map(|file| format!("identityfile {file}\n")).collect::<String>();
        let usual = keys(&["~/.ssh/id_rsa", "~/.ssh/id_ecdsa", "~/.ssh/id_ecdsa_sk", "~/.ssh/id_ed25519"]);
        assert!(read_route(&format!("{text}{usual}identitiesonly no\n")).files.is_empty());
        let chosen = read_route(&format!("{text}{}identitiesonly yes\n", keys(&["~/.ssh/a b"])));
        assert_eq!((chosen.files, chosen.is_only), (vec!["~/.ssh/a b".to_string()], true));
        // The same place, through the door that every network leaves open.
        let other = read_route(&text.replace("GitHub.com\nport 22", "ssh.github.com\nport 443"));
        assert_eq!((other.host.as_str(), other.port.as_str()), ("github.com", "22"));
        assert!(!read_route(&format!("{text}remoteforward 80 [x]:80\n")).is_plain);
    }

    /// A real SSH server that lets this person in with some keys, for as long as it's kept.
    #[cfg(unix)]
    pub(crate) struct Server {
        process: std::process::Child,
        pub port: u16,
        pub user: String,
    }

    #[cfg(unix)]
    impl Server {
        /// `allowed` are the public keys. Returns nothing if there's no server in this computer.
        pub fn start(folder: &Path, allowed: &str) -> Option<Self> {
            use std::process::{Command, Stdio};
            let program = Path::new("/usr/sbin/sshd");
            if !program.exists() {
                return None;
            }
            let path = |name: &str| folder.join(name).to_string_lossy().into_owned();
            let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
            assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f", &path("host")]).status().unwrap().success());
            std::fs::write(path("allowed"), allowed).unwrap();
            let settings = format!(
                "Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\nStrictModes no\nUsePAM no\nPidFile none\n",
                path("host"),
                path("allowed")
            );
            std::fs::write(path("sshd"), settings).unwrap();
            let process = Command::new(program).args(["-D", "-e", "-f", &path("sshd")]).stderr(Stdio::null()).spawn().unwrap();
            for _ in 0..100 {
                if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let user = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout).unwrap().trim().into();
            Some(Server { process, port, user })
        }
    }

    #[cfg(unix)]
    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.process.kill().and_then(|_| self.process.wait());
        }
    }

    /// The real `ssh`, `ssh-keygen` and `git`, with a server of our own.
    #[cfg(unix)]
    #[test]
    fn works_with_the_real_ssh() {
        use crate::{
            model::{Decision, Entry, Field, FieldKind, Icon},
            sign,
        };
        use std::process::{Command, Stdio};
        let folder = tempfile::tempdir().unwrap();
        let path = |name: &str| folder.path().join(name).to_string_lossy().into_owned();
        let hub = Arc::new(Hub::new(&folder.path().join("home"), std::sync::mpsc::channel().0).unwrap());
        hub.create("the main password").unwrap();
        let vault = hub.create_vault("Main", Icon::default(), "the main password", &folder.path().join("vaults"), true).unwrap();
        let mut entry = Entry::new("Code");
        entry.fields = vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)];
        entry.hosts = vec!["127.0.0.1".into()];
        entry.access = Capability::ALL.map(|c| (c, Decision::Always)).into();
        let public = sign::public_line(&entry.fields[0].value, None, "Code").unwrap();
        hub.save_entry(&vault, entry.clone()).unwrap();
        serve(Path::new(&path("s")), hub.clone()).unwrap();
        // Nobody gets an answer until the person turns it on.
        assert!(!hub.serves_ssh());
        hub.set_settings(crate::hub::Settings { ssh: true, ..hub.settings() }).unwrap();
        assert!(hub.serves_ssh());

        let run = |program: &str, arguments: &[&str]| {
            let mut command = Command::new(program);
            command.args(arguments).env("SSH_AUTH_SOCK", path("s")).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_SYSTEM", "/dev/null");
            let output = command.stdin(Stdio::null()).output().unwrap();
            (output.status.success(), String::from_utf8_lossy(&[output.stdout, output.stderr].concat()).into_owned())
        };
        if !Path::new("/usr/bin/ssh-add").exists() {
            return eprintln!("There's no SSH here.");
        }
        assert_eq!(run("ssh-add", &["-L"]).1.lines().next(), Some(public.as_str()));

        std::fs::write(path("key.pub"), &public).unwrap();
        std::fs::write(path("commit"), "a commit").unwrap();
        let (is_signed, text) = run("ssh-keygen", &["-Y", "sign", "-n", "git", "-f", &path("key.pub"), &path("commit")]);
        assert!(is_signed, "{text}");
        let (is_valid, text) = run("sh", &["-c", &format!("ssh-keygen -Y check-novalidate -n git -s '{}' < '{}'", path("commit.sig"), path("commit"))]);
        assert!(is_valid, "{text}");

        let Some(server) = Server::start(folder.path(), &public) else { return eprintln!("There's no SSH server here.") };
        let port = server.port;
        // Two keys for the same server, and which one is for this code.
        let another = Entry {
            fields: vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)],
            hosts: entry.hosts.clone(),
            access: entry.access.clone(),
            ..Entry::new("Another")
        };
        hub.save_entry(&vault, another).unwrap();
        entry.repos = vec![format!("ssh://127.0.0.1:{port}{}", path("code.git"))];
        entry.id = hub.save_entry(&vault, entry.clone()).unwrap();
        // Without the person's settings or keys.
        let options = format!("-v -oIdentityFile=none -oStrictHostKeyChecking=no -oUserKnownHostsFile='{}' -oBatchMode=yes", path("known"));
        let ssh = format!("core.sshCommand=/usr/bin/ssh {options}");
        let from = format!("ssh://{}@127.0.0.1:{port}{}", server.user, path("code.git"));
        assert!(run("git", &["init", "-q", "--bare", &path("code.git")]).0);
        let results = [
            run("git", &["-c", &ssh, "clone", "-q", &from, &path("copy")]),
            run("git", &["-C", &path("copy"), "-c", "user.name=a", "-c", "user.email=a@b.c", "commit", "-q", "--allow-empty", "-m", "One"]),
            run("git", &["-C", &path("copy"), "-c", &ssh, "push", "-q", "origin", "HEAD:main"]),
        ];
        for (is_fine, text) in &results {
            assert!(is_fine, "{text}");
        }
        let text = &results[0].1;
        assert!(text.contains("Offering public key: Code (if it fails, run: akv why) ") && !text.contains("Another"), "{text}");
        // Later there's a way to know what happened, also when the server doesn't know the key.
        entry.access.insert(Capability::Login, Decision::Never);
        hub.save_entry(&vault, entry.clone()).unwrap();
        assert!(!run("git", &["-C", &path("copy"), "-c", &ssh, "push", "-q", "origin", "HEAD:other"]).0);
        std::fs::write(path("allowed"), "").unwrap();
        assert!(!run("git", &["-C", &path("copy"), "-c", &ssh, "fetch", "-q"]).0);
        let stories = hub.stories();
        let expected = [
            ("Sign a Git commit", "It used Main/Code."),
            ("git-upload-pack", "It used Main/Code. It's the one for 127.0.0.1:"),
            ("git-receive-pack", "so it counts as logging in."),
            ("git-receive-pack", "The user's settings say “Code” can't be used to log in"),
            ("Log in to 127.0.0.1", "It offered Main/Code, and the server took none."),
        ];
        assert_eq!(stories.len(), expected.len(), "{stories:?}");
        for ((action, outcome), expected) in stories.iter().zip(expected) {
            assert!(action.contains(expected.0) && outcome.contains(expected.1), "{action}: {outcome}");
        }
        let (records, _) = hub.activity("Code", 10).unwrap();
        assert!(records.iter().any(|r| r.action.contains("git-receive-pack")) && records.iter().any(|r| r.action.starts_with("Sign a Git")), "{records:?}");
    }
}
