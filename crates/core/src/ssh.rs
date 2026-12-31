//! Lets Git and SSH use the keys in the vault without reading them. It speaks the language of `ssh-agent`, and asks the
//! person before each thing that isn't allowed yet: getting code isn't the same as pushing it.
//!
//! What's going to happen is read from the `ssh` program that asks, because the server's question only says who wants in.
//! Nothing in the signature itself says it, so someone who writes a program for that could still use one for another thing.

mod login;

use std::{
    io::{Read, Write},
    path::Path,
    sync::Arc,
    time::Duration,
};

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::{
    Error, Result,
    hub::Hub,
    ipc::{self, Stream},
    model::Capability,
    peer::{self, Peer},
    sign::{Reader, put},
    vault::{rewrite, write_private},
};

pub(crate) use login::Login;

const LARGEST_MESSAGE: usize = 256 * 1024;
/// The `ssh` that came with the system. Any other could say one thing and do another.
const PROGRAMS: &[&str] = if cfg!(windows) { &[r"C:\Windows\System32\OpenSSH\ssh.exe"] } else { &["/usr/bin/ssh", "/bin/ssh"] };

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
}

/// The real server and options after reading the person's SSH settings, where any name can stand for another.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Route {
    pub host: String,
    pub port: String,
    /// The connection does what was asked and closes. Nothing else can use it.
    pub is_plain: bool,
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
}

/// Options that need something else, right after or in the next argument.
const WITH_VALUE: &str = "BbcDEeFIiJLlmOoPpQRSWw";
/// Settings that don't change where it goes.
const STAYS: [&str; 30] = [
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
                // With `no` it would also go to a server that isn't the one it was.
                let is_strict = setting == "stricthostkeychecking" && ["yes", "ask", "accept-new"].contains(&rest);
                order.is_plain &= is_strict || HARMLESS.contains(&setting.as_str());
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

/// `find` asks SSH where it really goes.
pub fn purpose(data: &[u8], tool: &Tool, find: &dyn Fn(&Order) -> Option<Route>) -> Result<Purpose> {
    if let Some(signed) = data.strip_prefix(b"SSHSIG") {
        let kind = String::from_utf8_lossy(Reader(signed).text().unwrap_or_default()).into_owned();
        let action = if kind == "git" { "Sign a Git commit or tag".into() } else { format!("Sign something for “{kind}”") };
        return Ok(Purpose { capability: Capability::Sign, host: String::new(), action, path: String::new() });
    }
    let user = login_user(data).ok_or_else(|| Error("That isn't something the app signs.".into()))?;
    let order = if tool.is_ssh() { read_order(&tool.arguments) } else { None };
    let route = order.as_ref().and_then(find);
    let then = order.as_ref().filter(|o| !o.command.is_empty()).map(|o| format!("\n\nand run: {}", o.command)).unwrap_or_default();
    let (Some(order), Some(route)) = (order, route) else {
        let action = format!("Log in as {user} with SSH.\nThe app can't tell where.{then}");
        return Ok(Purpose { capability: Capability::Login, host: String::new(), action, path: String::new() });
    };
    let host = if ["", "22"].contains(&route.port.as_str()) { route.host.clone() } else { format!("{}:{}", route.host, route.port) };
    if let Some((capability, path)) = git_command(&order.command).filter(|_| order.is_plain && route.is_plain) {
        let (what, service) = if capability == Capability::Pull { ("Get code from", "git-upload-pack") } else { ("Push code to", "git-receive-pack") };
        return Ok(Purpose { capability, action: format!("{what} {path}\nat {host}"), path: format!("/{path}/{service}"), host });
    }
    Ok(Purpose { capability: Capability::Login, action: format!("Log in to {user}@{host} with SSH{then}"), host, path: String::new() })
}

/// Who wants to log in, if that's what the data is for.
fn login_user(data: &[u8]) -> Option<String> {
    let mut reader = Reader(data);
    let _session = reader.text()?;
    let kind = reader.take(1)?[0];
    let user = reader.text()?;
    let (service, method) = (reader.text()?, reader.text()?);
    (kind == 50 && service == b"ssh-connection" && method.starts_with(b"publickey")).then(|| String::from_utf8_lossy(user).into_owned())
}

/// Asks the system's own SSH, which knows how to read its settings. Only with what says where it goes: whoever asks could
/// name settings of its own, and SSH runs what they say.
fn find_route(program: &str, order: &Order, user: &Path) -> Option<Route> {
    let folder = user.join(".ssh");
    if !order.is_known || runs_something(&folder.join("config"), &folder, user, 0) {
        return None;
    }
    let mut command = std::process::Command::new(program);
    command.arg("-G").args(&order.options).arg("--").arg(&order.destination).stdin(std::process::Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000);
    let output = command.output().ok().filter(|o| o.status.success())?;
    Some(read_route(&String::from_utf8_lossy(&output.stdout)))
}

/// Whether SSH would run a program just by reading these settings, as with `Match exec`. When in doubt, it would.
fn runs_something(file: &Path, folder: &Path, user: &Path, depth: u8) -> bool {
    let Ok(text) = std::fs::read(file) else { return false };
    String::from_utf8_lossy(&text).lines().any(|line| {
        let words = setting_words(line);
        let Some((name, values)) = words.split_first() else { return false };
        match name.to_lowercase().as_str() {
            "match" | "include" if line.contains('\\') => true,
            "match" => values.iter().any(|value| value.to_lowercase().contains("exec")),
            "include" => values.iter().any(|name| {
                let (start, name) = name.strip_prefix("~/").map_or((folder, name.as_str()), |rest| (user, rest));
                let (parent, last) = name.rsplit_once('/').unwrap_or(("", name));
                let is_pattern = |text: &str| text.contains(['*', '?', '[', '~', '$', '%', '\\']);
                if depth > 8 || is_pattern(parent) {
                    return true;
                }
                // Reading a few more does no harm.
                let near = || std::fs::read_dir(start.join(parent)).into_iter().flatten().flatten().map(|f| f.path()).collect();
                let files: Vec<_> = if is_pattern(last) { near() } else { vec![start.join(name)] };
                files.iter().any(|file| runs_something(file, folder, user, depth + 1))
            }),
            _ => false,
        }
    })
}

/// The words of a line, without the quotes they may have around them or in the middle. A `=` doesn't count before the second.
fn setting_words(line: &str) -> Vec<String> {
    let (mut words, mut word, mut quote) = (Vec::new(), None::<String>, None);
    for c in line.chars() {
        match c {
            _ if quote == Some(c) => quote = None,
            '"' | '\'' if quote.is_none() => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            _ if quote.is_none() && (c.is_whitespace() || c == '=' && words.len() + usize::from(word.is_some()) < 2) => words.extend(word.take()),
            _ => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    words
}

fn read_route(settings: &str) -> Route {
    let get = |name: &str| settings.lines().find_map(|line| line.split_once(' ').filter(|(n, _)| *n == name)).map(|(_, value)| value.trim());
    let is_off = |name: &str| get(name).is_none_or(|value| ["no", "false", "none"].contains(&value));
    // Another session could go through this one, or the server could use it to sign more things.
    let is_plain = ["controlmaster", "forwardagent", "permitlocalcommand", "localforward", "remoteforward", "dynamicforward"].into_iter().all(is_off);
    Route { host: get("hostname").unwrap_or_default().to_lowercase(), port: get("port").unwrap_or_default().into(), is_plain }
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
    let mut is_forwarded = false;
    loop {
        let message = read_message(&mut stream)?;
        let reply = match message[0] {
            LIST => Some(list(&stream, hub, other.ask(&message))),
            SIGN => match read_request(&message[1..]).filter(|(key, ..)| hub.has_ssh_key(key)) {
                // Someone in another computer, through a session that's open.
                Some(_) if is_forwarded => None,
                Some((key, data, flags)) => sign(&stream, hub, first.as_ref(), key, data, flags).ok(),
                None => other.ask(&message),
            },
            EXTENSION => {
                let mut reader = Reader(&message[1..]);
                if reader.text() == Some(b"session-bind@openssh.com") {
                    let _ = (reader.text(), reader.text(), reader.text());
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

fn list(stream: &Stream, hub: &Arc<Hub>, others: Option<Vec<u8>>) -> Vec<u8> {
    let tool = Tool::of(stream).unwrap_or_default();
    let order = if tool.is_ssh() { read_order(&tool.arguments) } else { None };
    let host = order.and_then(|order| find_route(&tool.file, &order, hub.user())).map(|route| route.host);
    let ours = hub.ssh_keys(&Peer::of(stream), host.as_deref(), &|| ipc::is_connected(stream));
    let mut others = others.as_deref().and_then(|m| m.strip_prefix(&[LISTED])).unwrap_or_default();
    let count = Reader(others).number().unwrap_or(0);
    others = others.get(4..).unwrap_or_default();
    let mut reply = vec![LISTED];
    reply.extend((ours.len() as u32 + count).to_be_bytes());
    for (key, name) in ours {
        put(&mut reply, &key);
        put(&mut reply, name.as_bytes());
    }
    reply.extend(others);
    reply
}

fn sign(stream: &Stream, hub: &Arc<Hub>, first: Option<&Tool>, key: &[u8], data: &[u8], flags: u32) -> Result<Vec<u8>> {
    // The two kinds of RSA signature. With anything else there, it isn't SSH who wrote this.
    if ![0, 2, 4].contains(&flags) {
        return Err(Error("That isn't something the app signs.".into()));
    }
    // Someone could open the connection, write in it and then leave it to the real `ssh`.
    let tool = Tool::of(stream).filter(|tool| Some(tool) == first).unwrap_or_default();
    let purpose = purpose(data, &tool, &|order| find_route(&tool.file, order, hub.user()))?;
    let signature = hub.sign_for_ssh(key, data, flags, &purpose, &tool.directory, &Peer::of(stream), &|| ipc::is_connected(stream))?;
    let mut reply = vec![SIGNED];
    put(&mut reply, &signature);
    Ok(reply)
}

// MARK: The person's SSH settings

const START: &str = "# Agent Key Vault: Git and SSH use the keys in the vault for these. Turn it off in the app's settings.";
const END: &str = "# End of Agent Key Vault";

/// Tells SSH to ask the app for the keys of `hosts`, or to stop asking if there are none. Everything else in the file stays.
pub fn set_config(user: &Path, endpoint: &Path, hosts: &[String]) -> Result<()> {
    let file = user.join(".ssh/config");
    let old = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(Error(format!("Couldn't read {}: {error}", file.display()))),
    };
    let new = with_block(&old, endpoint, hosts);
    if new == old {
        return Ok(());
    }
    let folder = user.join(".ssh");
    if !folder.exists() {
        std::fs::create_dir_all(&folder)?;
        #[cfg(unix)]
        std::fs::set_permissions(&folder, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    }
    let written = if file.exists() { rewrite(&file, new.as_bytes()) } else { write_private(&file, new.as_bytes()) };
    written.map_err(|e| Error(format!("Couldn't change {}: {e}", file.display())))
}

/// A path the way SSH reads it: inside quotes a backslash has to be written twice, and `%` stands for other things.
fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.to_string_lossy().replace('\\', r"\\").replace('%', "%%"))
}

fn with_block(old: &str, endpoint: &Path, hosts: &[String]) -> String {
    let agent = format!("  IdentityAgent {}", quoted(endpoint));
    let mut rest = old.to_string();
    while let Some(start) = rest.find(START) {
        let after = &rest[start + START.len()..];
        let end = match after.find(END).filter(|end| !after[..*end].contains(START)) {
            Some(end) => start + START.len() + end + END.len(),
            // Someone took the last line away, so only what the app is known to write goes.
            None => {
                let lines: Vec<_> = after.split_inclusive('\n').take(4).collect();
                let is = |index: usize, start: &str| lines.get(index).is_some_and(|line| line.starts_with(start));
                // Any other could be the person's.
                let count = match is(1, "Host ") && is(2, &agent) {
                    true if is(3, "Match all") => 4,
                    true => 3,
                    false => 1,
                };
                start + START.len() + lines.iter().take(count).map(|line| line.len()).sum::<usize>()
            }
        };
        let end = end + rest[end..].bytes().take_while(|b| *b == b'\n' || *b == b'\r').count();
        rest.replace_range(start..end, "");
    }
    if hosts.is_empty() {
        return rest;
    }
    // The first one that matches counts, so it goes first. What came before any `Host` has to stay for all of them.
    format!("{START}\nHost {}\n{agent}\nMatch all\n{END}\n\n{rest}", hosts.join(" "))
}

#[cfg(test)]
mod tests {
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
        let route = |plain| Route { host: "github.com".into(), port: "22".into(), is_plain: plain };
        let ssh = if cfg!(windows) { r"C:\Windows\System32\OpenSSH\ssh.exe" } else { "/usr/bin/ssh" };
        let is = |file: &str, arguments: &[&str], plain| {
            let tool = Tool { file: file.into(), arguments: arguments.iter().map(|a| a.to_string()).collect(), ..Default::default() };
            purpose(&login("git"), &tool, &|order| order.is_known.then(|| route(plain))).unwrap()
        };
        let pull = "git-upload-pack 'me/code.git'";
        let found = is(ssh, &["-o", "SendEnv=GIT_PROTOCOL", "git@github.com", pull], true);
        let action = "Get code from me/code.git\nat github.com".into();
        assert_eq!(found, Purpose { capability: Pull, host: "github.com".into(), action, path: "/me/code.git/git-upload-pack".into() });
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
        assert_eq!(purpose(&signed, &Tool::default(), &|_| None).unwrap().capability, Sign);
        assert!(purpose(b"anything else", &Tool::default(), &|_| None).is_err());
    }

    #[test]
    fn reads_what_ssh_says() {
        let text = "host work\nhostname GitHub.com\nport 22\ncontrolmaster false\nforwardagent no\npermitlocalcommand no\n";
        assert_eq!(read_route(text), Route { host: "github.com".into(), port: "22".into(), is_plain: true });
        assert!(!read_route(&text.replace("controlmaster false", "controlmaster auto")).is_plain);
        assert!(!read_route(&format!("{text}remoteforward 80 [x]:80\n")).is_plain);
    }

    #[test]
    fn knows_which_settings_run_something() {
        let folder = tempfile::tempdir().unwrap();
        let ssh = folder.path().join(".ssh");
        std::fs::create_dir_all(ssh.join("more")).unwrap();
        std::fs::write(ssh.join("more/work"), "Host work\nMATCH host=x !EXEC \"true\"\n").unwrap();
        std::fs::write(ssh.join("plain"), "Host a\n  HostName b\nMatch all\n").unwrap();
        for (text, expected) in [
            ("", false),
            ("Host a\n  ProxyCommand exec nc\nMatch host exe.com\n", false),
            ("Include plain\nInclude missing\n", false),
            ("  \"Match\" final exec \"/tmp/x\"\n", true),
            ("match=exec x\n", true),
            ("Match e''xec x\n", true),
            ("Include \"a b\"\n", false),
            ("M\"atch\" exec x\n", true),
            ("Match host a\\b\n", true),
            ("Match = \"ex\"ec x\n", true),
            ("=Match exec x\n", true),
            ("Match host \"*.corp\" user me\nInclude \"~/a b\"\n", false),
            ("Include \"~/.ssh/more/work\"\n", true),
            ("IdentityFile C:\\keys\\one\n", false),
            ("Include plain more/*\n", true),
            ("include = ~/.ssh/more/work\n", true),
            ("Include config\n", true),
        ] {
            std::fs::write(ssh.join("config"), text).unwrap();
            assert_eq!(runs_something(&ssh.join("config"), &ssh, folder.path(), 0), expected, "{text}");
        }
    }

    #[test]
    fn leaves_the_rest_of_the_settings_alone() {
        let folder = tempfile::tempdir().unwrap();
        let (file, endpoint) = (folder.path().join(".ssh/config"), Path::new("/a b/ssh.sock"));
        set_config(folder.path(), endpoint, &[]).unwrap();
        assert!(!file.exists());
        set_config(folder.path(), endpoint, &["github.com".into()]).unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().contains("Host github.com\n  IdentityAgent \"/a b/ssh.sock\"\nMatch all\n"));
        set_config(folder.path(), endpoint, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "");

        let own = "ServerAliveInterval 60\n\nHost *\n  User me\n";
        std::fs::write(&file, own).unwrap();
        set_config(folder.path(), endpoint, &["a.com".into()]).unwrap();
        set_config(folder.path(), endpoint, &["a.com".into(), "*.b.com".into()]).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.ends_with(own) && text.matches(START).count() == 1 && text.contains("Host a.com *.b.com\n"));
        set_config(folder.path(), endpoint, &[]).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), own);

        // Whatever else someone took away from it.
        let ours = text.strip_suffix(own).unwrap();
        for (left, expected) in [
            (ours.replace(END, ""), own),
            (ours.split_inclusive('\n').take(3).collect(), own),
            (format!("{START}\nHost work\n  User x\n"), &format!("Host work\n  User x\n{own}")),
            (ours.split_inclusive('\n').take(1).collect(), own),
            (format!("{START}\n  User x\n"), &format!("  User x\n{own}")),
            (format!("{START}\nHost *\n  IdentityAgent \"/mine\"\n"), &format!("Host *\n  IdentityAgent \"/mine\"\n{own}")),
            (format!("{START}\n{ours}"), own),
        ] {
            std::fs::write(&file, format!("{left}{own}")).unwrap();
            set_config(folder.path(), endpoint, &[]).unwrap();
            assert_eq!(std::fs::read_to_string(&file).unwrap(), *expected, "{left}");
        }
    }

    /// A real SSH server that lets this person in with some keys, for as long as it's kept.
    #[cfg(unix)]
    pub(super) struct Server {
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
        hub.save_entry(&vault, entry).unwrap();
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
        // Without the person's settings or keys.
        std::fs::write(path("client"), format!("IdentityFile none\nStrictHostKeyChecking no\nUserKnownHostsFile {}\nBatchMode yes\n", path("known"))).unwrap();
        let ssh = format!("core.sshCommand=/usr/bin/ssh -F '{}'", path("client"));
        let from = format!("ssh://{}@127.0.0.1:{port}{}", server.user, path("code.git"));
        assert!(run("git", &["init", "-q", "--bare", &path("code.git")]).0);
        let results = [
            run("git", &["-c", &ssh, "clone", "-q", &from, &path("copy")]),
            run("git", &["-C", &path("copy"), "-c", "user.name=a", "-c", "user.email=a@b.c", "commit", "-q", "--allow-empty", "-m", "One"]),
            run("git", &["-C", &path("copy"), "-c", &ssh, "push", "-q", "origin", "HEAD:main"]),
        ];
        for (is_fine, text) in results {
            assert!(is_fine, "{text}");
        }
        let (records, _) = hub.activity("Code", 10).unwrap();
        assert!(records.iter().any(|r| r.action.contains("git-receive-pack")) && records.iter().any(|r| r.action.starts_with("Sign a Git")), "{records:?}");
    }
}
