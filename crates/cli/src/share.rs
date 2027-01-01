//! `akv share`: lets the agents of a server ask the app in this computer. The system's own SSH opens the way: it leaves a
//! socket there, and whatever arrives comes out here and goes on to the app, marked with where it's from.

use std::{
    collections::HashSet,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{Shutdown, TcpStream},
    os::unix::net::UnixListener,
    path::Path,
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicI32, Ordering},
    },
    thread,
    time::{Duration, SystemTime},
};

use akv_core::{
    Error, Result, bail,
    ipc::{self, Side, Stream},
    new_id, paths, peer,
    proto::{Op, Reply},
    proxy, ssh,
};
use serde_json::Value;

use crate::{Arguments, ask_with};

const VERSION: &str = env!("CARGO_PKG_VERSION");
/// How long someone who has just arrived can take to say what it wants.
const PATIENCE: Duration = Duration::from_secs(10);
const LONGEST_PAUSE: u64 = 30;
/// What the script says, among whatever else the server prints.
const SAYS: &str = "akv-share ";
/// What runs in the server until this end closes. It's always the same, so that whoever is asked about this login can read
/// all of it, and what changes goes in its input: the socket, and the version of `akv` to install, if any. Whatever shell
/// there is takes it as one word, so it has no single quotes and no line breaks.
const SCRIPT: &str = "\
umask 077; read -r s; read -r v; h=$HOME/.agent-key-vault; n=$h/${s##*/}; b=$HOME/.local/bin; \
PATH=$b:$HOME/bin:$PATH:/usr/local/bin:/opt/homebrew/bin; export PATH; \
[ -S \"$s\" ] || { echo \"akv-share closed\"; exit 1; }; \
bye() { rm -f \"$n\" \"$s\"; }; trap bye EXIT; trap \"exit 1\" HUP INT TERM; \
mkdir -p \"$h\"; for old in \"$h\"/*.sock; do [ -e \"$old\" ] || rm -f \"$old\"; done; ln -s \"$s\" \"$n\"; \
if [ -n \"$v\" ] && [ \"$(akv version 2>/dev/null)\" != \"akv $v\" ]; then \
u=https://github.com/DPHidalgo/agent-key-vault/releases/download/v$v/akv-linux-$(uname -m); mkdir -p \"$b\"; \
if [ \"$(uname)\" = Linux ] && { curl -fsSLo \"$b/akv.new\" \"$u\" || wget -qO \"$b/akv.new\" \"$u\"; } && \
chmod 755 \"$b/akv.new\" && mv \"$b/akv.new\" \"$b/akv\"; then echo \"akv-share installed\"; \
else rm -f \"$b/akv.new\"; echo \"akv-share failed\"; fi; fi; \
echo \"akv-share ready $(akv version 2>/dev/null)\"; cat >/dev/null";

static IS_OVER: AtomicBool = AtomicBool::new(false);
/// The `ssh` that's running, or 0.
static CHILD: AtomicI32 = AtomicI32::new(0);

/// Also what happens when someone presses Ctrl-C, so it only does what's allowed there.
extern "C" fn stop(_: i32) {
    IS_OVER.store(true, Ordering::Relaxed);
    let child = CHILD.load(Ordering::Relaxed);
    if child > 0 {
        // SAFETY: `kill` is allowed in a signal handler.
        unsafe { libc::kill(child, libc::SIGTERM) };
    }
}

fn is_over() -> bool {
    IS_OVER.load(Ordering::Relaxed)
}

pub fn share(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let installs = arguments.take("--install");
    let [host] = arguments.exactly("akv share HOST [--install]")?;
    // Tests have one of their own.
    let program = if paths::overridden().is_some() { Some("ssh") } else { ssh::program() };
    let program = program.ok_or_else(|| Error("There's no SSH on this computer.".into()))?;
    let (reply, mut line) = ask_with(Op::Share { host: host.clone() }, wait, None)?;

    let folder = tempfile::Builder::new().prefix("akv-").tempdir()?; // Only this user can open it. Deleted at the end.
    let socket = folder.path().join("s");
    let way = Arc::new(Way { share: reply.share.unwrap_or_default(), proxies: Mutex::default() });
    way.open(&socket)?;
    for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: the handler only does what's allowed in one.
        unsafe { libc::signal(signal, stop as *const () as libc::sighandler_t) };
    }
    // The app says nothing else on this connection. It closes it when the user has had enough.
    thread::spawn(move || {
        while line.read(&mut [0]).is_err_and(|error| error.kind() == ErrorKind::Interrupted) {}
        if !is_over() {
            println!("The app isn't sharing the vault with this server any more.");
            stop(0);
        }
    });

    let server = Server { program, host: &host, socket: &socket, installs };
    let (mut has_worked, mut pause) = (false, 1);
    while !is_over() {
        let ended = server.visit(has_worked)?;
        if is_over() {
            break;
        }
        if !ended.was_ready && !has_worked || ended.is_refused {
            bail!("Couldn't share the vault with {host}.");
        }
        if ended.was_ready {
            (has_worked, pause) = (true, 1);
            eprintln!("akv: lost the connection to {host}. It'll be back when it can.");
        }
        for _ in 0..pause * 10 {
            if !is_over() {
                thread::sleep(Duration::from_millis(100));
            }
        }
        pause = (pause * 2).min(LONGEST_PAUSE);
    }
    Ok(0)
}

/// How a visit to the server went.
#[derive(Default)]
struct Ended {
    was_ready: bool,
    /// Trying again would be more of the same, and some servers lock out whoever insists.
    is_refused: bool,
}

struct Server<'a> {
    program: &'a str,
    host: &'a str,
    /// Where what arrives there comes out here.
    socket: &'a Path,
    installs: bool,
}

impl Server<'_> {
    /// Stays there for as long as it can.
    fn visit(&self, is_again: bool) -> Result<Ended> {
        let there = format!("/tmp/akv-{}.sock", new_id());
        let mut command = Command::new(self.program);
        // A connection of its own, which the server can't use for anything else.
        command.args(["-T", "-a", "-x", "-S", "none"]);
        for option in
            ["ControlMaster=no", "RemoteCommand=none", "ExitOnForwardFailure=no", "ServerAliveInterval=15", "ServerAliveCountMax=3", "ConnectTimeout=20"]
        {
            command.args(["-o", option]);
        }
        command.arg("-R").arg(format!("{there}:{}", self.socket.display())).args(["--", self.host, &format!("exec sh -c '{SCRIPT}'")]);
        command.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| Error(format!("Couldn't start SSH: {e}")))?;
        CHILD.store(child.id() as i32, Ordering::Relaxed);
        if is_over() {
            stop(0);
        }
        // The script ends when this closes, whatever happens to this end.
        let mut input = child.stdin.take().expect("piped");
        let _ = writeln!(input, "{there}\n{}", if self.installs { VERSION } else { "" });
        let errors = self.listen_to_errors(&mut child, is_again);
        let mut ended = Ended::default();
        for line in BufReader::new(child.stdout.take().expect("piped")).split(b'\n').map_while(|line| line.ok()) {
            let line = String::from_utf8_lossy(&line).trim_end().to_string();
            match line.strip_prefix(SAYS).map(|said| said.split_once(' ').unwrap_or((said, ""))) {
                Some(("ready", version)) => {
                    ended.was_ready = true;
                    println!("{}", self.welcome(version, is_again));
                }
                Some(("closed", _)) => {
                    // For OpenSSH, whoever may not forward ports may not do it with sockets either.
                    let how = "AllowStreamLocalForwarding yes and AllowTcpForwarding remote";
                    eprintln!("akv: {} doesn't let SSH open sockets. Its administrator can allow it in its SSH settings: {how}.", self.host);
                    ended.is_refused = true;
                }
                Some(("installed", _)) => println!("Installed akv {VERSION} in {}, in ~/.local/bin.", self.host),
                Some(("failed", _)) => {
                    eprintln!("akv: couldn't install akv {VERSION} in {}. It needs Linux and a way to the internet.", self.host);
                }
                _ => {}
            }
            let _ = std::io::stdout().flush();
        }
        CHILD.store(0, Ordering::Relaxed);
        drop(input);
        let _ = child.kill().and_then(|_| child.wait());
        ended.is_refused |= errors.join().unwrap_or_default();
        Ok(ended)
    }

    /// Passes on what SSH says, and tells if it has no way in. When it's trying again nobody wants to read it every time.
    fn listen_to_errors(&self, child: &mut Child, is_again: bool) -> thread::JoinHandle<bool> {
        let errors = BufReader::new(child.stderr.take().expect("piped"));
        thread::spawn(move || {
            let mut is_refused = false;
            for line in errors.split(b'\n').map_while(|line| line.ok()) {
                let line = String::from_utf8_lossy(&line).trim_end().to_string();
                is_refused |= ["Permission denied (", "Host key verification failed", "Too many authentication failures"].iter().any(|no| line.contains(no));
                if !is_again || is_refused {
                    eprintln!("{line}");
                }
            }
            is_refused
        })
    }

    fn welcome(&self, version: &str, is_again: bool) -> String {
        let host = self.host;
        match version.strip_prefix("akv ") {
            _ if is_again => format!("Back in {host}."),
            Some(VERSION) => {
                format!("Agents in {host} can ask for what's in your vault now, with akv. This has to go on running: it's over when it ends, or from the app.")
            }
            Some(other) => format!("{host} has akv {other}, and it has to be {VERSION}. `akv share {host} --install` puts the right one in ~/.local/bin."),
            None => format!("{host} has no akv yet, so its agents can't ask for anything. `akv share {host} --install` puts it in ~/.local/bin."),
        }
    }
}

/// What takes everything that arrives to the app.
struct Way {
    share: String,
    /// The ports of the ones that the app has opened for commands in the server.
    proxies: Mutex<HashSet<u16>>,
}

impl Way {
    fn open(self: &Arc<Self>, socket: &Path) -> Result<()> {
        let listener = UnixListener::bind(socket)?;
        let way = self.clone();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                // Only what comes from there. Anyone in this computer would pass for the server.
                if peer::pid(&stream).is_some_and(|pid| pid as i32 == CHILD.load(Ordering::Relaxed)) {
                    let way = way.clone();
                    thread::spawn(move || way.pass_on(stream));
                }
            }
        });
        Ok(())
    }

    fn pass_on(&self, there: Stream) -> Option<()> {
        there.set_read_timeout(Some(PATIENCE)).ok()?;
        let mut call: Value = ipc::read(&there).ok()?;
        there.set_read_timeout(None).ok()?;
        if call["op"] == "through" {
            let port = call["port"].as_u64().and_then(|port| port.try_into().ok())?;
            // Nothing else in this computer is for them.
            self.proxies.lock().unwrap_or_else(PoisonError::into_inner).contains(&port).then_some(())?;
            return ipc::join(there, TcpStream::connect(("127.0.0.1", port)).ok()?);
        }
        call.as_object_mut()?.insert("from".into(), self.share.clone().into());
        let Ok(app) = ipc::connect(&paths::endpoint(&paths::home())) else {
            let error = "Agent Key Vault isn't running in the computer that shares it. Ask the user to open it.";
            return ipc::write(&there, &Reply { error: Some(error.into()), ..Default::default() }).ok();
        };
        ipc::write(&app, &call).ok()?;
        if call["op"] == "fake" { self.lend(there, app) } else { ipc::join(there, app) }
    }

    /// A command with made-up values. The app has a proxy for it while it runs.
    fn lend(&self, there: Stream, app: Stream) -> Option<()> {
        let (from, to) = (there.again().ok()?, app.again().ok()?);
        thread::spawn(move || ipc::pass(from, to));
        let reply = ipc::read::<Value>(&app).unwrap_or_default();
        let port = reply["proxy"]["url"].as_str().and_then(|url| url.rsplit(':').next()?.parse().ok());
        let proxies = || self.proxies.lock().unwrap_or_else(PoisonError::into_inner);
        proxies().extend(port);
        if reply.is_null() || ipc::write(&there, &reply).is_err() {
            app.shut(Shutdown::Both);
        }
        ipc::pass(app, there);
        proxies().retain(|open| Some(*open) != port);
        Some(())
    }
}

/// The app of whoever shares their vault with this computer, if someone does.
pub fn connect() -> Option<Stream> {
    let is_ours = |name: &str| name.starts_with("akv-") && name.ends_with(".sock");
    let mut found: Vec<_> = std::fs::read_dir(paths::shared()).ok()?.flatten().filter(|file| file.file_name().to_str().is_some_and(is_ours)).collect();
    found.sort_by_key(|file| std::cmp::Reverse(file.metadata().and_then(|about| about.modified()).unwrap_or(SystemTime::UNIX_EPOCH)));
    // An older one may have been left behind. They're links, and a socket's path can't be as long as the ones of other files.
    found.iter().find_map(|file| ipc::connect(&std::fs::read_link(file.path()).ok()?).ok())
}

/// With the app in another computer, its proxy is there too, and a command here needs one that takes it there.
pub fn bring_proxy(mut reply: Reply, connection: &Stream) -> Result<(Reply, Option<proxy::Running>)> {
    let Some(proxy) = reply.proxy.as_mut().filter(|proxy| !proxy.hosts.is_empty()) else { return Ok((reply, None)) };
    let way = connection.peer_addr()?.as_pathname().map(Path::to_path_buf).unwrap_or_default();
    let port: u16 = proxy.url.rsplit(':').next().and_then(|port| port.parse().ok()).unwrap_or_default();
    let running = proxy::pass_on(proxy, move || {
        let stream = ipc::connect(&way)?;
        ipc::write(&stream, &serde_json::json!({ "op": "through", "port": port })).map_err(std::io::Error::other)?;
        Ok(stream)
    })?;
    *proxy = running.proxy.clone();
    Ok((reply, Some(running)))
}
