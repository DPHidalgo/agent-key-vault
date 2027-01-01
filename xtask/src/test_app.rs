//! Starts the real app on a throwaway vault, uses its window from a script and `akv` from here.

use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, channel},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{Result, cargo, prepare, root};

const SECRET: &str = "sk-test-4f9a8b7c6d5e";
/// What someone gets when they sign in.
const TOKENS: &str = r#"{"access_token": "signed-in-token-1", "refresh_token": "signed-in-token-2", "expires_in": 3600}"#;
const BOT_TOKEN: &str = "123456:made-up-bot-token";
const PATIENCE: Duration = Duration::from_secs(60);

struct App {
    process: Child,
    home: PathBuf,
}

impl Drop for App {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = fs::remove_dir_all(&self.home);
        let _ = fs::remove_dir_all(plain(&self.home));
    }
}

/// A project with a key in plain text, next to the app's own folder.
fn plain(home: &Path) -> PathBuf {
    home.with_extension("plain")
}

pub fn run() -> Result {
    prepare("debug", None)?;
    cargo(&["build", "--package", "agent-key-vault", "--features", "tauri/custom-protocol"])?;

    let (port, received) = echo().map_err(|e| e.to_string())?;
    let telegram = Telegram::new().map_err(|e| e.to_string())?;
    // Unix sockets need a short path.
    let base = if cfg!(unix) { "/tmp".into() } else { env::temp_dir() };
    let home = base.join(format!("akv-test-{}", std::process::id()));
    fs::create_dir_all(&home).map_err(|e| e.to_string())?;
    let script = home.join("ui.js");
    let bot = format!("http://127.0.0.1:{}|{BOT_TOKEN}", telegram.port);
    let folder = plain(&home).to_string_lossy().replace('\\', "\\\\");
    let text = include_str!("../../app/tests/ui.js").replace("PORT", &port.to_string()).replace("FOLDER", &folder).replace("TELEGRAM_BOT", &bot);
    fs::write(&script, text).map_err(|e| e.to_string())?;
    fs::create_dir_all(plain(&home)).map_err(|e| e.to_string())?;
    fs::write(plain(&home).join(".env"), "PORT=3000\nSESSION_SECRET=left-in-plain-text-1\n").map_err(|e| e.to_string())?;
    let servers = r#"{"mcpServers": {"echo": {"command": "echo-mcp", "args": ["-v"], "env": {"ECHO_TOKEN": "left-in-plain-text-2"}}}}"#;
    fs::write(plain(&home).join(".mcp.json"), servers).map_err(|e| e.to_string())?;
    // An agent that was connected before the app was moved.
    let codex = home.join("user/.codex/config.toml");
    fs::create_dir_all(codex.parent().expect("a folder")).map_err(|e| e.to_string())?;
    let gone = if cfg!(windows) { "C:/gone/akv" } else { "/gone/akv" };
    fs::write(&codex, format!("[mcp_servers.agent-key-vault]\ncommand = \"{gone}\"\nargs = [\"mcp\"]\n")).map_err(|e| e.to_string())?;

    let binary = |name: &str| root().join("target/debug").join(format!("{name}{}", env::consts::EXE_SUFFIX));
    let process = Command::new(binary("agent-key-vault")).env("AKV_HOME", &home).env("AKV_TEST_SCRIPT", &script).stdout(Stdio::piped()).spawn();
    let mut app = App { process: process.map_err(|e| e.to_string())?, home };
    let lines = lines(app.process.stdout.take().expect("piped"));
    let akv = |arguments: &[&str]| -> Result<(i32, String)> {
        let output = Command::new(binary("akv")).args(arguments).env("AKV_HOME", &app.home).stdin(Stdio::null()).output().map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
        Ok((output.status.code().unwrap_or(-1), text))
    };

    until(&lines, "READY")?;
    let url = format!("http://localhost:{port}/first");
    let get = |url| ["--wait", "20", "http", "Echo", "GET", url, "-H", "Authorization: Bearer {{API_KEY}}"];
    let http = get(&url);
    // If the window stopped, what it said is worth more than what the agent got.
    let answered = |arguments: &[&str]| match akv(arguments)? {
        (0, text) => Ok((0, text)),
        (code, text) => lines.try_iter().find(|line| line.starts_with("FAIL")).map_or(Ok((code, text)), Err),
    };
    let (code, text) = answered(&http)?;
    check(code == 0 && text.contains("hidden"), "The approved request goes through", &text)?;
    check(!text.contains(SECRET), "The agent doesn't see the value, even if the server repeats it", &text)?;
    let sent = received.recv_timeout(PATIENCE).map_err(|e| e.to_string())?;
    check(sent.contains(&format!("Bearer {SECRET}")), "The server gets the real value", &sent)?;
    let (code, text) = akv(&http)?;
    check(code == 0, "“Always, but only this” doesn't ask again", &text)?;
    let other = format!("http://localhost:{port}/second");
    for _ in 0..2 {
        let (code, text) = answered(&get(&other))?;
        check(code == 0, "“Always” asks once for everything else", &text)?;
    }
    until(&lines, "approved from its card")?;

    let (code, text) =
        akv(&["request", "Weekly", "--field", "TOKEN", "--field", "ACCOUNT:text", "--host", "api.example.com", "--reason", "For the weekly report"])?;
    check(code == 0 && text.contains("filled in") && !text.contains("filled-in-secret"), "The agent hears when the form is filled in", &text)?;
    until(&lines, "form is filled in")?;

    thread::scope(|scope| -> Result {
        let edits = [["Echo", "one.example.com"], ["Weekly", "two.example.com"]];
        let edits = edits.map(|[entry, host]| scope.spawn(move || akv(&["--wait", "20", "edit", entry, "--host", host])));
        until(&lines, "approved together")?;
        for edit in edits {
            let (code, text) = edit.join().expect("it ran")?;
            check(code == 0 && text.contains("Changed"), "Each agent hears about its own", &text)?;
        }
        Ok(())
    })?;

    let (code, text) = akv(&["--wait", "20", "plan", "--reason", "The report of the week", "--for", "30m", "--uses", "5", "Echo=read,run", "Weekly=run"])?;
    check(code == 0 && text.contains("5 uses: Echo (run).") && text.contains("took out Weekly (run)"), "The agent hears what's in its plan", &text)?;
    let (code, text) = akv(&["--wait", "0", "run", "-e", "Echo", "--", &binary("akv").to_string_lossy(), "version"])?;
    check(code == 0, "What's in it doesn't ask again", &text)?;
    until(&lines, "approved from one card")?;

    until(&lines, "SIGN IN")?;
    let host = format!("localhost:{port}");
    let [page, token] = ["authorize", "token"].map(|path| format!("http://{host}/{path}"));
    let place = ["--sign-in", &page, "--token", &token, "--scope", "read", "--host", &host];
    thread::scope(|scope| -> Result {
        let asked = scope.spawn(|| akv(&[&["--wait", "40", "request", "Music", "--reason", "For the playlist"], &place[..]].concat()));
        let page = until(&lines, "OPEN ")?;
        let answer = say_yes(&page)?;
        check(answer.contains("You’re signed in"), "The browser says how it went", &answer)?;
        let (code, text) = asked.join().expect("it ran")?;
        check(code == 0 && text.contains("signed in") && !text.contains("signed-in-token"), "The agent hears when the person signs in", &text)?;
        let (code, text) = akv(&["--wait", "0", "http", "Music", "GET", &format!("http://{host}/playlist")])?;
        let sent = received.try_iter().find(|request| request.starts_with("GET /playlist")).unwrap_or_default();
        let is_right = code == 0 && !text.contains("signed-in-token") && sent.contains("Bearer signed-in-token-1");
        check(is_right, "Its requests carry the token, and it doesn't see it", &format!("{text}\n{sent}"))
    })?;
    until(&lines, "signs in with the browser")?;

    if cfg!(target_os = "macos") {
        until(&lines, "ONE BY ONE")?;
        thread::scope(|scope| -> Result {
            let edits = [["Echo", "three.example.com", "Changed"], ["Weekly", "four.example.com", "said no"]];
            let edits = edits.map(|[entry, host, answer]| (scope.spawn(move || akv(&["--wait", "20", "edit", entry, "--host", host])), answer));
            until(&lines, "on its own in the notice")?;
            for (edit, answer) in edits {
                let (_, text) = edit.join().expect("it ran")?;
                check(text.contains(answer), &format!("Its agent hears “{answer}”"), &text)?;
            }
            Ok(())
        })?;
    }

    until(&lines, "GIT")?;
    // The one that comes with Windows: Git's doesn't know its pipes.
    let ssh_add = if cfg!(windows) { r"C:\Windows\System32\OpenSSH\ssh-add.exe" } else { "ssh-add" };
    let config = || fs::read_to_string(app.home.join("user/.ssh/config")).unwrap_or_default();
    let text = config();
    check(text.contains("Host git.localhost\n"), "The SSH settings say to ask the app", &text)?;
    let git = || fs::read_to_string(app.home.join("user/.gitconfig")).unwrap_or_default();
    let about = fs::read_to_string(app.home.join("git/config")).unwrap_or_default();
    let is_there =
        slashes(&git()).contains("git/config\"\n") && about.contains("insteadOf = https://git.localhost/acme/\n") && about.contains("path = person-");
    check(is_there, "Git knows about the account", &format!("{}\n{about}", git()))?;
    let endpoint = text.split('"').nth(1).unwrap_or_default().replace(r"\\", r"\");
    let output = Command::new(ssh_add).arg("-L").env("SSH_AUTH_SOCK", endpoint).stdin(Stdio::null()).output();
    let output = output.map_err(|e| format!("{ssh_add}: {e}"))?;
    let keys = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
    check(keys.contains("ssh-ed25519 ") && keys.contains(" Shop key"), "SSH sees the key", &keys)?;
    // It tells the window that this is over.
    akv(&["request", "Nothing", "--field", "X", "--reason", "Done", "--wait", "0"])?;
    until(&lines, "a certificate and rules are saved")?;
    check(config().is_empty() && git().is_empty(), "Turning it off takes them away", &format!("{}\n{}", config(), git()))?;

    until(&lines, "TOO MUCH")?;
    // Without waiting, because the window lets it go on as soon as it can.
    let again = || akv(&[&["--wait", "0"], &http[2..]].concat()).is_ok_and(|(_, text)| text.contains("stopped you"));
    check((0..12).any(|_| again()), "An agent in a loop is stopped", "It never was.")?;
    until(&lines, "can go on")?;
    let (code, text) = akv(&http)?;
    check(code == 0, "It works again once it can go on", &text)?;

    until(&lines, "WHO")?;
    let folder = plain(&app.home);
    // One that nobody knows, and one that can't prove who it is.
    let _hermes = start_as("hermes", "list", &binary("akv"), &app.home, &folder)?;
    let _gemini = start_as("gemini", "run -e Echo --wait 0 -- git --version", &binary("akv"), &app.home, &folder)?;
    let number = said(&folder.join("gemini.txt"), "Agent Key Vault is ")?.chars().take(2).collect::<String>();
    // The person reads it in the agent. The window's script gets it from another request.
    akv(&["request", "Number", "--field", "X", "--reason", &number, "--wait", "0"])?;
    until(&lines, "shows a number")?;
    let result = said(&folder.join("gemini.txt"), "git version")?;
    check(!result.contains(SECRET), "An agent with the right number gets what it's allowed", &result)?;

    #[cfg(unix)]
    {
        until(&lines, "SHARE")?;
        // In the place of `ssh`, something that says what a server would, and stays there.
        let (ssh, (_, version)) = (folder.join("ssh"), akv(&["version"])?);
        fs::write(&ssh, format!("#!/bin/sh\necho 'akv-share ready {}'\ncat > /dev/null\n", version.trim())).map_err(|e| e.to_string())?;
        fs::set_permissions(&ssh, std::os::unix::fs::PermissionsExt::from_mode(0o755)).map_err(|e| e.to_string())?;
        let path = format!("{}:{}", folder.display(), env::var("PATH").unwrap_or_default());
        let mut akv = Command::new(binary("akv"));
        akv.args(["--wait", "20", "share", "me@build.example.com"]).env("AKV_HOME", &app.home).env("PATH", path).stdin(Stdio::null());
        let output = akv.output().map_err(|e| e.to_string())?;
        let text = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
        let is_right = output.status.success() && text.contains("can ask for what's in your vault now") && text.contains("isn't sharing the vault");
        check(is_right, "The vault is shared until the person stops it", &text)?;
        until(&lines, "can be stopped")?;
    }

    let line = until(&lines, "PHONE ")?;
    let code = line.split(' ').next_back().unwrap_or_default();
    telegram.happens(&format!(r#""message": {{"message_id": 1, "chat": {{"id": 7, "type": "private"}}, {PERSON}, "text": "/start {code}"}}"#));
    until(&lines, "CONNECTED")?;
    thread::scope(|scope| -> Result {
        let edit = scope.spawn(|| akv(&["--wait", "20", "edit", "Weekly", "--description", "Every Tuesday"]));
        let message = telegram.message("wants to use Weekly")?;
        let no = message.split('"').find(|part| part.ends_with(":no")).ok_or_else(|| format!("FAIL There's no way to refuse in {message}"))?;
        // What's pressed as soon as it arrives doesn't count, because nobody has read it.
        thread::sleep(Duration::from_millis(1200));
        telegram.happens(&format!(r#""callback_query": {{"id": "1", {PERSON}, "message": {{"message_id": 5, "chat": {{"id": 7}}}}, "data": "{no}"}}"#));
        let (code, text) = edit.join().map_err(|_| "akv stopped")??;
        check(code != 0 && text.contains("said no"), "Whoever isn't at the computer answers from the phone", &text)?;
        telegram.message("✕ Refused").map(|_| ())
    })?;
    until(&lines, "disconnects it")?;

    until(&lines, "NIGHT")?;
    let (code, text) = akv(&["--wait", "1", "edit", "Weekly", "--description", "Every Monday"])?;
    check(code == 0 && text.contains("Changed"), "Nobody has to approve it at night", &text)?;
    until(&lines, "DONE")?;

    let env = fs::read_to_string(plain(&app.home).join(".env")).map_err(|e| e.to_string())?;
    check(env.starts_with("PORT=3000\nSESSION_SECRET=akv://") && !env.contains("left-in"), "The .env has a link, and the rest is as it was", &env)?;
    let servers = fs::read_to_string(plain(&app.home).join(".mcp.json")).map_err(|e| e.to_string())?;
    let is_right = [r#""args": ["run", "--", "echo-mcp", "-v"]"#, r#""ECHO_TOKEN": "akv://"#].iter().all(|part| servers.contains(part));
    let tool = slashes(&binary("akv").to_string_lossy());
    check(is_right && slashes(&servers).contains(&tool), "The MCP server starts with akv, and gets its key from a link", &servers)?;

    let text = fs::read_to_string(codex).map_err(|e| e.to_string())?;
    check(!text.contains("/gone/") && slashes(&text).contains(&tool), "The agent starts the akv of this app again", &text)?;
    check(git().contains("name = Ana") && git().contains("email = ana@example.com"), "Git knows who the commits are from", &git())?;
    #[cfg(unix)]
    {
        let link = app.home.join("user/.local/bin/akv");
        let is_right = fs::read_link(&link).is_ok_and(|target| target == binary("akv"));
        check(is_right, "Terminals find akv", &format!("{} isn't a link to it", link.display()))?;
    }

    for file in files(&app.home).into_iter().filter(|f| !f.ends_with("ui.js")) {
        let bytes = fs::read(&file).unwrap_or_default();
        let leaked = [
            SECRET,
            "made-up-bot-token",
            "signed-in-token",
            "sk-test-the-next-one",
            "another-secret-value",
            "filled-in-secret",
            "GEZDGNBVGY3TQOJQ",
            "left-in-plain-text",
        ]
        .iter()
        .any(|s| bytes.windows(s.len()).any(|w| w == s.as_bytes()));
        check(!leaked, &format!("{} has no secrets in plain text", file.strip_prefix(&app.home).unwrap_or(&file).display()), "It has one.")?;
    }
    Ok(())
}

/// A program called `name` that runs `akv` until it works, and stays open.
fn start_as(name: &str, arguments: &str, tool: &Path, home: &Path, folder: &Path) -> Result<Running> {
    let (script, said) = (folder.join(name), folder.join(format!("{name}.txt")));
    let (tool, to) = (tool.display(), said.display());
    let mut command = if cfg!(windows) {
        let (copy, script) = (script.with_extension("exe"), script.with_extension("bat"));
        fs::copy(env::var("ComSpec").map_err(|e| e.to_string())?, &copy).map_err(|e| e.to_string())?;
        let wait = "ping -n 2 127.0.0.1 > nul";
        let text = format!(
            "@for /l %%i in (1,1,60) do @(\"{tool}\" {arguments} >> \"{to}\" 2>&1 && goto open || {wait})\r\n:open\r\n@for /l %%i in (1,1,60) do @{wait}\r\n"
        );
        fs::write(&script, text).map_err(|e| e.to_string())?;
        let mut command = Command::new(copy);
        command.arg("/c").arg(script);
        command
    } else {
        let text = format!("while [ -e \"$0\" ]; do\n'{tool}' {arguments} >> '{to}' 2>&1 && break\nsleep 0.2\ndone\nwhile [ -e \"$0\" ]; do sleep 0.2; done\n");
        fs::write(&script, text).map_err(|e| e.to_string())?;
        // On its own, because an agent could be running this.
        let mut command = Command::new("sh");
        command.args(["-c", "sh \"$0\" &"]).arg(script);
        command
    };
    command.env("AKV_HOME", home).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    command.spawn().map(Running).map_err(|e| e.to_string())
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// What a file says after `words`, once it does.
fn said(file: &Path, words: &str) -> Result<String> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let text = fs::read_to_string(file).unwrap_or_default();
        if let Some((_, rest)) = text.split_once(words) {
            return Ok(rest.into());
        }
        if Instant::now() > deadline {
            let last = text.lines().last().unwrap_or_default();
            return Err(format!("FAIL {} never said “{words}”. The last thing was: {last}", file.display()));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

/// Windows writes paths with another separator, and the settings of other programs have each one twice.
fn slashes(text: &str) -> String {
    text.replace(r"\\", "/").replace('\\', "/")
}

fn check(is: bool, what: &str, otherwise: &str) -> Result {
    if !is {
        return Err(format!("FAIL {what}\n{otherwise}"));
    }
    println!("ok   {what}");
    Ok(())
}

/// What the browser does once the person says yes on a page: it brings the app a code.
fn say_yes(page: &str) -> Result<String> {
    let state = page.split(['?', '&']).find_map(|pair| pair.strip_prefix("state=")).ok_or_else(|| format!("FAIL The page has no state: {page}"))?;
    let visit = || -> std::io::Result<String> {
        let mut browser = TcpStream::connect("localhost:25858")?;
        write!(browser, "GET /callback?code=made-up&state={state} HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        let mut answer = String::new();
        browser.read_to_string(&mut answer)?;
        Ok(answer)
    };
    visit().map_err(|e| format!("FAIL The browser can't come back: {e}"))
}

/// Prints what the window's script says until it says `wanted`, and returns that.
fn until(lines: &Receiver<String>, wanted: &str) -> Result<String> {
    loop {
        // Each line has its own time, because a slow computer can need a while for all the ones before this.
        let line = lines.recv_timeout(PATIENCE).map_err(|_| format!("FAIL The window never said “{wanted}”."))?;
        if line.starts_with("FAIL") {
            return Err(line);
        }
        if line.starts_with("ok") {
            println!("{line}");
        }
        if line.contains(wanted) {
            return Ok(line);
        }
    }
}

fn lines(output: impl Read + Send + 'static) -> Receiver<String> {
    let (sender, receiver) = channel();
    thread::spawn(move || BufReader::new(output).lines().map_while(|l| l.ok()).try_for_each(|line| sender.send(line)));
    receiver
}

/// Who answers from the phone.
const PERSON: &str = r#""from": {"id": 7, "is_bot": false, "first_name": "Ana"}"#;

/// The part of Telegram that a bot uses, for one person who does what this test says.
struct Telegram {
    port: u16,
    sent: Receiver<String>,
    news: Arc<Mutex<Vec<String>>>,
}

impl Telegram {
    fn new() -> std::io::Result<Self> {
        let server = TcpListener::bind("127.0.0.1:0")?;
        let port = server.local_addr()?.port();
        let (sender, sent) = channel();
        let news: Arc<Mutex<Vec<String>>> = Arc::default();
        let happened = news.clone();
        thread::spawn(move || {
            for mut stream in server.incoming().flatten() {
                let (head, body) = request(&stream);
                let path = head.split(' ').nth(1).unwrap_or_default();
                let result = match path.strip_prefix(&format!("/bot{BOT_TOKEN}/")) {
                    Some("getMe") => r#"{"username": "test_keys_bot"}"#.into(),
                    Some("getUpdates") => format!("[{}]", happened.lock().unwrap().drain(..).collect::<Vec<_>>().join(",")),
                    Some(_) => r#"{"message_id": 5, "chat": {"id": 7}}"#.into(),
                    None => String::new(),
                };
                let answer = format!(r#"{{"ok": true, "result": {result}}}"#);
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
                let _ = sender.send(body);
            }
        });
        Ok(Telegram { port, sent, news })
    }

    fn happens(&self, what: &str) {
        let number = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
        self.news.lock().unwrap().push(format!(r#"{{"update_id": {number}, {what}}}"#));
    }

    /// Something the app sends with these words.
    fn message(&self, words: &str) -> Result<String> {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let body = self.sent.recv_timeout(left).map_err(|_| format!("FAIL Nothing on the phone said “{words}”."))?;
            if body.contains(words) {
                return Ok(body);
            }
        }
    }
}

/// What someone asks a web server for: its first lines, and the rest.
fn request(stream: &TcpStream) -> (String, String) {
    let mut head = String::new();
    let mut reader = BufReader::new(stream);
    while !head.ends_with("\r\n\r\n") && reader.read_line(&mut head).unwrap_or(0) > 0 {}
    let length = head.lines().find_map(|line| line.to_lowercase().strip_prefix("content-length: ")?.parse().ok()).unwrap_or(0);
    let mut body = vec![0; length];
    let _ = reader.read_exact(&mut body);
    (head, String::from_utf8_lossy(&body).into())
}

/// A web server that answers with whatever it was sent. It also gives tokens to whoever signs in.
fn echo() -> std::io::Result<(u16, Receiver<String>)> {
    let server = TcpListener::bind("127.0.0.1:0")?;
    let port = server.local_addr()?.port();
    let (sender, receiver) = channel();
    thread::spawn(move || {
        for mut stream in server.incoming().flatten() {
            let (head, _) = request(&stream);
            let answer = if head.starts_with("POST /token ") { TOKENS } else { &head };
            let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
            let _ = sender.send(head);
        }
    });
    Ok((port, receiver))
}

fn files(folder: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in fs::read_dir(folder).into_iter().flatten().flatten() {
        match entry.file_type() {
            Ok(kind) if kind.is_dir() => found.extend(files(&entry.path())),
            Ok(kind) if kind.is_file() => found.push(entry.path()),
            _ => {}
        }
    }
    found
}
