//! `akv`: how agents and scripts use Agent Key Vault.

mod doctor;
mod http;
mod mcp;
mod project;
mod run;
#[cfg(unix)]
mod share;
mod show;

use std::{
    fs::File,
    io::{IsTerminal, Read, Seek, Write},
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
    time::Duration,
};

use akv_core::{
    Error, Result, bail,
    browser::Spot,
    git, ipc,
    model::{Capability, Field, FieldKind, LARGEST_FILE, OAuth, Scopes, Verdict},
    oauth,
    otp::Otp,
    paths,
    project::wanted_field,
    proto::{Action, Call, Changes, CredentialRequest, Health, Op, Outcome, Reply, Save, Step, Summary, Task, TaskItem},
    scan, when,
};

const USAGE: &str = "\
akv: use the credentials in Agent Key Vault without seeing them.

FIND
  akv list [WORDS]... [--all] [--json]
      Entries you can use, one line each: what they're for, where they go and their fields. If only one
      has those words, it shows everything about it. Never shows values. In a project with an akv.json,
      only the ones it needs. --all shows the rest too.

  akv show ENTRY
      Everything about one entry: instructions, what you may do, documentation, scopes and examples.

  akv project [add ENTRY...]
      What the project in this folder needs from the vault, and how to ask for what's missing. It's in
      its akv.json, which has names and no values, so it can go with the code. Agents there only see
      those entries, and using any other always asks. add writes entries in it, or starts one.

USE
  akv plan --reason TEXT [--for 1h] [--uses 100] ENTRY=WHAT[,WHAT]...
      Asks for everything a task needs before it starts, so the user answers once. They can take things
      out, and it ends by itself. WHAT is read or write (web requests), run, code, edit, pull, push, ssh
      or sign. Deleting, new places and reading values always ask on their own.
      akv plan --reason 'Weekly report' Stripe=read Supabase=read,run

  akv http ENTRY METHOD URL [-H 'Name: value']... [-d DATA|@FILE|@-] [-F NAME=VALUE|NAME=@FILE]...
           [-o FILE] [-i] [--timeout SECONDS] [--save FIELD=path.in.json]...
      Makes a web request from the app, which adds the key if it knows how the service takes it:
      `akv show` says so. If it doesn't, write {{FIELD}} where a value goes, in the URL or a header.
      Basic auth: -H 'Authorization: Basic {{basic USER_FIELD:PASSWORD_FIELD}}'
      Signed token: -H 'Authorization: Bearer {{jwt}}', if `akv show` says the entry signs them.
      -F sends a form, with files of any size. -o saves the answer in a file.
      --save keeps part of a JSON answer as a field, such as a new token, without showing it.
      -i also prints the status and headers. Exits with 22 for a 4xx or 5xx answer.

  akv run [--fake] [-e ENTRY]... [--env-file FILE]... [--file FIELD]... -- COMMAND [ARGS]...
      Runs a command with each field as an environment variable. Values are hidden in its output.
      --fake gives it made-up values, and the app puts the real ones in its https requests. Each
      request needs the same permission as with `akv http`.
      --env-file reads a .env where values can be links: STRIPE_KEY=akv://Stripe/API_KEY
      Links in the environment it starts with work too. That's how an MCP server gets its keys:
      \"command\": \"akv\", \"args\": [\"run\", \"--\", \"npx\", \"stripe-mcp\"], \"env\": {\"STRIPE_KEY\": \"akv://Stripe/API_KEY\"}
      --file writes a field to a temporary file and sets the variable to its path. Certificates and
      other files always go like that.

  akv code ENTRY [FIELD]
      Prints the current one-time code.

  akv login ENTRY [--browser PORT] [--fill FIELD=SELECTOR]... [--no-submit]
      Logs in to a website in your browser: fills in the user name, the password and the one-time code,
      and presses the button at each step. Open the login page first. It has to be at one of the hosts of
      the entry, in Chrome or a relative started with --remote-debugging-port. If the app doesn't find
      it by itself, say its port. --fill puts a field where a CSS selector says, for odd pages and new
      accounts, and then you press the button. With --no-submit, too.

  akv get ENTRY FIELD
      Prints a value. Off unless the user allowed it for this entry.

  akv share SERVER [--install]
      Lets the agents of a server ask for what's in the vault, with the akv that's there, for as long as this
      runs: leave it in the background. SERVER is what you'd say to `ssh`. The user says yes to the server
      first, and then to each thing, except what they always allow to it. The values stay in this computer
      with `akv http` and `akv run --fake`. --install puts akv there, if it's Linux.

SAVE
  akv request ENTRY --field NAME[:text|:otp|:file][=HINT]... [--host HOST]... [--reason TEXT] [--url LINK]
      Asks the user to fill in credentials, and waits. Use it instead of asking for keys in the chat.

  akv request ENTRY --sign-in [SERVICE|ADDRESS] [--scope SCOPE]... [--host HOST]... [--reason TEXT]
      Asks the user to sign in with the browser (OAuth). The app keeps the tokens and renews them, and requests
      carry the one that works. SERVICE is google, microsoft, github, spotify and others. ADDRESS is for the ones
      that say how to sign in, such as MCP servers. For any other: --sign-in PAGE_WHERE_THEY_SAY_YES --token TOKEN_URL.
      With nothing after --sign-in, the user signs in again where the entry says, also to allow more scopes.

  akv set ENTRY FIELD [--generate [LENGTH]] [--text|--otp] [--file PATH] [--otp-image FILE]
           [--expires WHEN]
      Saves standard input, or a random value nobody sees:  gh auth token | akv set GitHub TOKEN
      --file saves a certificate or any other file under 512 KB.
      --otp-image reads the QR code of a one-time code from a picture.

  akv edit ENTRY [--description TEXT] [--instructions TEXT] [--docs LINK]... [--host HOST]...
           [--repo REPO]... [--scope 'NAME=read,write']... [--expires WHEN] [--delete-expired]
           [--careful] [--json TEXT|@FILE|@-]
      Describes an entry, or creates one. --repo says which code its SSH key is for: github.com/OWNER,
      or github.com/OWNER/CODE. Commits there use the text fields GIT_NAME and GIT_EMAIL, if it has them.
      --careful is for keys that move money: anything but reading asks. Only the user can undo it.
      --json also takes how to check it, renew it and sign with it. From the test, the app also learns
      how to put the key in other requests to that host:
      {\"test\": {\"url\": \"https://api.example.com/me\", \"headers\": {\"Authorization\": \"Bearer {{TOKEN}}\"}},
       \"renew\": {\"request\": {\"method\": \"POST\", \"url\": ..., \"body\": \"refresh_token={{REFRESH_TOKEN}}\"},
                 \"save\": {\"ACCESS_TOKEN\": \"access_token\"}, \"lasts\": \"expires_in\"},
       \"sign\": {\"key\": \"PRIVATE_KEY\", \"header\": {\"kid\": \"{{KEY_ID}}\"}, \"claims\": {\"iss\": \"{{TEAM_ID}}\"}}}

  akv organize [--rename ENTRY NAME]... [--move ENTRY VAULT]... [--delete ENTRY]... [--json TEXT|@FILE|@-]
      Gives entries other names, moves them to another vault or deletes them. The user decides about the
      whole plan at once, so put everything in it, with the names they have now. Links and names from
      before go on working. --json takes the plan as a list:
      [{\"action\": \"rename\", \"entry\": \"key1\", \"to\": \"Stripe test\"}, {\"action\": \"move\", \"entry\": \"Supabase\", \"to\": \"Work\"}]

  akv scan [PATH]... [--save|--save-all] [--only NAME]... [--vault VAULT] [--json]
      Looks for credentials in plain text on this computer (.env files, shell profiles, ~/.config, ~/.ssh, tools)
      and checks them with their own services. Shows names and places, never values.
      --save keeps the ones that still work. --save-all also keeps the ones that can't be checked.

  akv clean FILE [--vault VAULT]
      Moves the keys of a .env file to the vault and leaves links in their place. Also the ones that an agent
      has in its settings for its MCP servers (.mcp.json, ~/.claude.json, ~/.codex/config.toml and others), and
      akv starts those servers from then on. The user can undo it.

CHECK
  akv review [--all] [--json]
      What could be better in the entries you can use: refused by their service, expired, repeated, unused, without
      a host or a description, or with more permissions than you need. Changes nothing.

  akv test [ENTRY]... [--all] [--json]
      Checks that entries still work. If you name none, all of them, or the ones this project needs.

  akv renew ENTRY
      Gets a new temporary token now. It also happens by itself when the old one is about to expire.

  akv leaks [PATH]... [--staged] [--json]
      Looks for copies of the vault's own keys in plain text, here if you name no path. Shows places, never
      values. --staged looks at what the next commit adds. Exits with 1 if there are any.

  akv hook on|off
      Checks every commit on this computer, and stops the ones with a key in them. Needs git 2.54.

  akv why
      What happened the last times that Git or SSH asked the app for a key, and what to do if it failed.

  akv doctor [--json]
      What this computer lacks so that agents, Git and SSH get along with the vault: which agents are connected, if
      the terminal finds akv, which key and which author the code in this folder has, and settings that get in the
      way. Changes nothing. Exits with 1 if something is broken.

  akv wait ID
      Waits for an earlier request. Run it in the background to be told when it's answered.

  akv mcp
      Runs an MCP server on standard input and output.

ENTRY can be Entry or Vault/Entry. WHEN is 90m, 12h, 30d, 2027-01-31 or never.
--wait SECONDS changes how long to wait for the user (90).
Exit code 3 means the user hasn't answered yet: run `akv wait ID`, then repeat the command.
Prefer `akv http`: the value never leaves the app. Don't print or copy values.";

const STILL_WAITING: u8 = 3;

fn main() -> ExitCode {
    let mut arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut wait = 90;
    // Only before `--`, so it can't be confused with the command's own options.
    let end = arguments.iter().position(|a| a == "--").unwrap_or(arguments.len());
    if let Some(position) = arguments[..end].iter().position(|a| a == "--wait") {
        match arguments.get(position + 1).and_then(|s| s.parse().ok()) {
            Some(seconds) => wait = seconds,
            None => return report(Err(Error("--wait needs a number of seconds.".into()))),
        }
        arguments.drain(position..position + 2);
    }
    let mut arguments = arguments.into_iter();
    let command = arguments.next().unwrap_or_else(|| "help".into());
    let rest = Arguments(arguments.collect::<Vec<_>>().into_iter());
    report(match command.as_str() {
        "list" => list(rest, wait),
        "show" => rest.exactly("akv show ENTRY").and_then(|[name]| {
            print!("{}", show::entry(&find(&name, wait)?));
            Ok(0)
        }),
        "plan" => plan(rest, wait),
        "project" => project(rest, wait),
        "http" => http::http(rest, wait),
        "run" => run::run(rest, wait),
        "request" => request(rest, wait),
        "wait" => rest.exactly("akv wait ID").and_then(|[id]| message(&ask(Op::Wait { id }, wait)?)),
        "set" => set(rest, wait),
        "edit" => edit(rest, wait),
        "organize" => organize(rest, wait),
        "scan" => scan(rest, wait),
        "review" => review(rest, wait),
        "test" => test(rest, wait),
        "renew" => rest.exactly("akv renew ENTRY").and_then(|[entry]| message(&ask(Op::Renew { entry }, wait)?)),
        "code" => code(rest, wait),
        "login" => login(rest, wait),
        "get" => rest.exactly("akv get ENTRY FIELD").and_then(|[entry, field]| {
            std::io::stdout().write_all(&ask(Op::Get { entry, field }, wait)?.values.unwrap_or_default()[0].bytes())?;
            Ok(0)
        }),
        #[cfg(unix)]
        "share" => share::share(rest, wait),
        #[cfg(windows)]
        "share" => Err(Error("The vault can only be shared from macOS and Linux for now.".into())),
        "leaks" => leaks(rest, wait),
        "clean" => clean(rest, wait),
        "hook" => rest.exactly("akv hook on|off").and_then(|[state]| hook(&state)),
        "why" => rest.exactly("akv why").and_then(|[]| message(&ask(Op::Why, wait)?)),
        "doctor" => doctor(rest, wait),
        "mcp" => {
            mcp::serve();
            Ok(0)
        }
        // What Git says to whatever signs its commits, if that's this: `gpg.ssh.program`.
        "-Y" => keygen(rest),
        "help" | "-h" | "--help" => {
            println!("{USAGE}");
            Ok(0)
        }
        "version" | "-V" | "--version" => {
            println!("akv {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        other => Err(Error(format!("There's no “{other}” command. Run `akv help`."))),
    })
}

fn report(result: Result<u8>) -> ExitCode {
    let _ = std::io::stdout().flush();
    match result {
        Ok(code) => code.into(),
        Err(error) => {
            eprintln!("akv: {error}");
            // A pending request has its own code, so scripts can tell it from a refusal.
            if error.0.contains("`akv wait ") { STILL_WAITING.into() } else { ExitCode::FAILURE }
        }
    }
}

pub struct Arguments(std::vec::IntoIter<String>);

impl Arguments {
    fn next(&mut self) -> Option<String> {
        self.0.next()
    }

    fn value(&mut self, option: &str) -> Result<String> {
        self.next().ok_or_else(|| Error(format!("{option} needs a value.")))
    }

    /// What comes next, unless it's another option.
    fn optional(&mut self) -> String {
        if self.0.as_slice().first().is_some_and(|next| !next.starts_with('-')) { self.next().unwrap_or_default() } else { String::new() }
    }

    /// Whatever comes after the options.
    fn rest(self) -> Result<Vec<String>> {
        let rest: Vec<_> = self.0.collect();
        match rest.iter().find(|a| a.starts_with('-')) {
            Some(option) => bail!("Unknown option {option}."),
            None => Ok(rest),
        }
    }

    fn take(&mut self, option: &str) -> bool {
        let all: Vec<_> = self.0.by_ref().collect();
        let has = all.iter().any(|a| a == option);
        self.0 = all.into_iter().filter(|a| a != option).collect::<Vec<_>>().into_iter();
        has
    }

    fn exactly<const N: usize>(self, usage: &str) -> Result<[String; N]> {
        self.0.collect::<Vec<_>>().try_into().map_err(|_| Error(format!("Usage: {usage}")))
    }
}

fn connect() -> Result<ipc::Stream> {
    let endpoint = paths::endpoint(&paths::home());
    if let Ok(stream) = ipc::connect(&endpoint) {
        return Ok(stream);
    }
    #[cfg(unix)]
    if let Some(stream) = share::connect() {
        return Ok(stream);
    }
    let missing = || {
        let here = "Agent Key Vault isn't running. Ask the user to open it.";
        Error(format!("{here} If it's in another computer, they can share it with this one from there: `akv share SERVER`."))
    };
    start_app().ok_or_else(missing)?;
    let mut tries = (0..100).map(|_| std::thread::sleep(Duration::from_millis(100)));
    tries.find_map(|_| ipc::connect(&endpoint).ok()).ok_or_else(missing)
}

/// Sends a request to the app, starting it if needed.
pub fn call(op: Op, wait: u64) -> Result<Reply> {
    call_with(op, wait, None).map(|(reply, _)| reply)
}

/// `file` is what the request takes with it. The connection is for what comes after the reply.
pub fn call_with(op: Op, wait: u64, mut file: Option<&mut File>) -> Result<(Reply, ipc::Stream)> {
    let stream = connect()?;
    let call = Call { project: project::here()?, ..Call::new(op, wait) };
    let _ = ipc::write(&stream, &call); // If the app turned us away, its reply says why.
    let mut reply: Reply = ipc::read(&stream)?;
    if reply.is_ready {
        let file = file.as_mut().ok_or_else(|| Error("The app wants a file, and there's none.".into()))?;
        file.rewind()?;
        ipc::send(&stream, file)?;
        reply = ipc::read(&stream)?;
    }
    if let Some(error) = reply.error {
        return Err(Error(error));
    }
    // Whoever is looking at this terminal can read it now. An agent has to say it first.
    if let (Some(number), Some(id), true) = (reply.number, &reply.pending, std::io::stderr().is_terminal()) {
        eprintln!("akv: choose {number} in Agent Key Vault.");
        let (answer, stream) = call_with(Op::Wait { id: id.clone() }, wait, None)?;
        return if answer.pending.is_some() { Ok((answer, stream)) } else { call_with(call.op, wait, file) };
    }
    Ok((reply, stream))
}

/// Like [`call`], but a request the person hasn't answered yet is an error that says what to do.
fn ask(op: Op, wait: u64) -> Result<Reply> {
    ask_with(op, wait, None).map(|(reply, _)| reply)
}

pub fn ask_with(op: Op, wait: u64, file: Option<&mut File>) -> Result<(Reply, ipc::Stream)> {
    let (reply, stream) = call_with(op, wait, file)?;
    match &reply.pending {
        Some(id) => bail!("{} Run `akv wait {id}`, then repeat this command.", reply.message.unwrap_or_default()),
        None => Ok((reply, stream)),
    }
}

/// Signs with a key of the vault: the system's own `ssh-keygen` does everything except that.
fn keygen(arguments: Arguments) -> Result<u8> {
    let system = PathBuf::from(r"C:\Windows\System32\OpenSSH\ssh-keygen.exe");
    let program = if cfg!(windows) && system.exists() { system } else { "ssh-keygen".into() };
    let mut command = Command::new(program);
    let arguments: Vec<_> = arguments.0.collect();
    let is_signing = arguments.first().is_some_and(|a| a == "sign");
    command.arg("-Y").args(arguments).env("SSH_AUTH_SOCK", paths::ssh_endpoint(&paths::home()));
    let status = command.status().map_err(|e| Error(format!("Couldn't run ssh-keygen: {e}")))?;
    if !status.success() && is_signing {
        eprintln!("akv: to sign with a key in the vault, turn on “Git and SSH use the keys in the vault” in the app's settings.");
    }
    Ok(status.code().unwrap_or(1) as u8)
}

fn start_app() -> Option<()> {
    if paths::overridden().is_some() {
        return None;
    }
    let tool = std::env::current_exe().ok()?.canonicalize().ok()?;
    let folder = tool.parent()?;
    let mut command = if cfg!(target_os = "macos") {
        let mut open = Command::new("/usr/bin/open");
        open.arg("-g").arg(folder.parent()?.parent().filter(|p| p.extension().is_some_and(|e| e == "app"))?).args(["--args", "--hidden"]);
        open
    } else {
        let program: PathBuf = folder.join(format!("agent-key-vault{}", std::env::consts::EXE_SUFFIX));
        let mut app = Command::new(program.is_file().then_some(program)?);
        app.arg("--hidden");
        app
    };
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().ok().map(|_| ())
}

fn review(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (json, all) = (arguments.take("--json"), arguments.take("--all"));
    let [] = arguments.exactly("akv review [--all] [--json]")?;
    let reply = ask(Op::Review { all }, wait)?;
    if json {
        println!("{}", serde_json::json!({ "findings": reply.findings, "lockedVaults": reply.locked }));
    } else {
        print!("{}{}", show::findings(&reply), show::left_out(&reply, "`akv review --all`"));
    }
    Ok(0)
}

fn doctor(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let json = arguments.take("--json");
    let [] = arguments.exactly("akv doctor [--json]")?;
    let checks = doctor::look(wait);
    if json {
        println!("{}", serde_json::json!(checks));
    } else {
        print!("{}", show::checks(&checks));
    }
    Ok(u8::from(checks.iter().any(|check| check.health == Health::Broken)))
}

fn project(arguments: Arguments, wait: u64) -> Result<u8> {
    match &arguments.rest()?[..] {
        [] => {
            let (text, is_ready) = project::state(wait)?;
            print!("{text}");
            Ok(u8::from(!is_ready))
        }
        [first, names @ ..] if first == "add" && !names.is_empty() => {
            println!("{}", project::add(names, wait)?);
            Ok(0)
        }
        _ => bail!("Usage: akv project [add ENTRY...]"),
    }
}

fn message(reply: &Reply) -> Result<u8> {
    println!("{}", reply.message.as_deref().unwrap_or("Done."));
    Ok(0)
}

fn list(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (json, all) = (arguments.take("--json"), arguments.take("--all"));
    let search = arguments.rest()?.join(" ");
    let reply = ask(Op::List { search: search.clone(), all }, wait)?;
    if json {
        println!("{}", serde_json::json!({ "entries": reply.entries, "lockedVaults": reply.locked }));
    } else {
        print!("{}", show::entries(&reply, &search, "read `akv show ENTRY`", "`akv list --all`"));
    }
    Ok(0)
}

/// Everything agents may know about one entry.
pub fn find(name: &str, wait: u64) -> Result<Summary> {
    one_of(&ask(Op::List { search: String::new(), all: true }, wait)?, name)
}

fn one_of(reply: &Reply, name: &str) -> Result<Summary> {
    let is_it = |e: &&Summary| e.name.eq_ignore_ascii_case(name.trim()) || format!("{}/{}", e.vault, e.name).eq_ignore_ascii_case(name.trim());
    let mut found: Vec<_> = reply.entries.iter().flatten().filter(is_it).cloned().collect();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 if reply.locked.is_empty() => bail!("There's no entry named “{name}”. Run `akv list`."),
        0 => bail!("There's no entry named “{name}” in the open vaults. Locked: {}.", reply.locked.join(", ")),
        _ => bail!("Several vaults have “{name}”. Say which: {}.", found.iter().map(|e| format!("{}/{}", e.vault, e.name)).collect::<Vec<_>>().join(", ")),
    }
}

fn test(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (json, all) = (arguments.take("--json"), arguments.take("--all"));
    let mut reply = ask(Op::Test { entries: arguments.rest()?, all }, wait)?;
    let outcomes = reply.outcomes.take().unwrap_or_default();
    report_outcomes(&outcomes, json);
    eprint!("{}", show::left_out(&reply, "`akv test --all`"));
    Ok(if outcomes.iter().any(|o| o.verdict == Verdict::Fails) { 1 } else { 0 })
}

fn report_outcomes(outcomes: &[Outcome], json: bool) {
    if json {
        println!("{}", serde_json::json!(outcomes));
    } else {
        print!("{}", show::outcomes(outcomes));
    }
}

/// Looks for credentials in plain text and hands them to the app, which checks and saves them.
/// Returns the outcomes and anything else worth saying.
pub fn look(paths: &[PathBuf], only: &[String], vault: Option<String>, save: Save, wait: u64) -> Result<(Reply, String)> {
    #[allow(deprecated)] // It's right on every system since Rust 1.85.
    let home = std::env::home_dir().ok_or_else(|| Error("Couldn't find your home folder.".into()))?;
    if let Some(missing) = paths.iter().find(|p| !p.exists()) {
        bail!("There's no {}.", missing.display());
    }
    let started = std::time::Instant::now();
    let mut looked = scan::look(paths, &home, std::env::vars());
    if !only.is_empty() {
        looked.found.retain(|f| only.iter().any(|name| name.eq_ignore_ascii_case(&f.name)));
    }
    let mut notes = String::new();
    if looked.ran_out_of_time {
        notes += "There were too many files, so it stopped early. Name the folders to look in.\n";
    }
    if !looked.skipped.is_empty() {
        notes += &format!("Not searched, because the system would ask the user: {}. Name them to include them.\n", looked.skipped.join(", "));
    }
    if looked.found.is_empty() {
        return Ok((Reply { outcomes: Some(vec![]), ..Default::default() }, format!("Found nothing in plain text.\n{notes}")));
    }
    let reply = call(Op::Import { vault, found: looked.found, save }, wait.saturating_sub(started.elapsed().as_secs()))?;
    if save != Save::Nothing && reply.pending.is_none() {
        notes += "The original files haven't been touched. `akv clean FILE` puts links in a .env, and in what an agent starts its MCP servers with.\n";
    }
    Ok((reply, notes))
}

fn scan(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut paths, mut only, mut vault, mut save, mut json) = (vec![], vec![], None, Save::Nothing, false);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--save" => save = Save::Working,
            "--save-all" => save = Save::Unrefused,
            "--only" => only.push(arguments.value("--only")?),
            "--vault" => vault = Some(arguments.value("--vault")?),
            "--json" => json = true,
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            path => paths.push(PathBuf::from(path)),
        }
    }
    let (reply, notes) = look(&paths, &only, vault, save, wait)?;
    if let Some(id) = reply.pending {
        bail!("{} Run `akv wait {id}`, then repeat this command.", reply.message.unwrap_or_default());
    }
    report_outcomes(&reply.outcomes.unwrap_or_default(), json);
    eprint!("{notes}");
    Ok(0)
}

/// Looks for copies of the vault's keys in these folders, which need whole paths because the app has its own folder.
pub fn leaks_op(paths: Vec<String>) -> Result<Op> {
    let whole = |path: &String| {
        // Windows adds a prefix that nobody would recognize.
        let found = if cfg!(windows) { std::path::absolute(path).and_then(|p| p.metadata().map(|_| p)) } else { std::fs::canonicalize(path) };
        found.map_err(|_| Error(format!("There's no {path}.")))
    };
    Ok(Op::Leaks { paths: paths.iter().map(whole).collect::<Result<_>>()?, pieces: vec![], is_commit: false })
}

fn leaks(mut arguments: Arguments, wait: u64) -> Result<u8> {
    if arguments.take("--commit") {
        return Ok(check_commit());
    }
    let (json, staged) = (arguments.take("--json"), arguments.take("--staged"));
    let mut paths = arguments.rest()?;
    let op = if staged {
        let (pieces, is_cut) = git::staged()?;
        if is_cut {
            eprintln!("akv: there's too much in this commit, so only the first part was checked.");
        }
        if pieces.is_empty() {
            println!("{}", if json { "[]" } else { "Nothing is staged." });
            return Ok(0);
        }
        Op::Leaks { paths: vec![], pieces, is_commit: false }
    } else {
        if paths.is_empty() {
            paths.push(".".into());
        }
        leaks_op(paths)?
    };
    let reply = ask(op, wait)?;
    let found = reply.leaks.unwrap_or_default();
    if json {
        println!("{}", serde_json::json!(found));
    } else {
        print!("{}", show::leaks(&found));
    }
    if let Some(message) = reply.message {
        eprintln!("akv: {message}");
    }
    Ok(u8::from(!found.is_empty()))
}

/// What git runs before a commit. Whatever goes wrong, the only thing that stops one is a key.
fn check_commit() -> u8 {
    const LONGEST: Duration = Duration::from_secs(10);
    let Ok((pieces, is_cut)) = git::staged() else { return 0 };
    if is_cut {
        eprintln!("There's too much in this commit, so Agent Key Vault only looked for keys in part of it.");
    }
    if pieces.is_empty() {
        return 0;
    }
    let (sender, answer) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let reply = ipc::connect(&paths::endpoint(&paths::home())).ok().and_then(|stream| {
            ipc::write(&stream, &Call::new(Op::Leaks { paths: vec![], pieces, is_commit: true }, 0)).ok()?;
            ipc::read::<Reply>(&stream).ok()?.leaks
        });
        let _ = sender.send(reply);
    });
    match answer.recv_timeout(LONGEST).ok().flatten() {
        None => eprintln!("Agent Key Vault is closed or locked, so nobody checked if this commit has a key in it."),
        Some(found) if found.is_empty() => {}
        Some(found) => {
            eprint!("Agent Key Vault stopped this commit, because it has a key in it.\n{}", show::leaks(&found));
            eprintln!("If it's fine, commit with --no-verify.");
            return 1;
        }
    }
    0
}

fn clean(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut file, mut vault) = (None, None);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--vault" => vault = Some(arguments.value("--vault")?),
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ if file.is_none() => file = Some(argument),
            _ => bail!("Name one file at a time."),
        }
    }
    message(&ask(clean_op(&file.ok_or_else(|| Error("Usage: akv clean FILE [--vault VAULT]".into()))?, vault)?, wait)?)
}

pub fn clean_op(file: &str, vault: Option<String>) -> Result<Op> {
    let path = std::path::absolute(file).map_err(|e| Error(format!("Couldn't find {file}: {e}")))?;
    Ok(Op::Clean { path, vault })
}

fn hook(state: &str) -> Result<u8> {
    let (user, tool) = (paths::user(), std::env::current_exe()?.canonicalize()?);
    match state {
        "on" => {
            git::set_hook(&user, &tool, true)?;
            println!("Every commit on this computer is checked now. Turn it off with `akv hook off`.");
        }
        "off" => {
            git::set_hook(&user, &tool, false)?;
            println!("Commits aren't checked any more.");
        }
        _ => bail!("Usage: akv hook on|off"),
    }
    Ok(0)
}

/// Asks for a one-time code, and makes sure it isn't used to read something else.
pub fn code_op(entry: String, field: String, wait: u64) -> Result<Op> {
    if !field.is_empty() && !find(&entry, wait)?.fields.iter().any(|f| f.name == field && f.kind == FieldKind::Otp) {
        bail!("{field} isn't a one-time code of “{entry}”.");
    }
    Ok(Op::Get { entry, field })
}

fn code(arguments: Arguments, wait: u64) -> Result<u8> {
    let mut names = arguments.rest()?.into_iter();
    let (Some(entry), field, None) = (names.next(), names.next().unwrap_or_default(), names.next()) else { bail!("Usage: akv code ENTRY [FIELD]") };
    let reply = ask(code_op(entry, field, wait)?, wait)?;
    println!("{}", reply.values.unwrap_or_default()[0].value);
    if let Some(message) = reply.message {
        eprintln!("akv: {message}");
    }
    Ok(0)
}

fn login(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut names, mut browser, mut spots, mut stay) = (Vec::new(), String::new(), Vec::new(), false);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--browser" => browser = arguments.value("--browser")?,
            "--fill" => {
                let text = arguments.value("--fill")?;
                let (field, selector) = text.split_once('=').ok_or_else(|| Error("--fill takes FIELD=CSS_SELECTOR.".into()))?;
                spots.push(Spot { field: field.into(), selector: selector.into() });
            }
            "--no-submit" => stay = true,
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ => names.push(argument),
        }
    }
    let [entry] = names.try_into().map_err(|_| Error("Usage: akv login ENTRY [--browser PORT] [--fill FIELD=SELECTOR]... [--no-submit]".into()))?;
    message(&ask(Op::Login { entry, browser, spots, stay }, wait)?)
}

/// `Customers=read,write`, or just `Customers`.
fn scope(text: &str) -> (String, Vec<String>) {
    let (name, has) = text.split_once('=').unwrap_or((text, ""));
    (name.into(), has.split(',').filter(|h| !h.trim().is_empty()).map(String::from).collect())
}

fn edit(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut entry, mut docs, mut scopes) = (None, Vec::new(), Vec::new());
    let mut changes = Changes::default();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--json" => changes = changes.or(serde_json::from_str(&json_text(&mut arguments)?).map_err(not_valid)?),
            "--description" => changes.description = Some(arguments.value("--description")?),
            "--instructions" => changes.instructions = Some(arguments.value("--instructions")?),
            "--docs" => docs.push(arguments.value("--docs")?),
            "--host" => changes.hosts.push(arguments.value("--host")?),
            "--repo" => changes.repos.push(arguments.value("--repo")?),
            "--scope" => scopes.push(scope(&arguments.value("--scope")?)),
            "--expires" => changes.expires = Some(when::parse(&arguments.value("--expires")?)?),
            "--delete-expired" => changes.delete_expired = Some(true),
            "--careful" => changes.careful = Some(true),
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ if entry.is_none() => entry = Some(argument),
            _ => bail!("Name one entry at a time."),
        }
    }
    if !docs.is_empty() {
        changes.docs = Some(docs);
    }
    if !scopes.is_empty() {
        changes.scopes = Some(Scopes::new(scopes));
    }
    let entry = entry.ok_or_else(|| Error("Usage: akv edit ENTRY [--description TEXT]...".into()))?;
    message(&ask(Op::Edit { entry, changes: Box::new(changes) }, wait)?)
}

/// The person decides about all of it at once, so nothing is sent until the whole plan is known.
fn organize(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let mut steps = Vec::new();
    while let Some(argument) = arguments.next() {
        let action = match argument.as_str() {
            "--json" => {
                steps.extend(serde_json::from_str::<Vec<Step>>(&json_text(&mut arguments)?).map_err(not_valid)?);
                continue;
            }
            "--rename" => Action::Rename,
            "--move" => Action::Move,
            "--delete" => Action::Delete,
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            other => bail!("What should happen to “{other}”? Put --rename, --move or --delete before it."),
        };
        let entry = arguments.value(&argument)?;
        let to = match action {
            Action::Delete => String::new(),
            // Without it, the next option would be its name.
            _ => arguments.next().filter(|to| !to.starts_with("--")).ok_or_else(|| Error(format!("{argument} “{entry}” to what? Put it after the entry.")))?,
        };
        steps.push(Step { action, entry, to });
    }
    message(&ask(Op::Organize { steps }, wait)?)
}

/// Everything a task needs, asked at once.
fn plan(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let mut task = Task::default();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--reason" => task.reason = arguments.value("--reason")?,
            "--for" => task.minutes = when::minutes(&arguments.value("--for")?)?,
            "--uses" => task.uses = arguments.value("--uses")?.parse().map_err(|_| Error("--uses needs a number.".into()))?,
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            // The name of an entry can have an = too.
            _ => {
                let (entry, words) = argument.rsplit_once('=').ok_or_else(|| Error(format!("What for? Say it like this: '{argument}=read,run'")))?;
                let capabilities = words.split(',').map(Capability::from_word).collect::<Result<_>>()?;
                task.items.push(TaskItem { entry: entry.into(), capabilities });
            }
        }
    }
    message(&ask(Op::Plan(task), wait)?)
}

/// What comes after `--json`: the text itself, `@FILE`, or `@-` for standard input.
fn json_text(arguments: &mut Arguments) -> Result<String> {
    let text = arguments.value("--json")?;
    match text.strip_prefix('@') {
        Some("-") => Ok(String::from_utf8_lossy(&read_input()?).into_owned()),
        Some(path) => std::fs::read_to_string(path).map_err(|e| Error(format!("Couldn't read {path}: {e}"))),
        None => Ok(text),
    }
}

fn not_valid(error: serde_json::Error) -> Error {
    Error(format!("That JSON isn't valid: {error}"))
}

fn read_input() -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn request(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let mut wanted = CredentialRequest::default();
    let (mut place, mut token, mut scopes) = (None, String::new(), Vec::new());
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--sign-in" => place = Some(arguments.optional()),
            "--token" => token = arguments.value("--token")?,
            "--scope" => scopes.push(arguments.value("--scope")?),
            "--field" => wanted.fields.push(wanted_field(&arguments.value("--field")?)?),
            "--host" => wanted.hosts.push(arguments.value("--host")?),
            "--reason" => wanted.reason = arguments.value("--reason")?,
            "--url" => wanted.url = arguments.value("--url")?,
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ if wanted.entry.is_empty() => wanted.entry = argument,
            _ => bail!("Name one entry at a time."),
        }
    }
    if place.is_none() && !(token.is_empty() && scopes.is_empty()) {
        bail!("--scope and --token go with --sign-in.");
    }
    wanted.oauth = place.map(|place| sign_in(&place, &token, scopes)).transpose()?;
    if let Some(service) = wanted.oauth.as_ref().map(|oauth| &oauth.service).filter(|_| wanted.entry.is_empty()) {
        wanted.entry = service.clone();
    }
    let reminder = project::reminder(&wanted.entry);
    let what = if wanted.oauth.is_some() { "signed in" } else { "filled it in" };
    let reply = call(Op::Request(wanted), wait)?;
    if let Some(id) = reply.pending {
        bail!("The user hasn't {what} yet. Run `akv wait {id}` to keep waiting.{reminder}");
    }
    message(&Reply { message: reply.message.map(|message| message + &reminder), ..Default::default() })
}

/// Where the user signs in: a service that the app knows, the page where they say yes, or an address that says how. Nothing
/// if it's where the entry says.
pub fn sign_in(place: &str, token: &str, scopes: Vec<String>) -> Result<OAuth> {
    let oauth = match place {
        _ if !token.is_empty() => OAuth { authorize: place.into(), token: token.into(), ..Default::default() },
        place if place.contains(['.', ':']) => oauth::discover(place)?,
        // The app has its own way to write its name.
        name => OAuth { service: oauth::named(name).map_or(name, |provider| provider.name).into(), ..Default::default() },
    };
    Ok(if scopes.is_empty() { oauth } else { OAuth { scopes, ..oauth } })
}

fn set(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut positional, mut length, mut generate, mut kind) = (Vec::new(), None, false, FieldKind::Secret);
    let (mut picture, mut file, mut expires) = (None, None, 0);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--generate" => generate = true,
            "--text" => kind = FieldKind::Text,
            "--otp" => kind = FieldKind::Otp,
            "--otp-image" => (picture, kind) = (Some(arguments.value("--otp-image")?), FieldKind::Otp),
            "--file" => (file, kind) = (Some(arguments.value("--file")?), FieldKind::File),
            "--expires" => expires = when::parse(&arguments.value("--expires")?)?,
            number if generate && length.is_none() && positional.len() == 2 && number.parse::<usize>().is_ok() => length = number.parse().ok(),
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ => positional.push(argument),
        }
    }
    let [entry, field] = <[String; 2]>::try_from(positional).map_err(|_| Error("Usage: akv set ENTRY FIELD [--generate [LENGTH]]".into()))?;
    let mut name = String::new();
    let value = if generate {
        None
    } else if let Some(path) = file {
        let contents = std::fs::read(&path).map_err(|e| Error(format!("Couldn't read {path}: {e}")))?;
        if contents.len() > LARGEST_FILE {
            bail!("{path} is larger than {} KB. The vault is for keys and certificates.", LARGEST_FILE / 1024);
        }
        let file = Field::file(&field, &path, &contents);
        name = file.file.clone();
        Some(file.value.clone())
    } else if let Some(path) = picture {
        let bytes = std::fs::read(&path).map_err(|e| Error(format!("Couldn't read {path}: {e}")))?;
        match &Otp::from_image(&bytes)?[..] {
            [one] => Some(one.link()),
            all => bail!("That picture has {} codes. Ask the user to add them in the app.", all.len()),
        }
    } else {
        let text = String::from_utf8(read_input()?).map_err(|_| Error("The value isn't text.".into()))?;
        // Commands end their output with a line break that isn't part of the value.
        Some(text.strip_suffix('\n').map(|t| t.strip_suffix('\r').unwrap_or(t)).unwrap_or(&text).to_string())
    };
    message(&ask(Op::Set { entry, field, value, length, kind, expires, file: name }, wait)?)
}
