//! `akv`: how agents and scripts use Agent Key Vault.

mod mcp;
mod run;
mod show;

use std::{
    collections::BTreeMap,
    io::{IsTerminal, Read, Write},
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
    time::Duration,
};

use akv_core::{
    Error, Result, bail, git, ipc,
    model::{FieldKind, Scopes, Verdict},
    otp::Otp,
    paths,
    proto::{Call, Changes, CredentialRequest, HttpRequest, Op, Outcome, Reply, Save, Summary, WantedField},
    scan, when,
};

const USAGE: &str = "\
akv: use the credentials in Agent Key Vault without seeing them.

FIND
  akv list [WORDS]... [--json]
      Entries you can use, with what they're for, their fields and what you may do. Never shows values.

  akv show ENTRY
      Everything about one entry: instructions, documentation, scopes and examples.

USE
  akv http ENTRY METHOD URL [-H 'Name: value']... [-d DATA|@FILE|@-] [-i] [--save FIELD=path.in.json]...
      Makes a web request from the app. Write {{FIELD}} where a value goes, in the URL or a header.
      Basic auth: -H 'Authorization: Basic {{basic USER_FIELD:PASSWORD_FIELD}}'
      --save keeps part of a JSON answer as a field, such as a new token, without showing it.
      -i also prints the status and headers. Exits with 22 for a 4xx or 5xx answer.

  akv run [-e ENTRY]... [--env-file FILE]... [--file FIELD]... -- COMMAND [ARGS]...
      Runs a command with each field as an environment variable. Values are hidden in its output.
      --env-file reads a .env where values can be links: STRIPE_KEY=akv://Stripe/API_KEY
      --file writes a field to a temporary file and sets the variable to its path.

  akv code ENTRY [FIELD]
      Prints the current one-time code.

  akv get ENTRY FIELD
      Prints a value. Off unless the user allowed it for this entry.

SAVE
  akv request ENTRY --field NAME[:text|:otp][=HINT]... [--host HOST]... [--reason TEXT] [--url LINK]
      Asks the user to fill in credentials, and waits. Use it instead of asking for keys in the chat.

  akv set ENTRY FIELD [--generate [LENGTH]] [--text|--otp] [--otp-image FILE] [--expires WHEN]
      Saves standard input, or a random value nobody sees:  gh auth token | akv set GitHub TOKEN
      --otp-image reads the QR code of a one-time code from a picture.

  akv edit ENTRY [--description TEXT] [--instructions TEXT] [--docs LINK]... [--host HOST]...
           [--scope 'NAME=read,write']... [--expires WHEN] [--delete-expired] [--json TEXT|@FILE|@-]
      Describes an entry, or creates one. --json also takes how to check it and how to renew it:
      {\"test\": {\"url\": \"https://api.example.com/me\", \"headers\": {\"Authorization\": \"Bearer {{TOKEN}}\"}},
       \"renew\": {\"request\": {\"method\": \"POST\", \"url\": ..., \"body\": \"refresh_token={{REFRESH_TOKEN}}\"},
                 \"save\": {\"ACCESS_TOKEN\": \"access_token\"}, \"lasts\": \"expires_in\"}}

  akv scan [PATH]... [--save|--save-all] [--only NAME]... [--vault VAULT] [--json]
      Looks for credentials in plain text on this computer (.env files, shell profiles, ~/.config, tools)
      and checks them with their own services. Shows names and places, never values.
      --save keeps the ones that still work. --save-all also keeps the ones that can't be checked.

  akv clean FILE [--vault VAULT]
      Moves the keys of a .env file to the vault and leaves links in their place. The user can undo it.

CHECK
  akv test [ENTRY]... [--json]
      Checks that entries still work. All of them, if you name none.

  akv renew ENTRY
      Gets a new temporary token now. It also happens by itself when the old one is about to expire.

  akv leaks [PATH]... [--staged] [--json]
      Looks for copies of the vault's own keys in plain text, here if you name no path. Shows places, never
      values. --staged looks at what the next commit adds. Exits with 1 if there are any.

  akv hook on|off
      Checks every commit on this computer, and stops the ones with a key in them. Needs git 2.54.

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
        "http" => http(rest, wait),
        "run" => run::run(rest, wait),
        "request" => request(rest, wait),
        "wait" => rest.exactly("akv wait ID").and_then(|[id]| message(&ask(Op::Wait { id }, wait)?)),
        "set" => set(rest, wait),
        "edit" => edit(rest, wait),
        "scan" => scan(rest, wait),
        "test" => test(rest, wait),
        "renew" => rest.exactly("akv renew ENTRY").and_then(|[entry]| message(&ask(Op::Renew { entry }, wait)?)),
        "code" => code(rest, wait),
        "get" => rest.exactly("akv get ENTRY FIELD").and_then(|[entry, field]| {
            print!("{}", ask(Op::Get { entry, field }, wait)?.values.unwrap_or_default()[0].value);
            Ok(0)
        }),
        "leaks" => leaks(rest, wait),
        "clean" => clean(rest, wait),
        "hook" => rest.exactly("akv hook on|off").and_then(|[state]| hook(&state)),
        "mcp" => {
            mcp::serve();
            Ok(0)
        }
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

/// Sends a request to the app, starting it if needed.
pub fn call(op: Op, wait: u64) -> Result<Reply> {
    let endpoint = paths::endpoint(&paths::home());
    let mut stream = match ipc::connect(&endpoint) {
        Ok(stream) => stream,
        Err(_) => {
            let missing = || Error("Agent Key Vault isn't running. Ask the user to open it.".into());
            start_app().ok_or_else(missing)?;
            (0..100)
                .find_map(|_| {
                    std::thread::sleep(Duration::from_millis(100));
                    ipc::connect(&endpoint).ok()
                })
                .ok_or_else(missing)?
        }
    };
    let call = Call { op, wait };
    let _ = ipc::write(&mut stream, &call); // If the app turned us away, its reply says why.
    let reply: Reply = ipc::read(&mut stream)?;
    match (reply.error, reply.number, &reply.pending) {
        (Some(error), ..) => Err(Error(error)),
        // Whoever is looking at this terminal can read it now. An agent has to say it first.
        (None, Some(number), Some(id)) if std::io::stderr().is_terminal() => {
            eprintln!("akv: choose {number} in Agent Key Vault.");
            let answer = self::call(Op::Wait { id: id.clone() }, wait)?;
            if answer.pending.is_some() { Ok(answer) } else { self::call(call.op, wait) }
        }
        (error, ..) => Ok(Reply { error, ..reply }),
    }
}

/// Like [`call`], but a request the person hasn't answered yet is an error that says what to do.
fn ask(op: Op, wait: u64) -> Result<Reply> {
    let reply = call(op, wait)?;
    match &reply.pending {
        Some(id) => bail!("{} Run `akv wait {id}`, then repeat this command.", reply.message.unwrap_or_default()),
        None => Ok(reply),
    }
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

fn message(reply: &Reply) -> Result<u8> {
    println!("{}", reply.message.as_deref().unwrap_or("Done."));
    Ok(0)
}

fn list(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let json = arguments.take("--json");
    let search = arguments.rest()?.join(" ");
    let reply = ask(Op::List { search: search.clone() }, wait)?;
    if json {
        println!("{}", serde_json::json!({ "entries": reply.entries, "lockedVaults": reply.locked }));
    } else {
        print!("{}", show::entries(&reply, &search));
    }
    Ok(0)
}

/// Everything agents may know about one entry.
pub fn find(name: &str, wait: u64) -> Result<Summary> {
    let reply = ask(Op::List { search: String::new() }, wait)?;
    let is_it = |e: &Summary| e.name.eq_ignore_ascii_case(name.trim()) || format!("{}/{}", e.vault, e.name).eq_ignore_ascii_case(name.trim());
    let mut found: Vec<_> = reply.entries.unwrap_or_default().into_iter().filter(is_it).collect();
    match found.len() {
        1 => Ok(found.remove(0)),
        0 if reply.locked.is_empty() => bail!("There's no entry named “{name}”. Run `akv list`."),
        0 => bail!("There's no entry named “{name}” in the open vaults. Locked: {}.", reply.locked.join(", ")),
        _ => bail!("Several vaults have “{name}”. Say which: {}.", found.iter().map(|e| format!("{}/{}", e.vault, e.name)).collect::<Vec<_>>().join(", ")),
    }
}

fn test(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let json = arguments.take("--json");
    let outcomes = ask(Op::Test { entries: arguments.rest()? }, wait)?.outcomes.unwrap_or_default();
    report_outcomes(&outcomes, json);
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
        notes += "The original files haven't been touched. In a .env, a value can become a link: NAME=akv://Entry/FIELD\n";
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
        let reply = ipc::connect(&paths::endpoint(&paths::home())).ok().and_then(|mut stream| {
            ipc::write(&mut stream, &Call { op: Op::Leaks { paths: vec![], pieces, is_commit: true }, wait: 0 }).ok()?;
            ipc::read::<Reply>(&mut stream).ok()?.leaks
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
    let tool = std::env::current_exe()?.canonicalize()?;
    match state {
        "on" => {
            git::set_hook(&tool, true)?;
            println!("Every commit on this computer is checked now. Turn it off with `akv hook off`.");
        }
        "off" => {
            git::set_hook(&tool, false)?;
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
            "--json" => {
                let text = arguments.value("--json")?;
                let text = match text.strip_prefix('@') {
                    Some("-") => String::from_utf8_lossy(&read_input()?).into_owned(),
                    Some(path) => std::fs::read_to_string(path).map_err(|e| Error(format!("Couldn't read {path}: {e}")))?,
                    None => text,
                };
                let json: Changes = serde_json::from_str(&text).map_err(|e| Error(format!("That JSON isn't valid: {e}")))?;
                changes = changes.or(json);
            }
            "--description" => changes.description = Some(arguments.value("--description")?),
            "--instructions" => changes.instructions = Some(arguments.value("--instructions")?),
            "--docs" => docs.push(arguments.value("--docs")?),
            "--host" => changes.hosts.push(arguments.value("--host")?),
            "--scope" => scopes.push(scope(&arguments.value("--scope")?)),
            "--expires" => changes.expires = Some(when::parse(&arguments.value("--expires")?)?),
            "--delete-expired" => changes.delete_expired = Some(true),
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

fn read_input() -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::io::stdin().read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn http(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut positional, mut show_head) = (Vec::new(), false);
    let (mut request, mut save) = (HttpRequest::default(), BTreeMap::new());
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "-H" => {
                let header = arguments.value("-H")?;
                let (name, value) = header.split_once(':').ok_or_else(|| Error("-H needs 'Name: value'.".into()))?;
                request.headers.insert(name.trim().into(), value.trim().into());
            }
            "-d" => {
                let data = arguments.value("-d")?;
                request.body = match data.strip_prefix('@') {
                    Some("-") => read_input()?,
                    Some(path) => std::fs::read(path).map_err(|e| Error(format!("Couldn't read {path}: {e}")))?,
                    None => data.into_bytes(),
                };
            }
            "--save" => {
                let pair = arguments.value("--save")?;
                let (field, path) = pair.split_once('=').ok_or_else(|| Error("--save needs FIELD=path.in.json.".into()))?;
                save.insert(field.into(), path.into());
            }
            "-i" => show_head = true,
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ => positional.push(argument),
        }
    }
    let [entry, method, url] = <[String; 3]>::try_from(positional).map_err(|_| Error("Usage: akv http ENTRY METHOD URL".into()))?;
    (request.method, request.url) = (method, url);
    let reply = ask(Op::Http { entry, request, save }, wait)?;
    let Some(answer) = reply.http else { bail!("The app sent no answer.") };
    let mut output = std::io::stdout().lock();
    if show_head {
        writeln!(output, "HTTP {}", answer.status)?;
        for (name, value) in &answer.headers {
            writeln!(output, "{name}: {value}")?;
        }
        writeln!(output)?;
    }
    output.write_all(&answer.body)?;
    output.flush()?;
    if let Some(message) = reply.message {
        eprintln!("\nakv: {message}");
    }
    if answer.status >= 400 {
        eprintln!("\nakv: the server answered {}", answer.status);
        return Ok(22);
    }
    Ok(0)
}

/// `NAME`, `NAME:text`, `NAME=hint` or `NAME:otp=hint`.
fn wanted_field(text: &str) -> Result<WantedField> {
    let (name, hint) = text.split_once('=').unwrap_or((text, ""));
    let (name, kind) = name.split_once(':').unwrap_or((name, "secret"));
    let kind = match kind {
        "secret" => FieldKind::Secret,
        "text" => FieldKind::Text,
        "otp" => FieldKind::Otp,
        other => bail!("“{other}” isn't a kind of field. Use secret, text or otp."),
    };
    Ok(WantedField { name: name.into(), kind, hint: hint.into() })
}

fn request(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let mut wanted = CredentialRequest::default();
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--field" => wanted.fields.push(wanted_field(&arguments.value("--field")?)?),
            "--host" => wanted.hosts.push(arguments.value("--host")?),
            "--reason" => wanted.reason = arguments.value("--reason")?,
            "--url" => wanted.url = arguments.value("--url")?,
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ if wanted.entry.is_empty() => wanted.entry = argument,
            _ => bail!("Name one entry at a time."),
        }
    }
    let reply = call(Op::Request(wanted), wait)?;
    if let Some(id) = reply.pending {
        bail!("The user hasn't filled it in yet. Run `akv wait {id}` to keep waiting.");
    }
    message(&reply)
}

fn set(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut positional, mut length, mut generate, mut kind) = (Vec::new(), None, false, FieldKind::Secret);
    let (mut picture, mut expires) = (None, 0);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--generate" => generate = true,
            "--text" => kind = FieldKind::Text,
            "--otp" => kind = FieldKind::Otp,
            "--otp-image" => (picture, kind) = (Some(arguments.value("--otp-image")?), FieldKind::Otp),
            "--expires" => expires = when::parse(&arguments.value("--expires")?)?,
            number if generate && length.is_none() && positional.len() == 2 && number.parse::<usize>().is_ok() => length = number.parse().ok(),
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ => positional.push(argument),
        }
    }
    let [entry, field] = <[String; 2]>::try_from(positional).map_err(|_| Error("Usage: akv set ENTRY FIELD [--generate [LENGTH]]".into()))?;
    let value = if generate {
        None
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
    message(&ask(Op::Set { entry, field, value, length, kind, expires }, wait)?)
}
