//! `akv`: how agents and scripts use Agent Key Vault.

mod mcp;
mod run;

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::PathBuf,
    process::{Command, ExitCode, Stdio},
    time::Duration,
};

use akv_core::{
    Error, Result, bail, ipc,
    model::{Capability, Decision, FieldKind},
    paths,
    proto::{Call, CredentialRequest, HttpRequest, Op, Reply, Summary, WantedField},
};

const USAGE: &str = "\
akv: use the keys in Agent Key Vault without seeing them.

  akv list [--json]
      Entries you can use, with their fields and what you may do. Never shows values.

  akv http ENTRY METHOD URL [-H 'Name: value']... [-d DATA|@FILE|@-] [-i] [--save FIELD=path.in.json]...
      Makes a web request from the app. Write {{FIELD}} where a value goes, in the URL or a header.
      Basic auth: -H 'Authorization: Basic {{basic USER_FIELD:PASSWORD_FIELD}}'
      --save keeps part of a JSON answer as a field, such as a renewed token, without showing it.
      -i also prints the status and headers. Exits with 22 for a 4xx or 5xx answer.

  akv run [-e ENTRY]... [--env-file FILE]... [--file FIELD]... -- COMMAND [ARGS]...
      Runs a command with each field as an environment variable. Values are hidden in its output.
      --env-file reads a .env where values can be links: STRIPE_KEY=akv://Stripe/API_KEY
      --file writes a field to a temporary file and sets the variable to its path.

  akv request ENTRY --field NAME[:text|:totp][=HINT]... [--host HOST]... [--reason TEXT] [--url LINK]
      Asks the user to fill in credentials, and waits. Use it instead of asking for keys in the chat.

  akv wait ID
      Waits for an earlier request. Run it in the background to be told when it's answered.

  akv set ENTRY FIELD [--generate [LENGTH]] [--text|--totp]
      Saves standard input, or a random value nobody sees:  gh auth token | akv set GitHub TOKEN

  akv get ENTRY FIELD
      Prints a value. Off unless the user allowed it for this entry.

  akv mcp
      Runs an MCP server on standard input and output.

ENTRY can be Entry or Vault/Entry. --wait SECONDS changes how long to wait for the user (90).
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
        "http" => http(rest, wait),
        "run" => run::run(rest, wait),
        "request" => request(rest, wait),
        "wait" => rest.exactly("akv wait ID").and_then(|[id]| message(&ask(Op::Wait { id }, wait)?)),
        "set" => set(rest, wait),
        "get" => rest.exactly("akv get ENTRY FIELD").and_then(|[entry, field]| {
            print!("{}", ask(Op::Get { entry, field }, wait)?.values.unwrap_or_default()[0].value);
            Ok(0)
        }),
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
    let _ = ipc::write(&mut stream, &Call { op, wait }); // If the app turned us away, its reply says why.
    let reply: Reply = ipc::read(&mut stream)?;
    match reply.error {
        Some(error) => Err(Error(error)),
        None => Ok(reply),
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
    let json = match arguments.next().as_deref() {
        None => false,
        Some("--json") => true,
        Some(other) => bail!("Unknown option {other}."),
    };
    let reply = ask(Op::List, wait)?;
    if json {
        println!("{}", serde_json::json!({ "entries": reply.entries, "lockedVaults": reply.locked }));
    } else {
        print!("{}", describe(&reply));
    }
    Ok(0)
}

pub fn describe(reply: &Reply) -> String {
    let entries = reply.entries.as_deref().unwrap_or_default();
    let mut text = if entries.is_empty() { "No entries are available to you. Ask for one with `akv request`.\n".into() } else { String::new() };
    let mut vault = "";
    for entry in entries {
        if entry.vault != vault {
            vault = &entry.vault;
            text += &format!("Vault {vault}\n");
        }
        text += &describe_entry(entry);
    }
    if !reply.locked.is_empty() {
        text += &format!("Locked vaults: {}. Use Vault/Entry to ask the user to unlock one.\n", reply.locked.join(", "));
    }
    text
}

fn describe_entry(entry: &Summary) -> String {
    let mut lines = vec![format!("  {}", entry.name), format!("    fields: {}", entry.fields.join(", "))];
    let mut by_decision = |decision: Decision, title: &str| {
        let names: Vec<_> = entry
            .access
            .iter()
            .filter(|(_, d)| **d == decision)
            .map(|(capability, _)| match capability {
                Capability::Fetch => "http GET",
                Capability::Send => "http POST and others",
                Capability::Run => "run",
                Capability::Change => "set",
                Capability::See => "get",
            })
            .collect();
        if !names.is_empty() {
            lines.push(format!("    {title}: {}", names.join(", ")));
        }
    };
    by_decision(Decision::Always, "allowed");
    by_decision(Decision::Ask, "asks the user");
    for (title, text) in [("hosts", entry.hosts.join(", ")), ("expires", entry.expires.clone()), ("notes", entry.notes.replace('\n', "\n      "))] {
        if !text.is_empty() {
            lines.push(format!("    {title}: {text}"));
        }
    }
    lines.join("\n") + "\n"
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

/// `NAME`, `NAME:text`, `NAME=hint` or `NAME:totp=hint`.
fn wanted_field(text: &str) -> Result<WantedField> {
    let (name, hint) = text.split_once('=').unwrap_or((text, ""));
    let (name, kind) = name.split_once(':').unwrap_or((name, "secret"));
    let kind = match kind {
        "secret" => FieldKind::Secret,
        "text" => FieldKind::Text,
        "totp" => FieldKind::Totp,
        other => bail!("“{other}” isn't a kind of field. Use secret, text or totp."),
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
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--generate" => generate = true,
            "--text" => kind = FieldKind::Text,
            "--totp" => kind = FieldKind::Totp,
            number if generate && length.is_none() && positional.len() == 2 && number.parse::<usize>().is_ok() => length = number.parse().ok(),
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ => positional.push(argument),
        }
    }
    let [entry, field] = <[String; 2]>::try_from(positional).map_err(|_| Error("Usage: akv set ENTRY FIELD [--generate [LENGTH]]".into()))?;
    let value = if generate {
        None
    } else {
        let text = String::from_utf8(read_input()?).map_err(|_| Error("The value isn't text.".into()))?;
        // Commands end their output with a line break that isn't part of the value.
        Some(text.strip_suffix('\n').map(|t| t.strip_suffix('\r').unwrap_or(t)).unwrap_or(&text).to_string())
    };
    message(&ask(Op::Set { entry, field, value, length, kind }, wait)?)
}
