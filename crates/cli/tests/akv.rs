//! Runs the real `akv` against the real hub over the real connection, without the windows.

use std::{
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
    sync::{Arc, mpsc::channel},
    time::Duration,
};

use akv_core::{
    hub::{Event, Hub, RequestKind},
    ipc,
    model::{Capability::*, Decision, Entry, FieldKind, Icon},
    paths,
    peer::Verifier,
    proto::{Call, Op, Reply},
};

const SECRET: &str = "sk-test-1234567890";
const PASSWORD: &str = "the main password";

struct App {
    hub: Arc<Hub>,
    folder: tempfile::TempDir,
    vault: String,
    events: std::sync::mpsc::Receiver<Event>,
}

fn app(tool: &Path) -> App {
    let folder = tempfile::Builder::new().prefix("akv").tempdir().unwrap();
    let (sender, events) = channel();
    let hub = Arc::new(Hub::new(folder.path(), sender).unwrap());
    hub.create(PASSWORD).unwrap();
    let vault = hub.create_vault("Main", Icon::default(), PASSWORD, &folder.path().join("vaults"), true).unwrap();
    let mut open = Entry::new("Open");
    open.set("API_KEY", SECRET, FieldKind::Secret);
    open.set("ACCOUNT", "acct_42", FieldKind::Text);
    open.access = [(Run, Decision::Always), (Change, Decision::Always)].into();
    hub.save_entry(&vault, open).unwrap();
    let mut careful = Entry::new("Careful");
    careful.set("API_KEY", SECRET, FieldKind::Secret);
    hub.save_entry(&vault, careful).unwrap();
    ipc::serve(&paths::endpoint(folder.path()), hub.clone(), Verifier::new(tool).unwrap()).unwrap();
    App { hub, folder, vault, events }
}

fn tool() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_akv"))
}

impl App {
    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(tool());
        command.args(arguments).env("AKV_HOME", self.folder.path()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        command
    }

    fn akv(&self, arguments: &[&str]) -> (i32, String) {
        finish(self.command(arguments).output().unwrap())
    }

    fn akv_with_input(&self, arguments: &[&str], input: &str) -> (i32, String) {
        let mut child = self.command(arguments).stdin(Stdio::piped()).spawn().unwrap();
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        finish(child.wait_with_output().unwrap())
    }
}

fn finish(output: Output) -> (i32, String) {
    let text = [output.stdout, output.stderr].concat();
    (output.status.code().unwrap_or(-1), String::from_utf8_lossy(&text).replace("\r\n", "\n"))
}

/// A command that prints the environment variable `name`.
fn print_variable(name: &str) -> Vec<String> {
    let script = if cfg!(windows) { format!("echo %{name}%") } else { format!("echo ${name}") };
    let shell = if cfg!(windows) { ["cmd", "/c"] } else { ["sh", "-c"] };
    [shell[0], shell[1], &script].map(String::from).into()
}

fn run<'a>(options: &[&'a str], command: &'a [String]) -> Vec<&'a str> {
    [&["run"], options, &["--"]].concat().into_iter().chain(command.iter().map(String::as_str)).collect()
}

#[test]
fn lists_without_values() {
    let app = app(tool());
    let (code, text) = app.akv(&["list"]);
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("Vault Main") && text.contains("fields: API_KEY, ACCOUNT") && text.contains("allowed: run, set") && !text.contains(SECRET), "{text}");
    let (_, json) = app.akv(&["list", "--json"]);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["entries"][1]["name"], "Open");
    app.hub.lock();
    let (code, text) = app.akv(&["list", "--wait", "0"]);
    assert!(code == 3 && text.contains("locked") && text.contains("akv wait"), "{text}");
}

#[test]
fn runs_commands_and_hides_values() {
    let app = app(tool());
    let secret = print_variable("API_KEY");
    assert_eq!(app.akv(&run(&["-e", "Open"], &secret)), (0, "[API_KEY hidden]\n".into()));
    assert_eq!(app.akv(&run(&["-e", "Open"], &print_variable("ACCOUNT"))), (0, "acct_42\n".into()));

    let env = app.folder.path().join("test.env");
    std::fs::write(&env, "PLAIN=visible\nTOKEN=akv://Main/Open/API_KEY\n").unwrap();
    let env = env.to_str().unwrap();
    assert_eq!(app.akv(&run(&["--env-file", env], &print_variable("TOKEN"))).1, "[TOKEN hidden]\n");
    assert_eq!(app.akv(&run(&["--env-file", env], &print_variable("PLAIN"))).1, "visible\n");

    let (code, path) = app.akv(&run(&["-e", "Open", "--file", "API_KEY"], &secret));
    assert!(code == 0 && path.contains("akv-") && !Path::new(path.trim()).exists(), "{path}");

    let exit = if cfg!(windows) { ["cmd", "/c", "exit 7"] } else { ["sh", "-c", "exit 7"] }.map(String::from);
    assert_eq!(app.akv(&run(&["-e", "Open"], &exit)).0, 7);
    assert!(app.akv(&["run", "-e", "Open", "--", "no-such-program-here"]).1.contains("Couldn't run"));
    assert!(app.akv(&["get", "Open", "API_KEY"]).1.contains("can't be read directly"));
}

#[cfg(unix)]
#[test]
fn stopping_akv_stops_the_command() {
    let app = app(tool());
    let mut child = app.command(&["run", "-e", "Open", "--", "sleep", "30"]).spawn().unwrap();
    std::thread::sleep(Duration::from_secs(1));
    // SAFETY: signals a child we own.
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let start = std::time::Instant::now();
    assert_eq!(child.wait().unwrap().code(), Some(128 + 15));
    assert!(start.elapsed() < Duration::from_secs(5));
}

#[test]
fn saves_and_waits() {
    let app = app(tool());
    assert_eq!(app.akv_with_input(&["set", "Open", "TOKEN"], "from-a-pipe\n"), (0, "Saved TOKEN in “Open”.\n".into()));
    assert_eq!(app.akv(&["set", "Open", "PASSWORD", "--generate", "20"]).0, 0);
    let id = app.hub.view().vaults[0].entries.iter().find(|e| e.name == "Open").unwrap().id.clone();
    let entry = app.hub.reveal(&app.vault, &id).unwrap();
    assert_eq!((entry.field("TOKEN").unwrap().value.as_str(), entry.field("PASSWORD").unwrap().value.len()), ("from-a-pipe", 20));

    let child = app
        .command(&["request", "Meta", "--field", "ID:text", "--field", "KEY=In settings", "--host", "graph.example.com", "--reason", "To post"])
        .spawn()
        .unwrap();
    let request = loop {
        if let Event::Asked(request) = app.events.recv_timeout(Duration::from_secs(10)).unwrap() {
            break request;
        }
    };
    let RequestKind::Credentials { request: form, .. } = &request.kind else { panic!() };
    assert_eq!((form.fields[0].kind, form.fields[1].hint.as_str()), (FieldKind::Text, "In settings"));
    let mut filled = Entry::new("Meta");
    filled.set("ID", "1", FieldKind::Text);
    filled.set("KEY", "typed by hand", FieldKind::Secret);
    app.hub.fill(&request.id, &app.vault, filled, "").unwrap();
    let (code, text) = finish(child.wait_with_output().unwrap());
    assert!(code == 0 && text.contains("filled in “Main/Meta”") && !text.contains("typed by hand"), "{text}");
    assert_eq!(app.akv(&["wait", &request.id]).0, 0);
}

#[test]
fn speaks_mcp() {
    let app = app(tool());
    let messages = [
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_entries","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"generate_secret","arguments":{"entry":"Open","field":"NEW"}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"nope"}}"#,
    ];
    let mut child = app.command(&["mcp"]).stdin(Stdio::piped()).spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    for message in messages {
        writeln!(input, "{message}").unwrap();
    }
    std::thread::sleep(Duration::from_secs(3));
    drop(input);
    let (_, text) = finish(child.wait_with_output().unwrap());
    let replies: Vec<serde_json::Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
    let reply = |id: u64| replies.iter().find(|r| r["id"] == id).unwrap_or_else(|| panic!("no reply {id}: {text}"));
    assert_eq!(replies.len(), 5);
    assert_eq!(reply(2)["result"]["tools"].as_array().unwrap().len(), 5);
    assert!(reply(3)["result"]["content"][0]["text"].as_str().unwrap().contains("Careful"));
    assert!(reply(4)["result"]["content"][0]["text"].as_str().unwrap().contains("Saved NEW"));
    assert_eq!(reply(5)["result"]["isError"], true);
    assert!(!text.contains(SECRET));
}

#[test]
fn turns_other_programs_away() {
    let app = app(tool());
    let mut stream = ipc::connect(&paths::endpoint(app.folder.path())).unwrap();
    let op = Op::Run { entries: vec!["Open".into()], references: vec![], command: vec!["x".into()], directory: "/far".repeat(300_000) };
    // Large enough that both sides would wait for each other if the app didn't read it.
    ipc::write(&mut stream, &Call { op, wait: 0 }).unwrap();
    let reply: Reply = ipc::read(&mut stream).unwrap();
    assert!(reply.values.is_none() && reply.error.unwrap().contains("Only the akv tool"));
}
