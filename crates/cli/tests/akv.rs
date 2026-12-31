//! Runs the real `akv` against the real hub over the real connection, without the windows.

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{Arc, mpsc::channel},
    time::Duration,
};

use akv_core::{
    hub::{Answer, Event, Hub, Lasts, Request, RequestKind},
    ipc,
    model::{Capability::*, Decision, Entry, FieldKind, Icon},
    paths,
    peer::{Trust, Verifier},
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
    open.set("API_KEY", SECRET, FieldKind::Secret, 0);
    open.set("ACCOUNT", "acct_42", FieldKind::Text, 0);
    open.access = [(Run, Decision::Always), (Change, Decision::Always)].into();
    hub.save_entry(&vault, open).unwrap();
    let mut careful = Entry::new("Careful");
    careful.set("API_KEY", SECRET, FieldKind::Secret, 0);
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
fn readme_has_every_command() {
    let help = String::from_utf8(Command::new(tool()).arg("help").output().unwrap().stdout).unwrap();
    let commands = help.trim_end().split_once("\n\n").unwrap().1;
    let readme = include_str!("../../../README.md").replace("\r\n", "\n");
    assert!(readme.contains(&format!("```text\n{commands}\n```")), "Copy the output of `akv help` to the README.");
}

#[test]
fn lists_without_values() {
    let app = app(tool());
    let mut shop = Entry { description: "Payments of the shop.\nAsk Ana about it.".into(), repos: vec!["github.com/acme".into()], ..Entry::new("Shop") };
    ["A", "B", "C", "D", "E"].iter().for_each(|name| shop.set(name, SECRET, FieldKind::Secret, 0));
    shop.hosts = ["github.com", "api.example.com", "*.example.com"].map(String::from).into();
    shop.expires = 1000;
    app.hub.save_entry(&app.vault, shop).unwrap();
    let (code, text) = app.akv(&["list"]);
    let lines = "Vault Main
  Careful [API_KEY]
  Open [API_KEY, ACCOUNT]
  Shop: Payments of the shop. github.com/acme, *.example.com +1 [A, B, C, D +1] EXPIRED 1970-01-01
Before you use one, read `akv show ENTRY`: what you may do, the user's instructions and examples.
";
    assert_eq!((code, text.as_str()), (0, lines));
    // Whoever finds only one wants to use it.
    let text = app.akv(&["list", "account"]).1;
    let parts = ["Main/Open", "fields: API_KEY, ACCOUNT (text)", "  allowed: run, set and edit\n  asks the user: web requests\n"];
    assert!(parts.iter().all(|part| text.contains(part)) && !text.contains("not allowed") && !text.contains(SECRET), "{text}");
    assert!(app.akv(&["list", "nothing", "like", "this"]).1.contains("Nothing matches"));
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
    // Links can also come with the environment, but what a file says goes first.
    let inherited = |options: &[&str], link: &str| finish(app.command(&run(options, &print_variable("TOKEN"))).env("TOKEN", link).output().unwrap());
    assert_eq!(inherited(&[], "akv://Main/Open/API_KEY"), (0, "[TOKEN hidden]\n".into()));
    assert_eq!(inherited(&["--env-file", env], "akv://Main/Nothing/KEY").1, "[TOKEN hidden]\n");
    assert!(inherited(&[], "akv://Open").1.contains("TOKEN should look like akv://Entry/FIELD"));
    assert!(app.akv(&run(&[], &secret)).1.contains("Nothing says what the command needs"));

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
    let mut child = app.command(&["run", "-e", "Open", "--", "sh", "-c", "echo started; exec sleep 30"]).spawn().unwrap();
    let mut started = [0; 8];
    std::io::Read::read_exact(child.stdout.as_mut().unwrap(), &mut started).unwrap();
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
    let id = app.hub.view().vaults[0].entries.iter().find(|e| e.entry.name == "Open").unwrap().entry.id.clone();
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
    filled.set("ID", "1", FieldKind::Text, 0);
    filled.set("KEY", "typed by hand", FieldKind::Secret, 0);
    app.hub.fill(&request.id, &app.vault, filled, "").unwrap();
    let (code, text) = finish(child.wait_with_output().unwrap());
    assert!(code == 0 && text.contains("filled in “Main/Meta”") && !text.contains("typed by hand"), "{text}");
    assert_eq!(app.akv(&["wait", &request.id]).0, 0);
}

#[test]
fn asks_the_person_to_sign_in() {
    let app = app(tool());
    let ask = |arguments: &[&str]| {
        let (code, text) = app.akv(&[&["--wait", "0", "request"], arguments].concat());
        assert!(code == 3 && text.contains("akv wait "), "{text}");
        loop {
            if let Event::Asked(request) = app.events.recv_timeout(Duration::from_secs(10)).unwrap() {
                let RequestKind::Credentials { request: form, sign_in: Some(place), .. } = request.kind else { panic!() };
                break (form, place);
            }
        }
    };
    // Without a name, it's called like the service.
    let (form, place) = ask(&["--sign-in", "google", "--scope", "drive.readonly", "--scope", "calendar"]);
    assert_eq!((form.entry.as_str(), place.name.as_str(), place.scopes.join(" ")), ("Google", "Google", "drive.readonly calendar".into()));
    assert!(
        place.is_known && form.hosts == ["*.googleapis.com"] && form.fields[0].name == "CLIENT_ID" && form.url.starts_with("https://console.cloud.google.com/")
    );
    let (form, place) = ask(&[
        "Notes",
        "--sign-in",
        "https://login.example.com/yes",
        "--token",
        "https://example.com/token",
        "--host",
        "api.example.com",
        "--reason",
        "To write",
    ]);
    assert_eq!(
        (form.entry.as_str(), form.reason.as_str(), place.is_known, place.page.as_str(), place.token.as_str()),
        ("Notes", "To write", false, "login.example.com", "example.com")
    );
    for (arguments, expected) in [
        (&["Mine", "--sign-in"][..], "Say where the user signs in"),
        (&["Mine", "--sign-in", "nowhere"], "The app doesn't know how to sign in to “nowhere”"),
        (&["Mine", "--sign-in", "http://example.com/yes", "--token", "https://example.com/token"], "isn't a good address"),
    ] {
        let (code, text) = app.akv(&[&["request"], arguments].concat());
        assert!(code == 1 && text.contains(expected), "{text}");
    }
}

#[test]
fn describes_checks_and_gives_codes() {
    let app = app(tool());
    let done = |arguments: &[&str]| {
        let (code, text) = app.akv(arguments);
        assert_eq!(code, 0, "{text}");
        assert!(!text.contains(SECRET), "{text}");
        text
    };
    done(&[
        "edit",
        "Open",
        "--description",
        "Weekly report",
        "--instructions",
        "Only read.",
        "--docs",
        "https://example.com/docs",
        "--scope",
        "Customers=read,write",
        "--scope",
        "Refunds=read",
        "--expires",
        "2099-01-31",
    ]);
    assert!(done(&["list", "weekly"]).contains("Instructions\n  Only read."));
    // In any order, the JSON doesn't undo the rest.
    app.hub
        .save_entry(
            &app.vault,
            Entry { access: [(Change, Decision::Always), (Fetch, Decision::Always), (Elsewhere, Decision::Always)].into(), ..Entry::new("Json") },
        )
        .unwrap();
    let test = r#"{"test": {"url": "https://api.example.com/me"}, "description": "Not this one", "hosts": ["cdn.example.com"]}"#;
    done(&["edit", "Json", "--description", "This one", "--host", "api.example.com", "--json", test, "--instructions", "Be careful."]);
    let json = app.hub.view().vaults[0].entries.iter().find(|e| e.entry.name == "Json").unwrap().entry.clone();
    assert_eq!((json.description.as_str(), json.instructions.as_str(), json.test.is_some()), ("This one", "Be careful.", true));
    assert_eq!(json.hosts, ["api.example.com", "cdn.example.com"]);
    let text = done(&["show", "main/open"]);
    assert!(
        ["Weekly report", "Only read.", "https://example.com/docs", "Customers: read, write", "expires 2099-01-31", "akv run -e Open"]
            .iter()
            .all(|t| text.contains(t)),
        "{text}"
    );
    assert!(done(&["test", "Open"]).contains("0 work, 0 refused, 1 can't be checked"));

    let key = "otpauth://totp/Shop:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    assert_eq!(app.akv_with_input(&["set", "Open", "CODE", "--otp", "--expires", "never"], key).0, 0);
    let mut open = app.hub.reveal(&app.vault, &app.hub.view().vaults[0].entries.iter().find(|e| e.entry.name == "Open").unwrap().entry.id).unwrap();
    open.access.insert(Code, Decision::Always);
    app.hub.save_entry(&app.vault, open).unwrap();
    let text = done(&["code", "Open"]);
    assert!(text.lines().next().is_some_and(|code| code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit())) && text.contains("more seconds"), "{text}");
    assert!(app.akv(&["code", "Open", "API_KEY"]).1.contains("isn't a one-time code"));
}

#[test]
fn logs_in_to_websites() {
    let app = app(tool());
    let mut entry = Entry::new("Shop admin");
    entry.set("USER", "me", FieldKind::Text, 0);
    entry.set("PASSWORD", SECRET, FieldKind::Secret, 0);
    entry.hosts = vec!["admin.example.com".into()];
    app.hub.save_entry(&app.vault, entry).unwrap();
    let text = app.akv(&["show", "Shop admin"]).1;
    assert!(text.contains("akv login \"Shop admin\"") && text.contains("With the login page open in your browser"), "{text}");
    assert!(!app.akv(&["show", "Open"]).1.contains("akv login"));
    let cases: &[(&[&str], &str)] = &[
        (&[], "Usage: akv login ENTRY"),
        (&["Shop admin", "--fill", "PASSWORD"], "--fill takes FIELD=CSS_SELECTOR."),
        (&["Shop admin", "--submit"], "Unknown option --submit."),
        (&["Open"], "doesn't say which sites it's for"),
        (&["Shop admin", "--fill", "NOPE=#new"], "no field named NOPE"),
        (&["Shop admin", "--browser", "example.com:9222"], "has to be on this computer"),
        // Nobody listens there, so the person isn't asked either.
        (&["Shop admin", "--browser", "1", "--fill", "PASSWORD=input[name=\"new\"]", "--no-submit"], "There's no browser to control at port 1."),
    ];
    for (arguments, says) in cases {
        let (code, text) = app.akv(&[&["login"], *arguments].concat());
        assert!(code == 1 && text.contains(says), "{arguments:?}: {code} {text}");
    }
    assert!(app.hub.view().requests.is_empty());
}

#[test]
fn shows_where_each_key_goes() {
    let app = app(tool());
    let add = |name: &str, host: &str, keys: &[&str]| {
        let mut entry = Entry::new(name);
        entry.hosts = vec![host.into()];
        keys.iter().for_each(|key| entry.set(key, SECRET, FieldKind::Secret, 0));
        app.hub.save_entry(&app.vault, entry).unwrap();
    };
    add("Shop", "api.stripe.com", &["API_KEY"]);
    add("Shops", "api.stripe.com", &["LIVE_KEY", "TEST_KEY"]);
    add("My bot", "api.telegram.org", &["TOKEN"]);
    add("Other", "*.example.com", &["TOKEN"]);
    for (name, lines) in [
        ("Shop", ["akv http Shop GET https://api.stripe.com/...", "The app adds Authorization: Bearer {{API_KEY}}"]),
        ("Shops", ["akv http Shops GET https://api.stripe.com/... -H 'Authorization: Bearer {{LIVE_KEY}}'", "say which: LIVE_KEY, TEST_KEY"]),
        ("My bot", ["akv http \"My bot\" GET 'https://api.telegram.org/bot{{TOKEN}}/getMe'", "akv run"]),
        ("Other", ["akv http Other GET https://NAME.example.com/... -H 'Authorization: Bearer {{TOKEN}}'", "The app doesn't know"]),
    ] {
        let text = app.akv(&["show", name]).1;
        assert!(lines.iter().all(|line| text.contains(line)), "{text}");
    }
    // A private key isn't for web requests, and Git and SSH find it by themselves.
    let mut server = Entry::new("Server");
    server.set("SSH_KEY", &akv_core::sign::new_ssh_key("me"), FieldKind::Secret, 0);
    server.set("USER", "deploy", FieldKind::Text, 0);
    for (hosts, repos, lines) in [
        (vec!["github.com", "deploy.example.com:2222"], vec![], vec!["git clone git@github.com:OWNER/CODE.git", "ssh -p 2222 USER@deploy.example.com"]),
        (vec!["api.github.com"], vec!["github.com/acme"], vec!["git clone git@github.com:acme/CODE.git"]),
        (vec!["gitlab.com"], vec!["gitlab.com/acme/web/app"], vec!["git clone git@gitlab.com:acme/web/app.git"]),
        (vec![], vec![], vec!["git pull"]),
    ] {
        server.hosts = hosts.into_iter().map(String::from).collect();
        server.repos = repos.into_iter().map(String::from).collect();
        server.id = app.hub.save_entry(&app.vault, server.clone()).unwrap();
        let text = app.akv(&["show", "Server"]).1;
        let examples: Vec<_> = text.split_once("Examples\n").unwrap().1.lines().map(str::trim).collect();
        assert_eq!(examples[..examples.len() - 1], lines, "{text}");
        assert!(text.contains("asks the user: Git and SSH, run, set and edit") && !text.contains("web requests"), "{text}");
    }
}

#[test]
fn saves_what_it_finds_in_plain_text() {
    let app = app(tool());
    let shop = app.folder.path().join("shop");
    std::fs::create_dir(&shop).unwrap();
    std::fs::write(shop.join(".env"), "PORT=3000\nSESSION_SECRET=a9f8e7d6c5b4a3f2e1\n").unwrap();
    let path = shop.to_str().unwrap();
    let (code, text) = app.akv(&["scan", path]);
    assert!(code == 0 && text.contains("unknown  shop (SESSION_SECRET)") && !text.contains("saved") && !text.contains("a9f8e7"), "{text}");
    assert!(!app.akv(&["scan", path, "--save"]).1.contains("saved as"), "it can't be checked");
    let (code, text) = app.akv(&["scan", path, "--save-all", "--wait", "0"]);
    assert!(code == 3 && text.contains("akv wait"), "{text}");
    let Event::Asked(request) = std::iter::from_fn(|| app.events.recv_timeout(Duration::from_secs(5)).ok()).find(|e| matches!(e, Event::Asked(_))).unwrap()
    else {
        panic!()
    };
    let RequestKind::Access { action, .. } = &request.kind else { panic!() };
    assert!(action.contains("shop (SESSION_SECRET) from") && !action.contains("a9f8e7"), "{action}");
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
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"update_entry","arguments":{"entry":"Open","description":"For reports","scopes":{"Customers":["Read"]},"expires":"30d"}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"describe_entry","arguments":{"entry":"Careful"}}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_code","arguments":{"entry":"Open","field":"API_KEY"}}}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"check_leaks","arguments":{"paths":[]}}}"#,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"review_entries","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"plan_task","arguments":{"reason":"A report","needs":[{"entry":"Open","for":["edit","run"]}],"minutes":5}}}"#,
        r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"plan_task","arguments":{"reason":"A report","needs":[{"entry":"Open","for":["delete"]}]}}}"#,
        r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"check_project","arguments":{}}}"#,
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
    assert_eq!(replies.len(), 13);
    assert_eq!(reply(2)["result"]["tools"].as_array().unwrap().len(), 18);
    assert!(reply(3)["result"]["content"][0]["text"].as_str().unwrap().contains("Careful"));
    assert!(reply(4)["result"]["content"][0]["text"].as_str().unwrap().contains("Saved NEW"));
    assert_eq!(reply(5)["result"]["isError"], true);
    assert!(reply(6)["result"]["content"][0]["text"].as_str().unwrap().contains("Changed “Open”"), "{text}");
    assert!(reply(7)["result"]["content"][0]["text"].as_str().unwrap().contains("Main/Careful"));
    assert_eq!(reply(8)["result"]["isError"], true);
    assert_eq!(reply(9)["result"]["isError"], true);
    assert!(reply(10)["result"]["content"][0]["text"].as_str().unwrap().contains("The same key in more than one entry"), "{text}");
    assert_eq!(reply(11)["result"]["content"][0]["text"], "You can already do all of that without asking.", "{text}");
    assert!(reply(12)["result"]["isError"] == true && reply(12).to_string().contains("“delete” can't be in a plan"), "{text}");
    assert!(reply(13)["result"]["isError"] == true && reply(13).to_string().contains("Nothing says what this project needs"), "{text}");
    assert!(!text.contains(SECRET));
}

#[test]
fn tidies_up_with_one_yes() {
    let app = app(tool());
    app.hub.create_vault("Work", Icon::default(), PASSWORD, &app.folder.path().join("vaults"), true).unwrap();
    // It may change this one without asking, and a name is easy to change back.
    let done = "Done: renamed 1. Links and names from before go on working.\n";
    assert_eq!(app.akv(&["organize", "--rename", "Open", "Shop"]), (0, done.into()));
    let plan = r#"[{"action": "move", "entry": "Careful", "to": "work"}, {"action": "rename", "entry": "careful", "to": "Bank"}]"#;
    let arguments = ["organize", "--json", "@-", "--delete", "Main/Open", "--wait", "0"];
    let (code, text) = app.akv_with_input(&arguments, plan);
    assert!(code == 3 && text.contains("akv wait"), "{text}");
    let request = app.hub.view().requests.pop().unwrap();
    let RequestKind::Organize { steps } = &request.kind else { panic!("{request:?}") };
    let names: Vec<_> = steps.iter().map(|s| (s.entry_name.as_str(), s.to_name.as_str())).collect();
    assert_eq!(names, [("Careful", "Work"), ("Careful", "Bank"), ("Shop", "")]);
    app.hub.answer(&request.id, serde_json::from_value(serde_json::json!({ "allow": true })).unwrap()).unwrap();
    let (code, text) = app.akv_with_input(&arguments, plan);
    assert!(code == 0 && text.starts_with("Done: renamed 1, moved 1 and deleted 1.") && text.contains("30 days"), "{text}");
    let vaults = app.hub.view().vaults;
    let [main, work] = &vaults[..] else { panic!() };
    assert_eq!((main.entries.len(), work.entries[0].entry.name.as_str(), main.trash[0].name.as_str()), (0, "Bank", "Shop"));

    for (arguments, wanted) in [
        (&["organize"][..], "Say what to rename"),
        (&["organize", "Bank"], "Put --rename, --move or --delete before it"),
        (&["organize", "--rename", "Bank", "--delete", "Bank"], "--rename “Bank” to what?"),
        (&["organize", "--json", r#"[{"action": "burn", "entry": "Bank"}]"#], "That JSON isn't valid"),
        (&["organize", "--move", "Bank", "Nowhere"], "Nowhere"),
    ] {
        let (code, text) = app.akv(arguments);
        assert!(code == 1 && text.contains(wanted), "{arguments:?}: {text}");
    }
}

#[test]
fn asks_for_a_whole_task_at_once() {
    let app = app(tool());
    let arguments = ["plan", "--reason", "Weekly report", "--for", "2h", "--uses", "20", "Careful=run,read,push", "Main/Open=run", "--wait", "0"];
    let (code, text) = app.akv(&arguments);
    assert!(code == 3 && text.contains("akv wait"), "{text}");
    let request = app.hub.view().requests.pop().unwrap();
    let RequestKind::Plan { reason, needs, minutes, uses, .. } = &request.kind else { panic!("{request:?}") };
    assert_eq!((reason.as_str(), *minutes, *uses, needs.len()), ("Weekly report", 120, 20, 1));
    let chosen = [(needs[0].entry.clone(), vec![Fetch, Run])].into();
    app.hub.allow_plan(&request.id, &chosen, *minutes, *uses, "Go on").unwrap();
    let (code, text) = app.akv(&arguments);
    let parts = ["for 2 hours and up to 20 uses: Careful (read, run).", "didn't need to ask for Open (run)", "took out Careful (push)", "They said: Go on"];
    assert!(code == 0 && parts.iter().all(|part| text.contains(part)), "{text}");
    assert_eq!(app.akv(&["run", "-e", "Careful", "--wait", "0", "--", tool().to_str().unwrap(), "version"]).0, 0);
    assert_eq!(app.hub.view().plans[0].used, 1);

    for (arguments, wanted) in [
        (&["plan", "--reason", "Why"][..], "Say what the task needs"),
        (&["plan", "Careful=run"], "with a reason"),
        (&["plan", "--reason", "Why", "Careful"], "'Careful=read,run'"),
        (&["plan", "--reason", "Why", "Careful=see"], "“see” can't be in a plan. Use read, write"),
        (&["plan", "--reason", "Why", "--for", "never", "Careful=run"], "has to end"),
        (&["plan", "--reason", "Why", "--uses", "many", "Careful=run"], "needs a number"),
    ] {
        let (code, text) = app.akv(arguments);
        assert!(code == 1 && text.contains(wanted), "{arguments:?}: {text}");
    }
}

#[test]
fn a_project_says_what_it_needs() {
    let app = app(tool());
    let shop = app.folder.path().join("shop");
    std::fs::create_dir_all(shop.join("web")).unwrap();
    std::fs::create_dir(shop.join(".git")).unwrap();
    let here = |arguments: &[&str]| finish(app.command(arguments).current_dir(shop.join("web")).output().unwrap());
    let (code, text) = here(&["project"]);
    assert!(code == 1 && text.contains("Nothing says what this project needs"), "{text}");
    let (code, text) = here(&["project", "add", "main/open"]);
    assert!(code == 0 && text.contains("Added Open to ") && text.contains("From now on"), "{text}");
    assert!(here(&["project", "add", "Open"]).1.contains("already had that"));
    let file = shop.join("akv.json");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("\"ACCOUNT:text\"") && !text.contains(SECRET), "{text}");
    let (code, text) = here(&["project"]);
    assert!(code == 0 && text.contains("  Open: ready (Main/Open)\nIt's all there."), "{text}");
    let (_, text) = here(&["list"]);
    assert!(
        text.contains("  Open [") && !text.contains("Careful") && text.contains("There's 1 more that this project doesn't need. `akv list --all`"),
        "{text}"
    );
    assert!(here(&["list", "--all"]).1.contains("Careful [API_KEY] (this project doesn't need it)"));
    assert!(here(&["list", "careful"]).1.contains("Nothing that this project needs matches “careful”"));
    assert!(here(&["show", "Careful"]).1.contains("run `akv project add Careful`"));

    // On another computer, where something is missing.
    let needs = r#"{"entries": {"Open": {"fields": ["API_KEY", "HOOK=Developers › Webhooks"]}, "Mail server": {"fields": ["PASSWORD"], "reason": "To send receipts"}}}"#;
    std::fs::write(&file, needs).unwrap();
    let (code, text) = here(&["project"]);
    let parts = [
        "  Mail server: isn't there. Ask the user for it:\n    akv request 'Mail server' --field PASSWORD --reason 'To send receipts'\n",
        "  Open: has no HOOK. Ask the user for it:\n    akv request Open --field 'HOOK=Developers › Webhooks'\n",
    ];
    assert!(code == 1 && parts.iter().all(|part| text.contains(part)), "{text}");
    assert!(here(&["list"]).1.contains("It also needs Mail server. `akv project` says how to ask for it."));
    let new = ["request", "Other", "--field", "KEY", "--reason", "Why", "--wait", "0"];
    assert!(here(&new).1.contains("run `akv project add Other`") && !here(&[&["request", "Mail server"], &new[2..]].concat()).1.contains("akv project add"));

    std::fs::write(&file, "{").unwrap();
    let (code, text) = here(&["list"]);
    assert!(code == 1 && text.contains("akv.json isn't right"), "{text}");
    // Nobody has to fix it to use the vault from somewhere else.
    assert_eq!(app.akv(&["list"]).0, 0);
}

#[test]
fn says_what_this_computer_lacks() {
    let app = app(tool());
    let (code, user) = (app.folder.path().join("shop"), app.folder.path().join("user"));
    [&code, &user].iter().for_each(|folder| std::fs::create_dir(folder).unwrap());
    let git = |arguments: &[&str]| {
        let mut git = Command::new("git");
        git.args(arguments).current_dir(&code).env("GIT_CONFIG_GLOBAL", user.join(".gitconfig")).env("GIT_CONFIG_NOSYSTEM", "1");
        assert!(git.stdout(Stdio::null()).status().unwrap().success(), "{arguments:?}");
    };
    git(&["init", "-q"]);
    // This terminal finds this `akv` before any other.
    let others = std::env::var_os("PATH").unwrap();
    let path = std::env::join_paths([tool().parent().unwrap().to_path_buf()].into_iter().chain(std::env::split_paths(&others))).unwrap();
    let here = |arguments: &[&str]| finish(app.command(arguments).current_dir(&code).env("PATH", &path).output().unwrap());
    let key = akv_core::sign::new_ssh_key("me");
    let mut entry = Entry { hosts: vec!["code.example.com".into()], ..Entry::new("Code") };
    entry.set("SSH_KEY", &key, FieldKind::Secret, 0);
    app.hub.save_entry(&app.vault, entry).unwrap();
    let (exit, text) = here(&["doctor"]);
    assert_eq!(exit, 0, "nothing is broken: {text}");
    let (better, fine) = text.split_once("\nFine\n").unwrap();
    assert!(
        better.starts_with("Could be better\n") && better.contains("  Git and SSH don't use the keys in the vault\n    There's an SSH key in it.\n"),
        "{text}"
    );
    assert!(better.contains("  Git doesn't know who the commits here are from\n") && better.contains("The app has a button for most of it"), "{text}");
    assert!(fine.contains("  akv works in the terminal\n"), "{text}");

    app.hub.set_settings(akv_core::hub::Settings { ssh: true, ..app.hub.settings() }).unwrap();
    git(&["config", "user.name", "Me"]);
    git(&["config", "user.email", "me@shop.example"]);
    git(&["remote", "add", "upstream", "git@code.example.com:other/shop.git"]);
    git(&["remote", "add", "origin", "git@code.example.com:me/shop.git"]);
    std::fs::write(code.join("akv.json"), r#"{"entries": {"Open": {"fields": ["API_KEY"]}}}"#).unwrap();
    let text = here(&["doctor"]).1;
    for line in ["Commits here are from Me <me@shop.example>", "The key for code.example.com/me/shop is Main/Code", "The vault has what this project needs"] {
        assert!(text.split_once("\nFine\n").unwrap().1.contains(&format!("  {line}\n")), "{line}: {text}");
    }
    std::fs::write(code.join("akv.json"), r#"{"entries": {"Mail": {"fields": ["API_KEY"]}}}"#).unwrap();
    assert!(here(&["doctor"]).1.contains("  The vault lacks something this project needs\n    akv project\n"));

    // Anything broken goes first, and scripts can know.
    app.hub.set_paused(true);
    let (exit, text) = here(&["doctor"]);
    assert!(exit == 1 && text.starts_with("Broken\n  Access for agents is paused\n"), "{text}");
    let (exit, text) = here(&["doctor", "--json"]);
    let checks: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert!(exit == 1 && checks[0]["id"] == "paused" && checks[0]["health"] == "broken", "{text}");
    app.hub.set_paused(false);
    std::fs::write(code.join("akv.json"), "{").unwrap();
    let (exit, text) = here(&["doctor"]);
    assert!(exit == 1 && text.starts_with("Broken\n  What this project needs can't be read\n") && !text.contains("The app doesn't answer"), "{text}");
    std::fs::remove_file(code.join("akv.json")).unwrap();
    let nobody = finish(app.command(&["doctor"]).current_dir(&code).env("AKV_HOME", &user).output().unwrap());
    assert!(nobody.0 == 1 && nobody.1.starts_with("Broken\n  The app doesn't answer\n"), "{}", nobody.1);
}

#[test]
fn reviews_the_vault() {
    let app = app(tool());
    let (code, text) = app.akv(&["review"]);
    assert_eq!(code, 0, "{text}");
    for wanted in ["The same key in more than one entry\n  Main/", " = Main/", "You can do this without asking\n  ", "`akv organize`", "Nothing has changed."] {
        assert!(text.contains(wanted), "{wanted}: {text}");
    }
    let (_, json) = app.akv(&["review", "--json"]);
    let findings = serde_json::from_str::<serde_json::Value>(&json).unwrap()["findings"].as_array().unwrap().clone();
    assert!(findings.iter().any(|f| f["problem"] == "same" && f["entries"].as_array().unwrap().len() > 1), "{json}");
    assert!(!text.contains(SECRET) && !json.contains(SECRET) && !json.contains("\"id\""));
    assert!(app.akv(&["review", "Open"]).1.contains("Usage: akv review"));
}

#[test]
fn finds_copies_and_cleans_env_files() {
    let app = app(tool());
    let shop = app.folder.path().join("shop");
    std::fs::create_dir(&shop).unwrap();
    std::fs::write(shop.join("deploy.sh"), format!("echo\ncurl {SECRET}\n")).unwrap();
    std::fs::write(shop.join(".env"), format!("PORT=3000\nKEY={SECRET}\n")).unwrap();
    let path = shop.to_str().unwrap();
    let (code, text) = app.akv(&["leaks", path]);
    assert!(code == 1 && text.contains("deploy.sh:2  API_KEY of Main/") && text.contains(".env:2") && text.contains("akv clean"), "{text}");
    assert!(!text.contains(SECRET), "{text}");
    let (_, json) = app.akv(&["leaks", path, "--json"]);
    assert_eq!(serde_json::from_str::<serde_json::Value>(&json).unwrap().as_array().unwrap().len(), 2, "{json}");
    let here = finish(app.command(&["leaks"]).current_dir(&shop).output().unwrap());
    assert!(here.0 == 1 && here.1.contains("deploy.sh"), "{}", here.1);
    assert!(app.akv(&["leaks", "/no/such/folder"]).1.contains("There's no"));

    let env = shop.join(".env");
    let (code, text) = app.akv(&["clean", env.to_str().unwrap(), "--wait", "0"]);
    if code == 3 {
        let Some(request) = app.hub.view().requests.pop() else { panic!("{text}") };
        let yes = serde_json::from_value(serde_json::json!({ "allow": true })).unwrap();
        app.hub.answer(&request.id, yes).unwrap();
        let (code, text) = app.akv(&["clean", env.to_str().unwrap()]);
        assert!(code == 0 && text.contains("KEY moved to Main/"), "{text}");
    } else {
        assert!(code == 0 && text.contains("KEY moved to Main/"), "{text}");
    }
    let text = std::fs::read_to_string(&env).unwrap();
    assert!(text.starts_with("PORT=3000\nKEY=akv://Main/") && !text.contains(SECRET), "{text}");
    let env = env.to_str().unwrap();
    assert!(app.akv(&["clean", env]).1.contains("no keys in plain text"));
}

#[cfg(unix)]
#[test]
fn an_mcp_server_gets_its_keys_from_links() {
    use std::io::{BufRead, BufReader};
    let app = app(tool());
    let mut seo = Entry::new("Seo");
    let password = "0f1e2d3c4b5a69788796";
    seo.set("PASSWORD", password, FieldKind::Secret, 0);
    seo.access = [(Run, Decision::Always), (Change, Decision::Always)].into();
    app.hub.save_entry(&app.vault, seo).unwrap();
    let settings = app.folder.path().join(".mcp.json");
    let script = "while read line; do echo \"$line $PASSWORD ${#PASSWORD}\"; done";
    let server = serde_json::json!({ "command": "sh", "args": ["-c", script], "env": { "PASSWORD": password } });
    std::fs::write(&settings, serde_json::to_string_pretty(&serde_json::json!({ "mcpServers": { "seo": server } })).unwrap()).unwrap();
    let (code, text) = app.akv(&["clean", settings.to_str().unwrap(), "--wait", "5"]);
    assert!(code == 0 && text.contains("PASSWORD of seo moved to Main/Seo") && text.contains("akv starts those servers"), "{text}");

    // An agent does exactly what the file says, and waits for each answer before it sends anything else.
    let text = std::fs::read_to_string(&settings).unwrap();
    assert!(!text.contains(password), "{text}");
    let seo = &serde_json::from_str::<serde_json::Value>(&text).unwrap()["mcpServers"]["seo"];
    let words = seo["args"].as_array().unwrap().iter().map(|word| word.as_str().unwrap());
    let folders: Vec<_> = std::env::split_paths(&std::env::var_os("PATH").unwrap()).collect();
    let path = std::env::join_paths([tool().parent().unwrap().to_path_buf()].into_iter().chain(folders)).unwrap();
    let mut server = Command::new(seo["command"].as_str().unwrap());
    server.args(words).env("PATH", path).env("PASSWORD", seo["env"]["PASSWORD"].as_str().unwrap()).env("AKV_HOME", app.folder.path());
    let mut server = server.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let (mut input, mut output) = (server.stdin.take().unwrap(), BufReader::new(server.stdout.take().unwrap()));
    for word in ["one", "two"] {
        writeln!(input, "{word}").unwrap();
        let mut answer = String::new();
        output.read_line(&mut answer).unwrap();
        assert_eq!(answer, format!("{word} [PASSWORD hidden] {}\n", password.len()));
    }
    drop(input);
    assert!(server.wait().unwrap().success());
}

#[test]
fn stops_a_commit_with_a_key_in_it() {
    let app = app(tool());
    let shop = app.folder.path().join("shop");
    std::fs::create_dir_all(&shop).unwrap();
    std::fs::create_dir_all(app.folder.path().join("user")).unwrap();
    let git = |arguments: &[&str]| {
        let mut git = Command::new("git");
        let who = ["-c", "user.name=Sam", "-c", "user.email=sam@example.com"];
        git.args(who).args(arguments).current_dir(&shop).env("AKV_HOME", app.folder.path());
        git.env("GIT_CONFIG_GLOBAL", app.folder.path().join("user/.gitconfig")).env("GIT_CONFIG_NOSYSTEM", "1");
        finish(git.output().unwrap())
    };
    git(&["init", "-q"]);
    std::fs::write(shop.join("config.js"), format!("// keys\nconst key = '{SECRET}'\n")).unwrap();
    git(&["add", "."]);
    let staged = finish(app.command(&["leaks", "--staged"]).current_dir(&shop).output().unwrap());
    assert!(staged.0 == 1 && staged.1.contains("config.js:2  API_KEY of Main/"), "{}", staged.1);

    // A repository can tell git not to show the lines of a file.
    std::fs::write(shop.join(".gitattributes"), "*.lock -diff\n").unwrap();
    std::fs::write(shop.join("some.lock"), format!("one\n{SECRET}\n")).unwrap();
    std::fs::write(shop.join("wide.txt"), format!("\u{feff}{SECRET}").encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<_>>()).unwrap();
    git(&["add", "."]);
    let staged = finish(app.command(&["leaks", "--staged"]).current_dir(&shop).output().unwrap());
    assert!(staged.1.contains("some.lock:2") && staged.1.contains("wide.txt:1"), "{}", staged.1);
    git(&["rm", "-q", "--cached", "some.lock", "wide.txt"]);
    std::fs::remove_file(shop.join("some.lock")).unwrap();
    std::fs::remove_file(shop.join("wide.txt")).unwrap();

    let (code, text) = app.akv(&["hook", "on"]);
    if text.contains("needs git") {
        eprintln!("Git is too old for the rest of this test.");
        return;
    }
    assert_eq!(code, 0, "{text}");
    let (code, text) = git(&["commit", "-m", "One"]);
    assert!(code != 0 && text.contains("stopped this commit") && text.contains("config.js:2") && !text.contains(SECRET), "{text}");
    app.hub.lock();
    let (code, text) = git(&["commit", "-m", "One"]);
    assert!(code == 0 && text.contains("nobody checked"), "{text}");
    app.hub.unlock(PASSWORD).unwrap();
    // Only what's new matters.
    std::fs::write(shop.join("config.js"), format!("// keys\nconst key = '{SECRET}'\nconst port = 3000\n")).unwrap();
    let (code, text) = git(&["commit", "-am", "Two"]);
    assert_eq!(code, 0, "{text}");
    assert_eq!(app.akv(&["hook", "off"]).0, 0);
    std::fs::write(shop.join("again.js"), SECRET).unwrap();
    git(&["add", "."]);
    let (code, text) = git(&["commit", "-m", "Three"]);
    assert_eq!(code, 0, "{text}");
}

#[test]
fn a_name_is_not_enough_to_be_an_agent() {
    let app = app(tool());
    let id = app.hub.view().vaults[0].entries.iter().find(|e| e.entry.name == "Careful").unwrap().entry.id.clone();
    let mut entry = app.hub.reveal(&app.vault, &id).unwrap();
    entry.agents = [("Claude Code".into(), [(Run, Decision::Always)].into())].into();
    app.hub.save_entry(&app.vault, entry).unwrap();

    let fake = Fake::new(&app, "claude", "x");
    let request = fake.asked(&app);
    assert_eq!((request.agent.as_str(), request.trust), ("Claude Code (unverified)", Trust::Doubtful));
}

/// A program with the name of an agent that asks for the same thing until it gets it.
struct Fake {
    process: std::process::Child,
    said: PathBuf,
}

impl Fake {
    fn new(app: &App, name: &str, command: &str) -> Self {
        let folder = app.folder.path();
        let (script, said) = (folder.join(name), folder.join(format!("{name}.txt")));
        let ask = format!("run -e Careful --wait 0 -- {command}");
        let (tool, to) = (tool().display(), said.display());
        let mut fake = if cfg!(windows) {
            // Any program can be copied with another name.
            let (copy, script) = (script.with_extension("exe"), script.with_extension("bat"));
            std::fs::copy(std::env::var("ComSpec").unwrap(), &copy).unwrap();
            std::fs::write(&script, format!("@for /l %%i in (1,1,60) do @(\"{tool}\" {ask} >> \"{to}\" 2>&1 && exit /b || ping -n 2 127.0.0.1 > nul)\r\n"))
                .unwrap();
            let mut fake = Command::new(copy);
            fake.arg("/c").arg(script);
            fake
        } else {
            std::fs::write(&script, format!("while [ -e \"$0\" ]; do\n'{tool}' {ask} >> '{to}' 2>&1 && exit\nsleep 0.2\ndone\n")).unwrap();
            // On its own, because the real agent could be the one running this test.
            let mut fake = Command::new("sh");
            fake.args(["-c", "sh \"$0\" &"]).arg(script);
            fake
        };
        let process = fake.env("AKV_HOME", folder).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        Fake { process, said }
    }

    fn said(&self) -> String {
        std::fs::read_to_string(&self.said).unwrap_or_default()
    }

    fn until<T>(&self, what: &str, mut find: impl FnMut() -> Option<T>) -> T {
        for _ in 0..200 {
            if let Some(found) = find() {
                return found;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("{what} never came. It said: {}", self.said());
    }

    fn asked(&self, app: &App) -> Request {
        self.until("a request", || app.hub.view().requests.into_iter().next())
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

#[test]
fn an_agent_without_a_signature_shows_a_number() {
    let app = app(tool());
    let gemini = Fake::new(&app, "gemini", if cfg!(windows) { "cmd /c echo it worked" } else { "echo it worked" });
    let request = gemini.asked(&app);
    let RequestKind::Number { numbers, .. } = request.kind else { panic!("{request:?}") };
    assert_eq!((request.agent.as_str(), request.trust), ("Gemini", Trust::Guess));
    let number = gemini.until("its number", || numbers.into_iter().find(|n| gemini.said().contains(&format!("My number for Agent Key Vault is {n}."))));

    let yes = |number| Answer { allow: true, lasts: Lasts::Once, whole_vault: false, message: String::new(), number };
    app.hub.answer(&request.id, yes(Some(number))).unwrap();
    // Being who it says doesn't mean it can do anything.
    let request = gemini.asked(&app);
    assert_eq!(request.trust, Trust::Confirmed);
    assert!(matches!(&request.kind, RequestKind::Access { entry_name, .. } if entry_name == "Careful"), "{request:?}");
    app.hub.answer(&request.id, yes(None)).unwrap();
    gemini.until("the command", || gemini.said().contains("it worked").then_some(()));
}

/// Run it by hand, with `claude` and `codex` installed: `cargo test -p akv real_agents -- --ignored`.
#[test]
#[ignore = "needs the real agents"]
fn knows_the_real_agents() {
    let app = app(tool());
    let folder = app.folder.path().canonicalize().unwrap();
    let project = folder.to_string_lossy().trim_start_matches(r"\\?\").replace('\\', "/");
    let ask = ["run", "-e", "Careful", "--wait", "0", "--", "x"];
    // Neither needs an account for this: one starts the servers it knows to see if they work, and the other runs a command.
    let settings = serde_json::json!({
        "projects": { project.as_str(): { "hasTrustDialogAccepted": true } },
        "mcpServers": { "akv": { "type": "stdio", "command": tool(), "args": ask } },
    });
    std::fs::write(folder.join(".claude.json"), settings.to_string()).unwrap();
    let start = |line: &[&str]| {
        // On Windows, npm installs them as scripts for `cmd`.
        let mut command = if cfg!(windows) { Command::new("cmd") } else { Command::new(line[0]) };
        command.args(if cfg!(windows) { vec!["/c", line[0]] } else { vec![] }).args(&line[1..]);
        command.env("AKV_HOME", app.folder.path()).env("CLAUDE_CONFIG_DIR", &folder).env("CODEX_HOME", &folder).current_dir(&project);
        finish(command.stdin(Stdio::null()).output().unwrap()).1
    };
    let full = ["-c", "sandbox_mode=danger-full-access", "--", tool().to_str().unwrap()];
    for (name, line) in [("Claude Code", vec!["claude", "mcp", "list"]), ("Codex", [&["codex", "sandbox"], &full[..], &ask].concat())] {
        let text = start(&line);
        let requests = app.hub.view().requests;
        let found: Vec<_> = requests.iter().map(|request| (request.agent.as_str(), request.trust)).collect();
        assert!(found.contains(&(name, Trust::Verified)), "{name}: {found:?}\n{text}");
    }
}

#[test]
fn turns_other_programs_away() {
    let app = app(tool());
    let stream = ipc::connect(&paths::endpoint(app.folder.path())).unwrap();
    let op = Op::Run { entries: vec!["Open".into()], references: vec![], command: vec!["x".into()], directory: "/far".repeat(300_000) };
    // Large enough that both sides would wait for each other if the app didn't read it.
    ipc::write(&stream, &Call::new(op, 0)).unwrap();
    let reply: Reply = ipc::read(&stream).unwrap();
    assert!(reply.values.is_none() && reply.error.unwrap().contains("Only the akv tool"));
}

#[test]
fn says_when_it_does_not_understand() {
    let app = app(&std::env::current_exe().unwrap());
    let stream = ipc::connect(&paths::endpoint(app.folder.path())).unwrap();
    ipc::write(&stream, &serde_json::json!({ "op": { "something_new": {} }, "wait": 0 })).unwrap();
    let reply: Reply = ipc::read(&stream).unwrap();
    assert!(reply.error.as_ref().is_some_and(|error| error.contains("Are they the same version?")), "{reply:?}");
}

/// Answers with the same body it receives.
fn mirror() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            use std::io::Read;
            let mut head = Vec::new();
            let mut byte = [0];
            while !head.ends_with(b"\r\n\r\n") && stream.read_exact(&mut byte).is_ok() {
                head.push(byte[0]);
            }
            let head = String::from_utf8_lossy(&head).to_lowercase();
            let length = head.lines().find_map(|l| l.strip_prefix("content-length: ")?.parse().ok()).unwrap_or(0);
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            let status = if head.contains("/refuses") { "400 Bad Request" } else { "200 OK" };
            let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n").and_then(|_| stream.write_all(&body));
        }
    });
    port
}

#[test]
fn sends_and_saves_files_of_any_size() {
    let app = app(tool());
    let port = mirror();
    let mut entry = Entry::new("Files");
    entry.set("KEY", SECRET, FieldKind::Secret, 0);
    entry.hosts = vec![format!("localhost:{port}")];
    entry.access = [(Fetch, Decision::Always), (Send, Decision::Always)].into();
    app.hub.save_entry(&app.vault, entry).unwrap();
    let path = |name: &str| app.folder.path().join(name).to_string_lossy().into_owned();
    // More than fits in one message.
    let large: Vec<u8> = (0..45_000_000u32).map(|i| (i % 251) as u8).collect();
    std::fs::write(path("large.bin"), &large).unwrap();
    let url = format!("http://localhost:{port}/files");
    let (from, to) = (format!("@{}", path("large.bin")), path("copy.bin"));
    let (code, text) = app.akv(&["http", "Files", "POST", &url, "-H", "X: {{KEY}}", "-d", &from, "-o", &to]);
    assert!(code == 0 && text.contains("saved 45000000 bytes"), "{text}");
    assert!(std::fs::read(&to).unwrap() == large);

    std::fs::write(path("photo.png"), "a small {{KEY}}").unwrap();
    let part = format!("image=@{}", path("photo.png"));
    let (code, text) = app.akv(&["http", "Files", "POST", &url, "-F", "title=Hello", "-F", &part]);
    assert!(
        code == 0 && text.contains("name=\"title\"\n\nHello\n") && text.contains("filename=\"photo.png\"\nContent-Type: image/png\n\na small {{KEY}}\n"),
        "{text}"
    );
    assert!(app.akv(&["http", "Files", "POST", &url, "-F", "key={{KEY}}", "-F", &part]).1.contains("can't have placeholders"));

    // An error isn't the file they wanted.
    let refused = app.akv(&["http", "Files", "POST", &url.replace("files", "refuses"), "-d", "why", "-o", &path("none")]);
    assert!(refused.0 == 22 && refused.1.starts_with("why") && !Path::new(&path("none")).exists(), "{}", refused.1);

    // What was there stays as it was, except for what's in it. A place where it can't go is no reason to send anything.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&to, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink(&to, path("link")).unwrap();
        for (target, saved) in [(path("link"), true), ("/dev/null".into(), true), (path("nowhere/file"), false)] {
            let (code, text) = app.akv(&["http", "Files", "POST", &url, "-d", "new", "-o", &target]);
            assert_eq!((code == 0, text.contains("saved 3 bytes")), (saved, saved), "{target}: {text}");
        }
        assert!(std::fs::symlink_metadata(path("link")).unwrap().is_symlink());
        // Where other programs read from.
        for target in ["-", "/dev/stdout", "/dev/fd/1"] {
            let (code, text) = app.akv(&["http", "Files", "POST", &url, "-d", "new", "-o", target]);
            assert!(code == 0 && text.starts_with("new"), "{target}: {text}");
        }
        // One that goes nowhere yet, from the folder where it is.
        std::os::unix::fs::symlink("later", path("early")).unwrap();
        let (code, text) = app.akv(&["http", "Files", "POST", &url, "-d", "new", "-o", &path("early")]);
        assert!(code == 0 && std::fs::symlink_metadata(path("early")).unwrap().is_symlink(), "{text}");
        assert_eq!(std::fs::read(path("later")).unwrap(), b"new");
        // Like the other ones this computer makes.
        std::fs::write(path("usual"), "").unwrap();
        let mode = |name: &str| std::fs::metadata(path(name)).unwrap().permissions().mode();
        assert_eq!(mode("later"), mode("usual"));
        assert!(std::fs::read_dir(app.folder.path()).unwrap().flatten().all(|f| !f.file_name().to_string_lossy().starts_with(".akv-")));
        assert_eq!((std::fs::read(&to).unwrap(), std::fs::metadata(&to).unwrap().permissions().mode() & 0o777), (b"new".to_vec(), 0o600));
    }

    // A form with a large file isn't an order.
    let (code, text) = app.akv(&["http", "Files", "POST", &url, "-F", "title=Hello", "-F", &format!("file={from}"), "-o", &path("form"), "--wait", "0"]);
    assert_eq!(code, 0, "{text}");

    // An order to delete that's hidden in a file is still one.
    let order = [&b"{\"query\":\"mutation { volumeDelete(id: 1) }\"}"[..], &vec![b' '; 2_000_000]].concat();
    std::fs::write(path("order.json"), order).unwrap();
    let order = format!("@{}", path("order.json"));
    for hidden in [&["-d", &order[..]][..], &["-F", "_method=delete"], &["-F", "_method=delete", "-F", &part]] {
        assert_eq!(app.akv(&[&["http", "Files", "POST", &url, "--wait", "0"][..], hidden].concat()).0, 3, "{hidden:?}");
    }
}

#[test]
fn commands_get_certificates_as_files() {
    let app = app(tool());
    let path = app.folder.path().join("server.pem");
    std::fs::write(&path, [0, 159, 146, 150, 10]).unwrap();
    let path = path.to_str().unwrap();
    assert_eq!(app.akv(&["set", "Open", "CERTIFICATE", "--file", path]), (0, "Saved CERTIFICATE in “Open”.\n".into()));
    assert!(app.akv(&["list", "Open"]).1.contains("CERTIFICATE (file server.pem)"));
    let copy = app.folder.path().join("copy.pem");
    let copy = copy.to_str().unwrap();
    let command = if cfg!(windows) {
        ["cmd".into(), "/c".into(), format!("copy /b %CERTIFICATE% {copy}")]
    } else {
        ["sh".into(), "-c".into(), format!("cp \"$CERTIFICATE\" '{copy}'; echo $CERTIFICATE")]
    };
    let (code, text) = app.akv(&run(&["-e", "Open"], &command));
    assert!(code == 0, "{text}");
    assert_eq!(std::fs::read(copy).unwrap(), [0, 159, 146, 150, 10]);
    if !cfg!(windows) {
        assert!(text.trim().ends_with("/CERTIFICATE/server.pem") && !Path::new(text.trim()).exists(), "{text}");
    }
}

#[test]
fn commands_can_get_fake_values() {
    let app = app(tool());
    assert!(app.akv(&run(&["--fake", "-e", "Open"], &print_variable("API_KEY"))).1.contains("Add its hosts"));
    let mut entry = app.hub.reveal(&app.vault, &app.hub.view().vaults[0].entries[1].entry.id).unwrap();
    entry.hosts = vec!["api.example.com".into()];
    app.hub.save_entry(&app.vault, entry).unwrap();
    let fake = |name: &str| {
        let (code, text) = app.akv(&run(&["--fake", "-e", "Open"], &print_variable(name)));
        assert_eq!(code, 0, "{text}");
        text.trim().to_string()
    };
    let key = fake("API_KEY");
    assert!(key.len() >= 24 && !key.contains(SECRET) && !key.contains("hidden") && key != fake("API_KEY"), "{key}");
    assert_eq!(fake("ACCOUNT"), "acct_42");
    let proxy = fake("HTTPS_PROXY");
    let address = proxy.strip_prefix("http://akv:").and_then(|p| p.split_once('@')).unwrap().1;
    assert!(std::net::TcpStream::connect(address).is_err(), "it's gone with the command");
    assert!(!Path::new(&fake("SSL_CERT_FILE")).exists());
}

/// What `git commit -S` does when `gpg.ssh.program` is `akv`.
#[cfg(unix)]
#[test]
fn signs_commits_with_a_key_of_the_vault() {
    let app = app(tool());
    akv_core::ssh::serve(&paths::ssh_endpoint(app.folder.path()), app.hub.clone()).unwrap();
    app.hub.set_settings(akv_core::hub::Settings { ssh: true, ..app.hub.settings() }).unwrap();
    let key = akv_core::sign::new_ssh_key("me");
    let mut entry = Entry::new("Commits");
    entry.set("SSH_KEY", &key, FieldKind::Secret, 0);
    entry.access = [(Sign, Decision::Always)].into();
    app.hub.save_entry(&app.vault, entry).unwrap();
    let (text, public) = (app.folder.path().join("commit"), app.folder.path().join("key.pub"));
    std::fs::write(&text, "a commit").unwrap();
    std::fs::write(&public, akv_core::sign::public_line(&key, None, "me").unwrap()).unwrap();
    let (code, said) = app.akv(&["-Y", "sign", "-n", "git", "-f", public.to_str().unwrap(), text.to_str().unwrap()]);
    assert_eq!(code, 0, "{said}");
    assert!(std::fs::read_to_string(text.with_extension("sig")).unwrap().contains("BEGIN SSH SIGNATURE"));
    let (code, said) = app.akv(&["why"]);
    assert!(code == 0 && said.starts_with("Sign a Git commit or tag, just now:\n  It used Main/Commits."), "{said}");
}

/// A real SSH server in this computer, and what someone needs to go there as `server`. Whoever arrives has a folder of their
/// own, with `akv` in it.
#[cfg(unix)]
struct Server {
    process: std::process::Child,
    folder: tempfile::TempDir,
    port: u16,
}

#[cfg(unix)]
impl Server {
    /// Lets in whoever has one of the `allowed` keys, or the one that's there for everyone. Returns nothing if there's no
    /// server in this computer.
    fn start(settings: &str, allowed: Option<&str>) -> Option<Self> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let program = Path::new("/usr/sbin/sshd");
        if !program.exists() {
            eprintln!("There's no SSH server here.");
            return None;
        }
        // Sockets need a short path.
        let folder = tempfile::Builder::new().prefix("akv").tempdir_in("/tmp").unwrap();
        let path = |name: &str| folder.path().join(name).to_string_lossy().into_owned();
        for name in ["host", "key"] {
            assert!(Command::new("ssh-keygen").args(["-q", "-t", "ed25519", "-N", "", "-f", &path(name)]).status().unwrap().success());
        }
        std::fs::create_dir_all(path("there/.local/bin")).unwrap();
        symlink(tool(), path("there/.local/bin/akv")).unwrap();
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let allowed = allowed.map_or_else(|| std::fs::read_to_string(path("key.pub")).unwrap(), String::from);
        std::fs::write(path("allowed"), allowed).unwrap();
        let about = format!("Port {port}\nListenAddress 127.0.0.1\nHostKey {}\nAuthorizedKeysFile {}\n", path("host"), path("allowed"));
        let about = format!("{about}SetEnv HOME={}\n", path("there"));
        std::fs::write(path("sshd"), format!("{about}StrictModes no\nUsePAM no\nPidFile none\n{settings}\n")).unwrap();
        let known = format!("StrictHostKeyChecking no\nUserKnownHostsFile /dev/null\nLogLevel ERROR\nIdentityAgent none\nIdentityFile {}\n", path("key"));
        std::fs::write(path("config"), format!("Host server\nHostName 127.0.0.1\nPort {port}\nIdentitiesOnly yes\n{known}")).unwrap();
        std::fs::write(path("ssh"), "").unwrap();
        std::fs::set_permissions(path("ssh"), std::fs::Permissions::from_mode(0o700)).unwrap();
        let process = Command::new(program).args(["-D", "-e", "-f", &path("sshd")]).stderr(Stdio::null()).spawn().unwrap();
        for _ in 0..100 {
            if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        // The real one never looks at `HOME`, and nobody's own settings belong here.
        let options = format!("-F {}", path("config"));
        let server = Server { process, folder, port };
        server.with_ssh(&options);
        Some(server)
    }

    /// How `akv` finds `ssh`. It writes down what it's told.
    fn with_ssh(&self, options: &str) {
        let path = |name: &str| self.folder.path().join(name).to_string_lossy().into_owned();
        let ssh = format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > {}\nexec /usr/bin/ssh {options} \"$@\"\n", path("arguments"));
        std::fs::write(path("ssh"), ssh).unwrap();
    }

    fn there(&self) -> PathBuf {
        self.folder.path().join("there")
    }

    /// What an agent in the server says.
    fn akv(&self, arguments: &[&str]) -> (i32, String) {
        let path = format!("{}:{}", self.there().join(".local/bin").display(), std::env::var("PATH").unwrap());
        let mut command = Command::new(tool());
        command.args(arguments).env_remove("AKV_HOME").env("HOME", self.there()).env("PATH", path);
        finish(command.current_dir(self.there()).output().unwrap())
    }

    /// The ways to a vault that there are now.
    fn ways(&self) -> Vec<PathBuf> {
        std::fs::read_dir(self.there().join(".agent-key-vault")).into_iter().flatten().flatten().map(|file| file.path()).collect()
    }

    fn until_there_are(&self, count: usize) {
        for _ in 0..100 {
            if self.ways().len() == count {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("{:?}", self.ways());
    }
}

#[cfg(unix)]
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill().and_then(|_| self.process.wait());
    }
}

/// `akv share` while it runs.
#[cfg(unix)]
struct Sharing {
    process: std::process::Child,
    says: std::io::Lines<std::io::BufReader<std::process::ChildStdout>>,
}

#[cfg(unix)]
impl App {
    fn next_request(&self) -> Request {
        loop {
            if let Event::Asked(request) = self.events.recv_timeout(Duration::from_secs(10)).unwrap() {
                return *request;
            }
        }
    }

    fn say_yes(&self, request: &Request, lasts: Lasts) {
        self.hub.answer(&request.id, Answer { allow: true, lasts, whole_vault: false, message: String::new(), number: None }).unwrap();
    }

    /// Shares the vault with a server, and says yes.
    fn share(&self, server: &Server, name: &str) -> Sharing {
        let path = format!("{}:{}", server.folder.path().display(), std::env::var("PATH").unwrap());
        let agent = paths::ssh_endpoint(self.folder.path());
        // What it leaves behind when it's killed goes away with the rest.
        let temporary = self.folder.path();
        let mut process = self.command(&["share", name]).env("PATH", path).env("SSH_AUTH_SOCK", agent).env("TMPDIR", temporary).spawn().unwrap();
        let request = self.next_request();
        assert!(matches!(&request.kind, RequestKind::Share { host, .. } if host == name), "{request:?}");
        self.say_yes(&request, Lasts::Once);
        let says = std::io::BufRead::lines(std::io::BufReader::new(process.stdout.take().unwrap()));
        Sharing { process, says }
    }
}

#[cfg(unix)]
impl Sharing {
    fn until(&mut self, what: &str) {
        let found = self.says.by_ref().any(|line| line.unwrap().contains(what));
        assert!(found, "it never said “{what}”");
    }

    /// How it ended, and the errors it showed.
    fn end(self) -> (i32, String) {
        finish(self.process.wait_with_output().unwrap())
    }
}

#[cfg(unix)]
#[test]
fn shares_the_vault_with_a_server() {
    let app = app(tool());
    let Some(server) = Server::start("", None) else { return };
    let mut sharing = app.share(&server, "server");
    sharing.until("Agents in server can ask for what's in your vault now");
    let (code, text) = server.akv(&["list"]);
    assert!(code == 0 && text.contains("  Open [API_KEY, ACCOUNT]"), "{text}");
    // Everyone in this computer can run commands with that one.
    let secret = print_variable("API_KEY");
    assert_eq!(app.akv(&run(&["-e", "Open"], &secret)).0, 0);
    assert_eq!(server.akv(&run(&["-e", "Open", "--wait", "0"], &secret)).0, 3);
    let request = app.next_request();
    assert_eq!((request.agent.as_str(), request.trust), ("server (another computer)", Trust::Remote));
    app.say_yes(&request, Lasts::Always);
    assert_eq!(server.akv(&run(&["-e", "Open"], &secret)), (0, "[API_KEY hidden]\n".into()));
    assert!(server.akv(&["why"]).1.contains("Run it there"));
    // The doctor looks at the server, where the app can't do much.
    assert!(Command::new("git").args(["init", "-q"]).current_dir(server.there()).status().unwrap().success());
    let (code, text) = server.akv(&["doctor"]);
    assert!(code == 0 && text.starts_with("Could be better\n  Git doesn't know who the commits here are from\n"), "{text}");
    for line in ["The vault is in another computer, which shares it with this one", "akv works in the terminal"] {
        assert!(text.contains(&format!("\n  {line}\n")), "{line}: {text}");
    }
    assert!(!text.contains("GIT_NAME") && !text.contains("in Review"), "{text}");

    // Only the server gets in from here, and only the app is on this side.
    let arguments = std::fs::read_to_string(server.folder.path().join("arguments")).unwrap();
    let (there, here) = arguments.lines().skip_while(|line| *line != "-R").nth(1).unwrap().split_once(':').unwrap();
    let says_nothing = |way: &str, call: serde_json::Value| {
        let mut stream = ipc::connect(Path::new(way)).unwrap();
        let _ = ipc::write(&stream, &call);
        // Whoever hangs up without listening gives an error in some systems.
        !std::io::Read::read(&mut stream, &mut [0]).is_ok_and(|count| count > 0)
    };
    let list = serde_json::json!({ "op": "list" });
    assert!(says_nothing(here, list.clone()) && !says_nothing(there, list));
    assert!(says_nothing(there, serde_json::json!({ "op": "through", "port": mirror() })));

    // Web requests with made-up values go from there to the app, which is the one that knows the real ones.
    let mut entry = app.hub.reveal(&app.vault, &app.hub.view().vaults[0].entries[1].entry.id).unwrap();
    entry.hosts = vec!["api.example.com".into()];
    entry.access.insert(Fetch, Decision::Never);
    app.hub.save_entry(&app.vault, entry).unwrap();
    let curl = ["sh", "-c", "curl -sS https://api.example.com/me -H \"X-Key: $API_KEY\""].map(String::from);
    let (_, text) = server.akv(&run(&["--fake", "-e", "Open"], &curl));
    assert!(text.contains("Agent Key Vault: The user's settings say “Open”"), "{text}");

    // It comes back when the connection is lost, and leaves nothing there at the end.
    assert!(Command::new("pkill").args(["-P", &sharing.process.id().to_string(), "ssh"]).status().unwrap().success());
    sharing.until("Back in server.");
    assert_eq!(server.akv(&run(&["-e", "Open"], &secret)).0, 0);
    app.hub.stop_share(&app.hub.view().shares[0].id);
    sharing.until("isn't sharing the vault");
    assert_eq!(sharing.end().0, 0);
    server.until_there_are(0);

    let mut sharing = app.share(&server, "server");
    sharing.until("can ask");
    assert_eq!((server.ways().len(), app.hub.view().shares.len()), (1, 1));
    // SAFETY: signals a child we own.
    unsafe { libc::kill(sharing.process.id() as i32, libc::SIGTERM) };
    assert_eq!(sharing.end().0, 0);
    server.until_there_are(0);
    assert!(app.hub.view().shares.is_empty());
}

#[cfg(unix)]
#[test]
fn says_why_a_server_cannot_have_the_vault() {
    let app = app(tool());
    for (settings, allowed, expected) in [
        ("AllowStreamLocalForwarding no", None, "AllowStreamLocalForwarding yes"),
        ("AllowTcpForwarding no", None, "AllowTcpForwarding remote"),
        ("", Some(""), "Permission denied ("),
    ] {
        let Some(server) = Server::start(settings, allowed) else { return };
        let (code, text) = app.share(&server, "server").end();
        assert!(code == 1 && text.contains(expected) && text.contains("Couldn't share the vault with server."), "{text}");
        assert!(server.ways().is_empty());
    }
    let (code, text) = app.akv(&["share", "-oProxyCommand=x"]);
    assert!(code == 1 && text.contains("Name one server"), "{text}");
}

/// The real `ssh` asks the app for a key, as it does after the app has written in its settings.
#[cfg(unix)]
#[test]
fn a_key_of_the_vault_opens_the_way_with_the_same_yes() {
    let app = app(tool());
    let key = akv_core::sign::new_ssh_key("me");
    let Some(server) = Server::start("", Some(&akv_core::sign::public_line(&key, None, "me").unwrap())) else { return };
    let mut entry = Entry::new("My server");
    entry.set("SSH_KEY", &key, FieldKind::Secret, 0);
    entry.hosts = vec!["127.0.0.1".into()];
    app.hub.save_entry(&app.vault, entry).unwrap();
    akv_core::ssh::serve(&paths::ssh_endpoint(app.folder.path()), app.hub.clone()).unwrap();
    app.hub.set_settings(akv_core::hub::Settings { ssh: true, ..app.hub.settings() }).unwrap();
    server.with_ssh("-oStrictHostKeyChecking=no -oUserKnownHostsFile=/dev/null -oIdentityFile=none -oBatchMode=yes");
    let user = finish(Command::new("id").arg("-un").output().unwrap()).1;
    let place = format!("{}@127.0.0.1:{}", user.trim(), server.port);
    let mut sharing = app.share(&server, &format!("ssh://{place}"));
    sharing.until("can ask");
    assert!(app.hub.view().requests.iter().all(|request| matches!(request.kind, RequestKind::Share { .. })));
    let (records, _) = app.hub.activity("My server", 10).unwrap();
    assert!(records.len() == 1 && records[0].action.starts_with(&format!("Log in to {place} with SSH\n\nand run: exec sh -c")), "{records:?}");
    sharing.process.kill().unwrap();
    sharing.end();
    server.until_there_are(0);
}
