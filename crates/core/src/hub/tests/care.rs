//! What looks after the person: the leak guard, night mode, the brake, suggestions, changing keys and the rescue sheet.

use super::*;
use crate::{leaks::Place, proto::Piece};

const KEY: &str = "sk-0123456789abcdef";

impl App {
    fn user(&self) -> PathBuf {
        self.folder.path().join("home/user")
    }

    fn write(&self, path: &str, text: &str) -> PathBuf {
        let path = self.user().join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, text).unwrap();
        // The guard waits until whoever is writing has finished.
        let earlier = std::time::SystemTime::now() - Duration::from_secs(60);
        fs::File::options().write(true).open(&path).unwrap().set_modified(earlier).unwrap();
        path
    }

    fn suggestions(&self) -> Vec<String> {
        let kind = |s: &Suggestion| serde_json::to_value(s).unwrap()["id"].as_str().unwrap().split(':').next().unwrap().to_string();
        self.hub.view().suggestions.iter().map(kind).collect()
    }

    fn leaks(&self) -> Vec<String> {
        self.hub.view().guard.leaks.iter().map(|l| format!("{} {}", l.name, l.short)).collect()
    }
}

#[test]
fn the_brake_stops_a_loop() {
    let app = app();
    app.add("A", allow(Capability::Run, Decision::Always));
    app.hub.set_settings(Settings { brake: Some(10), ..app.hub.settings() }).unwrap();
    for _ in 0..10 {
        assert_eq!(value(&app.run("A", 0)), Some("secret-A"));
    }
    let (call, request) = app.call_and_ask(run_op(&["A"]));
    assert!(matches!(&request.kind, RequestKind::Brake { reason } if reason.contains("A 11 times")), "{:?}", request.kind);
    app.hub.answer(&request.id, answer(false, Lasts::Once, false)).unwrap();
    assert!(call.join().unwrap().error.unwrap().contains("stopped you"));
    assert!(app.run("A", 0).error.unwrap().contains("let you go on"), "it stays stopped, without asking again");
    assert!(app.call(Op::Test { entries: vec![], all: false }, 0).error.is_some());
    assert!(app.call(Op::List { search: String::new(), all: false }, 0).entries.is_some());
    let other = app.hub.handle(Call::new(run_op(&["A"]), 0), &signed("Claude Code"), &|| true);
    assert_eq!(value(&other), Some("secret-A"), "only the one that's in a loop");
    assert!(app.suggestions().contains(&"stopped".to_string()));

    app.hub.resume("Codex").unwrap();
    for _ in 0..30 {
        assert_eq!(value(&app.run("A", 0)), Some("secret-A"), "it's trusted for a while");
    }
    assert!(!app.suggestions().contains(&"stopped".to_string()));
}

#[test]
fn the_brake_notices_keys_it_never_uses() {
    let app = app();
    let names = ["A", "B", "C", "D", "E", "F", "G"];
    for name in names {
        app.add(name, allow(Capability::Run, Decision::Always));
    }
    for name in &names[..5] {
        assert!(app.run(name, 0).values.is_some());
    }
    let (call, request) = app.call_and_ask(run_op(&["F"]));
    assert!(matches!(&request.kind, RequestKind::Brake { reason } if reason.contains("6 entries") && reason.contains("A, B, C")));
    app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
    assert_eq!(value(&call.join().unwrap()), Some("secret-F"));
    assert!(app.run("G", 0).values.is_some());

    // What the person approves one by one isn't suspicious.
    let app = super::app();
    for name in names {
        app.add(name, |_| {});
        let (call, request) = app.call_and_ask(run_op(&[name]));
        assert!(matches!(request.kind, RequestKind::Access { .. }));
        app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
        assert!(call.join().unwrap().values.is_some());
    }
}

#[test]
fn at_night_it_doesnt_ask() {
    let app = app();
    let id = app.add("A", |_| {});
    app.add("Other", |_| {});
    app.add("Closed", allow(Capability::Run, Decision::Never));
    app.add("Api", |e| e.hosts = vec!["api.example.com".into()]);
    let choice = NightChoice { most: 2, entries: Some(vec![id.clone()]), ..Default::default() };
    assert!(app.hub.start_night(now() - 1, choice.clone()).is_err());
    assert!(app.hub.start_night(now() + 48 * 60 * MINUTE, choice.clone()).is_err());
    app.hub.start_night(now() + 60 * MINUTE, choice.clone()).unwrap();
    assert!(app.run("Other", 0).pending.is_some(), "only the chosen ones");
    assert_eq!(value(&app.run("A", 0)), Some("secret-A"));
    assert!(app.call(Op::Get { entry: "A".into(), field: "KEY".into() }, 0).error.is_some(), "values are never shown");
    assert_eq!(value(&app.run("A", 0)), Some("secret-A"));
    assert!(app.run("A", 0).pending.is_some(), "it has run out of uses");
    assert_eq!(app.hub.view().night.unwrap().used, 2);

    // It doesn't lock by itself, and what isn't urgent waits.
    app.hub.set_settings(Settings { lock_minutes: Some(5), ..app.hub.settings() }).unwrap();
    app.hub.lock_state().last_used -= 6 * MINUTE;
    app.events.try_iter().count();
    app.add("Soon", |e| e.expires = now() + MINUTE);
    app.hub.refresh();
    assert_eq!(app.hub.view().phase, "open");
    assert_eq!(app.notices(), [] as [&str; 0]);

    app.hub.stop_night().unwrap();
    assert_eq!(app.notices(), ["Night mode is over"]);
    let view = app.hub.view();
    assert!(view.night.is_none());
    let Some(Suggestion::Night { report, .. }) = view.suggestions.iter().find(|s| matches!(s, Suggestion::Night { .. })) else { panic!() };
    assert_eq!((report.used, report.most, report.full > 0), (2, 2, true));
    assert_eq!((report.uses[0].agent.as_str(), report.uses[0].entry.as_str(), report.uses[0].count), ("Codex", "A", 2));
    assert_eq!(report.news, ["Soon expires soon"]);
    app.hub.dismiss("night").unwrap();
    assert!(!app.suggestions().contains(&"night".to_string()));

    // All of them, but never a place or a use the person has ruled out.
    app.hub.start_night(now() + 60 * MINUTE, NightChoice::default()).unwrap();
    assert!(app.run("Other", 0).values.is_some());
    assert!(app.run("Closed", 0).error.is_some());
    assert!(app.call(http_op("GET", "https://evil.example.net/".into(), &[]), 0).pending.is_some());
    app.hub.lock_state().notes_mut().unwrap().night.as_mut().unwrap().until = now() - 1;
    assert!(app.run("A", 0).pending.is_some(), "it's morning");
    app.hub.refresh();
    assert!(app.hub.view().night.is_none());
}

#[test]
fn offers_to_stop_asking() {
    let app = app();
    let id = app.add("A", |_| {});
    let say_yes = || {
        let (call, request) = app.call_and_ask(run_op(&["A"]));
        let RequestKind::Access { allowed, .. } = request.kind else { panic!() };
        app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
        assert!(call.join().unwrap().values.is_some());
        allowed
    };
    assert_eq!([say_yes(), say_yes(), say_yes(), say_yes()], [0, 1, 2, 3]);
    assert!(!app.suggestions().contains(&"allow".to_string()));
    say_yes();
    let view = app.hub.view();
    let Some(Suggestion::Allow { agent, entry, capabilities, count, .. }) = view.suggestions.first() else { panic!("{:?}", view.suggestions) };
    assert_eq!((agent.as_str(), entry, &capabilities[..], *count), ("Codex", &id, &[Capability::Run][..], 5));
    app.hub.always_allow("Codex", &app.vault, &id).unwrap();
    assert!(app.run("A", 0).values.is_some());
    assert!(!app.suggestions().contains(&"allow".to_string()));

    // Entries nobody uses, but not forever.
    app.hub.refresh();
    let day = 24 * 60 * MINUTE;
    let age = |days: u64| {
        let mut state = app.hub.lock_state();
        let notes = state.notes_mut().unwrap();
        notes.since.values_mut().for_each(|t| *t -= days * day);
        notes.uses.values_mut().flat_map(|u| u.values_mut()).for_each(|t| *t -= days * day);
        notes.dismissed.values_mut().for_each(|t| *t -= days * day);
    };
    age(91);
    assert!(app.suggestions().contains(&"unused".to_string()));
    app.hub.dismiss(&format!("unused:{id}")).unwrap();
    assert!(!app.suggestions().contains(&"unused".to_string()));
    age(91);
    assert!(app.suggestions().contains(&"unused".to_string()));
    app.hub.used_by_person(&id);
    assert_eq!(app.suggestions(), ["sheet"]);

    // It's still known after closing the app.
    app.hub.lock();
    app.hub.unlock(MAIN).unwrap();
    assert_eq!(app.suggestions(), ["sheet"]);
    app.hub.dismiss("sheet").unwrap();
    assert_eq!(app.suggestions(), [] as [&str; 0]);
}

#[test]
fn a_rescue_sheet_opens_everything() {
    let app = app();
    app.add("A", |_| {});
    assert!(!app.hub.view().can_rescue);
    let sheet = app.hub.make_sheet().unwrap();
    assert_eq!(sheet.vaults[0].0, "Main");
    let elsewhere = app.folder.path().join("vaults");
    app.hub.create_vault("Later", Icon::default(), OTHER, &elsewhere, false).unwrap();
    assert_eq!(app.hub.sheet().unwrap().vaults.len(), 2, "new vaults are covered too");
    app.hub.lock();
    assert!(app.hub.view().can_rescue);
    assert!(app.hub.rescue("AAAA-BBBB", OTHER).is_err());
    assert!(app.hub.rescue(&sheet.code, "short").is_err());
    assert_eq!(app.hub.view().phase, "locked");
    app.hub.rescue(&sheet.code.to_lowercase(), "a brand new password").unwrap();
    app.entry("A");
    app.hub.lock();
    assert!(app.hub.unlock(MAIN).is_err());
    app.hub.unlock("a brand new password").unwrap();

    // Another computer only has the vault's file.
    let (sender, _events) = channel();
    let other = Hub::new(&app.folder.path().join("other"), sender).unwrap();
    other.create(OTHER).unwrap();
    other.add_folder(&elsewhere).unwrap();
    other.rescue_vault(&app.vault, &sheet.code, "a password for the vault").unwrap();
    assert_eq!(other.view().vaults.iter().filter(|v| v.is_open && v.is_linked).count(), 1);

    app.hub.refresh();
    let new = app.hub.make_sheet().unwrap();
    app.hub.lock();
    assert!(app.hub.rescue(&sheet.code, OTHER).is_err(), "the old sheet is useless");
    app.hub.rescue(&new.code, MAIN).unwrap();
    let later = app.hub.view().vaults.iter().find(|v| !v.is_open).unwrap().id.clone();
    app.hub.unlock_vault(&later, OTHER, false).unwrap();
    app.hub.cancel_sheet().unwrap();
    app.hub.lock();
    assert!(app.hub.rescue(&new.code, OTHER).is_err());
    assert!(!app.hub.view().can_rescue);
}

#[test]
fn finds_copies_and_gets_rid_of_them() {
    let app = app();
    let id = app.add("Api", |e| e.set("KEY", KEY, FieldKind::Secret, 0));
    let script = app.write("code/shop/deploy.sh", &format!("curl {KEY}\n"));
    let talk = app.write(".codex/sessions/one.jsonl", &format!("{{\"text\":\"{KEY}\"}}\n"));
    let history = app.write(".zsh_history", &format!("export KEY={KEY}\n"));
    app.events.try_iter().count();
    app.hub.guard_due();
    assert_eq!(app.notices(), ["Api is in plain text"]);
    assert_eq!(app.leaks(), ["Api ~/.zsh_history", "Api ~/.codex/sessions/one.jsonl", "Api ~/code/shop/deploy.sh"]);
    let view = serde_json::to_string(&app.hub.view()).unwrap();
    assert!(!view.contains(KEY));
    app.hub.guard_due();
    assert_eq!(app.notices(), [] as [&str; 0], "once a day is enough");

    let everything = [script.clone(), talk.clone(), history.clone()];
    assert_eq!(app.hub.cross_out(&everything).unwrap(), 2, "scripts are the person's own");
    assert!(!fs::read_to_string(&talk).unwrap().contains(KEY) && !fs::read_to_string(&history).unwrap().contains(KEY));
    assert_eq!(app.leaks(), ["Api ~/code/shop/deploy.sh"]);
    app.hub.ignore_leak(&id, &script).unwrap();
    assert_eq!(app.leaks(), [] as [&str; 0]);

    // The next day it only says what's new.
    let another = app.write("code/shop/notes.txt", KEY);
    let next_day = || app.hub.lock_state().notes_mut().unwrap().guard.a_day_passes();
    next_day();
    app.hub.guard_due();
    assert_eq!((app.notices(), app.leaks()), (vec!["Api is in plain text".to_string()], vec!["Api ~/code/shop/notes.txt".to_string()]));
    fs::remove_file(another).unwrap();
    next_day();
    app.hub.guard_due();
    assert_eq!((app.notices(), app.leaks()), (vec![], vec![]));
    app.hub.mind_everything().unwrap();
    assert_eq!(app.leaks().len(), 1);
}

#[test]
fn agents_hear_where_copies_are() {
    let app = app();
    let hidden = [Capability::Fetch, Capability::Send, Capability::Run, Capability::Code, Capability::Change].map(|c| (c, Decision::Never));
    app.add("Api", |e| e.set("KEY", KEY, FieldKind::Secret, 0));
    app.add("Private", |e| {
        e.set("KEY", "another-secret-9f8e7d6c", FieldKind::Secret, 0);
        e.access = hidden.into();
    });
    app.write("code/shop/deploy.sh", &format!("echo\ncurl {KEY}\ncurl another-secret-9f8e7d6c"));
    app.write("code/other/deploy.sh", KEY);
    let look = |paths: Vec<PathBuf>| app.call(Op::Leaks { paths, pieces: vec![], is_commit: false }, 20);
    let reply = look(vec![app.user().join("code/shop")]);
    assert!(!serde_json::to_string(&reply).unwrap().contains("Private"));
    let mut found: Vec<_> = reply.leaks.unwrap().into_iter().map(|l| (l.line, l.entry, l.field)).collect();
    found.sort();
    assert_eq!(found, [(2, "Main/Api".into(), "KEY".into()), (3, String::new(), String::new())]);
    assert!(look(vec![]).error.is_some());

    let piece = |text: &str| Piece { path: "src/config.js".into(), line: 40, text: text.into() };
    let commit = |text: &str| app.call(Op::Leaks { paths: vec![], pieces: vec![piece(text)], is_commit: true }, 0);
    let stopped = commit(&format!("a\nconst key = '{KEY}'\n")).leaks.unwrap();
    assert_eq!((stopped.len(), stopped[0].line, &stopped[0].place), (1, 41, &Place::File));
    assert_eq!(commit("nothing").leaks.unwrap(), []);
    app.hub.lock();
    let reply = commit(KEY);
    assert!(reply.leaks.is_none() && reply.error.is_none(), "a locked vault doesn't hold up a commit");
    assert!(app.hub.view().requests.is_empty(), "nor asks to unlock it");
}

#[test]
fn moves_a_env_file_to_the_vault_and_back() {
    let app = app();
    app.add("Api", |e| e.set("KEY", KEY, FieldKind::Secret, 0));
    app.hub.refresh();
    let before = format!("# shop\nAPI={KEY}\nSESSION_SECRET='a9f8e7d6c5b4a3f2' # keep\nPORT=3000\n");
    let env = app.write("code/shop/.env", &before);
    #[cfg(unix)]
    fs::set_permissions(&env, std::os::unix::fs::PermissionsExt::from_mode(0o640)).unwrap();
    app.events.try_iter().count();
    app.hub.watch();
    let Some(Event::Notice(notice)) = app.events.try_iter().find(|e| matches!(e, Event::Notice(_))) else { panic!() };
    assert_eq!((notice.title.as_str(), &notice.link), ("2 keys are in plain text", &Some(env.clone())));
    app.hub.watch();
    assert_eq!(app.notices(), [] as [&str; 0], "it says it once");
    assert!(app.suggestions().contains(&"loose".to_string()));

    assert_eq!(app.hub.clean_env(&env, None).unwrap(), ["Main/Api", "Main/shop"]);
    let linked = "# shop\nAPI=akv://Main/Api/KEY\nSESSION_SECRET='akv://Main/shop/SESSION_SECRET' # keep\nPORT=3000\n";
    assert_eq!(fs::read_to_string(&env).unwrap(), linked);
    #[cfg(unix)]
    assert_eq!(std::os::unix::fs::PermissionsExt::mode(&fs::metadata(&env).unwrap().permissions()) & 0o777, 0o640);
    assert_eq!(app.entry("shop").field("SESSION_SECRET").unwrap().value, "a9f8e7d6c5b4a3f2");
    app.hub.watch();
    let guard = app.hub.view().guard;
    assert_eq!((guard.loose.len(), guard.linked.len()), (0, 1));

    // One more key goes to the same entry, and names can change.
    app.write("code/shop/.env", &format!("{linked}COOKIE_SECRET=0f1e2d3c4b5a6978\n"));
    app.hub.watch();
    assert_eq!(app.notices(), ["COOKIE_SECRET is in plain text"]);
    assert_eq!(app.hub.clean_env(&env, None).unwrap(), ["Main/shop"]);
    app.hub.save_entry(&app.vault, Entry { name: "Renamed".into(), ..app.entry("shop") }).unwrap();

    app.hub.undo_clean(&env).unwrap();
    assert_eq!(fs::read_to_string(&env).unwrap(), format!("{before}COOKIE_SECRET=0f1e2d3c4b5a6978\n"));
    fs::File::options().write(true).open(&env).unwrap().set_modified(std::time::SystemTime::now() - Duration::from_secs(30)).unwrap();
    app.events.try_iter().count();
    app.hub.watch();
    app.hub.look_for_leaks(true).unwrap();
    assert_eq!((app.notices(), app.leaks(), app.hub.view().guard.loose), (vec![], vec![], vec![]), "it doesn't insist");
    assert!(app.hub.undo_clean(&env).is_err());

    // An agent needs permission, and doesn't hear about entries it can't use.
    let other = app.write("code/other/.env", &format!("API={KEY}\nTOKEN=0123456789abcdefXYZ\n"));
    let id = app.call(Op::Clean { path: other.clone(), vault: None }, 0).pending.unwrap();
    let RequestKind::Access { action, capabilities, .. } = app.asked().kind else { panic!() };
    assert!(action.contains("~/code/other/.env") && action.contains("API, TOKEN") && !action.contains(KEY));
    assert_eq!(capabilities, [Capability::Change]);
    app.hub.answer(&id, answer(true, Lasts::Once, false)).unwrap();
    let reply = app.call(Op::Clean { path: other.clone(), vault: None }, 0);
    assert!(reply.message.as_ref().unwrap().contains("akv run --env-file .env"), "{reply:?}");
    assert_eq!(fs::read_to_string(&other).unwrap(), "API=akv://Main/Api/KEY\nTOKEN=akv://Main/other/TOKEN\n");
    assert!(app.call(Op::Clean { path: app.write("x/config.json", KEY), vault: None }, 0).error.is_some());
}

#[test]
fn moves_the_keys_of_mcp_servers_and_back() {
    let app = app();
    app.add("Api", |e| e.set("KEY", KEY, FieldKind::Secret, 0));
    app.hub.refresh();
    let before = format!(
        r#"{{
  "numStartups": 7,
  "claudeCodeFirstTokenDate": "2026-01-01T00:00:00Z",
  "mcpServers": {{
    "seo": {{
      "command": "npx",
      "args": ["-y", "seo-mcp"],
      "env": {{ "DATAFORSEO_USERNAME": "me@shop.dev", "DATAFORSEO_PASSWORD": "0a1b2c3d4e5f6071" }}
    }},
    "api": {{ "command": "api-mcp", "env": {{ "TOKEN": "{KEY}" }} }},
    "web": {{ "type": "http", "url": "https://x.dev", "headers": {{ "Authorization": "Bearer c71b2d3e4f5a6b7c" }} }}
  }}
}}
"#
    );
    // Someone with a second account has this file in another folder, too.
    let settings = app.write(".claude-work/.claude.json", &before);
    app.events.try_iter().count();
    app.hub.watch();
    let Some(Event::Notice(notice)) = app.events.try_iter().find(|e| matches!(e, Event::Notice(_))) else { panic!() };
    assert_eq!((notice.title.as_str(), &notice.link), ("2 keys are in plain text", &Some(settings.clone())));
    let loose = app.hub.view().guard.loose;
    assert_eq!(loose[0].names.iter().collect::<Vec<_>>(), ["DATAFORSEO_PASSWORD of seo", "TOKEN of api"]);

    let id = app.call(Op::Clean { path: settings.clone(), vault: None }, 0).pending.unwrap();
    let RequestKind::Access { action, .. } = app.asked().kind else { panic!() };
    assert!(action.contains("start those servers with akv") && action.contains("TOKEN of api") && !action.contains(KEY), "{action}");
    app.hub.answer(&id, answer(true, Lasts::Once, false)).unwrap();
    let message = app.call(Op::Clean { path: settings.clone(), vault: None }, 0).message.unwrap();
    for part in ["Main/Api, Main/DataForSEO", "akv starts those servers", "Still in plain text", "Authorization of web"] {
        assert!(message.contains(part), "{message}");
    }
    let linked = before
        .replace(r#""command": "npx""#, r#""command": "akv""#)
        .replace(r#"["-y", "#, r#"["run", "--", "npx", "-y", "#)
        .replace(r#""command": "api-mcp""#, r#""command": "akv", "args": ["run", "--", "api-mcp"]"#)
        .replace("0a1b2c3d4e5f6071", "akv://Main/DataForSEO/DATAFORSEO_PASSWORD")
        .replace(KEY, "akv://Main/Api/KEY");
    assert_eq!(fs::read_to_string(&settings).unwrap(), linked);
    assert_eq!(app.entry("DataForSEO").field("DATAFORSEO_USERNAME").unwrap().value, "me@shop.dev");
    app.hub.watch();
    assert_eq!(app.hub.view().guard.loose, []);
    let error = app.call(Op::Clean { path: settings.clone(), vault: None }, 0).error.unwrap();
    assert!(error.contains("have to stay: Authorization of web"), "{error}");
    assert_eq!(app.hub.users_of_old(&app.entry("Api").id).unwrap().linked, ["~/.claude-work/.claude.json"]);

    app.hub.undo_clean(&settings).unwrap();
    // It had no list of arguments, and now it has an empty one.
    assert_eq!(fs::read_to_string(&settings).unwrap(), before.replace(r#""api-mcp", "#, r#""api-mcp", "args": [], "#));
}

#[test]
fn agents_cant_guess_passwords_with_it() {
    let app = app();
    app.add("Bank", |e| {
        e.set("PASSWORD", "CompanyName2026!", FieldKind::Secret, 0);
        e.access = Capability::ALL.map(|c| (c, Decision::Never)).into();
    });
    let guesses: Vec<_> = (2000..2100).map(|year| format!("CompanyName{year}!")).collect();
    let list = app.write("code/list/guesses.txt", &guesses.join("\n"));
    let look = |paths: Vec<PathBuf>, pieces: Vec<Piece>, is_commit| app.call(Op::Leaks { paths, pieces, is_commit }, 20);
    let pieces = || vec![Piece { path: "x.txt".into(), line: 1, text: guesses.join("\n") }];
    let reply = look(vec![list.clone()], vec![], false);
    assert_eq!(reply.leaks, Some(vec![]));
    assert!(reply.message.unwrap().contains("could be guessed"));
    assert_eq!(look(vec![], pieces(), false).leaks, Some(vec![]));
    assert_eq!(look(vec![], pieces(), true).leaks, Some(vec![]));
    assert_eq!(app.leaks(), ["Bank ~/code/list/guesses.txt"], "the person does hear about it");
    assert_eq!(look(vec![app.user()], vec![], false).leaks, Some(vec![]));

    let env: String = guesses.iter().enumerate().map(|(n, guess)| format!("GUESS_{n}={guess}\n")).collect();
    let reply = app.call(Op::Clean { path: app.write("code/list/.env", &env), vault: None }, 0);
    assert_eq!(reply.error.unwrap(), "There are no keys in plain text in that file.");
    let found = |value: &str| crate::scan::Found { name: "X".into(), fields: vec![Field::new("PASSWORD", value, FieldKind::Secret)], ..Default::default() };
    let import = |value: &str| app.call(Op::Import { vault: None, found: vec![found(value)], save: crate::proto::Save::Nothing }, 0);
    assert_eq!(import("CompanyName2026!").outcomes.unwrap()[0].saved, None);
    app.add("Hidden", |e| {
        e.set("KEY", KEY, FieldKind::Secret, 0);
        e.access = Capability::ALL.map(|c| (c, Decision::Never)).into();
    });
    assert_eq!(import(KEY).outcomes.unwrap()[0].saved.as_deref(), Some("an entry you can't use"));

    // Nor try forever.
    app.hub.set_settings(Settings { brake: Some(10), ..app.hub.settings() }).unwrap();
    let check = || app.call(Op::Leaks { paths: vec![], pieces: pieces(), is_commit: false }, 0);
    assert!((0..12).any(|_| check().pending.is_some()));
    assert!(import(KEY).pending.is_some());
    assert!(app.hub.view().requests.iter().any(|r| matches!(&r.kind, RequestKind::Brake { reason } if reason.contains("in a minute"))));
}

#[test]
fn moves_keys_with_line_breaks() {
    let app = app();
    app.hub.refresh();
    let lines = "MIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgabcdefghijklmnop";
    let key = format!("-----BEGIN PRIVATE KEY-----\n{lines}\n-----END PRIVATE KEY-----\n");
    let before = format!("FIREBASE_PRIVATE_KEY=\"{}\"\nPORT=3000\n", key.replace('\n', "\\n"));
    let env = app.write("code/shop/.env", &before);
    app.hub.watch();
    assert_eq!(app.hub.view().guard.loose.len(), 1);
    assert_eq!(app.hub.clean_env(&env, None).unwrap(), ["Main/shop"]);
    assert_eq!(fs::read_to_string(&env).unwrap(), "FIREBASE_PRIVATE_KEY=\"akv://Main/shop/FIREBASE_PRIVATE_KEY\"\nPORT=3000\n");
    assert_eq!(app.entry("shop").field("FIREBASE_PRIVATE_KEY").unwrap().value, key);
    app.hub.undo_clean(&env).unwrap();
    assert_eq!(fs::read_to_string(&env).unwrap(), before);
    assert!(app.hub.clean_env(&app.write("code/shop/.env", "PORT=3000\n"), None).is_err());

    // One that the vault has without the last line break.
    app.add("Trimmed", |e| e.set("KEY", "-----BEGIN PRIVATE KEY-----\nQRST\n-----END PRIVATE KEY-----", FieldKind::Secret, 0));
    let env = app.write("code/other/.env", "KEY='-----BEGIN PRIVATE KEY-----\nQRST\n-----END PRIVATE KEY-----\n'\n");
    assert_eq!(app.hub.clean_env(&env, None).unwrap(), ["Main/Trimmed"]);

    // A file with a single line is still a list of variables.
    let env = app.write("code/one/.env", "SESSION_SECRET=a9f8e7d6c5b4a3f2a9f8e7d6c5b4==");
    assert_eq!(app.hub.clean_env(&env, None).unwrap(), ["Main/one"]);
    assert_eq!(fs::read_to_string(&env).unwrap(), "SESSION_SECRET=akv://Main/one/SESSION_SECRET");
    assert_eq!(app.entry("one").field("SESSION_SECRET").unwrap().value, "a9f8e7d6c5b4a3f2a9f8e7d6c5b4==");
}

#[test]
fn a_changed_link_leads_nowhere() {
    let app = app();
    let never = || Capability::ALL.map(|c| (c, Decision::Never)).into();
    app.add("Bank", |e| {
        e.set("PASSWORD", "0fde1cba2b9a8978", FieldKind::Secret, 0);
        e.access = never();
    });
    let env = app.write("code/shop/.env", "SESSION_SECRET=a9f8e7d6c5b4a3f2\n");
    app.hub.clean_env(&env, None).unwrap();
    let changed = "SESSION_SECRET=akv://Main/Bank/PASSWORD\n";
    fs::write(&env, changed).unwrap();
    assert!(app.hub.undo_clean(&env).unwrap_err().0.contains("somewhere else"));
    assert_eq!(fs::read_to_string(&env).unwrap(), changed);

    // A link isn't a way to add something to an entry that the agent can't use, or to learn its name.
    let mut shop = app.entry("shop");
    shop.access = never();
    app.hub.save_entry(&app.vault, shop).unwrap();
    let env = app.write("code/shop/.env", "SESSION_SECRET=akv://Main/shop/SESSION_SECRET\nCOOKIE_SECRET=0f1e2d3c4b5a6978\n");
    let clean = || app.call(Op::Clean { path: env.clone(), vault: None }, 0);
    app.hub.answer(&clean().pending.unwrap(), answer(true, Lasts::Once, false)).unwrap();
    let message = clean().message.unwrap();
    assert!(!message.contains("Main/shop,") && !message.contains("Main/shop."), "{message}");
    assert!(app.entry("shop").field("COOKIE_SECRET").is_err());
}

#[test]
fn always_allows_only_what_it_asks() {
    let app = app();
    let id = app.add("Api", |e| e.hosts = vec!["localhost:1".into()]);
    for op in [run_op(&["Api"]), http_op("GET", "http://localhost:1/".into(), &[])] {
        let (call, request) = app.call_and_ask(op);
        app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
        call.join().unwrap();
    }
    let mut entry = app.entry("Api");
    entry.agents.entry("Codex".into()).or_default().insert(Capability::Run, Decision::Never);
    app.hub.save_entry(&app.vault, entry).unwrap();
    app.hub.always_allow("Codex", &app.vault, &id).unwrap();
    let access = &app.entry("Api").agents["Codex"];
    assert_eq!((access[&Capability::Run], access[&Capability::Fetch]), (Decision::Never, Decision::Always));
}

#[test]
fn remembers_while_a_vault_is_away() {
    let app = app();
    let id = app.add("A", allow(Capability::Run, Decision::Always));
    app.hub.refresh();
    assert!(app.run("A", 0).values.is_some());
    let elsewhere = app.folder.path().join("disk");
    app.hub.create_vault("Other", Icon::default(), OTHER, &elsewhere, true).unwrap();
    app.hub.lock();
    let file = app.hub.lock_state().vaults.iter().find(|v| v.file.id == app.vault).unwrap().paths[0].clone();
    let away = app.folder.path().join("away");
    fs::rename(&file, &away).unwrap();
    app.hub.refresh();
    app.hub.unlock(MAIN).unwrap();
    app.hub.refresh();
    assert_eq!(app.hub.view().vaults.len(), 1);
    assert!(app.hub.lock_state().notes().unwrap().uses.contains_key(&id));
    fs::rename(&away, &file).unwrap();
    app.hub.refresh();
    app.entry("A");

    // Nothing to write down if nothing happens.
    app.hub.watch();
    app.hub.lock_state().has_new_notes = false;
    app.hub.watch();
    app.hub.refresh();
    assert!(!app.hub.lock_state().has_new_notes);
}

#[test]
fn a_cancelled_sheet_opens_nothing() {
    let app = app();
    let elsewhere = app.folder.path().join("vaults");
    let id = app.hub.create_vault("Other", Icon::default(), OTHER, &elsewhere, false).unwrap();
    let sheet = app.hub.make_sheet().unwrap();
    app.hub.lock();
    app.hub.unlock(MAIN).unwrap();
    assert!(app.hub.cancel_sheet().unwrap_err().0.contains("“Other”"), "it's locked, so it says so");
    assert!(!app.hub.view().can_rescue && app.hub.sheet().is_err());
    app.hub.unlock_vault(&id, OTHER, false).unwrap();
    assert!(app.hub.lock_state().vaults.iter().all(|v| !v.file.can_be_rescued()));
    app.hub.lock();
    app.hub.unlock(MAIN).unwrap();
    assert!(app.hub.rescue_vault(&id, &sheet.code, "a password for the vault").is_err());
}

/// Accepts the keys on a list, as a service would.
fn service(good: &[&str]) -> (u16, Arc<Mutex<Vec<String>>>) {
    let good = Arc::new(Mutex::new(good.iter().map(|k| k.to_string()).collect::<Vec<_>>()));
    let keys = good.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut buffer = [0; 4096];
            let count = stream.read(&mut buffer).unwrap_or(0);
            let text = String::from_utf8_lossy(&buffer[..count]).to_string();
            let status = if good.lock().unwrap().iter().any(|key| text.contains(key.as_str())) { "200 OK" } else { "401 Unauthorized" };
            let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    (port, keys)
}

#[test]
fn changes_a_key_without_breaking_anything() {
    let app = app();
    let (old, new) = ("old-key-0123456789", "new-key-9876543210");
    let (port, keys) = service(&[old, new]);
    let id = app.add("Api", |e| {
        e.set("KEY", old, FieldKind::Secret, 0);
        e.hosts = vec![format!("localhost:{port}")];
        e.docs = vec!["https://example.com/docs".into()];
        e.test = Some(WebRequest { url: format!("http://localhost:{port}/"), headers: [("X-Key".into(), "{{KEY}}".into())].into(), ..Default::default() });
    });
    let env = app.write("code/shop/.env", &format!("API={old}\n"));
    app.write("code/shop/deploy.sh", old);
    app.write("code/blog/.env", "API=akv://Main/Api/KEY\n");
    let change = |value: &str, anyway| app.hub.change_key(&app.vault, &id, &[Field::new("KEY", value, FieldKind::Secret)], anyway);

    assert!(change(old, false).is_err());
    let refused = change("wrong-key-0000000000", false).unwrap();
    assert!(!refused.saved && refused.tested.verdict == Verdict::Fails);
    assert_eq!(app.entry("Api").field("KEY").unwrap().value, old);

    let changed = change(new, false).unwrap();
    assert!(changed.saved && changed.revoke && changed.tested.verdict == Verdict::Works);
    assert_eq!(changed.pages, ["https://example.com/docs"]);
    assert_eq!(app.entry("Api").tested.unwrap().verdict, Verdict::Works);
    let users = app.hub.users_of_old(&id).unwrap();
    assert_eq!(users.places.iter().map(|p| p.short.as_str()).collect::<Vec<_>>(), ["~/code/shop/.env", "~/code/shop/deploy.sh"]);
    assert_eq!(users.linked, ["~/code/blog/.env"]);
    assert!(app.suggestions().contains(&"revoke".to_string()));

    // The project gets the new one through a link.
    assert_eq!(app.hub.clean_env(&env, None).unwrap(), ["Main/Api"]);
    assert_eq!(fs::read_to_string(&env).unwrap(), "API=akv://Main/Api/KEY\n");

    let notes = serde_json::to_string(app.hub.lock_state().notes().unwrap()).unwrap();
    assert!(!notes.contains(old), "only the vault's own key opens it");

    // However many times the entry changes after that.
    for n in 0..12 {
        let mut entry = app.entry("Api");
        entry.set("NOTE", &n.to_string(), FieldKind::Secret, 0);
        app.hub.save_entry(&app.vault, entry).unwrap();
    }

    // Once the service refuses the old one, there's nothing left to remember.
    let next_day = || app.hub.lock_state().notes_mut().unwrap().revoke.values_mut().for_each(|old| old.a_day_passes());
    next_day();
    app.hub.revoke_due();
    assert!(app.suggestions().contains(&"revoke".to_string()));
    keys.lock().unwrap().retain(|k| k != old);
    app.hub.revoke_due();
    assert!(app.suggestions().contains(&"revoke".to_string()), "once a day is enough");
    next_day();
    app.hub.revoke_due();
    assert!(!app.suggestions().contains(&"revoke".to_string()));

    // If the old one was dead already, there's nothing to revoke.
    keys.lock().unwrap().retain(|k| k != new);
    keys.lock().unwrap().push("third-key-1234567890".into());
    assert!(!change("third-key-1234567890", false).unwrap().revoke);
}

#[test]
fn a_newer_version_is_a_suggestion_until_they_say_no() {
    let app = app();
    let update = |version: &str| Update { version: version.into(), url: format!("https://example.com/{version}") };
    app.hub.lock_state().update = Some(update("9.0.0"));
    assert_eq!(app.suggestions()[0], "update");
    app.hub.dismiss("update:9.0.0").unwrap();
    assert!(!app.suggestions().contains(&"update".to_string()));
    app.hub.lock_state().update = Some(update("9.1.0"));
    assert!(app.suggestions().contains(&"update".to_string()), "the next one is news again");
}

#[test]
fn what_is_handled_with_care_goes_on_asking() {
    let app = app();
    let free = |e: &mut Entry| e.access = Capability::ALL.map(|c| (c, Decision::Always)).into();
    app.add("Shop", free);
    let id = app.add("Mercury", free);
    assert_eq!((app.entry("Shop").careful, app.entry("Mercury").careful), (None, Some(true)), "new ones that move money start like that");
    let run =
        |entry: &str, command: &str| Op::Run { entries: vec![entry.into()], references: vec![], command: vec![command.into()], directory: "/shop".into() };
    let is_free = |entry: &str, command: &str| {
        let reply = app.call(run(entry, command), 0);
        reply.pending.inspect(|id| app.hub.answer(id, answer(false, Lasts::Once, false)).unwrap()).is_none()
    };
    let ask = |op: Op| {
        app.events.try_iter().for_each(drop);
        app.call_and_ask(op)
    };
    assert!(is_free("Shop", "pay"));
    let list = app.call(Op::List { search: "Mercury".into(), all: false }, 0).entries.unwrap();
    assert!(list[0].careful);
    assert_eq!([Capability::Fetch, Capability::Send, Capability::See].map(|c| list[0].access[&c]), [Decision::Always, Decision::Ask, Decision::Ask]);

    // Exactly this can be for good, but nothing else.
    let (call, request) = ask(run("Mercury", "balance"));
    assert!(matches!(request.kind, RequestKind::Access { is_careful: true, is_once: false, .. }));
    for (lasts, whole_vault) in [(Lasts::Always, false), (Lasts::Always, true), (Lasts::Hour, true)] {
        assert!(app.hub.answer(&request.id, answer(true, lasts, whole_vault)).unwrap_err().0.contains("goes on asking"));
    }
    app.hub.answer(&request.id, answer(true, Lasts::Same, false)).unwrap();
    assert!(call.join().unwrap().values.is_some());
    assert!(is_free("Mercury", "balance") && !is_free("Mercury", "pay"));

    // An hour counts, unless it was for the whole vault. Nobody was thinking of this one.
    app.hub.save_entry(&app.vault, Entry { access: Access::new(), ..app.entry("Shop") }).unwrap();
    let (call, request) = ask(run("Shop", "list"));
    app.hub.answer(&request.id, answer(true, Lasts::Hour, true)).unwrap();
    assert!(call.join().unwrap().values.is_some());
    assert!(is_free("Shop", "pay") && !is_free("Mercury", "charge"));
    let (call, request) = ask(run("Mercury", "send"));
    app.hub.answer(&request.id, answer(true, Lasts::Hour, false)).unwrap();
    assert!(call.join().unwrap().values.is_some());
    assert!(is_free("Mercury", "charge again"));
    app.hub.lock_state().grants.clear();
    app.hub.start_night(now() + 60 * MINUTE, NightChoice::default()).unwrap();
    assert!(is_free("Shop", "at night") && !is_free("Mercury", "at night"));
    app.hub.stop_night().unwrap();
    app.hub.dismiss("night").unwrap();

    // There's no use in offering to stop asking.
    for _ in 0..9 {
        app.hub.lock_state().note_allowed("Codex", Some(&id), &[Capability::Run]);
    }
    assert_eq!(app.suggestions(), ["sheet"]);
    app.hub.lock_state().forget_allowed("Codex", Some(&id));

    // The ones from before are only a suggestion.
    app.hub.save_entry(&app.vault, Entry { careful: None, ..app.entry("Mercury") }).unwrap();
    assert!(is_free("Mercury", "pay later"));
    assert_eq!(app.suggestions(), ["careful", "sheet"]);
    app.hub.set_careful(&app.vault, &id, false).unwrap();
    assert_eq!((app.suggestions(), app.entry("Mercury").careful), (vec!["sheet".to_string()], Some(false)));
    // It's no use either if it already asks.
    app.hub.save_entry(&app.vault, Entry { careful: None, access: Access::new(), ..app.entry("Mercury") }).unwrap();
    assert_eq!(app.suggestions(), ["sheet"]);

    // An agent can ask for more care, and not for less.
    let edit = |careful| Op::Edit { entry: "Shop".into(), changes: Box::new(Changes { careful: Some(careful), ..Default::default() }) };
    app.hub.save_entry(&app.vault, Entry { access: [(Capability::Change, Decision::Always)].into(), ..app.entry("Shop") }).unwrap();
    assert!(app.call(edit(true), 0).message.is_some());
    assert_eq!(app.entry("Shop").careful, Some(true));
    assert!(app.call(edit(false), 0).error.unwrap().contains("Only the user"));
}

#[test]
fn deleting_is_never_suggested_as_something_to_allow() {
    let app = app();
    app.add("Echo", |_| {});
    let id = app.hub.view().vaults[0].entries[0].entry.id.clone();
    for _ in 0..9 {
        app.hub.lock_state().note_allowed("Codex", Some(&id), &[Capability::Delete]);
    }
    assert_eq!(app.hub.lock_state().allowed("Codex", &id), 0);
}
