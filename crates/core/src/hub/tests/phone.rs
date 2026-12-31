//! Answering from the phone, with a made-up Telegram on this computer.

use std::{
    io::BufReader,
    sync::{Mutex, atomic::AtomicI64},
};

use serde_json::{Value, json};

use super::{sign_in::whole, *};
use crate::{
    hub::PhonePage,
    proto::{Task, TaskItem},
    telegram::LONGEST,
};

const TOKEN: &str = "123456:made-up-token";
/// The person, and the chat with their bot.
const ANA: (i64, i64) = (7, 7);

/// Telegram for one bot. It keeps what the app sends, and tells it what the test says that has happened.
#[derive(Default)]
struct Telegram {
    port: u16,
    sent: Mutex<Vec<(String, Value)>>,
    /// The number of its last message.
    last: AtomicI64,
    news: Mutex<Vec<Value>>,
    /// How it answers when it doesn't want to.
    refuses: Mutex<Option<(u16, &'static str)>>,
}

impl Telegram {
    fn new() -> Arc<Self> {
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let telegram = Arc::new(Telegram { port: door.local_addr().unwrap().port(), ..Default::default() });
        let server = telegram.clone();
        thread::spawn(move || {
            for mut stream in door.incoming().flatten() {
                let request = whole(&mut BufReader::new(&stream));
                let (status, answer) = server.answer(&request);
                let answer = answer.to_string();
                let _ = write!(stream, "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}", answer.len());
            }
        });
        telegram
    }

    fn answer(&self, request: &str) -> (u16, Value) {
        let (head, body) = request.split_once("\r\n\r\n").unwrap();
        let Some(method) = head.split(' ').nth(1).and_then(|path| path.strip_prefix(&format!("/bot{TOKEN}/"))) else {
            return (401, json!({ "ok": false, "error_code": 401, "description": "Unauthorized" }));
        };
        if let Some((status, why)) = *self.refuses.lock().unwrap() {
            return (status, json!({ "ok": false, "error_code": status, "description": why }));
        }
        let what: Value = serde_json::from_str(body).unwrap();
        let result = match method {
            "getMe" => json!({ "id": 1, "is_bot": true, "first_name": "Keys", "username": "my_keys_bot" }),
            "getUpdates" => {
                let from = what["offset"].as_i64().unwrap();
                json!(self.news.lock().unwrap().iter().filter(|one| one["update_id"].as_i64().unwrap() >= from).collect::<Vec<_>>())
            }
            _ => {
                self.sent.lock().unwrap().push((method.into(), what));
                let number = self.last.fetch_add(i64::from(method == "sendMessage"), Ordering::Relaxed) + 1;
                json!({ "message_id": number, "chat": { "id": 7, "type": "private" }, "date": 1 })
            }
        };
        (200, json!({ "ok": true, "result": result }))
    }

    fn token(&self) -> String {
        format!("http://127.0.0.1:{}|{TOKEN}", self.port)
    }

    fn happens(&self, mut what: Value) {
        let mut news = self.news.lock().unwrap();
        what["update_id"] = json!(100 + news.len());
        news.push(what);
    }

    fn says(&self, (user, chat): (i64, i64), kind: &str, is_bot: bool, text: &str) {
        let from = json!({ "id": user, "is_bot": is_bot, "first_name": "Ana" });
        self.happens(json!({ "message": { "message_id": 1, "from": from, "chat": { "id": chat, "type": kind }, "date": 1, "text": text } }));
    }

    fn presses(&self, (user, chat): (i64, i64), message: usize, what: &str) {
        let message = json!({ "message_id": message, "chat": { "id": chat, "type": "private" }, "date": 1, "text": "…" });
        self.happens(
            json!({ "callback_query": { "id": "44", "from": { "id": user, "is_bot": false, "first_name": "Ana" }, "message": message, "data": what } }),
        );
    }

    /// What the app has sent of a kind since the last time.
    fn took(&self, method: &str) -> Vec<Value> {
        let mut sent = self.sent.lock().unwrap();
        let (taken, left): (Vec<_>, _) = std::mem::take(&mut *sent).into_iter().partition(|(one, _)| one == method);
        *sent = left;
        taken.into_iter().map(|(_, what)| what).collect()
    }
}

/// What each button of a message says, and what it does.
fn buttons(message: &Value) -> Vec<(String, String)> {
    let rows = message["reply_markup"]["inline_keyboard"].as_array().unwrap();
    let text = |button: &Value, key: &str| button[key].as_str().unwrap().to_string();
    rows.iter().flat_map(|row| row.as_array().unwrap()).map(|button| (text(button, "text"), text(button, "callback_data"))).collect()
}

fn names(message: &Value) -> Vec<String> {
    buttons(message).into_iter().map(|(name, _)| name).collect()
}

/// As the person reads it.
fn text(message: &Value) -> String {
    message["text"].as_str().unwrap().replace('\u{2060}', "")
}

/// How long Telegram thinks it is.
fn length(message: &Value) -> usize {
    let text = message["text"].as_str().unwrap().replace("&amp;", "&").replace("&lt;", "‹").replace("&gt;", "›");
    ["<b>", "</b>", "<pre>", "</pre>"].iter().fold(text, |text, tag| text.replace(tag, "")).encode_utf16().count()
}

/// The words a button sends.
fn doing(message: &Value, name: &str) -> String {
    buttons(message).into_iter().find(|(one, _)| one == name).unwrap_or_else(|| panic!("no {name} in {message}")).1
}

/// What a phone reads in the drawing.
fn read_qr(page: &PhonePage) -> String {
    let squares: BTreeSet<(usize, usize)> =
        page.squares.split_terminator("h1v1h-1z").map(|at| at[1..].split_once(' ').unwrap()).map(|(x, y)| (x.parse().unwrap(), y.parse().unwrap())).collect();
    let (margin, scale) = (4, 4);
    let is_dark = |x: usize, y: usize| squares.contains(&((x / scale).wrapping_sub(margin), (y / scale).wrapping_sub(margin)));
    let size = (page.side + 2 * margin) * scale;
    let mut image = rqrr::PreparedImage::prepare_from_greyscale(size, size, |x, y| if is_dark(x, y) { 0 } else { 255 });
    image.detect_grids()[0].decode().unwrap().1
}

/// An app whose person has a phone, which gets the requests at once.
fn with_phone() -> (App, Arc<Telegram>) {
    let (app, telegram) = (app(), Telegram::new());
    let code = app.hub.start_phone(&telegram.token()).unwrap().code;
    telegram.says(ANA, "private", false, &format!("/start {code}"));
    app.hub.finish_phone(&code).unwrap();
    app.hub.set_settings(Settings { phone_seconds: 0, ..app.hub.settings() }).unwrap();
    assert_eq!(telegram.took("sendMessage").len(), 1);
    (app, telegram)
}

impl App {
    /// A round, as if the last message had been there for a while.
    fn talk(&self) {
        self.hub.lock_state().phone.moved = 0;
        self.hub.phone_turn();
    }
}

#[test]
fn only_its_person_gets_connected() {
    let (app, telegram) = (app(), Telegram::new());
    let start = |token: &str| app.hub.start_phone(token).map(|page| page.code).map_err(|e| e.0);
    assert!(start("hello").unwrap_err().contains("BotFather"));
    let error = start(&telegram.token().replace("made-up", "another")).unwrap_err();
    assert!(error.contains("doesn’t know that token") && !error.contains("another"), "{error}");

    let page = app.hub.start_phone(&telegram.token()).unwrap();
    assert_eq!((page.bot.as_str(), page.code.len()), ("my_keys_bot", 11));
    assert_eq!(read_qr(&page), format!("https://t.me/my_keys_bot?start={}", page.code));
    telegram.says((8, 8), "private", false, "/start");
    telegram.says((8, 8), "private", false, "/start 00000-00000");
    // Neither a group nor another bot can answer for anyone.
    telegram.says((8, -5), "group", false, &format!("/start {}", page.code));
    telegram.says((9, 9), "private", true, &page.code);
    telegram.says(ANA, "private", false, &page.code.to_lowercase().replace('-', " ").replace('0', "o"));
    assert_eq!(app.hub.finish_phone(&page.code).unwrap(), "Ana");
    let said: Vec<_> = telegram.took("sendMessage").iter().map(|m| (m["chat_id"].as_i64().unwrap(), text(m).chars().take(9).collect::<String>())).collect();
    assert_eq!(said, [(8, "Hi! Send ".to_string()), (8, "That isn’".into()), (7, "Connected".into())]);

    let view = app.hub.view();
    let phone = view.phone.as_ref().unwrap();
    assert_eq!((phone.bot.as_str(), phone.name.as_str(), &phone.trouble), ("my_keys_bot", "Ana", &None));
    let is_there = |text: &str| text.contains("made-up-token");
    assert!(!is_there(&serde_json::to_string(&view).unwrap()));
    assert!(!is_there(&fs::read_to_string(app.folder.path().join("home/keyring.json")).unwrap()));
    assert!(!is_there(&serde_json::to_string(&app.hub.activity("", 100).unwrap().0).unwrap()));

    // It's still there after a restart, until the person takes it away.
    app.hub.lock();
    assert!(app.hub.view().phone.is_none());
    app.hub.unlock(MAIN).unwrap();
    assert!(app.hub.view().phone.is_some());
    app.hub.forget_phone().unwrap();
    app.hub.lock();
    app.hub.unlock(MAIN).unwrap();
    assert!(app.hub.view().phone.is_none());

    // One that was called off.
    let code = app.hub.start_phone(&telegram.token()).unwrap().code;
    app.hub.stop_linking();
    assert_eq!(app.hub.finish_phone(&code).unwrap_err().0, oauth::CANCELLED);
}

#[test]
fn a_press_there_counts_as_one_here() {
    let (app, telegram) = with_phone();
    app.add("A", |e| e.name = "A & <b>".into());
    assert_eq!(app.hub.phone_turn(), Duration::from_secs(1));
    assert!(telegram.sent.lock().unwrap().is_empty(), "nothing goes out if nothing waits");

    // Once.
    let (call, _) = app.call_and_ask(run_op(&["A & <b>"]));
    app.talk();
    let [message] = &telegram.took("sendMessage")[..] else { panic!() };
    let expected = "<b>Codex wants to use A &amp; &lt;b&gt;</b>\nMain · Run commands\n<pre>deploy 'it'\\''s'</pre>\nIn /tmp\nIt waits for 15 more minutes.";
    assert_eq!((text(message).as_str(), message["chat_id"].as_i64()), (expected, Some(7)));
    assert_eq!(names(message), ["Allow once", "Allow for an hour", "Refuse"]);
    telegram.presses(ANA, 2, &doing(message, "Allow once"));
    app.talk();
    assert_eq!(value(&call.join().unwrap()), Some("secret-A"));
    assert_eq!(text(&telegram.took("answerCallbackQuery")[0]), "✓ Allowed once");
    app.talk();
    let [end] = &telegram.took("editMessageText")[..] else { panic!() };
    assert_eq!((text(end).as_str(), end["message_id"].as_i64(), names(end).len()), ("✓ Allowed once: Codex wants to use A &amp; &lt;b&gt;", Some(2), 0));
    assert_eq!(app.outcomes()[..2], ["Allowed", "Yes from the phone"]);

    // The same button again does nothing.
    assert!(app.run("A & <b>", 0).pending.is_some(), "it was only for one time");
    app.talk();
    telegram.presses(ANA, 2, &doing(message, "Allow once"));
    app.talk();
    assert!(app.run("A & <b>", 0).pending.is_some());
    assert_eq!(text(&telegram.took("answerCallbackQuery")[0]), "That one is over.");
    assert_eq!(telegram.took("editMessageReplyMarkup")[0]["message_id"], 2, "it may be from before the app was closed");

    // For an hour.
    let message = telegram.took("sendMessage").remove(0);
    telegram.presses(ANA, 3, &doing(&message, "Allow for an hour"));
    app.talk();
    for _ in 0..2 {
        assert_eq!(value(&app.run("A & <b>", 0)), Some("secret-A"));
    }
    assert!(app.outcomes().contains(&"Yes from the phone, for an hour".to_string()));

    // No.
    app.add("B", |_| {});
    let (call, _) = app.call_and_ask(run_op(&["B"]));
    app.talk();
    let message = telegram.took("sendMessage").remove(0);
    telegram.presses(ANA, 4, &doing(&message, "Refuse"));
    app.talk();
    assert!(call.join().unwrap().error.unwrap().contains("said no"));
    assert_eq!(app.outcomes()[0], "Refused from the phone");
}

#[test]
fn nobody_else_can_answer() {
    let (app, telegram) = with_phone();
    app.add("A", |_| {});
    let id = app.run("A", 0).pending.unwrap();
    app.talk();
    let message = telegram.took("sendMessage").remove(0);
    let yes = doing(&message, "Allow once");
    // Someone else, someone else's chat, and the same person in a group.
    for who in [(8, 8), (8, 7), (7, 8)] {
        telegram.presses(who, 2, &yes);
        telegram.presses(who, 2, &yes.replace("once", "no"));
    }
    app.talk();
    assert!(telegram.took("answerCallbackQuery").is_empty());
    // A message that the app didn't send, a code it didn't make, and an answer that doesn't exist.
    for (message, what) in [(9, yes.as_str()), (2, "0123456789abcdef:once"), (2, "once"), (2, ""), (2, &yes.replace("once", "always"))] {
        telegram.presses(ANA, message, what);
    }
    app.talk();
    assert_eq!(telegram.took("answerCallbackQuery").len(), 5);
    assert_eq!(app.run("A", 0).pending, Some(id), "it still waits");
    assert_eq!(app.outcomes(), ["Saved"], "of the phone");
}

#[test]
fn what_needs_a_proper_look_waits_at_the_computer() {
    let (app, telegram) = with_phone();
    app.add("A", |e| e.hosts = vec!["api.example.com".into()]);
    app.add("Careful", |e| e.careful = Some(true));
    let web = |method: &str, url: &str| Op::Http {
        entry: "A".into(),
        request: HttpRequest { method: method.into(), url: url.into(), headers: [("X".into(), "{{KEY}}".into())].into(), ..Default::default() },
        save: BTreeMap::new(),
        stream: false,
    };
    let ask = |op: Op, peer: &Peer| {
        let id = app.hub.handle(Call::new(op, 0), peer, &|| true).pending.unwrap();
        app.talk();
        (id, telegram.took("sendMessage").remove(0))
    };
    let mut number = 1;
    let mut check = |op: Op, peer: &Peer, can_allow: bool| {
        number += 1;
        let (id, message) = ask(op, peer);
        assert_eq!(names(&message).contains(&"Allow once".to_string()), can_allow, "{message}");
        assert_eq!(text(&message).contains("at the computer"), !can_allow, "{message}");
        // Whatever the buttons are, that's checked again when someone presses one.
        telegram.presses(ANA, number, &doing(&message, "Refuse").replace("no", "once"));
        app.talk();
        let is_waiting = app.hub.view().requests.iter().any(|r| r.id == id);
        assert_eq!(is_waiting, !can_allow, "{message}");
        if is_waiting {
            telegram.presses(ANA, number, &doing(&message, "Refuse"));
            app.talk();
            assert!(!app.hub.view().requests.iter().any(|r| r.id == id), "saying no is always possible");
        }
    };
    let codex = signed("Codex");
    check(web("GET", "https://api.example.com/one"), &codex, true);
    check(run_op(&["Careful"]), &codex, true);
    check(web("GET", "https://elsewhere.example.com/"), &codex, false);
    check(web("DELETE", "https://api.example.com/one"), &codex, false);
    // Nobody knows who this is.
    check(run_op(&["A"]), &Peer::fake("python3", None, false), false);
    // The settings may change while it's there.
    let (id, message) = ask(web("GET", "https://api.example.com/two"), &codex);
    let settings = app.hub.settings();
    app.hub.set_settings(Settings { confirm: true, ..settings }).unwrap();
    // Someone has just done it here, and it could be for something else.
    app.hub.lock_state().confirmed_until = now() + MINUTE;
    telegram.presses(ANA, 7, &doing(&message, "Allow once"));
    app.talk();
    assert!(app.hub.view().requests.iter().any(|r| r.id == id));
    let (_, message) = ask(web("GET", "https://api.example.com/three"), &codex);
    assert_eq!(names(&message), ["Refuse"]);
    assert!(text(&message).contains("That’s what your settings say."));
}

#[test]
fn says_yes_only_to_what_was_seen_whole() {
    let (app, telegram) = with_phone();
    app.add("A", |_| {});
    let long = |length: usize| Op::Run {
        entries: vec!["A".into()],
        references: vec![],
        command: vec!["echo".into(), "x&".repeat(length / 2) + "the end"],
        directory: "/tmp".into(),
    };
    let (call, _) = app.call_and_ask(long(9000));
    app.talk();
    let message = telegram.took("sendMessage").remove(0);
    assert_eq!(names(&message), ["Show all of it", "Refuse"]);
    assert!(!text(&message).contains("the end"));
    let all = doing(&message, "Show all of it");
    telegram.presses(ANA, 2, &all.replace("all", "once"));
    app.talk();
    assert_eq!(app.hub.view().requests.len(), 1, "they haven't read it");

    telegram.presses(ANA, 2, &all);
    app.talk();
    let parts = telegram.took("sendMessage");
    let sent = [vec![message], parts].concat();
    let quoted = |message: &Value| Some(text(message).split_once("<pre>")?.1.split("</pre>").next()?.trim_end_matches('…').to_string());
    let command: String = sent.iter().filter_map(quoted).collect();
    assert_eq!(command.replace("&amp;", "&"), format!("echo '{}the end'", "x&".repeat(4500)));
    let last = sent.last().unwrap();
    assert_eq!((text(last).as_str(), &names(last)[..]), ("That’s all of it.", &["Allow once", "Allow for an hour", "Refuse"].map(String::from)[..]));
    assert!(sent.iter().all(|message| length(message) <= LONGEST));
    assert_eq!(names(&telegram.took("editMessageText")[0]).len(), 0, "the first one has no buttons any more");
    telegram.presses(ANA, sent.len() + 1, &doing(last, "Allow once"));
    app.talk();
    assert!(call.join().unwrap().values.is_some());

    // Nobody reads this much on a phone.
    app.call(long(40_000), 0).pending.unwrap();
    app.talk();
    let message = telegram.took("sendMessage").remove(0);
    assert_eq!(names(&message), ["Refuse"]);
    telegram.presses(ANA, sent.len() + 2, &doing(&message, "Refuse").replace("no", "once"));
    app.talk();
    assert_eq!(app.hub.view().requests.len(), 1, "not even if the phone makes the button up");
    // And this isn't a name.
    let name = "a.".repeat(400);
    app.add(&name, |_| {});
    app.call(Op::Run { entries: vec![name], references: vec![], command: vec!["x".repeat(6000)], directory: "/a.a".repeat(200) }, 0).pending.unwrap();
    app.talk();
    let message = telegram.took("sendMessage").remove(0);
    assert_eq!(names(&message), ["Refuse"]);
    assert!(length(&message) <= LONGEST, "Telegram doesn't take more");
}

#[test]
fn values_never_go_out() {
    let (app, telegram) = with_phone();
    app.add("A", |_| {});
    app.add("B", |e| e.set("TOKEN", "an-old-token-1", FieldKind::Secret, 0));
    let mut other = app.entry("B");
    other.set("TOKEN", "a-new-token-2", FieldKind::Secret, 0);
    app.hub.save_entry(&app.vault, other).unwrap();
    let command = ["curl", "-H", "X: secret-A", "https://example.com/?a=a-new-token-2&b=an-old-token-1"].map(String::from).to_vec();
    app.call(Op::Run { entries: vec!["A".into()], references: vec![], command, directory: "/tmp/secret-B".into() }, 0).pending.unwrap();
    app.talk();
    let message = telegram.took("sendMessage").remove(0);
    let shown = text(&message);
    assert!(["secret-A", "secret-B", "a-new-token-2", "an-old-token-1"].iter().all(|value| !shown.contains(value)), "{shown}");
    assert!(shown.contains("X: [KEY hidden]") && shown.contains("In /tmp/[KEY hidden]"), "{shown}");
}

#[test]
fn says_how_it_ended() {
    let (app, telegram) = with_phone();
    for name in ["A", "B", "C"] {
        app.add(name, |_| {});
    }
    let ids = ["A", "B", "C"].map(|name| app.run(name, 0).pending.unwrap());
    app.talk();
    let messages = telegram.took("sendMessage");
    app.hub.answer(&ids[0], answer(true, Lasts::Once, false)).unwrap();
    app.hub.answer(&ids[1], answer(false, Lasts::Once, false)).unwrap();
    app.hub.lock_state().requests.iter_mut().find(|r| r.id == ids[2]).unwrap().expires = 0;
    app.hub.refresh();
    // This one comes when the app already knows.
    telegram.presses(ANA, 2, &doing(&messages[0], "Refuse"));
    app.talk();
    let ends: Vec<_> = telegram.took("editMessageText").iter().map(text).collect();
    let expected = [
        "✓ Answered at the computer: Codex wants to use A",
        "✕ Refused at the computer: Codex wants to use B",
        "✕ Nobody answered in time: Codex wants to use C",
    ];
    assert_eq!(ends, expected);
    assert_eq!(value(&app.run("A", 0)), Some("secret-A"), "what was said here stays");

    // Without the app there's nobody to hear the answer.
    app.add("D", |_| {});
    app.run("D", 0).pending.unwrap();
    app.talk();
    app.hub.lock();
    app.talk();
    assert_eq!(telegram.took("editMessageText").iter().map(text).collect::<Vec<_>>(), ["✕ The app was locked: Codex wants to use D"]);
    app.hub.unlock(MAIN).unwrap();
    app.talk();
    assert!(telegram.took("editMessageText").is_empty());
}

#[test]
fn writes_only_when_nobody_answers_here() {
    let (app, telegram) = with_phone();
    for number in 0..8 {
        app.add(&format!("E{number}"), |_| {});
    }
    app.hub.set_settings(Settings { phone_seconds: 60, ..app.hub.settings() }).unwrap();
    app.run("E0", 0).pending.unwrap();
    app.talk();
    assert!(telegram.took("sendMessage").is_empty(), "the person may be about to answer here");
    app.hub.set_settings(Settings { phone_seconds: 0, ..app.hub.settings() }).unwrap();

    app.hub.set_paused(true);
    app.talk();
    assert!(telegram.took("sendMessage").is_empty());
    app.hub.set_paused(false);
    app.hub.start_night(now() + HOUR, NightChoice { entries: Some(vec![app.entry("E7").id]), ..Default::default() }).unwrap();
    app.talk();
    assert!(telegram.took("sendMessage").is_empty(), "whoever is asleep doesn't hear it");
    app.hub.stop_night().unwrap();

    // Not all at once.
    for number in 1..7 {
        app.run(&format!("E{number}"), 0).pending.unwrap();
    }
    app.talk();
    let messages = telegram.took("sendMessage");
    assert_eq!(messages.len(), 5);
    app.talk();
    assert!(telegram.took("sendMessage").is_empty());
    telegram.presses(ANA, 2, &doing(&messages[0], "Refuse"));
    app.talk();
    app.talk();
    assert_eq!(telegram.took("sendMessage").len(), 1, "there's room for another");

    // What was about to be pressed has just moved.
    app.hub.lock_state().phone.moved = now();
    let left = app.hub.view().requests.len();
    telegram.presses(ANA, 3, &doing(&messages[1], "Allow once"));
    app.hub.phone_turn();
    assert_eq!(app.hub.view().requests.len(), left);
    assert!(text(&telegram.took("answerCallbackQuery")[1]).contains("Press it again"));
}

#[test]
fn a_plan_can_be_allowed_there() {
    let (app, telegram) = with_phone();
    app.add("A", |_| {});
    app.add("B", |_| {});
    app.add("Careful", |e| e.careful = Some(true));
    let plan = |entries: &[&str]| {
        let items = entries.iter().map(|entry| TaskItem { entry: entry.to_string(), capabilities: vec![Capability::Fetch, Capability::Run] }).collect();
        Op::Plan(Task { reason: format!("Publish {}", entries.len()), items, minutes: 90, uses: 7 })
    };
    let (call, _) = app.call_and_ask(plan(&["A", "B"]));
    app.talk();
    let message = telegram.took("sendMessage").remove(0);
    let lines = "Publish 2\n\nA in Main: Read from the web, Run commands\nB in Main: Read from the web, Run commands</pre>\nFor 90 minutes and up to 7 uses.";
    assert!(text(&message).starts_with("<b>Codex needs 2 entries for a task</b>\n<pre>") && text(&message).contains(lines), "{message}");
    assert_eq!(names(&message), ["Allow all of it", "Refuse"]);
    telegram.presses(ANA, 2, &doing(&message, "Allow all of it"));
    app.talk();
    assert!(call.join().unwrap().message.unwrap().contains("for 90 minutes and up to 7 uses"));
    assert_eq!(value(&app.run("B", 0)), Some("secret-B"));
    assert!(app.outcomes().contains(&"Yes from the phone".to_string()));

    app.call(plan(&["A", "Careful"]), 0).pending.unwrap();
    app.talk();
    let message = telegram.took("sendMessage").remove(0);
    assert_eq!(names(&message), ["Refuse"], "one of them is handled with care");
}

#[test]
fn says_why_it_isnt_working() {
    let (app, telegram) = with_phone();
    app.add("A", |_| {});
    app.run("A", 0).pending.unwrap();
    let trouble = || app.hub.view().phone.unwrap().trouble;
    for (status, why, expected) in [
        (401, "Unauthorized", "Copy it again from BotFather"),
        (403, "Forbidden: bot was blocked by the user", "press Start"),
        (409, "Conflict: terminated by other getUpdates request", "a bot of its own"),
        (429, "Too Many Requests: retry after 5", "Too Many Requests"),
    ] {
        *telegram.refuses.lock().unwrap() = Some((status, why));
        app.talk();
        let said = trouble().unwrap();
        assert!(said.contains(expected) && !said.contains(TOKEN), "{said}");
        // It waits a bit before it tries again.
        *telegram.refuses.lock().unwrap() = None;
        assert_eq!(app.hub.phone_turn(), Duration::from_secs(1));
        assert!(telegram.took("sendMessage").is_empty() && trouble().is_some());
        app.hub.lock_state().phone.rests_until = 0;
    }
    // One that it doesn't take isn't in the way of the others.
    *telegram.refuses.lock().unwrap() = Some((400, "Bad Request: message is too long"));
    app.talk();
    *telegram.refuses.lock().unwrap() = None;
    assert!(trouble().unwrap().contains("waits at the computer"));
    app.add("B", |_| {});
    app.run("B", 0).pending.unwrap();
    app.hub.lock_state().phone.rests_until = 0;
    app.talk();
    let [message] = &telegram.took("sendMessage")[..] else { panic!() };
    assert!(text(message).contains("wants to use B") && trouble().is_none());
}
