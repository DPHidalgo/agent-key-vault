//! Logging in to websites, with a made-up browser. The last test needs a real one.

use std::{
    io::{BufRead, BufReader},
    net::TcpStream,
    process::{Child, Command, Stdio},
    sync::{Mutex, atomic::Ordering},
    time::Instant,
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use serde_json::{Value, json};
use sha1::{Digest, Sha1};

use super::*;
use crate::browser::{SECOND, Spot};

const CODE: &str = "JBSWY3DPEHPK3PXP";

/// A tab, with what its page asks for at each step.
struct Tab {
    origin: &'static str,
    steps: &'static [&'static [&'static str]],
    /// The values are still there after pressing the button.
    is_slow: bool,
    /// It has a dialog open, so it doesn't answer.
    is_stuck: bool,
}

/// It speaks like a browser, and writes down what gets to each page.
#[derive(Clone)]
struct Made {
    port: u16,
    tabs: Arc<Mutex<Vec<Tab>>>,
    typed: Arc<Mutex<Vec<String>>>,
}

fn made(tabs: Vec<Tab>) -> Made {
    let door = TcpListener::bind("127.0.0.1:0").unwrap();
    let made = Made { port: door.local_addr().unwrap().port(), tabs: Arc::new(Mutex::new(tabs)), typed: Arc::default() };
    let browser = made.clone();
    thread::spawn(move || {
        for stream in door.incoming().flatten() {
            let browser = browser.clone();
            thread::spawn(move || browser.talk(stream));
        }
    });
    made
}

fn tab(origin: &'static str, steps: &'static [&'static [&'static str]]) -> Tab {
    Tab { origin, steps, is_slow: false, is_stuck: false }
}

/// The first lines of a request.
fn head(reader: &mut impl BufRead) -> String {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") && reader.read_line(&mut head).is_ok_and(|count| count > 0) {}
    head
}

impl Made {
    fn talk(&self, mut stream: TcpStream) -> Option<()> {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let head = head(&mut reader);
        if head.starts_with("GET /json/version ") {
            let about = json!({ "webSocketDebuggerUrl": "ws://elsewhere.example.net/devtools/browser/one" }).to_string();
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{about}", about.len()).ok()?;
            return None;
        }
        assert!(head.starts_with("GET /devtools/browser/one "), "{head}");
        let key = head.lines().find_map(|line| line.strip_prefix("Sec-WebSocket-Key: ")).unwrap();
        let accept = BASE64.encode(Sha1::digest(format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")));
        write!(stream, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n").ok()?;
        loop {
            let (kind, message) = hear(&mut reader)?;
            if kind == 10 {
                assert_eq!(message, b"there?");
                continue;
            }
            let message: Value = serde_json::from_slice(&message).unwrap();
            let Some(result) = self.answer(&message) else { continue };
            // Something that nobody asked for, and an answer in two parts with a question in between.
            say(&mut stream, 0x81, json!({ "method": "Target.targetInfoChanged", "params": {} }).to_string().as_bytes())?;
            let answer = json!({ "id": message["id"], "result": result }).to_string().into_bytes();
            let (first, second) = answer.split_at(answer.len() / 2);
            say(&mut stream, 0x01, first)?;
            say(&mut stream, 0x89, b"there?")?;
            say(&mut stream, 0x80, second)?;
        }
    }

    fn answer(&self, message: &Value) -> Option<Value> {
        let mut tabs = self.tabs.lock().unwrap();
        let params = &message["params"];
        let index = || message["sessionId"].as_str().unwrap().strip_prefix("session-").unwrap().parse::<usize>().unwrap();
        if message["sessionId"].is_string() && tabs[index()].is_stuck {
            return None;
        }
        Some(match message["method"].as_str().unwrap() {
            "Target.getTargets" => {
                let of = |(index, tab): (usize, &Tab)| json!({ "targetId": index.to_string(), "type": "page", "url": format!("{}/login#start", tab.origin) });
                json!({ "targetInfos": tabs.iter().enumerate().map(of).collect::<Vec<_>>() })
            }
            "Target.attachToTarget" => json!({ "sessionId": format!("session-{}", params["targetId"].as_str().unwrap()) }),
            "Page.getFrameTree" => json!({ "frameTree": { "frame": { "id": "main", "securityOrigin": tabs[index()].origin } } }),
            "Page.createIsolatedWorld" => json!({ "executionContextId": 7 }),
            "Runtime.callFunctionOn" => {
                assert!(params["functionDeclaration"].as_str().unwrap().contains("function inPage("));
                let tab = &mut tabs[index()];
                let input = &params["arguments"][1]["value"];
                if input["origin"] != tab.origin {
                    return Some(json!({ "result": { "value": { "isGone": true } } }));
                }
                let asks = tab.steps.first().copied().unwrap_or_default();
                let mut typed = self.typed.lock().unwrap();
                let value = match params["arguments"][0]["value"].as_str().unwrap() {
                    "look" => {
                        json!({ "asks": asks, "left": if tab.is_slow && !typed.is_empty() { &["password"][..] } else { &[] }, "isReady": true, "isFront": true })
                    }
                    "fill" => {
                        let given: Vec<_> = asks.iter().filter(|part| !input["values"][part].is_null()).collect();
                        typed.extend(given.iter().map(|part| format!("{} {part} {}", tab.origin, input["values"][part])));
                        json!({ "done": given })
                    }
                    "place" => {
                        typed.push(format!("{} {}", tab.origin, input["spots"]));
                        json!({ "done": [] })
                    }
                    "press" => {
                        tab.steps = if tab.is_slow { &[] } else { tab.steps.get(1..).unwrap_or_default() };
                        json!({ "isPressed": true })
                    }
                    "clear" => {
                        typed.push("cleared".into());
                        json!({})
                    }
                    other => panic!("{other}"),
                };
                json!({ "result": { "value": value } })
            }
            other => panic!("{other}"),
        })
    }

    fn typed(&self) -> Vec<String> {
        std::mem::take(&mut *self.typed.lock().unwrap())
    }

    fn op(&self, entry: &str) -> Op {
        Op::Login { entry: entry.into(), browser: self.port.to_string(), spots: vec![], stay: false }
    }
}

/// The next part of a message that a program sends to a browser.
fn hear(reader: &mut impl Read) -> Option<(u8, Vec<u8>)> {
    let mut some = |count: usize| {
        let mut bytes = vec![0; count];
        reader.read_exact(&mut bytes).ok().map(|()| bytes)
    };
    let start = some(2)?;
    assert!(start[1] & 0x80 != 0, "what goes to a browser is masked");
    let length = match start[1] & 0x7f {
        126 => u16::from_be_bytes(some(2)?.try_into().unwrap()) as usize,
        127 => u64::from_be_bytes(some(8)?.try_into().unwrap()) as usize,
        short => short as usize,
    };
    let mask = some(4)?;
    let body = some(length)?.iter().zip(mask.iter().cycle()).map(|(byte, mask)| byte ^ mask).collect();
    Some((start[0] & 15, body))
}

fn say(stream: &mut TcpStream, first: u8, body: &[u8]) -> Option<()> {
    let mut frame = vec![first];
    match body.len() {
        short @ 0..126 => frame.push(short as u8),
        medium => {
            frame.push(126);
            frame.extend((medium as u16).to_be_bytes());
        }
    }
    frame.extend(body);
    stream.write_all(&frame).ok()
}

fn shop(app: &App, host: &str, decision: Decision) {
    app.add("Shop", |e| {
        e.fields.clear();
        for (name, value, kind) in [
            ("USER", "me", FieldKind::Text),
            ("EMAIL", "me@shop.dev", FieldKind::Text),
            ("PASSWORD", "open sesame", FieldKind::Secret),
            ("CODE", CODE, FieldKind::Otp),
        ] {
            e.set(name, value, kind, 0);
        }
        e.hosts = vec![host.into()];
        e.access.insert(Capability::Run, decision);
    });
}

/// The one there was some seconds ago.
fn code(ago: u64) -> String {
    Otp::parse(CODE).unwrap().code(now() / 1000 - ago).text
}

#[test]
fn logs_in_step_by_step() {
    let app = app();
    shop(&app, "shop.example.com", Decision::Ask);
    let browser =
        made(vec![tab("https://www.example.org", &[&["user", "password"]]), tab("https://shop.example.com", &[&["user"], &["password"], &["code"], &[]])]);
    let (call, request) = app.call_and_ask(browser.op("Shop"));
    let RequestKind::Access { action, capabilities, site, same, directory, new_host, .. } = &request.kind else { panic!() };
    assert_eq!(action, "Log in to shop.example.com in its browser");
    assert_eq!((site.as_deref(), same.as_ref(), directory, new_host), (Some("shop.example.com"), Some(action), &None, &None));
    assert_eq!(capabilities, &[Capability::Run]);
    assert!(browser.typed().is_empty(), "nothing goes in before the person says yes");

    app.hub.answer(&request.id, answer(true, Lasts::Same, false)).unwrap();
    let reply = call.join().unwrap();
    let message = reply.message.unwrap();
    assert_eq!(
        message,
        "Filled in the user name, the password and the one-time code at shop.example.com, and pressed the button. Look at the page to see if you're in."
    );
    assert!(reply.values.is_none());
    let here = "https://shop.example.com";
    let expected = [format!(r#"{here} user ["me","me@shop.dev"]"#), format!(r#"{here} password "open sesame""#), format!(r#"{here} code "{}""#, code(0))];
    assert_eq!(browser.typed(), expected);
    assert_eq!(app.outcomes()[0], "Allowed, filled in the user name, the password and the one-time code");

    // The person said that this never needs to ask again, and it's only for this site.
    browser.tabs.lock().unwrap()[1].steps = &[&["user", "password"], &[]];
    assert!(app.call(browser.op("Shop"), 0).message.unwrap().starts_with("Filled in the user name and the password at"));
    assert_eq!(browser.typed().len(), 2);
    assert!(app.run("Shop", 0).pending.is_some(), "a command isn't a login");
}

#[test]
fn only_logs_in_at_its_own_sites() {
    let app = app();
    shop(&app, "shop.example.com", Decision::Always);
    let refuses = |browser: &Made, name: &str| {
        let reply = app.call(browser.op(name), 0);
        assert_eq!(browser.typed(), [""; 0]);
        reply.error.unwrap_or_else(|| panic!("{:?} {:?}", reply.message, reply.pending))
    };
    for origin in ["https://shop.example.com.evil.net", "http://shop.example.com", "https://shop.example.com:8443", "https://example.com", "null", "://"] {
        let error = refuses(&made(vec![tab(origin, &[&["user", "password"]])]), "Shop");
        assert!(error.starts_with("The browser isn't at shop.example.com."), "{origin}: {error}");
        assert_eq!(error.contains("`akv edit Shop --host HOST`"), origin.contains("example.com") && !origin.contains("evil"), "{origin}: {error}");
    }
    // Where else the browser is stays between the browser and whoever controls it.
    assert!(!refuses(&made(vec![tab("https://mail.example.org", &[&["user"]])]), "Shop").contains("example.org"));
    assert!(refuses(&made(vec![tab("https://shop.example.com", &[&[]])]), "Shop").contains("isn't asking for a user name"));
    // A tab that doesn't answer isn't in the way of the rest.
    let stuck = Tab { is_stuck: true, ..tab("https://www.example.org", &[&["user"]]) };
    assert!(refuses(&made(vec![stuck, tab("https://shop.example.net", &[&["user"]])]), "Shop").contains("isn't at shop.example.com"));

    let browser = made(vec![tab("https://shop.example.com", &[&["user", "password"]])]);
    app.add("Nowhere", |e| e.set("PASSWORD", "1", FieldKind::Secret, 0));
    app.add("Key", |e| e.hosts = vec!["shop.example.com".into()]);
    assert!(refuses(&browser, "Nowhere").contains("doesn't say which sites"));
    assert!(refuses(&browser, "Key").contains("has no user name, password or one-time code"));
    assert!(refuses(&browser, "Nope").contains("no entry named"));
    let mut entry = app.entry("Shop");
    entry.access.insert(Capability::Run, Decision::Never);
    app.hub.save_entry(&app.vault, entry).unwrap();
    assert!(refuses(&browser, "Shop").contains("can't be used in commands"));

    // Nobody listens there, or it isn't a browser.
    for (browser, text) in [("1", "There's no browser to control at port 1."), ("example.com:9222", "has to be on this computer")] {
        let reply = app.call(Op::Login { entry: "Shop".into(), browser: browser.into(), spots: vec![], stay: false }, 0);
        assert!(reply.error.as_deref().unwrap().contains(text), "{:?}", reply.error);
    }
    let port = echo_server().to_string();
    let reply = app.call(Op::Login { entry: "Shop".into(), browser: port, spots: vec![], stay: false }, 0);
    assert!(reply.error.as_deref().unwrap().contains("That isn't a browser."), "{:?}", reply.error);
}

#[test]
fn looks_again_after_the_person_says_yes() {
    let app = app();
    shop(&app, "*.example.com", Decision::Ask);
    let browser = made(vec![tab("https://shop.example.com", &[&["user", "password"], &[]])]);
    for (origin, steps) in [("https://evil.example.net", None), ("https://other.example.com", None), ("https://shop.example.com", Some(&[] as &[_]))] {
        let (call, request) = app.call_and_ask(browser.op("Shop"));
        let mut tabs = browser.tabs.lock().unwrap();
        tabs[0].origin = origin;
        tabs[0].steps = steps.unwrap_or(tabs[0].steps);
        drop(tabs);
        app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
        let reply = call.join().unwrap();
        assert!(reply.error.unwrap().contains("isn't asking for anything any more"), "{origin}");
        assert_eq!(browser.typed(), [""; 0], "{origin}");
        browser.tabs.lock().unwrap()[0] = tab("https://shop.example.com", &[&["user", "password"], &[]]);
    }
    // By then, the entry may be for other sites.
    let (call, _) = app.call_and_ask(browser.op("Shop"));
    let mut entry = app.entry("Shop");
    entry.hosts = vec!["other.example.com".into()];
    app.hub.save_entry(&app.vault, entry).unwrap();
    let error = call.join().unwrap().error.unwrap();
    assert!(error.contains("shop.example.com isn't one of the sites of “Shop” any more"), "{error}");
    assert_eq!(browser.typed(), [""; 0]);
}

#[test]
fn says_how_a_login_went() {
    let app = app();
    shop(&app, "shop.example.com", Decision::Always);
    app.add("Plain", |e| {
        e.fields.clear();
        e.set("LOGIN", "me", FieldKind::Text, 0);
        e.set("PASS", "open sesame", FieldKind::Secret, 0);
        e.hosts = vec!["shop.example.com".into()];
        e.access.insert(Capability::Run, Decision::Always);
    });
    let says = |entry: &str, steps: &'static [&'static [&'static str]], is_slow: bool| {
        let browser = made(vec![Tab { is_slow, ..tab("https://shop.example.com", steps) }]);
        let message = app.call(browser.op(entry), 0).message.unwrap();
        assert!(!message.contains("sesame"));
        (message.split_once("the button. ").unwrap().1.to_string(), browser.typed())
    };
    let (message, typed) = says("Plain", &[&["user", "password"], &["user", "password"]], false);
    assert!(message.starts_with("The page asks for the user name and the password again"), "{message}");
    assert_eq!(typed.len(), 2, "only once: some sites lock the account");
    assert_eq!(says("Plain", &[&["password"], &["code"]], false).0, "Now the page asks for the one-time code, and “Plain” doesn't have it.");
    assert_eq!(says("Shop", &[&["user", "password"], &[]], false).0, "Look at the page to see if you're in.");
    // What stays on the page can be read by whoever controls it.
    let (message, typed) = says("Plain", &[&["user", "password"]], true);
    assert!(message.starts_with("The page didn't move on, so the app took the values out of it."), "{message}");
    assert_eq!(typed.last().unwrap(), "cleared");
    // Nothing else goes in once the agent goes away.
    let browser = made(vec![tab("https://shop.example.com", &[&["user"], &["password"], &[]])]);
    let is_there = || browser.typed.lock().unwrap().is_empty();
    let reply = app.hub.handle(Call::new(browser.op("Plain"), 0), &signed("Codex"), &is_there);
    assert!(reply.error.as_deref().is_some_and(|error| error.contains("stopped waiting")), "{:?}", reply.message);
    assert_eq!(browser.typed(), [r#"https://shop.example.com user ["me"]"#]);
}

#[test]
fn a_code_with_a_counter_is_spent() {
    let app = app();
    app.add("Bank", |e| {
        e.fields.clear();
        e.set("CODE", "otpauth://hotp/Bank?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=0", FieldKind::Otp, 0);
        e.hosts = vec!["bank.example.com".into()];
        e.access.insert(Capability::Run, Decision::Always);
    });
    let browser = made(vec![tab("https://bank.example.com", &[&["code"], &["code"]])]);
    let spots = vec![Spot { field: "CODE".into(), selector: "#code".into() }];
    let op = |spots| Op::Login { entry: "Bank".into(), browser: browser.port.to_string(), spots, stay: false };
    // The page asks for it again, but nobody should lose a second code because of that.
    assert!(app.call(op(vec![]), 0).message.unwrap().contains("asks for the one-time code again"));
    assert!(app.call(op(spots), 0).message.is_some());
    let expected = [r#"https://bank.example.com code "755224""#, r##"https://bank.example.com [{"selector":"#code","value":"287082"}]"##];
    assert_eq!(browser.typed(), expected);
    assert_eq!(app.hub.code(&app.vault, &app.entry("Bank").id, "CODE").unwrap().text, "359152");
}

#[test]
fn puts_values_where_the_agent_says() {
    let app = app();
    shop(&app, "shop.example.com", Decision::Ask);
    let browser = made(vec![tab("https://shop.example.com", &[&[]])]);
    let spot = |field: &str, selector: &str| Spot { field: field.into(), selector: selector.into() };
    let op = |spots| Op::Login { entry: "Shop".into(), browser: browser.port.to_string(), spots, stay: false };
    let (call, request) = app.call_and_ask(op(vec![spot("PASSWORD", "#new"), spot("PASSWORD", "#again")]));
    let RequestKind::Access { action, .. } = &request.kind else { panic!() };
    assert_eq!(action, "Fill in a page of shop.example.com in its browser\nPASSWORD in #new\nPASSWORD in #again");
    app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
    let message = call.join().unwrap().message.unwrap();
    assert!(message.starts_with("Filled in what you said at shop.example.com. Press the button yourself."), "{message}");
    let expected = r##"https://shop.example.com [{"selector":"#new","value":"open sesame"},{"selector":"#again","value":"open sesame"}]"##;
    assert_eq!(browser.typed(), [expected]);
    assert!(app.call(op(vec![spot("NOPE", "#new")]), 0).error.unwrap().contains("no field named NOPE"));

    // Without pressing anything.
    browser.tabs.lock().unwrap()[0].steps = &[&["user", "password"], &["code"]];
    let (call, request) = app.call_and_ask(Op::Login { entry: "Shop".into(), browser: browser.port.to_string(), spots: vec![], stay: true });
    app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
    let message = call.join().unwrap().message.unwrap();
    assert!(message.starts_with("Filled in the user name and the password at shop.example.com. Press the button yourself."), "{message}");
    assert_eq!(browser.tabs.lock().unwrap()[0].steps.len(), 2);
}

// MARK: A real browser

/// A website with login pages of many kinds. It remembers what it's sent.
struct Site {
    port: u16,
    got: Arc<Mutex<Vec<String>>>,
}

/// Sends the fields to the site, like the pages that never load another one.
const SEND: &str = "<script>const send = (path, more) => fetch(path, { method: 'POST', body: new URLSearchParams(more) }); const $ = (s) => document.querySelector(s);</script>";

fn page(path: &str, port: u16) -> String {
    let body = match path {
        "/plain" => {
            "<title>Shop</title><input type=search name=q placeholder=Search>
            <form action=/in method=post><label>Email <input type=email name=email></label><input name=trap style='position:absolute;left:-9999px'>
            <input type=password name=password><button aria-label='Show password' type=button>o</button><button>Log in</button></form>
            <form action=/news method=post><input type=email name=news placeholder='Your email'><button>Subscribe</button></form>"
        }
        "/steps" => "<form action=/steps/2 method=post><input name=identifier autocomplete='username webauthn'><button type=button>Continue with Other</button><button>Next</button></form>",
        "/steps/2" => {
            "<form action=/steps/3 method=post><input name=identifier value=me readonly><input type=password name=pw autocomplete=current-password><input type=submit value='Continue →'></form>"
        }
        "/steps/3" => "<form action=/in method=post><label for=c>Authentication code</label><input id=c name=c inputmode=numeric maxlength=6><button>Verify</button></form>",
        // Like React: it keeps what it knows about a field, and only listens if the field has something else.
        "/app" => {
            "<title>Sign in</title><div><input placeholder=Username id=u><div><input type=password id=p></div><div role=button aria-disabled=true id=go>Sign in</div></div>
            <script>const state = {}; for (const e of document.querySelectorAll('input')) {
              const own = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value'); let known = '';
              Object.defineProperty(e, 'value', { get: () => own.get.call(e), set: (v) => { known = v; own.set.call(e, v); } });
              e.addEventListener('input', () => { if (own.get.call(e) !== known) state[e.id] = known = own.get.call(e); setTimeout(() => $('#go').ariaDisabled = String(!(state.u && state.p)), 300); });
            } $('#go').onclick = () => $('#go').ariaDisabled === 'false' && send('/in', state).then(() => document.body.innerHTML = 'Hello');</script>"
        }
        "/parts" => {
            "<title>Log in</title><x-login></x-login><script>customElements.define('x-field', class extends HTMLElement { connectedCallback() {
              this.attachShadow({ mode: 'open' }).innerHTML = `<input type=${this.getAttribute('type')} aria-label=${this.getAttribute('label')}>`; } get value() { return this.shadowRoot.firstChild.value; } });
            customElements.define('x-login', class extends HTMLElement { connectedCallback() { const root = this.attachShadow({ mode: 'open' });
              root.innerHTML = '<x-field type=text label=User></x-field><x-field type=password label=Password></x-field><button>Log in</button>';
              root.querySelector('button').onclick = () => { const [u, p] = root.querySelectorAll('x-field'); send('/in', { u: u.value, p: p.value }).then(() => this.remove()); }; } });</script>"
        }
        "/framed" => return format!("<title>Another site</title><h1>Welcome</h1><iframe src='http://localhost:{port}/plain'></iframe>"),
        // It goes on by itself after the last digit.
        "/boxes" => {
            "<title>Two-factor</title><form action=/in method=post><div></div><input type=hidden name=c><button>Verify</button></form><script>
            for (let i = 0; i < 6; i++) { const box = document.createElement('input'); box.maxLength = 1; $('div').append(box); }
            const boxes = [...document.querySelectorAll('div input')]; boxes.forEach((box, i) => box.addEventListener('input', () => { boxes[i + 1]?.focus();
              $('[name=c]').value = boxes.map((b) => b.value).join(''); if ($('[name=c]').value.length === 6) $('form').submit(); }));</script>"
        }
        // Nobody gets in, and it keeps what was typed.
        "/stubborn" => {
            "<title>Login</title><div><input name=user><input type=password name=password><button id=go>Entrar</button><p></p></div><script>
            $('#go').onclick = () => { send('/tried', { u: $('[name=user]').value, p: $('[name=password]').value }); $('p').textContent = 'Wrong password'; };
            $('[name=password]').addEventListener('input', (e) => e.target.value === '' && send('/cleared', {}));</script>"
        }
        // It only listens to a real key.
        "/enter" => {
            "<title>Login</title><input name=user><input type=password name=password><script>
            addEventListener('keydown', (e) => e.isTrusted && e.key === 'Enter' && send('/in', { u: $('[name=user]').value, p: $('[name=password]').value }).then(() => document.body.innerHTML = 'Hello'));</script>"
        }
        // The same text box asks for one thing and then for the other.
        "/same" => {
            "<title>Login</title><form><input name=user placeholder=Email><button>Next</button></form><script>const sent = {}; $('form').onsubmit = (e) => { e.preventDefault();
            const box = $('input'); sent[box.name] = box.value; if (box.type === 'password') return send('/in', sent).then(() => document.body.innerHTML = 'Hello');
            setTimeout(() => { box.type = box.name = box.placeholder = 'password'; box.value = ''; }, 500); };</script>"
        }
        "/again" => "<title>Login</title><form action=/again method=post><input name=user><input type=password name=password><button>Log in</button></form>",
        "/join" => {
            "<title>Shop</title><form action=/new method=post><input type=email name=email><input type=password name=one><input type=password name=two><button>Create account</button></form><script>
            document.querySelectorAll('[type=password]').forEach((e) => e.addEventListener('change', () => send('/typed', { [e.name]: e.value })));</script>"
        }
        "/news" => "<title>Blog</title><form action=/news method=post><input type=email name=email placeholder='Your email'><button>Subscribe</button></form>",
        _ => "<title>Hello</title><h1>You are in</h1>",
    };
    format!("<!doctype html><meta charset=utf-8>{SEND}{body}")
}

fn site() -> Site {
    let door = TcpListener::bind("127.0.0.1:0").unwrap();
    let site = Site { port: door.local_addr().unwrap().port(), got: Arc::default() };
    let (port, got) = (site.port, site.got.clone());
    thread::spawn(move || {
        for mut stream in door.incoming().flatten() {
            let got = got.clone();
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let head = head(&mut reader);
                let mut words = head.split(' ');
                let (method, path) = (words.next().unwrap_or_default(), words.next().unwrap_or_default());
                if method == "POST" {
                    let length = head.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length: ")?.parse().ok()).unwrap_or(0);
                    let mut body = vec![0; length];
                    let _ = reader.read_exact(&mut body);
                    let fields = url::form_urlencoded::parse(&body).map(|(name, value)| format!(" {name}={value}")).collect::<String>();
                    got.lock().unwrap().push(format!("{path}{fields}"));
                }
                let body = page(path, port);
                let _ = write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            });
        }
    });
    site
}

/// Closes it at the end.
struct Real {
    child: Child,
    port: u16,
    _folder: tempfile::TempDir,
}

impl Drop for Real {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Real {
    fn start(more: &[&str]) -> Self {
        let usual =
            ["/usr/bin/google-chrome", "C:/Program Files/Google/Chrome/Application/chrome.exe", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"];
        let file = std::env::var("AKV_BROWSER").ok().or_else(|| usual.iter().find(|file| Path::new(file).exists()).map(|file| file.to_string()));
        let folder = tempfile::tempdir().unwrap();
        let mut command = Command::new(file.expect("say where it is with AKV_BROWSER"));
        command.args(["--headless=new", "--no-sandbox", "--no-first-run", "--remote-debugging-port=0"]).args(more);
        let child =
            command.arg(format!("--user-data-dir={}", folder.path().display())).arg("about:blank").stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        let mut browser = Real { child, port: 0, _folder: folder };
        let started = Instant::now();
        while browser.port == 0 {
            assert!(started.elapsed() < Duration::from_secs(30), "it doesn't start");
            thread::sleep(Duration::from_millis(50));
            let text = fs::read_to_string(browser._folder.path().join("DevToolsActivePort")).unwrap_or_default();
            browser.port = text.lines().next().and_then(|line| line.parse().ok()).unwrap_or(0);
        }
        browser
    }

    fn ask(&self, method: &str, path: &str) -> String {
        let mut stream = TcpStream::connect(("127.0.0.1", self.port)).unwrap();
        write!(stream, "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", self.port).unwrap();
        let mut reader = BufReader::new(stream);
        let head = head(&mut reader);
        let length = head.lines().find_map(|l| l.to_lowercase().strip_prefix("content-length:")?.trim().parse().ok()).unwrap_or(0);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        String::from_utf8(body).unwrap()
    }

    /// Only this page.
    fn open(&self, url: &str) {
        let old: Vec<Value> = serde_json::from_str(&self.ask("GET", "/json/list")).unwrap();
        self.ask("PUT", &format!("/json/new?{url}"));
        for tab in old.iter().filter(|tab| tab["type"] == "page") {
            self.ask("GET", &format!("/json/close/{}", tab["id"].as_str().unwrap()));
        }
    }
}

/// `AKV_BROWSER=/path/to/chrome cargo test -p akv-core real_browser -- --ignored`
#[test]
#[ignore = "needs Chrome or one of its relatives"]
fn a_real_browser_logs_in() {
    SECOND.store(1000, Ordering::Relaxed);
    // With each site in a process of its own, a frame of another one is like another tab.
    let ways = [&["--site-per-process"][..], &["--disable-site-isolation-trials", "--disable-features=IsolateOrigins,site-per-process"]];
    let failed: Vec<_> = thread::scope(|scope| {
        let all: Vec<_> = ways.iter().map(|more| scope.spawn(|| visit_all(more))).collect();
        all.into_iter().flat_map(|one| one.join().unwrap()).collect()
    });
    assert!(failed.is_empty(), "{failed:#?}");
}

/// Logs in on every page of the website, and says what didn't go as it should.
fn visit_all(more: &[&str]) -> Vec<String> {
    let (app, site, browser) = (app(), site(), Real::start(more));
    let password = "p&ss wörd+1%'\"";
    app.add("Shop", |e| {
        e.fields.clear();
        e.set("USER", "me", FieldKind::Text, 0);
        e.set("EMAIL", "me@shop.dev", FieldKind::Text, 0);
        e.set("PASSWORD", password, FieldKind::Secret, 0);
        e.set("CODE", CODE, FieldKind::Otp, 0);
        e.hosts = vec![format!("localhost:{}", site.port)];
        e.access.insert(Capability::Run, Decision::Always);
    });
    let mut failed = Vec::new();
    let mut check = |path: &str, op: Op, says: &str, sends: &[String]| {
        let host = if path == "/framed" { "127.0.0.1" } else { "localhost" };
        browser.open(&format!("http://{host}:{}{path}", site.port));
        let started = Instant::now();
        let reply = app.call(op, 0);
        let (text, took) = (reply.message.or(reply.error).unwrap_or_default(), started.elapsed());
        // What the page sends at the end can take a moment.
        thread::sleep(Duration::from_millis(200));
        let got: Vec<_> = site.got.lock().unwrap().drain(..).map(|got| got.replace(&code(0), "CODE").replace(&code(30), "CODE")).collect();
        println!("{} {path} {took:.1?}\n    {text}\n    {got:?}", more[0]);
        if !text.contains(says) || got != sends {
            failed.push(format!("{path}: expected “{says}” and {sends:?}"));
        }
    };
    // The app finds this browser by itself.
    let op = || Op::Login { entry: "Shop".into(), browser: String::new(), spots: vec![], stay: false };
    let both = |start: &str, names: [&str; 3]| vec![format!("{start} {}={} {}={password}", names[0], names[1], names[2])];
    check("/plain", op(), "Look at the page", &[format!("/in email=me@shop.dev trap= password={password}")]);
    let steps = ["/steps/2 identifier=me".to_string(), format!("/steps/3 identifier=me pw={password}"), "/in c=CODE".into()];
    check("/steps", op(), "the user name, the password and the one-time code", &steps);
    check("/app", op(), "Look at the page", &both("/in", ["u", "me", "p"]));
    check("/parts", op(), "Look at the page", &both("/in", ["u", "me", "p"]));
    check("/framed", op(), "Look at the page", &[format!("/in email=me@shop.dev trap= password={password}")]);
    check("/boxes", op(), "Filled in the one-time code", &["/in c=CODE".into()]);
    let tried = [both("/tried", ["u", "me", "p"]).remove(0), "/cleared".into()];
    check("/stubborn", op(), "took the values out of it", &tried);
    check("/enter", op(), "Look at the page", &both("/in", ["u", "me", "p"]));
    check("/same", op(), "Look at the page", &both("/in", ["user", "me@shop.dev", "password"]));
    check("/again", op(), "asks for the user name and the password again", &both("/again", ["user", "me", "password"]));
    check("/news", op(), "isn't asking for a user name", &[]);
    check("/join", op(), "isn't asking for a user name", &[]);
    let port = browser.port;
    let mut place = |browser: String, fields: &[(&str, &str)], says: &str, sends: &[String]| {
        let spots = fields.iter().map(|(field, selector)| Spot { field: field.to_string(), selector: selector.to_string() }).collect();
        check("/join", Op::Login { entry: "Shop".into(), browser, spots, stay: false }, says, sends);
    };
    let typed = [format!("/typed one={password}"), format!("/typed two={password}")];
    place(port.to_string(), &[("PASSWORD", "[name=one]"), ("PASSWORD", "[name=two]")], "Press the button yourself", &typed);
    place(format!("http://localhost:{port}"), &[("PASSWORD", "[name=one]"), ("PASSWORD", "#nope")], "has no text box at #nope", &[]);
    failed
}
