//! Deleting, limits, files, signed tokens, fake values and SSH.

use std::{cell::RefCell, net::TcpStream};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

use super::*;
use crate::{
    hub::agents::{Caller, Line, Look, Need, Permit, Stop},
    model::Exception,
    proto::{Proxy, Reference, Upload},
    sign,
    ssh::{Purpose, Search},
};

const EVERYTHING: [(Capability, Decision); 3] =
    [(Capability::Fetch, Decision::Always), (Capability::Send, Decision::Always), (Capability::Run, Decision::Always)];

fn api(app: &App, port: u16, edit: impl FnOnce(&mut Entry)) -> String {
    app.add("Api", |e| {
        e.hosts = vec![format!("localhost:{port}")];
        e.access = EVERYTHING.into();
        edit(e);
    })
}

fn exception(methods: &[&str], path: &str, decision: Decision) -> Exception {
    Exception { methods: methods.iter().map(|m| m.to_string()).collect(), path: path.into(), decision }
}

#[test]
fn deleting_is_another_permission() {
    let app = app();
    let port = echo_server();
    let url = |path: &str| format!("http://localhost:{port}{path}");
    api(&app, port, |_| {});
    let is_done = |reply: Reply| reply.http.is_some_and(|h| h.status == 200) || panic!("{:?}", reply.error);
    assert!(is_done(app.call(http_op("POST", url("/things"), &[]), 0)));
    for (method, path) in [("DELETE", "/things/1"), ("POST", "/things/1/delete"), ("POST", "/?method=DELETE")] {
        assert!(app.call(http_op(method, url(path), &[]), 0).pending.is_some(), "{method} {path}");
        let RequestKind::Access { capabilities, is_once, .. } = app.asked().kind else { panic!() };
        assert_eq!((&capabilities[..], is_once), (&[Capability::Delete][..], false));
    }
    // Not even at night, while everything else goes on.
    app.hub.start_night(now() + 60 * MINUTE, NightChoice::default()).unwrap();
    assert!(app.call(http_op("DELETE", url("/things/2"), &[]), 0).pending.is_some());
}

#[test]
fn some_requests_have_their_own_rules() {
    let app = app();
    let port = echo_server();
    let url = |path: &str| format!("http://localhost:{port}{path}");
    api(&app, port, |e| {
        e.exceptions = vec![
            exception(&["DELETE"], "/drafts/*", Decision::Always),
            exception(&[], "/billing*", Decision::Never),
            exception(&["POST"], "/send", Decision::Ask),
        ]
    });
    assert!(app.call(http_op("DELETE", url("/drafts/1"), &[]), 0).http.is_some());
    assert!(app.call(http_op("DELETE", url("/things/1"), &[]), 0).pending.is_some());
    assert!(app.call(http_op("GET", url("/%62illing/all"), &[]), 0).error.unwrap().contains("requests like this one"));
    // “Ask” is each time, whatever they answer.
    let op = || http_op("POST", url("/send"), &[]);
    let id = app.call(op(), 0).pending.unwrap();
    assert!(app.hub.view().requests.iter().any(|r| r.id == id && matches!(r.kind, RequestKind::Access { is_once: true, .. })));
    app.hub.answer(&id, answer(true, Lasts::Always, true)).unwrap();
    assert!(app.call(op(), 0).http.is_some());
    assert!(app.call(op(), 0).pending.is_some());
}

#[test]
fn answers_have_to_be_readable() {
    let app = app();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let service = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = vec![0; 4096];
        let count = stream.read(&mut request).unwrap();
        write!(stream, "HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd").unwrap();
        String::from_utf8_lossy(&request[..count]).to_lowercase()
    });
    api(&app, port, |_| {});
    let headers = [("X".to_string(), "{{KEY}}".to_string()), ("Accept-Encoding".to_string(), "br".to_string())].into();
    let request = HttpRequest { method: "GET".into(), url: format!("http://localhost:{port}/"), headers, ..Default::default() };
    let reply = app.call(Op::Http { entry: "Api".into(), request, save: BTreeMap::new(), stream: false }, 0);
    assert!(reply.error.unwrap().contains("compressed"));
    assert!(service.join().unwrap().contains("accept-encoding: gzip\r\n"), "only what the app can read");
}

#[test]
fn other_answers_go_through() {
    let app = app();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = vec![0; 4096];
            let count = stream.read(&mut request).unwrap();
            let request = String::from_utf8_lossy(&request[..count]).into_owned();
            let encoding = request.split(' ').nth(1).unwrap().trim_start_matches('/');
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Encoding: {encoding}\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd").unwrap();
        }
    });
    api(&app, port, |_| {});
    for (encoding, is_fine) in [("aws-chunked", true), ("utf-8", true), ("none", true), ("identity", true), ("zstd", false), ("aws-chunked,br", false)] {
        let headers = [("X".to_string(), "{{KEY}}".to_string())].into();
        let request = HttpRequest { method: "GET".into(), url: format!("http://localhost:{port}/{encoding}"), headers, ..Default::default() };
        let reply = app.call(Op::Http { entry: "Api".into(), request, save: BTreeMap::new(), stream: false }, 0);
        assert_eq!(reply.http.is_some_and(|h| h.body == b"abcd"), is_fine, "{encoding}");
    }
}

#[test]
fn once_is_only_once() {
    let app = app();
    let port = echo_server();
    let op = |path: &str| http_op("POST", format!("http://localhost:{port}{path}"), &[]);
    // How many of several at the same time get through.
    let race = |path: &str| {
        let start = std::sync::Barrier::new(8);
        let (hub, start, op) = (&app.hub, &start, &op);
        let call = move || {
            start.wait();
            hub.handle(Call::new(op(path), 0), &signed("Codex"), &|| true).http.is_some()
        };
        thread::scope(|scope| {
            let calls: Vec<_> = (0..8).map(|_| scope.spawn(call)).collect();
            calls.into_iter().map(|c| c.join().unwrap()).filter(|is_done| *is_done).count()
        })
    };
    let id = api(&app, port, |e| e.access = [(Capability::Send, Decision::Ask)].into());
    let request = app.call(op("/once"), 0).pending.unwrap();
    app.hub.answer(&request, answer(true, Lasts::Once, false)).unwrap();
    assert_eq!(race("/once"), 1);

    let mut entry = app.hub.reveal(&app.vault, &id).unwrap();
    (entry.access, entry.per_day) = (EVERYTHING.into(), 3);
    app.hub.save_entry(&app.vault, entry).unwrap();
    app.hub.lock_state().notes_mut().unwrap().hours.clear();
    assert_eq!(race("/limited"), 3);
}

#[test]
fn what_was_allowed_counts_when_it_happens() {
    let app = app();
    let id = app.add("Api", |e| e.access = [(Capability::Send, Decision::Ask)].into());
    let who = signed("Codex").agent(&app.hub.settings().programs);
    let caller = Caller { who: &who, agent: &who.name, deadline: std::time::Instant::now(), line: &|| true, is_mute: false, project: None };
    let allow = || {
        let (capabilities, check) = (vec![Capability::Send], |_: &Entry| Ok(Look::default()));
        let need = Need { entry: "Api", capabilities, action: "Send", directory: None, may_create: false, digest: "one", same: None, check: &check };
        app.hub.authorize(&caller, &need)
    };
    let approve = || {
        let Err(Stop::Waiting { id, .. }) = allow() else { panic!("nobody asked") };
        app.hub.answer(&id, answer(true, Lasts::Once, false)).unwrap();
    };
    let begin = |permit: Permit| app.hub.begin(&caller, &[permit], "one").is_ok();
    // Two at the same time were told yes, before either of them did it.
    approve();
    let (one, two) = (allow().ok().unwrap(), allow().ok().unwrap());
    assert_eq!((begin(one), begin(two)), (true, false));

    // One that the brake stops can still happen later.
    app.hub.set_settings(crate::hub::Settings { brake: Some(10), ..app.hub.settings() }).unwrap();
    for is_fine in [vec![true; 9], vec![false]].concat() {
        approve();
        assert_eq!(begin(allow().ok().unwrap()), is_fine);
    }
    assert!(app.hub.lock_state().grants.iter().any(|g| g.digest.as_deref() == Some("one")));

    app.hub.lock_state().stopped.clear();
    app.hub.set_settings(crate::hub::Settings { brake: None, ..app.hub.settings() }).unwrap();
    app.hub.lock_state().grants.clear();
    let mut entry = app.hub.reveal(&app.vault, &id).unwrap();
    (entry.access, entry.per_day) = (EVERYTHING.into(), 4);
    app.hub.save_entry(&app.vault, entry).unwrap();
    let used = app.hub.lock_state().uses_today(&id);
    assert_eq!(used, 0, "it only counts when there's a limit");
    let permits: Vec<_> = (0..6).map(|_| allow().ok().unwrap()).collect();
    assert_eq!(permits.into_iter().map(begin).filter(|is_done| *is_done).count(), 4);
}

#[test]
fn rules_are_also_for_git() {
    let app = app();
    let port = echo_server();
    api(&app, port, |e| {
        e.access.insert(Capability::Push, Decision::Always);
        e.access.insert(Capability::Pull, Decision::Ask);
        e.exceptions = vec![exception(&[], "/me/prod.git/*", Decision::Ask), exception(&[], "/me/open.git/*", Decision::Always)];
    });
    let git = |path: &str, service: &str| {
        let kind = format!("application/x-{service}-request");
        let headers = [("X".to_string(), "{{KEY}}".to_string()), ("Content-Type".to_string(), kind)].into();
        let request = HttpRequest { method: "POST".into(), url: format!("http://localhost:{port}{path}/{service}"), headers, ..Default::default() };
        app.call(Op::Http { entry: "Api".into(), request, save: BTreeMap::new(), stream: false }, 0)
    };
    assert!(git("/me/code.git", "git-receive-pack").http.is_some());
    assert!(git("/me/code.git", "git-upload-pack").pending.is_some());
    assert!(git("/me/open.git", "git-upload-pack").http.is_some());
    assert!(git("/me/prod", "git-receive-pack").pending.is_some());
    let id = git("/me/prod.git", "git-receive-pack").pending.unwrap();
    let request = app.hub.view().requests.into_iter().find(|r| r.id == id).unwrap();
    let RequestKind::Access { capabilities, is_once, .. } = request.kind else { panic!() };
    assert_eq!((&capabilities[..], is_once), (&[Capability::Push][..], true));
    // A request that only says it's Git at the end of its address.
    assert!(app.call(http_op("DELETE", format!("http://localhost:{port}/me/x#/git-upload-pack"), &[]), 0).error.unwrap().contains("without"));
}

#[test]
fn agents_cant_make_an_entry_go_away() {
    let app = app();
    app.add("Precious", |e| e.access = [(Capability::Change, Decision::Always)].into());
    let edit = |changes: Changes| app.call(Op::Edit { entry: "Precious".into(), changes: Box::new(changes) }, 0);
    for expires in [None, Some(now() + 1)] {
        assert!(edit(Changes { delete_expired: Some(true), expires, ..Default::default() }).error.unwrap().contains("Only the user can choose"));
    }
    // An old certificate has a date of its own.
    let mut entry = app.entry("Precious");
    entry.delete_expired = true;
    app.hub.save_entry(&app.vault, entry).unwrap();
    let mut old = rcgen::CertificateParams::new(vec!["example.com".into()]).unwrap();
    (old.not_before, old.not_after) = (rcgen::date_time_ymd(2019, 1, 1), rcgen::date_time_ymd(2020, 1, 1));
    let old = Field::file("CERT", "a.cer", old.self_signed(&rcgen::KeyPair::generate().unwrap()).unwrap().der());
    let set = |field: &str, value: String, file: &str| {
        let kind = if file.is_empty() { FieldKind::Secret } else { FieldKind::File };
        app.call(Op::Set { entry: "Precious".into(), field: field.into(), value: Some(value), length: None, kind, expires: 0, file: file.into() }, 0)
    };
    assert!(set("CERT", old.value.clone(), "a.cer").error.unwrap().contains("go away sooner"));
    assert!(set("KEY", "another".into(), "").error.is_none());
    app.hub.refresh();
    assert_eq!(app.entry("Precious").name, "Precious");
}

#[test]
fn an_older_app_says_it_cant_open_what_it_would_break() {
    let app = app();
    app.add("Plain", |_| {});
    let file = || fs::read_dir(app.folder.path().join("vaults")).unwrap().flatten().map(|f| fs::read_to_string(f.path()).unwrap()).collect::<String>();
    assert!(file().contains("\"version\": 1"), "0.3.1 can still read this one");
    app.add("Limited", |e| e.per_day = 5);
    assert!(file().contains("\"version\": 2"));
    let mut entry = app.entry("Limited");
    entry.per_day = 0;
    app.hub.save_entry(&app.vault, entry).unwrap();
    assert!(file().contains("\"version\": 1"));
}

#[test]
fn a_day_can_have_a_limit() {
    let app = app();
    let port = echo_server();
    let op = |path: &str| http_op("GET", format!("http://localhost:{port}{path}"), &[]);
    api(&app, port, |e| e.per_day = 2);
    for path in ["/a", "/b"] {
        assert!(app.call(op(path), 0).http.is_some());
    }
    let id = app.call(op("/c"), 0).pending.unwrap();
    assert!(matches!(app.asked().kind, RequestKind::Access { used: Some(2), is_once: true, .. }));
    app.hub.answer(&id, answer(true, Lasts::Once, false)).unwrap();
    assert!(app.call(op("/c"), 0).http.is_some());
    assert!(app.call(op("/d"), 0).pending.is_some());
    // A day later it starts again.
    for hours in app.hub.lock_state().notes_mut().unwrap().hours.values_mut() {
        *hours = hours.iter().map(|(hour, count)| (hour - 24, *count)).collect();
    }
    assert!(app.call(op("/d"), 0).http.is_some());
}

/// Someone who can send and receive files.
#[derive(Default)]
struct Files {
    upload: Vec<u8>,
    received: RefCell<Vec<u8>>,
    kept: RefCell<Option<Box<dyn Stays>>>,
}

impl Line for Files {
    fn is_connected(&self) -> bool {
        true
    }

    fn upload(&self) -> Result<Box<dyn Read + '_>> {
        Ok(Box::new(&self.upload[..]))
    }

    fn follow_with(&self, mut body: Box<dyn Read + Send>) -> std::result::Result<(), Box<dyn Read + Send>> {
        // In small parts, as a slow connection would.
        let mut part = [0; 7];
        while let Ok(count @ 1..) = body.read(&mut part) {
            self.received.borrow_mut().extend(&part[..count]);
        }
        Ok(())
    }

    fn stay(&self, what: Box<dyn Stays>) -> Result<()> {
        self.kept.replace(Some(what));
        Ok(())
    }
}

#[test]
fn files_go_through_without_being_kept() {
    let app = app();
    let port = echo_server();
    api(&app, port, |_| {});
    let send = |contents: &str, promised: &str| {
        let files = Files { upload: contents.into(), ..Default::default() };
        let headers = [("X".to_string(), "{{KEY}}".to_string())].into();
        let upload = Upload { name: "photo.png".into(), size: promised.len() as u64, hash: http::hex(&Sha256::digest(promised)), deletes: false };
        let request = HttpRequest { method: "POST".into(), url: format!("http://localhost:{port}/files"), headers, upload: Some(upload), ..Default::default() };
        let op = Op::Http { entry: "Api".into(), request, save: BTreeMap::new(), stream: true };
        let reply = app.hub.handle(Call::new(op, 0), &signed("Codex"), &files);
        (reply, String::from_utf8(files.received.into_inner()).unwrap())
    };
    let (reply, received) = send("what's {{KEY}} inside", "what's {{KEY}} inside");
    assert!(reply.has_more && reply.http.unwrap().status == 200);
    assert!(received.contains("x: [KEY hidden]") && received.ends_with("what's {{KEY}} inside"), "{received}");
    // What's in it counts, even if nobody kept it.
    let request = HttpRequest {
        method: "POST".into(),
        url: format!("http://localhost:{port}/files"),
        headers: [("X".to_string(), "{{KEY}}".to_string())].into(),
        upload: Some(Upload { deletes: true, ..Default::default() }),
        ..Default::default()
    };
    assert!(app.call(Op::Http { entry: "Api".into(), request, save: BTreeMap::new(), stream: true }, 0).pending.is_some());
    // It isn't the file they said yes to.
    assert!(send("what's inside now", "what was inside..").0.error.unwrap().contains("changed"));
}

#[test]
fn puts_the_key_where_its_service_wants_it() {
    let app = app();
    let port = echo_server();
    let ask = |path: &str, headers: &[(&str, &str)]| {
        let headers = headers.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect();
        let request = HttpRequest { method: "GET".into(), url: format!("http://localhost:{port}{path}"), headers, ..Default::default() };
        Op::Http { entry: "Api".into(), request, save: BTreeMap::new(), stream: false }
    };
    let said = |op: Op| {
        let reply = app.call(op, 0);
        (String::from_utf8(reply.http.unwrap().body).unwrap().to_lowercase(), reply.message.unwrap_or_default())
    };
    let change = |edit: &dyn Fn(&mut Entry)| {
        let mut entry = app.entry("Api");
        edit(&mut entry);
        app.hub.save_entry(&app.vault, entry).unwrap();
    };
    api(&app, port, |_| {});
    // Nobody has said how it goes, and the service refuses it.
    let (text, message) = said(ask("/refuses", &[]));
    assert!(!text.contains("hidden") && message.contains("Bearer {{KEY}}"), "{text} {message}");
    assert_eq!(said(ask("/refuses", &[("X-Key", "{{KEY}}")])).1, "");

    let headers = [("X-Key", "{{KEY}}"), ("X-Version", "3"), ("Accept", "text/csv")].map(|(name, value)| (name.to_string(), value.to_string()));
    let test = WebRequest { method: "GET".into(), url: format!("http://localhost:{port}/me"), headers: headers.into(), ..Default::default() };
    change(&|e| e.test = Some(test.clone()));
    let (text, message) = said(ask("/things?id=1", &[]));
    assert!(text.contains("x-key: [key hidden]") && text.contains("x-version: 3") && !text.contains("text/csv"), "{text}");
    assert_eq!(message, "");
    // Whoever says something about it is the one who knows.
    for (name, value) in [("Authorization", "Basic abc"), ("x-key", "mine"), ("X-Other", "{{KEY}}")] {
        let (text, _) = said(ask("/things", &[(name, value)]));
        assert!(!text.contains("x-version") && text.matches("hidden").count() == usize::from(name == "X-Other"), "{name}: {text}");
    }
    let auth = app.call(Op::List { search: String::new(), all: false }, 0).entries.unwrap().remove(0).auth.unwrap();
    assert_eq!((auth.automatic, auth.parts().join(", "), auth.host), (true, "X-Key: {{KEY}}, X-Version: 3".into(), format!("localhost:{port}")));

    // The person reads what the app adds.
    change(&|e| e.access = [(Capability::Fetch, Decision::Ask)].into());
    app.events.try_iter().for_each(drop);
    let (call, request) = app.call_and_ask(ask("/things", &[]));
    let RequestKind::Access { action, .. } = &request.kind else { panic!() };
    assert!(action.ends_with("/things\nX-Key: {{KEY}}\nX-Version: 3"), "{action}");
    app.hub.answer(&request.id, answer(true, Lasts::Once, false)).unwrap();
    assert!(String::from_utf8(call.join().unwrap().http.unwrap().body).unwrap().contains("[KEY hidden]"));

    // Before asking anyone, it's clear that it wouldn't work.
    change(&|e| {
        e.hosts = vec!["api.stripe.com".into()];
        e.fields =
            [("LIVE_KEY", "sk_live_0123456789"), ("TEST_KEY", "sk_test_0123456789")].map(|(name, value)| Field::new(name, value, FieldKind::Secret)).into();
    });
    let request = HttpRequest { method: "GET".into(), url: "https://api.stripe.com/v1/balance".into(), ..Default::default() };
    let error = app.call(Op::Http { entry: "Api".into(), request, save: BTreeMap::new(), stream: false }, 0).error.unwrap();
    assert!(error.contains("LIVE_KEY, TEST_KEY") && app.hub.view().requests.is_empty(), "{error}");
}

#[test]
fn signs_tokens_with_a_key_nobody_sees() {
    let app = app();
    let port = echo_server();
    let key = sign::key_for_tests();
    api(&app, port, |e| {
        e.fields = vec![
            Field::new("PRIVATE_KEY", &key, FieldKind::Secret),
            Field::new("KEY_ID", "ABC", FieldKind::Text),
            Field::new("ISSUER_ID", "me", FieldKind::Text),
        ];
    });
    let headers = [("Authorization".to_string(), "Bearer {{jwt}}".to_string())].into();
    let request = HttpRequest { method: "GET".into(), url: format!("http://localhost:{port}/apps"), headers, ..Default::default() };
    let reply = app.call(Op::Http { entry: "Api".into(), request, save: BTreeMap::new(), stream: false }, 0);
    let text = String::from_utf8(reply.http.unwrap().body).unwrap();
    assert!(text.contains("Bearer [SECRET hidden]"), "{text}");
    let list = app.call(Op::List { search: String::new(), all: false }, 0).entries.unwrap();
    assert!(list[0].signs && !list[0].renews);
}

#[test]
fn tokens_the_app_can_get_are_only_got_when_needed() {
    let app = app();
    app.add("Ads", |e| {
        e.access = EVERYTHING.into();
        e.fields = ["PRIVATE_KEY", "KEY_ID", "TEAM_ID", "CLIENT_ID"].map(|name| Field::new(name, "x", FieldKind::Secret)).into();
    });
    // The command gets what there is, without asking the service for a token.
    let names: Vec<_> = app.run("Ads", 0).values.unwrap().iter().map(|f| f.name.clone()).collect();
    assert_eq!(names, ["PRIVATE_KEY", "KEY_ID", "TEAM_ID", "CLIENT_ID"]);
    let reference = Reference { name: "TOKEN".into(), entry: "Ads".into(), field: "ACCESS_TOKEN".into() };
    let op = Op::Run { entries: vec![], references: vec![reference], command: vec!["x".into()], directory: String::new() };
    assert!(app.call(op, 0).error.unwrap().contains("Couldn't renew “Ads”"));
    assert_eq!(app.entry("Ads").fields.len(), 4, "nothing was saved");
}

// MARK: Fake values

pub(super) fn fake_op() -> Op {
    Op::Fake { entries: vec!["Api".into()], references: vec![], command: vec!["npm".into(), "start".into()], directory: "/code".into() }
}

/// Starts a command with fake values.
fn start(app: &App, peer: &Peer) -> (Files, Reply) {
    let files = Files::default();
    let reply = app.hub.handle(Call::new(fake_op(), 0), peer, &files);
    (files, reply)
}

/// What a program does with `HTTPS_PROXY`. Returns everything the service says.
pub(super) fn through(proxy: &Proxy, host: &str, request: &str) -> std::io::Result<String> {
    let url = url::Url::parse(&proxy.url).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", url.port().unwrap()))?;
    let password = BASE64.encode(format!("{}:{}", url.username(), url.password().unwrap()));
    write!(stream, "CONNECT {host} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {password}\r\n\r\n")?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).unwrap();
    if !head.starts_with("HTTP/1.1 200") {
        return Err(std::io::Error::other(head));
    }
    let mut roots = rustls::RootCertStore::empty();
    let der = proxy.certificate.lines().filter(|l| !l.starts_with('-')).collect::<String>();
    roots.add(BASE64.decode(der).unwrap().into()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = host.split(':').next().unwrap().to_string().try_into().unwrap();
    let mut secure = rustls::StreamOwned::new(rustls::ClientConnection::new(config.into(), name).unwrap(), stream);
    secure.write_all(request.as_bytes())?;
    let mut answer = String::new();
    secure.read_to_string(&mut answer)?;
    Ok(answer)
}

#[test]
fn commands_can_have_fake_values() {
    let app = app();
    let port = echo_server();
    let host = format!("localhost:{port}");
    let id = api(&app, port, |e| {
        e.set("KEY", "sk-proj-the-real-one-1234", FieldKind::Secret, 0);
        e.set("LOGIN", "somebody", FieldKind::Text, 0);
        e.set("PASS", "real password", FieldKind::Secret, 0);
        e.set("CODE", "GEZDGNBVGY3TQOJQ", FieldKind::Otp, 0);
    });
    let (files, reply) = start(&app, &signed("Codex"));
    let proxy = reply.proxy.clone().unwrap();
    assert!(reply.message.unwrap().contains("CODE"), "a code can't be fake");
    let value = |name: &str| reply.values.as_ref().unwrap().iter().find(|f| f.name == name).map(|f| f.value.clone());
    let (key, pass) = (value("KEY").unwrap(), value("PASS").unwrap());
    assert!(key.starts_with("sk-proj-") && !key.contains("real") && key.len() >= 24, "{key}");
    assert_eq!((value("LOGIN").as_deref(), value("CODE")), (Some("somebody"), None));

    let get = |path: &str, more: &str| through(&proxy, &host, &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{more}\r\n"));
    let echoed = get("/a", &format!("Authorization: Bearer {key}\r\n")).unwrap();
    assert!(echoed.starts_with("HTTP/1.1 200") && echoed.contains("Bearer [KEY hidden]"), "{echoed}");
    let echoed = get(&format!("/bot{key}/me"), "").unwrap();
    assert!(echoed.contains("GET /bot[KEY hidden]/me"), "{echoed}");
    let basic = BASE64.encode(format!("somebody:{pass}"));
    let echoed = get("/a", &format!("Authorization: Basic {basic}\r\n")).unwrap();
    assert!(echoed.contains("Basic [SECRET hidden]"), "{echoed}");
    // Without any of them there's nothing to ask.
    assert!(get("/a", "X: 1\r\n").unwrap().contains("x: 1"));
    assert_eq!(app.outcomes().iter().filter(|o| *o == "Allowed, answered 200").count(), 3);

    // The rest of the permissions work as always.
    let post = |method: &str, body: &str| {
        let head = format!("{method} /a HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        through(&proxy, &host, &head).unwrap()
    };
    let body = format!("{{\"key\":\"{key}\"}}");
    let refused = post("POST", &body);
    assert!(refused.starts_with("HTTP/1.1 403") && refused.contains("in the body"), "{refused}");
    let mut entry = app.entry("Api");
    (entry.in_body, entry.id) = (true, id);
    app.hub.save_entry(&app.vault, entry).unwrap();
    assert!(post("POST", &body).contains("{\"key\":\"[KEY hidden]\"}"));

    let hub = app.hub.clone();
    let answering = thread::spawn(move || {
        loop {
            let waiting = hub.view().requests.into_iter().find(|r| r.state == RequestState::Waiting);
            if let Some(request) = waiting {
                let RequestKind::Access { capabilities, action, directory, .. } = &request.kind else { panic!() };
                assert_eq!((&capabilities[..], directory.as_deref()), (&[Capability::Delete][..], Some("/code")));
                assert!(action.contains("DELETE http") && action.ends_with("From npm start"), "{action}");
                return hub.answer(&request.id, answer(false, Lasts::Once, false)).unwrap();
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    assert!(post("DELETE", &body).contains("The user said no"));
    answering.join().unwrap();

    // Real values never go to a plain address, and neither does the proxy's password.
    let url = url::Url::parse(&proxy.url).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", url.port().unwrap())).unwrap();
    let password = BASE64.encode(format!("{}:{}", url.username(), url.password().unwrap()));
    write!(stream, "GET http://{host}/plain?a={key} HTTP/1.1\r\nHost: {host}\r\nProxy-Authorization: Basic {password}\r\n\r\n").unwrap();
    let mut echoed = String::new();
    stream.read_to_string(&mut echoed).unwrap();
    assert!(echoed.contains(&format!("GET /plain?a={key} HTTP/1.1")) && !echoed.contains(&password), "{echoed}");

    // Nobody without its password gets in, and it goes when the command does.
    let stranger = Proxy { url: proxy.url.replace("akv:", "akv:0"), ..proxy.clone() };
    assert!(through(&stranger, &host, "").unwrap_err().to_string().contains("407"));
    drop(files);
    thread::sleep(Duration::from_millis(50));
    assert!(get("/a", "").is_err());
}

#[test]
fn large_bodies_and_long_answers_go_through_as_they_come() {
    let app = app();
    let port = echo_server();
    let host = format!("localhost:{port}");
    api(&app, port, |_| {});
    let (_files, reply) = start(&app, &signed("Codex"));
    let key = value(&reply).unwrap().to_string();
    let body = "x".repeat(proxy_limit() + 5000);
    let head =
        format!("POST /a HTTP/1.1\r\nHost: {host}\r\nX-Key: {key}\r\nConnection: close\r\nContent-Length: {}\r\nExpect: 100-continue\r\n\r\n", body.len());
    let answer = through(&reply.proxy.clone().unwrap(), &host, &format!("{head}{body}")).unwrap();
    assert!(answer.starts_with("HTTP/1.1 100 Continue") && answer.contains("[KEY hidden]"));
    assert!(answer.matches('x').count() >= body.len(), "{} of {}", answer.matches('x').count(), body.len());
}

#[test]
fn lines_that_arent_secret_need_permission_too() {
    let app = app();
    api(&app, 1, |e| {
        e.access = Capability::ALL.map(|c| (c, Decision::Never)).into();
        e.access.insert(Capability::Fetch, Decision::Ask);
        e.set("LOGIN", "somebody", FieldKind::Text, 0);
    });
    let (_files, reply) = start(&app, &signed("Codex"));
    assert!(reply.values.is_none() && reply.pending.is_some());
    let RequestKind::Access { action, .. } = app.asked().kind else { panic!() };
    assert!(action.ends_with("The values are fake, except for LOGIN"), "{action}");
    app.hub.answer(&reply.pending.unwrap(), answer(true, Lasts::Once, false)).unwrap();
    assert!(start(&app, &signed("Codex")).1.values.unwrap().iter().any(|f| f.value == "somebody"));
}

#[test]
fn tunnels_end_with_the_command() {
    let app = app();
    api(&app, 1, |_| {});
    let (files, reply) = start(&app, &signed("Codex"));
    let url = url::Url::parse(&reply.proxy.unwrap().url).unwrap();
    // Someone who takes the call and never hangs up.
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", url.port().unwrap())).unwrap();
    let password = BASE64.encode(format!("{}:{}", url.username(), url.password().unwrap()));
    let port = silent.local_addr().unwrap().port();
    write!(stream, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\nProxy-Authorization: Basic {password}\r\n\r\n").unwrap();
    stream.read_exact(&mut [0; 12]).unwrap();
    let (mut other, _) = silent.accept().unwrap();
    drop(files);
    other.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    assert_eq!(other.read(&mut [0]).unwrap(), 0);
}

fn proxy_limit() -> usize {
    crate::proxy::LARGEST_BODY
}

#[test]
fn other_hosts_are_none_of_its_business() {
    let app = app();
    api(&app, 1, |_| {});
    let (_files, reply) = start(&app, &signed("Codex"));
    // Whatever arrives, arrives as it was sent.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = thread::spawn(move || {
        let mut start = [0; 3];
        listener.accept().unwrap().0.read_exact(&mut start).unwrap();
        start
    });
    let _ = through(&reply.proxy.unwrap(), &format!("127.0.0.1:{port}"), "");
    assert_eq!(received.join().unwrap()[..2], [22, 3], "still a closed connection");
}

#[test]
fn fake_values_need_an_agent_that_is_known() {
    let app = app();
    api(&app, 1, |_| {});
    let program =
        |file: &str| Program::of(sysinfo_of_us().process(sysinfo::get_current_pid().unwrap()).unwrap()).map(|p| Peer::fake(file, Some(p), false)).unwrap();
    let reply = start(&app, &program("/usr/bin/gemini")).1;
    assert!(reply.number.is_some() && reply.proxy.is_none(), "it has to show its number before it starts");
    app.add("Nowhere", |_| {});
    let op = Op::Fake { entries: vec!["Nowhere".into()], references: vec![], command: vec!["x".into()], directory: String::new() };
    assert!(app.call(op, 0).error.unwrap().contains("Add its hosts"));
}

fn sysinfo_of_us() -> sysinfo::System {
    let mut system = sysinfo::System::new().unwrap();
    system.refresh_processes_specifics(sysinfo::ProcessesToUpdate::All, false, sysinfo::ProcessRefreshKind::nothing());
    system
}

// MARK: SSH

#[test]
fn signs_for_git_with_permission() {
    let app = app();
    let key = sign::new_ssh_key("me");
    app.add("GitHub", |e| {
        e.hosts = vec!["api.github.com".into()];
        e.fields = vec![Field::new("SSH_KEY", &key, FieldKind::Secret)];
        e.access = [(Capability::Pull, Decision::Always), (Capability::Push, Decision::Ask)].into();
    });
    app.add("Other", |e| e.fields = vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)]);
    let codex = signed("Codex");
    let connected = || true;
    let to = |host: &str| Search { host: host.into(), ..Default::default() };
    let keys = app.hub.ssh_keys(&codex, Some(&to("github.com")), "/code", &connected).keys;
    assert_eq!(keys.iter().map(|(_, name)| name.as_str()).collect::<Vec<_>>(), ["GitHub"]);
    assert_eq!(app.hub.ssh_keys(&codex, Some(&to("example.com")), "/code", &connected).keys.len(), 2, "maybe it's for one of them");
    let public = keys[0].0.clone();
    let purpose = |capability, host: &str| Purpose {
        capability,
        host: host.into(),
        action: format!("{capability:?}"),
        path: "/me/code.git/x".into(),
        is_fake: false,
        same: None,
    };
    let ask = |purpose: Purpose| {
        let (hub, public) = (app.hub.clone(), public.clone());
        thread::spawn(move || hub.sign_for_ssh(&public, b"data", 0, &purpose, "/code", &signed("Codex"), &|| true))
    };
    assert!(ask(purpose(Capability::Pull, "github.com")).join().unwrap().is_ok());
    let push = ask(purpose(Capability::Push, "github.com"));
    app.hub.answer(&app.asked().id, answer(true, Lasts::Hour, false)).unwrap();
    assert!(push.join().unwrap().is_ok() && ask(purpose(Capability::Push, "github.com")).join().unwrap().is_ok());
    // The rules by address are the same as over the web.
    let mut entry = app.entry("GitHub");
    entry.exceptions = vec![exception(&[], "github.com/me/code.git/*", Decision::Never)];
    app.hub.save_entry(&app.vault, entry.clone()).unwrap();
    assert!(ask(purpose(Capability::Pull, "github.com")).join().unwrap().unwrap_err().0.contains("requests like this one"));
    entry.exceptions.clear();
    app.hub.save_entry(&app.vault, entry).unwrap();
    // Somewhere else is another question.
    let elsewhere = ask(purpose(Capability::Pull, "evil.example.com"));
    let request = app.asked();
    assert!(matches!(&request.kind, RequestKind::Access { new_host: Some(host), .. } if host == "evil.example.com"));
    app.hub.answer(&request.id, answer(false, Lasts::Once, false)).unwrap();
    assert!(elsewhere.join().unwrap().is_err());
    // Nor does the person say yes for good to a server that nobody can recognize later.
    for (host, is_fake, expected) in [("github.com", true, "a server that says it’s github.com but has another key"), ("", false, "an unknown server")] {
        let nobody = ask(Purpose { is_fake, ..purpose(Capability::Pull, host) });
        let request = app.asked();
        assert!(matches!(&request.kind, RequestKind::Access { new_host: Some(host), is_once: true, .. } if host == expected), "{request:?}");
        app.hub.answer(&request.id, answer(true, Lasts::Always, true)).unwrap();
        assert!(nobody.join().unwrap().is_ok());
        assert_eq!(app.entry("GitHub").hosts, ["api.github.com"]);
    }
    let list = app.call(Op::List { search: "GitHub".into(), all: false }, 0).entries.unwrap();
    assert!(list[0].ssh.starts_with("ssh-ed25519 ") && list[0].ssh.ends_with(" GitHub"));

    // The person's SSH settings follow what's in the vault.
    let config = || fs::read_to_string(app.folder.path().join("home/user/.ssh/config")).unwrap_or_default();
    app.hub.refresh();
    assert_eq!(config(), "");
    app.hub.set_settings(Settings { ssh: true, ..app.hub.settings() }).unwrap();
    assert!(config().contains("\nHost github.com\n"), "{}", config());
    // Also when the person changes them.
    let file = app.folder.path().join("home/user/.ssh/config");
    fs::write(&file, config() + "Host work\n  HostName github.com\n").unwrap();
    fs::File::options().write(true).open(&file).unwrap().set_modified(std::time::SystemTime::now() + Duration::from_secs(9)).unwrap();
    app.hub.refresh();
    assert!(config().contains("\nHost github.com work\n"), "{}", config());
    fs::write(&file, config().replace("Host work\n  HostName github.com\n", "")).unwrap();
    app.hub.set_settings(Settings { ssh: false, ..app.hub.settings() }).unwrap();
    assert_eq!(config(), "");
}

#[test]
fn git_knows_each_account() {
    let app = app();
    let add = |name: &str, host: &str, repos: &[&str], tested: Option<Tested>| {
        app.add(name, |e| {
            e.hosts = vec![host.into()];
            let text = |field: &str, value: &str| Field::new(field, value, FieldKind::Text);
            e.fields = vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret), text("GIT_NAME", name), text("GIT_EMAIL", " me@example.com ")];
            e.repos = repos.iter().map(|repo| repo.to_string()).collect();
            e.tested = tested;
        });
    };
    let works = |account: &str| Some(Tested { account: account.into(), ..Tested::new(Verdict::Works, "") });
    add("Team", "code.example.com:2222", &["code.example.com:2222/team", "other.example.com/team"], None);
    add("Me", "api.github.com", &[], works("Octocat"));
    add("Only this", "github.com", &[], works("Octocat/server"));
    add("Old", "github.com", &["github.com/old"], Some(Tested::new(Verdict::Fails, "")));
    let home = app.folder.path().join("home");
    let settings = || fs::read_to_string(home.join("user/.gitconfig")).unwrap_or_default();
    let ours = || fs::read_to_string(home.join("git/config")).unwrap_or_default();
    app.hub.refresh();
    assert_eq!(settings() + &ours(), "");
    app.hub.set_settings(Settings { ssh: true, ..app.hub.settings() }).unwrap();
    assert!(settings().contains(&format!("path = \"{}\"", home.join("git").join("config").display()).replace('\\', "\\\\")), "{}", settings());
    for (address, reached) in [
        ("https://code.example.com/team/", "ssh://git@code.example.com:2222/team/"),
        ("https://Octocat@github.com/octocat/", "git@github.com:octocat/"),
        ("https://github.com/Octocat/server.git", "git@github.com:Octocat/server.git"),
    ] {
        let block = ours().split("[url ").find(|block| block.contains(&format!("insteadOf = {address}\n"))).map(String::from).unwrap_or_default();
        assert!(block.starts_with(&format!("\"{reached}\"]")), "{address}: {}", ours());
    }
    assert!(!ours().contains("other.example.com") && !ours().contains("/old/"));
    let people =
        || fs::read_dir(home.join("git")).unwrap().filter_map(|file| fs::read_to_string(file.unwrap().path()).ok().filter(|text| text.starts_with("[user]")));
    assert_eq!(people().count(), 3);
    assert!(people().any(|text| text == "[user]\n\tname = \"Team\"\n\temail = \"me@example.com\"\n"));
    // Whatever changes in the vault changes there.
    let mut entry = app.entry("Me");
    entry.repos = vec!["github.com/acme".into()];
    app.hub.save_entry(&app.vault, entry).unwrap();
    app.hub.refresh();
    assert!(ours().contains("insteadOf = https://Octocat@github.com/acme/\n"));
    app.hub.set_settings(Settings { git: false, ..app.hub.settings() }).unwrap();
    assert_eq!(settings() + &ours(), "");
}

#[test]
fn code_that_anyone_can_get_needs_no_permission() {
    let app = app();
    app.add("GitHub", |e| {
        e.hosts = vec!["github.com".into()];
        e.fields = vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)];
    });
    let public = sign::public_of(&app.entry("GitHub").fields[0].value, None).unwrap();
    // Nothing here goes to the internet, so it's as if the app had already looked.
    for (code, is_public) in [("open", true), ("closed", false)] {
        app.hub.lock_state().public_code.insert(format!("github.com/me/{code}"), (is_public, now()));
    }
    let sign = |code: &str, capability, is_fake, line: bool| {
        let purpose =
            Purpose { capability, host: "github.com".into(), action: code.into(), path: format!("/me/{code}.git/git-upload-pack"), is_fake, same: None };
        app.hub.sign_for_ssh(&public, b"data", 0, &purpose, "/code", &signed("Codex"), &move || line).is_ok()
    };
    assert!(sign("open", Capability::Pull, false, true));
    let others = [("closed", Capability::Pull, false), ("open", Capability::Push, false), ("open", Capability::Login, false), ("open", Capability::Pull, true)];
    for (code, capability, is_fake) in others {
        assert!(!sign(code, capability, is_fake, false), "{code} {capability:?}");
        app.asked();
    }
    // Unless someone has said otherwise.
    let mut entry = app.entry("GitHub");
    entry.access = [(Capability::Pull, Decision::Never)].into();
    app.hub.save_entry(&app.vault, entry.clone()).unwrap();
    assert!(!sign("open", Capability::Pull, false, true));
    entry.access.clear();
    entry.exceptions = vec![exception(&[], "github.com/me/open.git/*", Decision::Ask)];
    app.hub.save_entry(&app.vault, entry).unwrap();
    assert!(!sign("open", Capability::Pull, false, false));
    app.asked();
}

#[test]
fn asks_once_which_key_is_for_some_code() {
    let app = app();
    let key = sign::new_ssh_key("me");
    for (name, key) in [("Me", key.clone()), ("Work", sign::new_ssh_key("me"))] {
        app.add(name, |e| {
            e.hosts = vec!["code.example.com".into()];
            e.fields = vec![Field::new("SSH_KEY", &key, FieldKind::Secret)];
            e.access = [(Capability::Pull, Decision::Ask)].into();
        });
    }
    let purpose = |owner: &str| Purpose {
        capability: Capability::Pull,
        host: "code.example.com".into(),
        action: format!("Get code from {owner}/app.git\nat code.example.com"),
        path: format!("/{owner}/app.git/git-upload-pack"),
        is_fake: false,
        same: None,
    };
    let search = |owner: &str| Search {
        host: "code.example.com".into(),
        code: Some((Capability::Pull, format!("{owner}/app.git"))),
        purpose: Some(purpose(owner)),
        ..Default::default()
    };
    let list = |search: Search| {
        let hub = app.hub.clone();
        thread::spawn(move || hub.ssh_keys(&signed("Codex"), Some(&search), "/code", &|| true).keys)
    };
    let names = |keys: Vec<(Vec<u8>, String)>| keys.into_iter().map(|(_, name)| name).collect::<Vec<_>>();

    let first = list(search("acme"));
    let request = app.asked();
    let RequestKind::Key { code, owner, action, keys, .. } = &request.kind else { panic!("{request:?}") };
    assert_eq!((code.as_str(), owner.as_str()), ("code.example.com/acme/app", "code.example.com/acme"));
    assert!(action.starts_with("Get code from acme/app.git") && keys.iter().map(|key| key.name.as_str()).eq(["Me", "Work"]));
    assert!(app.hub.answer(&request.id, answer(true, Lasts::Once, false)).is_err(), "it has to be one of them");
    app.hub.choose_key(&request.id, &app.entry("Work").id, true).unwrap();
    let found = first.join().unwrap();
    assert_eq!(names(found.clone()), ["Work"]);
    // That was a yes to getting this code now, but not to doing it again.
    let sign = |line: bool| app.hub.sign_for_ssh(&found[0].0, b"data", 0, &purpose("acme"), "/code", &signed("Codex"), &move || line);
    assert!(sign(true).is_ok() && sign(false).is_err());
    assert!(matches!(app.asked().kind, RequestKind::Access { .. }));
    assert_eq!(names(list(Search { purpose: None, ..search("acme") }).join().unwrap()), ["Work"]);
    assert_eq!(app.entry("Work").repos, ["code.example.com/acme"]);

    // Another owner is another question. Only one key is for each place.
    let second = list(search("me"));
    app.hub.choose_key(&app.asked().id, &app.entry("Me").id, false).unwrap();
    assert_eq!((names(second.join().unwrap()), app.entry("Me").repos), (vec!["Me".to_string()], vec!["code.example.com/me/app".to_string()]));
    let refused = list(search("someone"));
    app.hub.answer(&app.asked().id, answer(false, Lasts::Once, false)).unwrap();
    assert!(refused.join().unwrap().is_empty() && list(search("someone")).join().unwrap().is_empty());

    // Who already chose one isn't asked, and neither is anyone when there's no code.
    let me = sign::public_of(&key, None).unwrap();
    assert_eq!(names(list(Search { named: vec![vec![1], me], ..search("other") }).join().unwrap()), ["Me"]);
    assert_eq!(list(Search { is_only: true, ..search("other") }).join().unwrap().len(), 2);
    assert_eq!(list(Search { code: None, ..search("other") }).join().unwrap().len(), 2);
}

#[test]
fn says_what_happened_with_git_and_ssh() {
    let app = app();
    let why_as = |who: &str| app.hub.handle(Call::new(Op::Why, 0), &signed(who), &|| true).message.unwrap();
    let why = || why_as("Codex");
    assert!(why().contains("that's off in the app's settings"));
    app.hub.set_settings(Settings { ssh: true, ..app.hub.settings() }).unwrap();
    assert!(why().contains("has asked the app for a key yet") && why().contains("None of the entries you can use has an SSH key."));
    let key = sign::new_ssh_key("me");
    app.add("Work", |e| {
        e.hosts = vec!["code.example.com:2222".into(), "api.github.com".into()];
        e.fields = vec![Field::new("SSH_KEY", &key, FieldKind::Secret)];
        e.access = [(Capability::Pull, Decision::Always), (Capability::Push, Decision::Never)].into();
        e.tested = Some(Tested { account: "octocat".into(), ..Tested::new(Verdict::Works, "Works") });
    });
    app.add("Lost", |e| e.fields = vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)]);
    app.add("Secret", |e| {
        e.fields = vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)];
        e.access = Capability::ALL.map(|c| (c, Decision::Never)).into();
    });
    let public = |name: &str| sign::public_of(&app.entry(name).fields[0].value, None).unwrap();
    let text = why();
    assert!(text.contains("when they go to: code.example.com, github.com."), "{text}");
    assert!(text.contains("so they aren't used: Main/Lost.") && !text.contains("Secret"), "{text}");

    let purpose = |capability| Purpose {
        capability,
        host: "code.example.com:2222".into(),
        action: format!("{capability:?} acme/app.git\nat code.example.com:2222"),
        path: "/acme/app.git/x".into(),
        is_fake: false,
        same: None,
    };
    let tell = |capability| {
        let mut story = app.hub.new_story(&signed("Codex"));
        let search = Search {
            host: "code.example.com:2222".into(),
            code: Some((capability, "acme/app.git".into())),
            purpose: Some(purpose(capability)),
            ..Default::default()
        };
        let offer = app.hub.ssh_keys(&signed("Codex"), Some(&search), "/code", &|| true);
        story.offered(Some(&search), &offer.keys, app.hub.whose("Codex", &[&offer.keys[0].0]), offer.why);
        app.hub.keep_story(&story);
        story
    };
    tell(Capability::Pull);
    let text = why();
    assert!(text.contains("With an https:// address, Git only does it for the code of: github.com/octocat."), "{text}");
    assert!(text.starts_with("Pull acme/app.git at code.example.com:2222, just now:\n  It offered Main/Work (octocat), and the server took none."), "{text}");
    assert!(text.contains("the only key you can use there") && !text.contains("--repo"), "{text}");
    let mut story = tell(Capability::Pull);
    (story.has_key, story.outcome) = (true, format!("It used {}.", app.hub.whose("Codex", &[&public("Work")])));
    app.hub.keep_story(&story);
    assert!(why().contains("  It used Main/Work (octocat).") && why().contains("--repo github.com/OWNER"), "{}", why());
    assert_eq!(app.hub.stories().len(), 2, "it's the same story, a bit later");
    // Each agent only hears about itself, and about entries it can use.
    assert!(!why_as("Claude Code").contains("acme"));
    assert_eq!(app.hub.whose("Codex", &[&public("Secret")]), "");
    let refused = app.hub.sign_for_ssh(&public("Secret"), b"data", 0, &purpose(Capability::Pull), "/code", &signed("Codex"), &|| true);
    assert_eq!(refused.unwrap_err().0, "That key is in an entry you can't use.");
    for _ in 0..30 {
        tell(Capability::Push);
    }
    assert_eq!((app.hub.stories().len(), why().matches("Push acme").count()), (20, 5));

    app.hub.set_paused(true);
    assert!(why().contains("paused"));
    app.hub.set_paused(false);
    app.hub.lock();
    assert!(why().contains("is locked") && !why().contains("Work"));
}

/// With a real server, that accepts whatever is in its file.
#[cfg(unix)]
#[test]
fn an_ssh_key_is_renewed_like_any_other() {
    let app = app();
    let (old, new) = (sign::new_ssh_key("me"), sign::new_ssh_key("me"));
    let line = |key: &str| sign::public_line(key, None, "me").unwrap() + "\n";
    let Some(server) = crate::ssh::tests::Server::start(app.folder.path(), &line(&old)) else { return eprintln!("There's no SSH server here.") };
    let accept = |keys: &[&str]| fs::write(app.folder.path().join("allowed"), keys.iter().map(|key| line(key)).collect::<String>()).unwrap();
    let web = super::echo_server();
    let id = app.add("Server", |e| {
        e.fields = vec![
            Field::new("SSH_KEY", &old, FieldKind::Secret),
            Field::new("USER", &server.user, FieldKind::Text),
            Field::new("KEY", "first-1234567", FieldKind::Secret),
        ];
        e.hosts = vec![format!("127.0.0.1:{}", server.port), format!("localhost:{web}")];
        // The rest is checked in another way, which works whatever happens to the SSH key.
        e.test = Some(WebRequest { url: format!("http://localhost:{web}/"), headers: [("X-Key".into(), "{{KEY}}".into())].into(), ..Default::default() });
    });
    let change = |name: &str, value: &str| app.hub.change_key(&app.vault, &id, &[Field::new(name, value, FieldKind::Secret)], false).unwrap();
    let refused = change("SSH_KEY", &new);
    assert!(!refused.saved && refused.tested.verdict == Verdict::Fails, "{refused:?}");
    accept(&[&old, &new]);
    let changed = change("SSH_KEY", &new);
    assert!(changed.saved && changed.revoke && changed.pages.is_empty(), "{changed:?}");

    // The old one is only gone when the server refuses that one, and not because of the rest.
    let is_left = || {
        app.hub.lock_state().notes_mut().unwrap().revoke.values_mut().for_each(|old| old.a_day_passes());
        app.hub.revoke_due();
        app.hub.lock_state().notes().unwrap().revoke.contains_key(&id)
    };
    assert!(is_left());
    accept(&[&new]);
    assert!(!is_left());

    // An entry with only that key has no page with tokens.
    let page = |edit: &dyn Fn(&mut Entry)| {
        let mut entry = app.entry("Server");
        edit(&mut entry);
        let view = EntryView::new(&entry);
        (view.keys_page, view.ssh_page, view.ssh_fields.join(" "))
    };
    let own = "https://github.com/settings/keys".to_string();
    let only = |e: &mut Entry| {
        e.fields.retain(|f| f.name != "KEY");
        e.hosts = vec!["github.com".into()];
    };
    assert_eq!(page(&only), (String::new(), own.clone(), "SSH_KEY".into()));
    let both = |e: &mut Entry| e.hosts = vec!["api.github.com".into()];
    assert_eq!(page(&both), ("https://github.com/settings/tokens".into(), own, "SSH_KEY".into()));
    let of_code = |e: &mut Entry| {
        only(e);
        e.tested = Some(Tested { account: "me/code".into(), ..Tested::unknown() });
    };
    assert_eq!(page(&of_code).1, "https://github.com/me/code/settings/keys");
}

#[test]
fn finds_ssh_keys_that_are_already_here() {
    let app = app();
    let key = sign::new_ssh_key("me");
    app.add("Mine", |e| e.fields = vec![Field::new("SSH_KEY", &format!("{}\n\n", key.trim()), FieldKind::Secret)]);
    let found = |name: &str, key: &str, hosts: &[&str]| scan::Found {
        name: format!("SSH key {name}"),
        fields: vec![Field::new("SSH_KEY", key.trim(), FieldKind::Secret)],
        sources: vec![format!("~/.ssh/{name}")],
        is_ssh: true,
        hosts: hosts.iter().map(|host| host.to_string()).collect(),
        ..Default::default()
    };
    // Servers that not everyone uses could wonder who's there, so nobody goes to them.
    let mut all = vec![
        found("mine", &key, &[]),
        found("work", &sign::new_ssh_key("me"), &["server.example.com:2222"]),
        found("odd", "-----BEGIN OPENSSH PRIVATE KEY-----\nAA==\n", &["github.com"]),
    ];
    let mut outcomes = app.hub.check_found(&mut all);
    assert_eq!(outcomes[0].saved.as_deref(), Some("Main/Mine"), "it's the same key, written in another way");
    let details: Vec<_> = outcomes.iter().map(|o| (o.verdict, o.detail.as_str())).collect();
    let unsure = Verdict::Unsure;
    assert_eq!(
        details,
        [
            (unsure, "Nothing says which server it's for"),
            (unsure, "It's for server.example.com:2222. Save it to check it"),
            (unsure, "That SSH key is incomplete.")
        ]
    );
    app.hub.save_found(&app.vault, &all, &mut outcomes, &[1]).unwrap();
    let saved = app.entry("SSH key work");
    assert!(saved.ssh && saved.ssh_key().is_some());
    assert_eq!((saved.hosts, saved.description.as_str()), (vec!["server.example.com:2222".to_string()], "Found in ~/.ssh/work."));
}
