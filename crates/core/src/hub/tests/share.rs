//! Agents in another computer.

use std::{cell::RefCell, net::TcpStream};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};

use super::{
    ways::{fake_op, through},
    who::{program, sleeping},
    *,
};
use crate::{ipc, model::Exception, proto::Proxy, proxy, sign, ssh::Purpose};

const SERVER: &str = "me@code.example.com";
const NAME: &str = "me@code.example.com (another computer)";

/// Someone who stays at the other end.
#[derive(Default)]
struct Stayed(RefCell<Option<Box<dyn Stays>>>);

impl Line for Stayed {
    fn is_connected(&self) -> bool {
        true
    }

    fn stay(&self, what: Box<dyn Stays>) -> Result<()> {
        self.0.replace(Some(what));
        Ok(())
    }
}

impl App {
    fn ask_to_share(&self, peer: &Peer, host: &str) -> (Stayed, Reply) {
        let line = Stayed::default();
        let reply = self.hub.handle(Call::new(Op::Share { host: host.into() }, 0), peer, &line);
        (line, reply)
    }

    /// The person says yes. Returns what keeps it open, and what to say with everything that comes from there.
    fn share(&self, peer: &Peer, host: &str) -> (Stayed, String) {
        let asked = self.ask_to_share(peer, host).1.pending.unwrap();
        self.hub.answer(&asked, answer(true, Lasts::Once, false)).unwrap();
        self.asked();
        let (line, reply) = self.ask_to_share(peer, host);
        (line, reply.share.unwrap())
    }

    fn call_from(&self, share: &str, op: Op, line: &dyn Line) -> Reply {
        self.hub.handle(Call { from: Some(share.into()), ..Call::new(op, 0) }, &signed("Codex"), line)
    }
}

fn run_from(app: &App, share: &str, entry: &str) -> Reply {
    app.call_from(share, run_op(&[entry]), &|| true)
}

#[test]
fn a_server_asks_for_what_everyone_here_can_do() {
    let app = app();
    app.add("Open", allow(Capability::Run, Decision::Always));
    app.add("Closed", |_| {});
    let (_, reply) = app.ask_to_share(&signed("Codex"), SERVER);
    assert!(reply.share.is_none() && app.hub.view().shares.is_empty());
    let request = &app.hub.view().requests[0];
    assert!(matches!(&request.kind, RequestKind::Share { host, address } if host == SERVER && address.as_deref() == Some("")), "{request:?}");
    let (line, share) = app.share(&signed("Codex"), SERVER);
    let open = &app.hub.view().shares[0];
    assert_eq!((open.id.as_str(), open.host.as_str(), open.address.as_str(), open.by.as_str()), (share.as_str(), SERVER, "", "Codex"));

    assert!(run_from(&app, &share, "Open").pending.is_some());
    let request = app.asked();
    assert_eq!((request.agent.as_str(), request.trust, request.file.as_str()), (NAME, Trust::Remote, ""));
    assert!(matches!(request.kind, RequestKind::Access { same: None, .. }), "nobody can tell which command it really runs");
    assert!(app.run("Open", 0).values.is_some(), "nothing changes in this computer");
    app.hub.answer(&request.id, answer(true, Lasts::Always, false)).unwrap();
    assert_eq!(value(&run_from(&app, &share, "Open")), Some("secret-Open"));
    assert_eq!(app.call_from(&share, Op::List { search: String::new(), all: false }, &|| true).entries.unwrap().len(), 2);
    // What's about this computer isn't for others.
    let here = [
        Op::Why,
        Op::Share { host: "another.example.com".into() },
        Op::Clean { path: "/x/.env".into(), vault: None },
        Op::Leaks { paths: vec!["/".into()], pieces: vec![], is_commit: false },
        Op::Login { entry: "Open".into(), browser: String::new(), spots: vec![], stay: false },
    ];
    for op in here {
        let reply = app.call_from(&share, op.clone(), &|| true);
        assert!(reply.error.is_some_and(|error| error.contains("computer")), "{op:?}");
    }

    // Neither is what's free for a while or at some address.
    app.hub.start_night(now() + HOUR, NightChoice { most: 10, ..Default::default() }).unwrap();
    assert!(app.run("Closed", 0).values.is_some() && run_from(&app, &share, "Closed").pending.is_some());
    app.hub.stop_night().unwrap();
    let port = echo_server();
    let free = Exception { methods: vec![], path: "/free".into(), decision: Decision::Always };
    app.add("Api", |e| (e.hosts, e.exceptions) = (vec![format!("localhost:{port}")], vec![free]));
    let get = || http_op("GET", format!("http://localhost:{port}/free"), &[]);
    assert!(app.call(get(), 0).http.is_some() && app.call_from(&share, get(), &|| true).pending.is_some());

    // Until the person says that it's enough.
    let waiting = run_from(&app, &share, "Closed").pending.unwrap();
    assert!(!line.0.borrow().as_ref().unwrap().is_over());
    app.hub.stop_share(&share);
    assert!(line.0.borrow().as_ref().unwrap().is_over() && app.hub.view().shares.is_empty());
    assert!(app.hub.view().requests.iter().all(|r| r.id != waiting || r.state == RequestState::Refused));
    for share in [&share, "another"] {
        assert!(run_from(&app, share, "Open").error.unwrap().contains("isn't sharing"));
    }
    drop(line);
    // Each yes is for one time, and it's over when whoever opened it goes.
    let (line, share) = app.share(&signed("Codex"), SERVER);
    assert_eq!(value(&run_from(&app, &share, "Open")), Some("secret-Open"), "it's the same server");
    drop(line);
    assert!(app.hub.view().shares.is_empty() && run_from(&app, &share, "Open").error.is_some());
    let outcomes = app.outcomes();
    assert_eq!(outcomes.iter().filter(|outcome| *outcome == "Stopped").count(), 2);
    let asked = app.ask_to_share(&signed("Codex"), SERVER).1.pending.unwrap();
    app.hub.answer(&asked, answer(false, Lasts::Once, false)).unwrap();
    assert!(app.ask_to_share(&signed("Codex"), SERVER).1.error.unwrap().contains("said no"));
    for host in ["", "-oProxyCommand=x", "a b", "a\nb"] {
        assert!(app.ask_to_share(&signed("Codex"), host).1.error.unwrap().contains("Name one server"), "{host:?}");
    }
}

#[test]
fn a_server_only_hears_if_it_can_ask() {
    let app = app();
    app.hub.create_vault("Other", Icon::default(), OTHER, &app.folder.path().join("vaults"), false).unwrap();
    app.hub.lock();
    app.hub.unlock(MAIN).unwrap();
    let (_line, share) = app.share(&signed("Codex"), SERVER);
    let told = || {
        let checks = app.call_from(&share, Op::Doctor { code: "git@code.example.com:acme/app.git".into() }, &|| true).checks.unwrap();
        checks.into_iter().map(|check| check.id).collect::<Vec<_>>()
    };
    let here = app.hub.doctor().into_iter().map(|check| check.id).collect::<Vec<_>>();
    assert!(here.contains(&"vault".into()) && here.contains(&"terminal".into()), "{here:?}");
    assert_eq!(told(), ["shared"]);
    app.hub.set_paused(true);
    assert_eq!(told(), ["paused", "shared"]);
    app.hub.lock();
    assert_eq!(told(), ["paused", "locked", "shared"]);
}

#[test]
fn a_name_only_counts_for_where_it_goes() {
    let app = app();
    app.add("Open", |e| e.agents = [("work at server.example.com:2222 (another computer)".into(), [(Capability::Run, Decision::Always)].into())].into());
    let asks = |settings: &str| {
        app.write(".ssh/config", settings);
        let (_line, share) = app.share(&signed("Codex"), "work");
        let reply = run_from(&app, &share, "Open");
        (app.hub.view().shares[0].address.clone(), reply.pending.is_some())
    };
    let work = "Host work\n  HostName server.example.com\n  Port 2222\n";
    assert_eq!(asks(work), ("server.example.com:2222".into(), false));
    // It's another one now, and what the person allowed doesn't go with the name.
    assert_eq!(asks(&work.replace("server", "other")), ("other.example.com:2222".into(), true));
    app.write(".ssh/config", "Match exec \"true\"\n  Port 23\n");
    app.ask_to_share(&signed("Codex"), "work");
    let requests = app.hub.view().requests;
    assert!(requests.iter().any(|r| matches!(&r.kind, RequestKind::Share { address: None, .. })), "nobody can tell where it goes");
}

#[test]
fn a_yes_to_sharing_is_one_to_logging_in_there() {
    let app = app();
    let id = app.add("Server", |e| {
        e.hosts = vec!["code.example.com".into(), "github.com".into()];
        e.fields = vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)];
    });
    let public = sign::public_of(&app.entry("Server").fields[0].value, None).unwrap();
    let mut other = sleeping();
    let (akv, another) = (program(std::process::id()), program(other.id()));
    // `ssh` was started by `parent`.
    let sign = |parent, purpose: &Purpose, is_there: bool| {
        app.hub.sign_for_ssh(&public, b"data", 0, purpose, "/code", &Peer::fake("Codex", Some(parent), true), &move || is_there)
    };
    let login = || Purpose {
        capability: Capability::Login,
        host: "code.example.com".into(),
        // Each one is another question.
        action: format!("Log in {}", new_id()),
        path: String::new(),
        is_fake: false,
        same: None,
    };
    let asks = |parent, purpose: Purpose| {
        assert!(sign(parent, &purpose, false).is_err());
        app.events.try_iter().any(|event| matches!(event, Event::Asked(_)))
    };
    let edit = |change: &dyn Fn(&mut Entry)| {
        let mut entry = app.entry("Server");
        change(&mut entry);
        app.hub.save_entry(&app.vault, entry).unwrap();
    };
    assert!(asks(akv, login()));
    let (line, _) = app.share(&signed("Codex").running(akv), SERVER);
    assert!(sign(akv, &login(), true).is_ok() && !asks(akv, login()));
    // Only that program, and only there.
    assert!(asks(another, login()));
    assert!(asks(akv, Purpose { host: "github.com".into(), ..login() }) && asks(akv, Purpose { is_fake: true, ..login() }));
    assert!(asks(akv, Purpose { capability: Capability::Push, ..login() }));
    // And only if the entry says nothing else.
    app.hub.set_careful(&app.vault, &id, true).unwrap();
    assert!(asks(akv, login()));
    app.hub.set_careful(&app.vault, &id, false).unwrap();
    edit(&|e| e.access = [(Capability::Login, Decision::Never)].into());
    assert!(sign(akv, &login(), true).unwrap_err().0.contains("settings say"));
    edit(&|e| e.access.clear());
    assert!(!asks(akv, login()));
    drop(line);
    assert!(asks(akv, login()));
    other.kill().unwrap();
    other.wait().unwrap();
}

/// The first bytes that someone sends to a server.
fn listen() -> (u16, thread::JoinHandle<[u8; 2]>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let received = thread::spawn(move || {
        let mut start = [0; 2];
        listener.accept().unwrap().0.read_exact(&mut start).unwrap();
        start
    });
    (port, received)
}

#[test]
fn fake_values_work_from_a_server_and_open_nothing_else() {
    let app = app();
    let host = format!("localhost:{}", echo_server());
    app.add("Api", |e| {
        e.hosts = vec![host.clone()];
        e.access = [(Capability::Fetch, Decision::Always), (Capability::Send, Decision::Always)].into();
        e.agents = [(NAME.into(), [(Capability::Fetch, Decision::Always)].into())].into();
    });
    let (_open, share) = app.share(&signed("Codex"), SERVER);
    let running = Stayed::default();
    let reply = app.call_from(&share, fake_op(), &running);
    let (proxy, key) = (reply.proxy.clone().unwrap(), value(&reply).unwrap().to_string());
    assert_eq!(proxy.hosts, [host.as_str()]);
    let get = |proxy: &Proxy, more: &str| through(proxy, &host, &format!("GET /a HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{more}\r\n")).unwrap();

    // The app only lets it go where its entries say, or it'd be a way into this computer's network.
    let port = url::Url::parse(&proxy.url).unwrap().port().unwrap();
    let elsewhere = through(&proxy, "127.0.0.1:1", "").unwrap_err().to_string();
    assert!(elsewhere.starts_with("HTTP/1.1 403"), "{elsewhere}");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let password = BASE64.encode(proxy.url.trim_start_matches("http://").split('@').next().unwrap());
    write!(stream, "GET http://{host}/ HTTP/1.1\r\nProxy-Authorization: Basic {password}\r\n\r\n").unwrap();
    let mut refused = String::new();
    stream.read_to_string(&mut refused).unwrap();
    assert!(refused.starts_with("HTTP/1.1 403") && refused.contains("only requests to the hosts of its entries"), "{refused}");

    // What the command uses there.
    let next = move || {
        let (one, other) = ipc::Stream::pair()?;
        let app = TcpStream::connect(("127.0.0.1", port))?;
        thread::spawn(move || ipc::join(other, app));
        Ok(one)
    };
    let there = proxy::pass_on(&proxy, next).unwrap();
    assert_ne!(there.proxy.url, proxy.url);
    let echoed = get(&there.proxy, &format!("X-Key: {key}\r\n"));
    assert!(echoed.contains("x-key: [KEY hidden]"), "{echoed}");
    let (elsewhere, received) = listen();
    let _ = through(&there.proxy, &format!("127.0.0.1:{elsewhere}"), "");
    assert_eq!(received.join().unwrap(), [22, 3], "the rest goes out from there, still closed");
    let stranger = Proxy { url: there.proxy.url.replace("akv:", "akv:0"), ..there.proxy.clone() };
    assert!(through(&stranger, &host, "").unwrap_err().to_string().contains("407"));

    // From here it could also do this one by itself. From there, it needs permission.
    assert!(get(&there.proxy, "X: 1\r\n").contains("x: 1"));
    let hub = app.hub.clone();
    let answering = thread::spawn(move || {
        loop {
            if let Some(request) = hub.view().requests.into_iter().find(|r| r.state == RequestState::Waiting) {
                assert!(matches!(&request.kind, RequestKind::Access { capabilities, .. } if capabilities[..] == [Capability::Send]));
                assert_eq!((request.agent.as_str(), request.trust), (NAME, Trust::Remote));
                return hub.answer(&request.id, answer(false, Lasts::Once, false)).unwrap();
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    let refused = through(&there.proxy, &host, &format!("POST /a HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")).unwrap();
    assert!(refused.contains("The user said no"), "{refused}");
    answering.join().unwrap();
    drop(running);
    thread::sleep(Duration::from_millis(50));
    assert!(through(&there.proxy, &host, "").is_err());
}
