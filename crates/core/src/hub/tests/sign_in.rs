//! Signing in with the browser, with a made-up service on this computer.

use std::{
    io::{BufRead, BufReader},
    net::TcpStream,
    sync::Mutex,
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use url::Url;

use super::*;
use crate::model::OAuth;

/// The service. It remembers what it's asked for, and answers what it's told to.
struct Service {
    port: u16,
    asked: Arc<Mutex<Vec<String>>>,
    answers: Arc<Mutex<Vec<(u16, String)>>>,
}

impl Service {
    fn new(answers: &[(u16, &str)]) -> Self {
        let door = TcpListener::bind("127.0.0.1:0").unwrap();
        let service = Service {
            port: door.local_addr().unwrap().port(),
            asked: Arc::default(),
            answers: Arc::new(Mutex::new(answers.iter().rev().map(|(status, body)| (*status, body.to_string())).collect())),
        };
        let (asked, answers) = (service.asked.clone(), service.answers.clone());
        thread::spawn(move || {
            for mut stream in door.incoming().flatten() {
                let request = whole(&mut BufReader::new(&stream));
                let (status, body) =
                    if request.contains("grant_type=") { answers.lock().unwrap().pop().unwrap_or((500, String::new())) } else { (200, "{}".into()) };
                asked.lock().unwrap().push(request);
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        service
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }

    fn oauth(&self) -> OAuth {
        // Tests run at the same time, so each one needs its own place to come back to.
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        OAuth {
            authorize: self.url("/authorize?from=akv"),
            token: self.url("/token"),
            scopes: vec!["read".into(), "write all".into()],
            redirect: format!("http://127.0.0.1:{port}/back"),
            ..Default::default()
        }
    }

    /// An entry with an app registered there.
    fn add(&self, app: &App, edit: impl FnOnce(&mut Entry)) -> String {
        app.add("Service", |e| {
            e.fields = vec![Field::new("CLIENT_ID", "my-app", FieldKind::Text), Field::new("CLIENT_SECRET", "a+b&c", FieldKind::Secret)];
            e.hosts = vec![format!("127.0.0.1:{}", self.port)];
            e.oauth = Some(self.oauth());
            e.access = [(Capability::Fetch, Decision::Always), (Capability::Change, Decision::Always)].into();
            edit(e);
        })
    }
}

/// A request with its body, as text.
pub(super) fn whole(from: &mut impl BufRead) -> String {
    let mut text = String::new();
    while !text.ends_with("\r\n\r\n") {
        if from.read_line(&mut text).unwrap_or(0) == 0 {
            return text;
        }
    }
    let length = text.to_lowercase().lines().find_map(|line| line.strip_prefix("content-length: ")?.parse().ok()).unwrap_or(0);
    let mut body = vec![0; length];
    from.read_exact(&mut body).unwrap();
    text + &String::from_utf8(body).unwrap()
}

fn params(url: &str) -> BTreeMap<String, String> {
    Url::parse(url).unwrap().query_pairs().into_owned().collect()
}

/// What the person sees in the browser when it goes to an address of this computer.
fn browse(url: &str) -> String {
    let url = Url::parse(url).unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", url.port().unwrap())).unwrap();
    write!(stream, "GET {} HTTP/1.1\r\nHost: localhost\r\n\r\n", &url[url::Position::BeforePath..]).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

/// Starts signing in, and returns the page of the service and the way to know how it ended.
fn start(app: &App, id: &str, request: Option<&str>) -> (SignInPage, thread::JoinHandle<Result<()>>) {
    let page = app.hub.start_sign_in(&app.vault, id, request).unwrap();
    let (hub, url, vault, id, request) = (app.hub.clone(), page.url.clone(), app.vault.clone(), id.to_string(), request.map(String::from));
    (page, thread::spawn(move || hub.finish_sign_in(&url, &vault, &id, request.as_deref(), "")))
}

/// What an agent does with the entry, without a word about its token.
fn get(service: &Service) -> Op {
    let request = HttpRequest { method: "GET".into(), url: service.url("/me"), ..Default::default() };
    Op::Http { entry: "Service".into(), request, save: BTreeMap::new(), stream: false }
}

/// The person says yes on the page of the service.
fn say_yes(page: &SignInPage) -> String {
    browse(&format!("{}?code=abc&state={}", page.redirect, params(&page.url)["state"]))
}

const TOKENS: (u16, &str) = (200, r#"{"access_token":"token-one-1234","refresh_token":"re+fresh/one==","expires_in":3600,"token_type":"bearer"}"#);

#[test]
fn signs_in_with_the_browser() {
    let (app, service) = (app(), Service::new(&[TOKENS, (200, r#"{"access_token":"token-two-1234","expires_in":3600}"#)]));
    let id = service.add(&app, |_| {});
    let view = || app.hub.view().vaults[0].entries.iter().find(|e| e.entry.name == "Service").map(|e| (e.is_signed_in, e.renews)).unwrap();
    assert_eq!(view(), (false, false));

    let (page, call) = start(&app, &id, None);
    let asked = params(&page.url);
    let said = |name: &str| asked.get(name).map(String::as_str).unwrap_or_default();
    assert_eq!([said("from"), said("response_type"), said("client_id"), said("scope")], ["akv", "code", "my-app", "read write all"]);
    assert_eq!((said("redirect_uri"), said("code_challenge_method")), (page.redirect.as_str(), "S256"));
    assert!(page.comes_back && !page.url.contains("a+b") && !page.url.contains("a%2Bb"), "the secret never goes to the browser");

    // A browser opens connections that it doesn't use and asks for other things, and another page could try to get in.
    let _idle = TcpStream::connect(("127.0.0.1", Url::parse(&page.redirect).unwrap().port().unwrap())).unwrap();
    assert!(browse(&format!("{}?code=evil&state=guess", page.redirect)).starts_with("HTTP/1.1 404"));
    assert!(browse(&page.redirect.replace("/back", "/favicon.ico")).starts_with("HTTP/1.1 404"));
    let seen = browse(&format!("{}?code=the%2Fcode&state={}", page.redirect, said("state")));
    assert!(seen.starts_with("HTTP/1.1 200") && seen.contains("You’re signed in"), "{seen}");
    call.join().unwrap().unwrap();

    let request = service.asked().remove(0);
    let form = params(&format!("http://form/?{}", request.split("\r\n\r\n").nth(1).unwrap()));
    assert_eq!((form["grant_type"].as_str(), form["code"].as_str(), &form["redirect_uri"]), ("authorization_code", "the/code", &page.redirect));
    assert_eq!((form["client_id"].as_str(), form["client_secret"].as_str()), ("my-app", "a+b&c"));
    assert_eq!(BASE64.encode(Sha256::digest(&form["code_verifier"])), said("code_challenge"), "only whoever started can use the code");

    let entry = app.entry("Service");
    let token = entry.field("ACCESS_TOKEN").unwrap();
    assert_eq!((token.value.as_str(), entry.field("REFRESH_TOKEN").unwrap().value.as_str()), ("token-one-1234", "re+fresh/one=="));
    assert!(token.expires > now() + 50 * MINUTE && token.kind == FieldKind::Secret);
    assert_eq!(view(), (true, true));

    // An agent uses it without knowing how it got there.
    assert_eq!(app.call(get(&service), 0).http.unwrap().status, 200);
    assert!(service.asked()[0].contains("authorization: Bearer token-one-1234"));

    // And then it renews itself.
    assert!(app.call(Op::Renew { entry: "Service".into() }, 0).error.is_none());
    let form = params(&format!("http://form/?{}", service.asked()[0].split("\r\n\r\n").nth(1).unwrap()));
    assert_eq!((form["grant_type"].as_str(), form["refresh_token"].as_str(), form["client_secret"].as_str()), ("refresh_token", "re+fresh/one==", "a+b&c"));
    let entry = app.entry("Service");
    assert_eq!((entry.fields[2].value.as_str(), entry.fields[3].value.as_str()), ("token-two-1234", "re+fresh/one=="));
}

#[test]
fn says_why_nobody_signed_in() {
    let app = app();
    let grant = r#"{"error":"invalid_grant","error_description":"The code <b>expired</b>"}"#;
    let client = (401, r#"{"error":"invalid_client"}"#);
    let service = Service::new(&[client, (400, grant), client, TOKENS, (200, r#"{"error":"bad_code"}"#)]);
    let id = service.add(&app, |_| {});
    let end = |answer: &str| {
        let (page, call) = start(&app, &id, None);
        let seen = browse(&format!("{}?{answer}&state={}", page.redirect, params(&page.url)["state"]));
        (seen, call.join().unwrap().map_err(|e| e.0))
    };
    let (seen, result) = end("error=access_denied");
    assert_eq!(result, Err("You said no on its page.".into()));
    assert!(seen.contains("That didn’t work") && seen.contains("You said no"), "{seen}");
    assert_eq!(end("error=invalid_scope&error_description=No+such+scope").1, Err("The service said: No such scope".into()));
    assert!(service.asked().is_empty(), "there was nothing to change for tokens");

    // The first way to say which app asks isn't always the one that the service wants.
    let (seen, result) = end("code=abc");
    assert_eq!(result, Err("Couldn't sign in: the service answered 400, invalid_grant: The code <b>expired</b>.".into()));
    assert!(seen.contains("&lt;b&gt;expired") && !seen.contains("<b>expired"), "what a service says isn't part of the page: {seen}");
    assert!(!app.hub.view().vaults[0].entries[0].is_signed_in);
    let ways: Vec<_> = service.asked().iter().map(|r| (r.contains("client_secret="), r.contains("authorization: Basic"))).collect();
    assert_eq!(ways, [(true, false), (false, true)]);

    // The one that worked is also how it asks for the next ones.
    assert_eq!(end("code=abc").1, Ok(()));
    let renew = app.entry("Service").renew.unwrap().request;
    assert_eq!(renew.headers["Authorization"], "Basic {{basic CLIENT_ID:CLIENT_SECRET}}");
    assert_eq!(renew.body, "grant_type=refresh_token&refresh_token={{REFRESH_TOKEN}}");
    assert_eq!(end("code=abc").1, Err("Couldn't sign in: the service said bad_code.".into()));
    assert!(app.entry("Service").renew.is_some(), "what it had is still there");
    let activity: Vec<_> = app.hub.activity("browser", 10).unwrap().0.into_iter().map(|r| r.outcome).collect();
    assert_eq!(activity, ["Failed", "Saved", "Failed"]);
}

#[test]
fn signing_in_again_keeps_what_the_person_changed() {
    let (app, service) = (app(), Service::new(&[TOKENS, TOKENS, TOKENS]));
    let headers = [("Authorization".to_string(), "Bearer {{ACCESS_TOKEN}}".to_string())];
    let id = service.add(&app, |e| e.test = Some(WebRequest { url: service.url("/me"), headers: headers.into(), ..Default::default() }));
    let sign_in = || {
        let (page, call) = start(&app, &id, None);
        say_yes(&page);
        call.join().unwrap().unwrap();
        app.entry("Service")
    };
    let mut entry = sign_in();
    let ours = entry.renew.clone().unwrap();
    // The service has moved since then.
    entry.renew.as_mut().unwrap().request.url = service.url("/old");
    app.hub.save_entry(&app.vault, entry).unwrap();
    assert_eq!(app.hub.test(&app.vault, &id).unwrap().verdict, Verdict::Works);
    assert!(app.entry("Service").tested.is_some());
    let mut entry = sign_in();
    assert_eq!((entry.renew.as_ref(), &entry.tested), (Some(&ours), &None), "nobody has checked this token");
    // This is their own way.
    entry.renew.as_mut().unwrap().request.body = r#"{"token":"{{REFRESH_TOKEN}}"}"#.into();
    let theirs = entry.renew.clone();
    app.hub.save_entry(&app.vault, entry).unwrap();
    assert_eq!(sign_in().renew, theirs);
}

#[test]
fn waits_for_one_person_at_a_time() {
    let (app, service) = (app(), Service::new(&[TOKENS, TOKENS]));
    let id = service.add(&app, |_| {});
    let cancelled = || Err(Error(oauth::CANCELLED.into()));
    let (first, call) = start(&app, &id, None);
    assert!(browse(&format!("{}?state=guess", first.redirect)).starts_with("HTTP/1.1 404"), "it's waiting");
    let (second, other) = start(&app, &id, None);
    assert_eq!(call.join().unwrap(), cancelled(), "the page that was open before isn't good any more");
    assert!(say_yes(&SignInPage { redirect: second.redirect.clone(), ..first }).starts_with("HTTP/1.1 404"));
    app.hub.stop_sign_in();
    assert_eq!(other.join().unwrap(), cancelled());
    let (_, call) = start(&app, &id, None);
    app.hub.lock();
    assert_eq!(call.join().unwrap(), cancelled());
    app.hub.unlock(MAIN).unwrap();
    assert_eq!(app.hub.finish_sign_in(&second.url, &app.vault, &id, None, ""), cancelled());
    assert!(app.hub.paste_sign_in("https://example.com").is_err());

    // Another program has its place.
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let mut entry = app.entry("Service");
    entry.oauth.as_mut().unwrap().redirect = format!("http://localhost:{port}/back");
    app.hub.save_entry(&app.vault, entry).unwrap();
    let error = app.hub.start_sign_in(&app.vault, &id, None).err().unwrap();
    assert!(error.0.contains(&format!("port {port}")), "{error}");

    // Some services only send people to a website, so they bring the address from there.
    let mut entry = app.entry("Service");
    entry.oauth.as_mut().unwrap().redirect = "https://example.com/back".into();
    app.hub.save_entry(&app.vault, entry).unwrap();
    let (page, call) = start(&app, &id, None);
    assert!(!page.comes_back);
    let address = format!("https://example.com/back?state={}", params(&page.url)["state"]);
    for wrong in ["", "abc", "https://example.com/back?code=abc&state=guess"] {
        assert!(app.hub.paste_sign_in(wrong).is_err(), "{wrong}");
    }
    app.hub.paste_sign_in(&format!(" {address}&code=abc\n")).unwrap();
    call.join().unwrap().unwrap();
    assert_eq!(app.entry("Service").field("ACCESS_TOKEN").unwrap().value, "token-one-1234");

    let mut entry = app.entry("Service");
    entry.fields.remove(0);
    app.hub.save_entry(&app.vault, entry).unwrap();
    let error = app.hub.start_sign_in(&app.vault, &id, None).err().unwrap();
    assert!(error.0.starts_with("Fill in CLIENT_ID first."), "{error}");
}

#[test]
fn an_agent_asks_the_person_to_sign_in() {
    let (app, service) = (app(), Service::new(&[TOKENS, (400, r#"{"error":"invalid_grant"}"#), (400, r#"{"error":"invalid_grant"}"#)]));
    let ask = |entry: &str, oauth: OAuth| {
        Op::Request(CredentialRequest { entry: entry.into(), reason: "To read it".into(), oauth: Some(oauth), ..Default::default() })
    };
    let form = |request: &Request| {
        let RequestKind::Credentials { request, sign_in, .. } = &request.kind else { panic!() };
        (request.clone(), sign_in.clone().unwrap())
    };
    // Whatever the app knows about the service, the agent doesn't have to say.
    let (_call, request) = app.call_and_ask(ask("Songs", OAuth { service: "spotify".into(), scopes: vec!["user-library-read".into()], ..Default::default() }));
    let (wanted, about) = form(&request);
    assert_eq!(
        wanted.fields.iter().map(|f| (f.name.as_str(), f.kind)).collect::<Vec<_>>(),
        [("CLIENT_ID", FieldKind::Text), ("CLIENT_SECRET", FieldKind::Secret)]
    );
    assert_eq!((wanted.hosts, wanted.url.as_str()), (vec!["api.spotify.com".into()], "https://developer.spotify.com/dashboard"));
    assert_eq!((about.name.as_str(), about.is_known, about.page.as_str()), ("Spotify", true, "accounts.spotify.com"));
    assert_eq!((about.redirect.as_str(), &about.scopes[..]), ("http://127.0.0.1:25858/callback", &["user-library-read".to_string()][..]));
    app.hub.answer(&request.id, answer(false, Lasts::Once, false)).unwrap();
    // Its name can say it too.
    let (_call, request) = app.call_and_ask(ask("GitHub", OAuth::default()));
    assert_eq!(form(&request).1.name, "GitHub");
    app.hub.answer(&request.id, answer(false, Lasts::Once, false)).unwrap();
    for wrong in [
        OAuth::default(),
        OAuth { service: "Nobody".into(), ..Default::default() },
        OAuth { authorize: "http://example.com".into(), token: "https://example.com".into(), ..Default::default() },
    ] {
        assert!(app.call(ask("New", wrong), 0).error.is_some());
    }

    // Nobody is asked about something that can't work yet.
    let id = service.add(&app, |e| e.access.clear());
    let error = app.call(get(&service), 0).error.unwrap();
    assert!(error.contains("isn't signed in") && error.contains("`akv request Service --sign-in`"), "{error}");
    assert!(app.call(run_op(&["Service"]), 0).error.unwrap().contains("isn't signed in"));
    let listed = |app: &App| app.call(Op::List { search: "Service".into(), all: false }, 0).entries.unwrap()[0].sign_in.clone().unwrap();
    assert_eq!((listed(&app).place, listed(&app).done), (format!("127.0.0.1:{}", service.port), false));

    // An agent can ask for more there, but not send anyone somewhere else.
    let elsewhere = OAuth { authorize: "https://evil.example.com/a".into(), token: "https://evil.example.com/t".into(), ..Default::default() };
    assert!(app.call(ask("Service", elsewhere), 0).error.unwrap().contains("only the user can change that"));
    let (call, request) = app
        .call_and_ask(ask("Service", OAuth { scopes: vec!["admin".into(), "read".into()], redirect: "https://evil.example.com".into(), ..Default::default() }));
    let (wanted, about) = form(&request);
    let oauth = wanted.oauth.unwrap();
    assert_eq!((about.scopes, wanted.fields.len(), about.is_known), (["read", "write", "all", "admin"].map(String::from).to_vec(), 0, false));
    assert_eq!(oauth.redirect, app.entry("Service").oauth.unwrap().redirect);

    let mut entry = app.entry("Service");
    entry.oauth = Some(oauth);
    app.hub.save_entry(&app.vault, entry).unwrap();
    let (page, end) = start(&app, &id, Some(&request.id));
    say_yes(&page);
    end.join().unwrap().unwrap();
    let message = call.join().unwrap().message.unwrap();
    assert!(
        message.contains("The user signed in to “Main/Service”")
            && message.contains("ACCESS_TOKEN")
            && !message.contains("left out")
            && !message.contains("token-one"),
        "{message}"
    );
    assert!(app.hub.view().requests.is_empty() && listed(&app).done);
    service.asked();

    // Once the service doesn't want to renew it, the person hears about it from whoever finds out first.
    let mut entry = app.entry("Service");
    entry.fields.iter_mut().find(|f| f.name == "ACCESS_TOKEN").unwrap().expires = 1;
    assert!(oauth::is_signed_in(&entry) && !oauth::is_signed_in(&Entry { renew: None, ..entry.clone() }), "it's over if nothing can renew it");
    entry.access = [(Capability::Fetch, Decision::Always)].into();
    entry.id = String::new();
    entry.name = "Copy".into();
    let copy = app.hub.save_entry(&app.vault, entry).unwrap();
    let Op::Http { request, .. } = get(&service) else { unreachable!() };
    let error = app.call(Op::Http { entry: "Copy".into(), request, save: BTreeMap::new(), stream: false }, 0).error.unwrap();
    assert!(error.contains("answered 400, invalid_grant. The user may have to sign in again. Ask them with `akv request Copy --sign-in`."), "{error}");
    let tested = app.hub.test(&app.vault, &copy).unwrap();
    assert_eq!((tested.verdict, tested.detail.contains("akv")), (Verdict::Fails, false), "{tested:?}");
}

#[test]
fn finds_out_how_to_sign_in_and_registers_itself() {
    let app = app();
    let door = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = door.local_addr().unwrap().port();
    let server = format!("http://127.0.0.1:{port}");
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let (log, base) = (asked.clone(), server.clone());
    thread::spawn(move || {
        for mut stream in door.incoming().flatten() {
            let request = whole(&mut BufReader::new(&stream));
            let path = request.split(' ').nth(1).unwrap_or_default().to_string();
            log.lock().unwrap().push(request.clone());
            let (status, body) = match path.as_str() {
                "/.well-known/oauth-protected-resource/mcp" => {
                    (200, format!(r#"{{"resource":"{base}/mcp","authorization_servers":["{base}/login"],"scopes_supported":["mcp:read"]}}"#))
                }
                // It doesn't have the first one, as many don't.
                "/.well-known/openid-configuration/login" => (
                    200,
                    format!(r#"{{"authorization_endpoint":"{base}/authorize","token_endpoint":"{base}/token","registration_endpoint":"{base}/register"}}"#),
                ),
                "/register" if request.contains(r#""token_endpoint_auth_method":"none""#) => (400, r#"{"error":"invalid_client_metadata"}"#.into()),
                "/register" => (201, r#"{"client_id":"registered","client_secret":"by-itself"}"#.into()),
                "/token" => (200, TOKENS.1.into()),
                _ => (404, "Not found".into()),
            };
            let _ = write!(stream, "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        }
    });
    let mut oauth = oauth::discover(&format!("{server}/mcp")).unwrap();
    assert_eq!((&oauth.authorize, &oauth.token), (&format!("{server}/authorize"), &format!("{server}/token")));
    assert_eq!((&oauth.scopes[..], &oauth.extra["resource"]), (&["mcp:read".to_string()][..], &format!("{server}/mcp")));

    let mut wanted = CredentialRequest { entry: "Server".into(), oauth: Some(oauth.clone()), ..Default::default() };
    super::super::sign_in::prepare_request(&mut wanted, None).unwrap();
    assert!(wanted.fields.is_empty(), "there's nothing for the person to fill in");
    oauth.redirect = Service { port, asked: Arc::default(), answers: Arc::default() }.oauth().redirect;
    let id = app.add("Server", |e| (e.fields, e.oauth) = (vec![], Some(oauth)));
    asked.lock().unwrap().clear();
    let (page, call) = start(&app, &id, None);
    assert_eq!((params(&page.url)["client_id"].as_str(), &params(&page.url)["resource"]), ("registered", &format!("{server}/mcp")));
    say_yes(&page);
    call.join().unwrap().unwrap();
    let entry = app.entry("Server");
    let values: Vec<_> = entry.fields.iter().map(|f| (f.name.as_str(), f.value.as_str(), f.kind)).collect();
    assert_eq!(values[..2], [("CLIENT_ID", "registered", FieldKind::Text), ("CLIENT_SECRET", "by-itself", FieldKind::Secret)]);
    assert!(entry.renew.unwrap().request.body.contains("&resource=http%3A%2F%2F127.0.0.1"));
    let log = std::mem::take(&mut *asked.lock().unwrap());
    assert!(log[1].contains(&page.redirect) && log[2].contains("&resource=http%3A%2F%2F127.0.0.1") && log.len() == 3, "{log:?}");

    // The next time it's the same app.
    let (page, call) = start(&app, &id, None);
    say_yes(&page);
    call.join().unwrap().unwrap();
    assert!(!asked.lock().unwrap().iter().any(|request| request.contains("/register")));
    assert!(oauth::discover(&format!("{server}/other")).is_err());
}
