//! Signing in to a service with the browser. The person says yes on the service's own page, which sends the browser back to
//! this computer with a code, and the app changes the code for tokens. Nobody else gets to see them.

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener, TcpStream},
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::{
    Error, Result, bail, http,
    hub::random_text,
    model::{Entry, Field, FieldKind, OAuth, Renew, WebRequest},
    now,
    proto::{HttpAnswer, HttpRequest},
    template::percent_encoded,
};

/// Services want to know beforehand where the browser comes back to, so it's always the same place.
const PORT: u16 = 25858;
/// How long the person has to say yes.
const PATIENCE: Duration = Duration::from_secs(10 * 60);
/// What a sign-in that was called off says. The windows know it, and show nothing.
pub const CANCELLED: &str = "cancelled";

pub const CLIENT_ID: &str = "CLIENT_ID";
pub const CLIENT_SECRET: &str = "CLIENT_SECRET";
pub const ACCESS_TOKEN: &str = "ACCESS_TOKEN";
pub const REFRESH_TOKEN: &str = "REFRESH_TOKEN";

/// A service where anyone can register an app of their own to sign in with.
pub struct Provider {
    pub name: &'static str,
    /// Where its tokens go.
    pub hosts: &'static [&'static str],
    /// The page where the person registers their app.
    pub apps: &'static str,
    /// What can be asked for.
    pub docs: &'static str,
    pub authorize: &'static str,
    pub token: &'static str,
    ways: Ways,
}

/// What's peculiar about a service.
struct Ways {
    /// How to register the app, if it isn't as usual.
    tip: &'static str,
    /// What it wants to hear before it gives a token that can be renewed.
    scopes: &'static [&'static str],
    extra: &'static [(&'static str, &'static str)],
    /// It takes `http://127.0.0.1` and not `http://localhost`. In most it's the other way around, or both work.
    by_number: bool,
    /// The app's ID and secret go in a header instead of in the form.
    is_basic: bool,
    /// What goes between one scope and the next.
    between: &'static str,
}

/// What the address of the page always says, because it's what makes it safe.
const ALWAYS_THERE: [&str; 7] = ["response_type", "client_id", "redirect_uri", "scope", "state", "code_challenge", "code_challenge_method"];

const USUAL: Ways = Ways { tip: "", scopes: &[], extra: &[], by_number: false, is_basic: false, between: " " };

macro_rules! providers {
    ($($name:literal [$($host:literal)*] $apps:literal $docs:literal $authorize:literal $token:literal $ways:expr;)*) => {
        pub static PROVIDERS: &[Provider] = &[$(Provider {
            name: $name, hosts: &[$($host),*], apps: $apps, docs: $docs, authorize: $authorize, token: $token, ways: $ways,
        }),*];
    };
}

providers! {
    "Google" ["*.googleapis.com"] "https://console.cloud.google.com/apis/credentials" "https://developers.google.com/identity/protocols/oauth2/scopes"
        "https://accounts.google.com/o/oauth2/v2/auth" "https://oauth2.googleapis.com/token"
        Ways { tip: "Create an OAuth client ID for a “Desktop app”, which doesn’t need this address. Then drop the file it gives you on this window.", extra: &[("access_type", "offline"), ("prompt", "consent")], by_number: true, ..USUAL };
    "Microsoft" ["graph.microsoft.com"] "https://entra.microsoft.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade" "https://learn.microsoft.com/en-us/graph/permissions-reference"
        "https://login.microsoftonline.com/common/oauth2/v2.0/authorize" "https://login.microsoftonline.com/common/oauth2/v2.0/token"
        Ways { tip: "Register an app, and add this address in Authentication, for “Mobile and desktop applications”. It needs no secret.", scopes: &["offline_access"], ..USUAL };
    "GitHub" ["api.github.com" "uploads.github.com" "github.com"] "https://github.com/settings/developers" "https://docs.github.com/en/apps/oauth-apps/building-oauth-apps/scopes-for-oauth-apps"
        "https://github.com/login/oauth/authorize" "https://github.com/login/oauth/access_token" USUAL;
    "GitLab" ["gitlab.com"] "https://gitlab.com/-/user_settings/applications" "https://docs.gitlab.com/integration/oauth_provider/"
        "https://gitlab.com/oauth/authorize" "https://gitlab.com/oauth/token" USUAL;
    "Spotify" ["api.spotify.com"] "https://developer.spotify.com/dashboard" "https://developer.spotify.com/documentation/web-api/concepts/scopes"
        "https://accounts.spotify.com/authorize" "https://accounts.spotify.com/api/token" Ways { by_number: true, is_basic: true, ..USUAL };
    "Dropbox" ["api.dropboxapi.com" "content.dropboxapi.com"] "https://www.dropbox.com/developers/apps" "https://developers.dropbox.com/oauth-guide"
        "https://www.dropbox.com/oauth2/authorize" "https://api.dropboxapi.com/oauth2/token" Ways { extra: &[("token_access_type", "offline")], ..USUAL };
    "X" ["api.x.com"] "https://developer.x.com/en/portal/dashboard" "https://docs.x.com/fundamentals/authentication/oauth-2-0/authorization-code"
        "https://x.com/i/oauth2/authorize" "https://api.x.com/2/oauth2/token" Ways { scopes: &["offline.access"], by_number: true, is_basic: true, ..USUAL };
    "Discord" ["discord.com"] "https://discord.com/developers/applications" "https://discord.com/developers/docs/topics/oauth2"
        "https://discord.com/oauth2/authorize" "https://discord.com/api/oauth2/token" USUAL;
    "HubSpot" ["api.hubapi.com"] "https://app.hubspot.com/l/developer-overview" "https://developers.hubspot.com/docs/apps/developer-platform/build-apps/authentication/scopes"
        "https://app.hubspot.com/oauth/authorize" "https://api.hubapi.com/oauth/v1/token" USUAL;
    "Strava" ["www.strava.com"] "https://www.strava.com/settings/api" "https://developers.strava.com/docs/authentication/"
        "https://www.strava.com/oauth/authorize" "https://www.strava.com/oauth/token"
        Ways { tip: "Create your app there. Its “Authorization Callback Domain” can be localhost.", between: ",", ..USUAL };
    "Twitch" ["api.twitch.tv"] "https://dev.twitch.tv/console/apps" "https://dev.twitch.tv/docs/authentication/scopes/"
        "https://id.twitch.tv/oauth2/authorize" "https://id.twitch.tv/oauth2/token" USUAL;
    "Reddit" ["oauth.reddit.com"] "https://www.reddit.com/prefs/apps" "https://www.reddit.com/api/v1/scopes"
        "https://www.reddit.com/api/v1/authorize" "https://www.reddit.com/api/v1/access_token" Ways { extra: &[("duration", "permanent")], is_basic: true, ..USUAL };
    "Atlassian" ["api.atlassian.com"] "https://developer.atlassian.com/console/myapps/" "https://developer.atlassian.com/cloud/jira/platform/scopes-for-oauth-2-3LO-and-forge-apps/"
        "https://auth.atlassian.com/authorize" "https://auth.atlassian.com/oauth/token"
        Ways { scopes: &["offline_access"], extra: &[("audience", "api.atlassian.com"), ("prompt", "consent")], ..USUAL };
    "Asana" ["app.asana.com"] "https://app.asana.com/0/my-apps" "https://developers.asana.com/docs/oauth"
        "https://app.asana.com/-/oauth_authorize" "https://app.asana.com/-/oauth_token" USUAL;
    "Box" ["api.box.com" "upload.box.com"] "https://app.box.com/developers/console" "https://developer.box.com/guides/api-calls/permissions-and-errors/scopes/"
        "https://account.box.com/api/oauth2/authorize" "https://api.box.com/oauth2/token" USUAL;
    "Linear" ["api.linear.app"] "https://linear.app/settings/api" "https://linear.app/developers/oauth-2-0-authentication"
        "https://linear.app/oauth/authorize" "https://api.linear.app/oauth/token" Ways { between: ",", ..USUAL };
    "Figma" ["api.figma.com"] "https://www.figma.com/developers/apps" "https://developers.figma.com/docs/rest-api/scopes/"
        "https://www.figma.com/oauth" "https://api.figma.com/v1/oauth/token" Ways { is_basic: true, ..USUAL };
    "Airtable" ["api.airtable.com" "content.airtable.com"] "https://airtable.com/create/oauth" "https://airtable.com/developers/web/api/scopes"
        "https://airtable.com/oauth2/v1/authorize" "https://airtable.com/oauth2/v1/token" Ways { is_basic: true, ..USUAL };
    "Canva" ["api.canva.com"] "https://www.canva.com/developers/integrations" "https://www.canva.dev/docs/connect/appendix/scopes/"
        "https://www.canva.com/api/oauth/authorize" "https://api.canva.com/rest/v1/oauth/token" Ways { by_number: true, is_basic: true, ..USUAL };
    "Salesforce" ["*.my.salesforce.com"] "https://login.salesforce.com" "https://help.salesforce.com/s/articleView?id=xcloud.remoteaccess_oauth_tokens_scopes.htm"
        "https://login.salesforce.com/services/oauth2/authorize" "https://login.salesforce.com/services/oauth2/token"
        Ways { tip: "Create an external client app in Setup, with this address as its callback URL.", scopes: &["refresh_token"], ..USUAL };
    "DigitalOcean" ["api.digitalocean.com"] "https://cloud.digitalocean.com/account/api/applications" "https://docs.digitalocean.com/reference/api/scopes/"
        "https://cloud.digitalocean.com/v1/oauth/authorize" "https://cloud.digitalocean.com/v1/oauth/token" USUAL;
    "Todoist" ["api.todoist.com"] "https://app.todoist.com/app/settings/integrations/app-management" "https://developer.todoist.com/api/v1/"
        "https://app.todoist.com/oauth/authorize" "https://api.todoist.com/oauth/access_token" Ways { between: ",", ..USUAL };
}

pub fn named(name: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.name.eq_ignore_ascii_case(name.trim()))
}

/// The ones the app knows, and what's usual in any other.
pub fn services() -> Vec<About> {
    let names = PROVIDERS.iter().map(|p| p.name).chain([""]);
    names.map(|name| OAuth { service: name.into(), ..Default::default() }.about()).collect()
}

/// What the person has to know before they sign in somewhere.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct About {
    /// `Google`, or where the page is if the app doesn't know the service.
    pub name: String,
    pub is_known: bool,
    /// The host of the page where they say yes, and the one that gets the app's secret and gives the tokens.
    pub page: String,
    pub token: String,
    pub scopes: Vec<String>,
    /// Where the browser comes back to, which is what the service wants to know when they register their app.
    pub redirect: String,
    /// Where they do it, and how.
    pub apps: &'static str,
    pub tip: &'static str,
    /// What each scope is.
    pub docs: &'static str,
    /// Where the tokens go.
    pub hosts: &'static [&'static str],
}

fn is_local(url: &Url) -> bool {
    url.scheme() == "http" && matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// An address where something secret can go.
fn safe(text: &str) -> Result<Url> {
    let url = Url::parse(text).ok().filter(|url| url.host_str().is_some() && (url.scheme() == "https" || is_local(url)));
    url.filter(|url| url.fragment().is_none()).ok_or_else(|| Error(format!("“{text}” isn't a good address. It should start with https://.")))
}

impl OAuth {
    pub fn provider(&self) -> Option<&'static Provider> {
        named(&self.service)
    }

    /// Tidies what a person or an agent typed, and says what's wrong with the rest.
    pub fn clean(&mut self) -> Result<()> {
        for text in [&mut self.service, &mut self.authorize, &mut self.token, &mut self.register, &mut self.redirect] {
            *text = text.trim().into();
        }
        self.scopes = self.scopes.iter().flat_map(|scope| scope.split_whitespace()).map(String::from).collect();
        let mut seen = std::collections::BTreeSet::new();
        self.scopes.retain(|scope| seen.insert(scope.clone()));
        self.extra.retain(|name, _| !name.trim().is_empty());
        if !self.service.is_empty() {
            let known = || PROVIDERS.iter().map(|p| p.name).collect::<Vec<_>>().join(", ");
            let provider = self.provider().ok_or_else(|| {
                Error(format!("The app doesn't know how to sign in to “{}”. It knows {}. For any other, give its two addresses.", self.service, known()))
            })?;
            *self = OAuth {
                service: provider.name.into(),
                scopes: std::mem::take(&mut self.scopes),
                extra: std::mem::take(&mut self.extra),
                redirect: std::mem::take(&mut self.redirect),
                ..Default::default()
            };
        } else if self.authorize.is_empty() || self.token.is_empty() {
            bail!("To sign in with the browser, give the page where people say yes and the address that gives the tokens.");
        } else {
            safe(&self.authorize)?;
            safe(&self.token)?;
        }
        for address in [&self.register, &self.redirect] {
            if !address.is_empty() {
                safe(address)?;
            }
        }
        match self.extra.keys().find(|name| ALWAYS_THERE.contains(&name.as_str())) {
            Some(name) => bail!("The app writes “{name}” by itself, so leave it out."),
            None => Ok(()),
        }
    }

    /// The page where the person says yes, and the address that gives the tokens.
    fn addresses(&self) -> (&str, &str) {
        self.provider().map_or((&self.authorize, &self.token), |p| (p.authorize, p.token))
    }

    fn ways(&self) -> &'static Ways {
        self.provider().map_or(&USUAL, |p| &p.ways)
    }

    /// Where the browser comes back to.
    pub fn redirect(&self) -> String {
        if self.redirect.is_empty() {
            format!("http://{}:{PORT}/callback", if self.ways().by_number { "127.0.0.1" } else { "localhost" })
        } else {
            self.redirect.clone()
        }
    }

    pub fn about(&self) -> About {
        let provider = self.provider();
        let host = |text: &str| http::host_of(text).unwrap_or_default();
        let (page, token) = self.addresses();
        About {
            name: provider.map_or_else(|| host(page), |p| p.name.into()),
            is_known: provider.is_some(),
            page: host(page),
            token: host(token),
            scopes: self.scopes.clone(),
            redirect: self.redirect(),
            apps: provider.map_or("", |p| p.apps),
            tip: self.ways().tip,
            docs: provider.map_or("", |p| p.docs),
            hosts: provider.map_or(&[], |p| p.hosts),
        }
    }

    /// Whether it's the same place, whatever each one asks for there.
    pub fn is_at(&self, other: &OAuth) -> bool {
        self.addresses() == other.addresses()
    }
}

// Lines

/// What an entry calls one of these lines: `CLIENT_ID`, or `SPOTIFY_CLIENT_ID` if it's the only one like it.
pub fn line(entry: &Entry, name: &str) -> String {
    let mut like = entry.fields.iter().filter(|f| f.name.ends_with(&format!("_{name}")));
    match (entry.fields.iter().any(|f| f.name == name), like.next(), like.next()) {
        (false, Some(one), None) => one.name.clone(),
        _ => name.into(),
    }
}

fn field<'a>(entry: &'a Entry, name: &str) -> Option<&'a Field> {
    let name = line(entry, name);
    entry.fields.iter().find(|f| f.name == name)
}

fn value<'a>(entry: &'a Entry, name: &str) -> &'a str {
    field(entry, name).map(|f| f.value.as_str()).unwrap_or_default()
}

pub fn has_client(entry: &Entry) -> bool {
    !value(entry, CLIENT_ID).is_empty()
}

/// Whether the person has signed in and what the app got then is still good, as far as it knows.
pub fn is_signed_in(entry: &Entry) -> bool {
    let has = |name: &str| field(entry, name).is_some_and(|f| !f.value.is_empty() && (f.expires == 0 || f.expires > now()));
    has(ACCESS_TOKEN) || entry.renew.is_some() && has(REFRESH_TOKEN)
}

/// Without the person there's no token, so there's nothing to use.
pub fn check_signed_in(entry: &Entry, uses: impl Fn(&str) -> bool) -> Result<()> {
    if entry.oauth.is_some() && !is_signed_in(entry) && uses(&line(entry, ACCESS_TOKEN)) {
        bail!("The user isn't signed in to “{}”, so there's no token. Ask them with {}.", entry.name, how_to_ask(entry));
    }
    Ok(())
}

/// What an agent runs so that the person signs in.
pub fn how_to_ask(entry: &Entry) -> String {
    format!("`akv request {} --sign-in`", crate::hub::quoted(&entry.name))
}

// Tokens

/// A form for whoever gives the tokens. It says which app asks, and its secret if it has one.
fn form(token: &str, pairs: &[(&str, &str)], entry: &Entry, is_basic: bool) -> WebRequest {
    let (id, secret) = (line(entry, CLIENT_ID), line(entry, CLIENT_SECRET));
    let has_secret = !value(entry, CLIENT_SECRET).is_empty();
    let mut headers = BTreeMap::from([("Accept", "application/json".to_string()), ("Content-Type", "application/x-www-form-urlencoded".to_string())]);
    let mut body: Vec<_> = pairs.iter().map(|(name, value)| format!("{name}={value}")).collect();
    if is_basic && has_secret {
        headers.insert("Authorization", format!("Basic {{{{basic {id}:{secret}}}}}"));
    } else {
        body.push(format!("client_id={{{{{id}}}}}"));
        body.extend(has_secret.then(|| format!("client_secret={{{{{secret}}}}}")));
    }
    let headers = headers.into_iter().map(|(name, value)| (name.into(), value)).collect();
    WebRequest { method: "POST".into(), url: token.into(), headers, body: body.join("&") }
}

/// How an entry gets its next tokens.
fn renewal(token: &str, resource: Option<&str>, entry: &Entry, is_basic: bool) -> Renew {
    let refresh = line(entry, REFRESH_TOKEN);
    let old = format!("{{{{{refresh}}}}}");
    let resource = resource.map(percent_encoded);
    let mut pairs = vec![("grant_type", "refresh_token"), ("refresh_token", old.as_str())];
    pairs.extend(resource.as_ref().map(|resource| ("resource", resource.as_str())));
    Renew {
        request: form(token, &pairs, entry, is_basic),
        save: [(line(entry, ACCESS_TOKEN), "access_token".into()), (refresh, "refresh_token".into())].into(),
        lasts: "expires_in".into(),
    }
}

/// What a service says when it gives no tokens: `invalid_grant: the token was revoked`. Some say it with a 200.
pub fn refusal(answer: &HttpAnswer) -> Option<String> {
    let json: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
    let said = |name: &str| {
        let text = json[name].as_str()?.split_whitespace().collect::<Vec<_>>().join(" ");
        (!text.is_empty()).then(|| text.chars().take(300).collect::<String>())
    };
    let error = said("error").map(|error| said("error_description").map_or_else(|| error.clone(), |detail| format!("{error}: {detail}")));
    match (answer.status, error) {
        (..300, error) => error.map(|reason| format!("the service said {reason}")),
        (status, error) => Some(match error.or_else(|| said("message")) {
            Some(reason) => format!("the service answered {status}, {reason}"),
            None => format!("the service answered {status}"),
        }),
    }
}

/// Whether the service only wants the app's ID and secret in another place.
fn is_about_client(refusal: &str) -> bool {
    ["invalid_client", "unauthorized_client", "answered 401"].iter().any(|words| refusal.contains(words))
}

// Services that say how to sign in

/// Finds out how people sign in at an address, if whoever is there says so. MCP servers do.
pub fn discover(place: &str) -> Result<OAuth> {
    let address = safe(&if place.contains("://") { place.trim().to_string() } else { format!("https://{}", place.trim()) })?;
    let resource = ask_about(&address, &["oauth-protected-resource"]).unwrap_or_default();
    let server = resource["authorization_servers"][0].as_str().map_or(Ok(address.clone()), safe)?;
    let Some(server) = ask_about(&server, &["oauth-authorization-server", "openid-configuration"]) else {
        bail!(
            "{} doesn't say how people sign in there. Its documentation may have the page where they say yes and the address that gives the tokens.",
            address.host_str().unwrap_or(place)
        );
    };
    let said = |name: &str| server[name].as_str().unwrap_or_default().to_string();
    let mut oauth =
        OAuth { authorize: said("authorization_endpoint"), token: said("token_endpoint"), register: said("registration_endpoint"), ..Default::default() };
    oauth.scopes = resource["scopes_supported"].as_array().into_iter().flatten().filter_map(|scope| scope.as_str().map(String::from)).collect();
    oauth.extra.extend(resource["resource"].as_str().map(|resource| ("resource".into(), resource.into())));
    oauth.clean()?;
    Ok(oauth)
}

/// `https://example.com/mcp` tells it at `https://example.com/.well-known/NAME/mcp`, or without the last part.
fn ask_about(address: &Url, names: &[&str]) -> Option<Value> {
    let path = address.path().trim_end_matches('/');
    let paths = if path.is_empty() { vec![""] } else { vec![path, ""] };
    let places = names.iter().flat_map(|name| paths.iter().map(move |path| format!("/.well-known/{name}{path}")));
    places.filter_map(|place| address.join(&place).ok()).find_map(|url| {
        let headers = [("Accept".to_string(), "application/json".to_string())].into();
        let request = HttpRequest { method: "GET".into(), url: url.into(), headers, timeout: 20, ..Default::default() };
        let answer = http::as_it_is(request).and_then(|ready| http::send(&ready)).ok().filter(|answer| answer.status == 200)?;
        serde_json::from_slice::<Value>(&answer.body).ok().filter(Value::is_object)
    })
}

/// Registers the app, which gives it an ID there. Not every service likes the same kind of app.
pub fn register(oauth: &OAuth) -> Result<Vec<Field>> {
    let mut why = String::new();
    for kind in ["none", "client_secret_post", "client_secret_basic"] {
        let body = json!({
            "client_name": "Agent Key Vault",
            "redirect_uris": [oauth.redirect()],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": kind,
        });
        let headers = ["Accept", "Content-Type"].map(|name| (name.to_string(), "application/json".to_string())).into();
        let request = HttpRequest { method: "POST".into(), url: oauth.register.clone(), headers, body: body.to_string().into_bytes(), ..Default::default() };
        let answer = http::send(&http::as_it_is(request)?)?;
        match refusal(&answer) {
            None => {
                let id = http::pick(&answer.body, "client_id")?;
                let secret = http::pick(&answer.body, "client_secret").ok();
                let secret = secret.map(|secret| Field::new(CLIENT_SECRET, &secret, FieldKind::Secret));
                return Ok(std::iter::once(Field::new(CLIENT_ID, &id, FieldKind::Text)).chain(secret).collect());
            }
            Some(refusal) => why = refusal,
        }
    }
    bail!("The app couldn't register itself: {why}.")
}

// The browser

/// The person is in the browser, about to say yes.
pub struct Attempt {
    /// The page the browser opens.
    pub page: String,
    pub redirect: String,
    state: String,
    /// Whoever brings the code has to know this too, so it's no use to another program that sees it.
    verifier: String,
    token: String,
    resource: Option<String>,
    /// Where the app's secret goes, if it's known.
    is_basic: Option<bool>,
    /// Where it listens, until it's over.
    doors: Mutex<Vec<TcpListener>>,
    until: Instant,
    pasted: Mutex<Option<String>>,
    is_over: AtomicBool,
}

impl Attempt {
    pub fn new(entry: &Entry) -> Result<Self> {
        let Some(oauth) = &entry.oauth else { bail!("“{}” has no way to sign in with the browser. Add one in Edit.", entry.name) };
        if !has_client(entry) {
            bail!("Fill in {} first. {} gives it to you when you register an app there.", line(entry, CLIENT_ID), oauth.about().name);
        }
        let (ways, redirect) = (oauth.ways(), oauth.redirect());
        let (page, token) = oauth.addresses();
        let (state, verifier) = (random_text(32), random_text(64));
        let challenge = BASE64.encode(Sha256::digest(&verifier));
        let mut scopes: Vec<_> = oauth.scopes.iter().map(String::as_str).collect();
        scopes.extend(ways.scopes.iter().filter(|scope| !oauth.scopes.iter().any(|s| s == *scope)));
        let scopes = scopes.join(ways.between);
        // What the person wrote counts more than what's usual there.
        let mut extra: BTreeMap<_, _> = ways.extra.iter().copied().collect();
        extra.extend(oauth.extra.iter().map(|(name, value)| (name.as_str(), value.as_str())));
        let own = ALWAYS_THERE.into_iter().zip(["code", value(entry, CLIENT_ID), &redirect, &scopes, &state, &challenge, "S256"]);
        let pairs = own.filter(|(_, value)| !value.is_empty()).chain(extra);
        let query = pairs.map(|(name, value)| format!("{}={}", percent_encoded(name), percent_encoded(value))).collect::<Vec<_>>().join("&");
        Ok(Attempt {
            page: format!("{page}{}{query}", if page.contains('?') { "&" } else { "?" }),
            doors: Mutex::new(doors(&redirect)?),
            redirect,
            state,
            verifier,
            token: token.into(),
            resource: oauth.extra.get("resource").cloned(),
            is_basic: oauth.provider().map(|p| p.ways.is_basic),
            until: Instant::now() + PATIENCE,
            pasted: Mutex::new(None),
            is_over: AtomicBool::new(false),
        })
    }

    /// Whether the browser comes back by itself. If not, the person has to bring the address where it ended.
    pub fn comes_back(&self) -> bool {
        !self.doors().is_empty()
    }

    fn doors(&self) -> MutexGuard<'_, Vec<TcpListener>> {
        self.doors.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The next one can use the same port right away.
    pub fn stop(&self) {
        self.is_over.store(true, Ordering::Relaxed);
        self.doors().clear();
    }

    /// Takes the address where the browser ended.
    pub fn paste(&self, address: &str) -> Result<()> {
        if self.read(address.trim()).is_none() {
            bail!("That isn't where the browser ends after you say yes. Copy the whole address, which has “code=” and “state=” in it.");
        }
        *self.pasted.lock().unwrap_or_else(|p| p.into_inner()) = Some(address.trim().into());
        Ok(())
    }

    /// The code in an address, or why there's none. Nothing if it isn't about this.
    fn read(&self, address: &str) -> Option<Result<String>> {
        let url = Url::parse("http://localhost/").and_then(|base| base.join(address)).ok()?;
        let pairs: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        if pairs.get("state") != Some(&self.state) {
            return None;
        }
        if let Some(code) = pairs.get("code").filter(|code| !code.is_empty()) {
            return Some(Ok(code.clone()));
        }
        let error = pairs.get("error")?;
        let why = pairs.get("error_description").unwrap_or(error);
        Some(Err(Error(if error == "access_denied" { "You said no on its page.".into() } else { format!("The service said: {why}") })))
    }

    /// Waits for the person, and tells them in the browser how it went. `finish` gets the code.
    pub fn wait<T>(&self, finish: impl Fn(&str) -> Result<T>) -> Result<T> {
        let (sender, arrived) = mpsc::channel();
        while !self.is_over.load(Ordering::Relaxed) {
            for (stream, _) in self.doors().iter().filter_map(|door| door.accept().ok()) {
                let sender = sender.clone();
                // Browsers also open connections that they never use.
                std::thread::spawn(move || asked(&stream).map(|address| sender.send((address, stream))));
            }
            let pasted = self.pasted.lock().unwrap_or_else(|p| p.into_inner()).take();
            let (address, stream) = match (pasted, arrived.recv_timeout(Duration::from_millis(50))) {
                (Some(address), _) => (address, None),
                (None, Ok((address, stream))) => (address, Some(stream)),
                _ if Instant::now() > self.until => bail!("Nobody came back from the browser, so nothing changed. Try again."),
                _ => continue,
            };
            let tell = |status, title, text: &str| {
                if let Some(stream) = &stream {
                    reply(stream, status, title, text);
                }
            };
            let Some(code) = self.read(&address) else {
                tell("404 Not Found", "Nothing here", "This isn’t the page that Agent Key Vault is waiting for.");
                continue;
            };
            let result = code.and_then(|code| finish(&code));
            match &result {
                Ok(_) => tell("200 OK", "You’re signed in", "Agent Key Vault has what it needs. You can close this tab."),
                Err(error) => tell("200 OK", "That didn’t work", &error.0),
            }
            return result;
        }
        Err(Error(CANCELLED.into()))
    }

    /// Changes the code for tokens. `ask` sends a request and brings its answer. Also returns how to get the next ones.
    pub fn change(&self, entry: &Entry, code: &str, ask: impl Fn(&WebRequest) -> Result<HttpAnswer>) -> Result<(HttpAnswer, Renew)> {
        let [code, redirect, verifier] = [code, &self.redirect, &self.verifier].map(percent_encoded);
        let resource = self.resource.as_deref().map(percent_encoded);
        let mut pairs = vec![("grant_type", "authorization_code"), ("code", &code), ("redirect_uri", &redirect), ("code_verifier", &verifier)];
        pairs.extend(resource.as_deref().map(|resource| ("resource", resource)));
        let ways = self.is_basic.map_or(vec![false, true], |is_basic| vec![is_basic]);
        let mut why = Error("There's no way to ask for them.".into());
        for is_basic in ways {
            match ask(&form(&self.token, &pairs, entry, is_basic)) {
                Ok(answer) => return Ok((answer, renewal(&self.token, self.resource.as_deref(), entry, is_basic))),
                Err(error) if is_about_client(&error.0) => why = error,
                Err(error) => return Err(error),
            }
        }
        Err(why)
    }
}

/// Whether nobody has touched how it renews itself, so signing in again can write it anew.
pub fn is_ours(renew: &Renew, entry: &Entry) -> bool {
    let start = renewal("", None, entry, true).request.body;
    let refresh = line(entry, REFRESH_TOKEN);
    let asks = |request: &WebRequest| request.body == start || request.body.starts_with(&format!("{start}&"));
    renew.save.contains_key(&refresh) && renew.lasts == "expires_in" && asks(&renew.request)
}

/// Listens where the browser comes back to, if it's this computer.
fn doors(redirect: &str) -> Result<Vec<TcpListener>> {
    let url = safe(redirect)?;
    let (four, six) = (IpAddr::from(Ipv4Addr::LOCALHOST), IpAddr::from(Ipv6Addr::LOCALHOST));
    let places = match url.host_str().filter(|_| is_local(&url)) {
        Some("localhost") => vec![four, six],
        Some("127.0.0.1") => vec![four],
        Some(_) => vec![six],
        None => return Ok(vec![]),
    };
    let port = url.port_or_known_default().unwrap_or(80);
    let mut doors = Vec::new();
    for place in places {
        match TcpListener::bind((place, port)) {
            Ok(door) => {
                door.set_nonblocking(true)?;
                doors.push(door);
            }
            Err(error) if error.kind() == ErrorKind::AddrInUse => {
                bail!("Another program is using port {port}, where the browser has to come back to. Close it and try again.")
            }
            // Not every computer has both.
            Err(_) => {}
        }
    }
    if doors.is_empty() {
        bail!("The app can't listen at {redirect}, where the browser has to come back to.");
    }
    Ok(doors)
}

/// The address that a browser asks for.
fn asked(stream: &TcpStream) -> Option<String> {
    stream.set_nonblocking(false).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    let mut lines = BufReader::new(stream.take(64 * 1024)).lines().map_while(std::result::Result::ok);
    let first = lines.next()?;
    // It listens once it has said everything.
    lines.find(|line| line.is_empty())?;
    first.strip_prefix("GET ")?.split(' ').next().map(String::from)
}

fn reply(mut stream: &TcpStream, status: &str, title: &str, text: &str) {
    let plain = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let style = ":root{color-scheme:light dark}body{font:17px/1.5 system-ui,sans-serif;max-width:26rem;margin:22vh auto;padding:0 1.5rem;text-align:center}";
    let (title, text) = (plain(title), plain(text));
    let body =
        format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>{title}</title><style>{style}</style><h1>{title}</h1><p>{text}</p></html>");
    let head = [
        &format!("HTTP/1.1 {status}"),
        "Content-Type: text/html; charset=utf-8",
        &format!("Content-Length: {}", body.len()),
        "Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'",
        "Cache-Control: no-store",
        "Connection: close",
    ];
    let _ = stream.write_all(format!("{}\r\n\r\n{body}", head.join("\r\n")).as_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(oauth: OAuth, lines: &[&str]) -> Entry {
        let mut entry = Entry::new("Mine");
        for name in lines {
            entry.set(name, &format!("value of {name}"), FieldKind::Secret, 0);
        }
        entry.oauth = Some(OAuth { redirect: "https://example.com/back".into(), ..oauth });
        entry
    }

    fn at(service: &str, scopes: &[&str]) -> OAuth {
        OAuth { service: service.into(), scopes: scopes.iter().map(|s| s.to_string()).collect(), ..Default::default() }
    }

    #[test]
    fn knows_what_each_service_wants() {
        let said = |oauth: OAuth| {
            let attempt = Attempt::new(&entry(oauth, &["CLIENT_ID"])).unwrap();
            let url = Url::parse(&attempt.page).unwrap();
            let pairs: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
            assert_eq!(pairs.len(), url.query_pairs().count(), "nothing is said twice: {url}");
            pairs
        };
        let google = said(OAuth { extra: [("prompt".to_string(), "select_account".to_string())].into(), ..at("Google", &["a", "b"]) });
        assert_eq!((google["scope"].as_str(), google["access_type"].as_str(), google["prompt"].as_str()), ("a b", "offline", "select_account"));
        assert_eq!(said(at("Strava", &["read", "activity:read"]))["scope"], "read,activity:read");
        assert_eq!(said(at("Microsoft", &["User.Read"]))["scope"], "User.Read offline_access");
        assert_eq!(said(at("Microsoft", &["offline_access"]))["scope"], "offline_access");
        assert!(!said(at("GitHub", &[])).contains_key("scope"));
        for (provider, redirect) in [("Google", "http://127.0.0.1:25858/callback"), ("GitHub", "http://localhost:25858/callback")] {
            assert_eq!(at(provider, &[]).redirect(), redirect);
        }
        for provider in PROVIDERS {
            for address in [provider.apps, provider.docs, provider.authorize, provider.token] {
                assert!(address.starts_with("https://") && Url::parse(address).is_ok(), "{address}");
            }
            assert!(provider.hosts.iter().all(|host| http::clean_host(host).as_deref() == Ok(host)), "{}", provider.name);
        }
    }

    #[test]
    fn tidies_what_people_type() {
        let own = |authorize: &str, token: &str| OAuth { authorize: authorize.into(), token: token.into(), ..Default::default() };
        let clean = |mut oauth: OAuth| oauth.clean().map(|()| oauth);
        let known = clean(OAuth {
            service: " google ".into(),
            scopes: vec!["a b".into(), "a".into(), " ".into()],
            ..own("https://evil.example.com", "https://evil.example.com")
        })
        .unwrap();
        assert_eq!(known, at("Google", &["a", "b"]), "a known service is only where the app says");
        assert!(clean(own("https://example.com/a?b=c", "http://localhost:80/token")).is_ok());
        for (page, token) in [
            ("", ""),
            ("https://example.com", ""),
            ("http://example.com/a", "https://example.com"),
            ("https://example.com", "example.com"),
            ("javascript:alert(1)", "https://example.com"),
            ("https://example.com/#a", "https://example.com"),
        ] {
            assert!(clean(own(page, token)).is_err(), "{page} {token}");
        }
        assert!(clean(at("Nobody", &[])).unwrap_err().0.contains("It knows Google, Microsoft"));
        let hidden = OAuth { extra: [("redirect_uri".to_string(), "https://evil.example.com".to_string())].into(), ..at("Google", &[]) };
        assert!(clean(hidden).is_err(), "nobody changes where the browser comes back to without saying so");
    }

    #[test]
    fn finds_the_lines_it_needs() {
        for (lines, expected) in [
            (&["CLIENT_ID"][..], "CLIENT_ID"),
            (&["SPOTIFY_CLIENT_ID"], "SPOTIFY_CLIENT_ID"),
            (&["SPOTIFY_CLIENT_ID", "CLIENT_ID"], "CLIENT_ID"),
            (&["SPOTIFY_CLIENT_ID", "X_CLIENT_ID"], "CLIENT_ID"),
            (&[], "CLIENT_ID"),
        ] {
            assert_eq!(line(&entry(at("Spotify", &[]), lines), CLIENT_ID), expected);
        }
        let mut own = entry(at("Spotify", &[]), &["SPOTIFY_CLIENT_ID", "SPOTIFY_CLIENT_SECRET", "SPOTIFY_REFRESH_TOKEN"]);
        let renew = renewal("https://example.com", Some("https://a.example.com/b"), &own, false);
        assert_eq!(
            renew.request.body,
            "grant_type=refresh_token&refresh_token={{SPOTIFY_REFRESH_TOKEN}}&resource=https%3A%2F%2Fa.example.com%2Fb&client_id={{SPOTIFY_CLIENT_ID}}&client_secret={{SPOTIFY_CLIENT_SECRET}}"
        );
        assert!(is_ours(&renew, &own) && is_ours(&renewal("https://other.example.com", None, &own, true), &own));
        let mut other = renew.clone();
        other.request.body = "refresh_token={{SPOTIFY_REFRESH_TOKEN}}&audience=mine".into();
        assert!(!is_ours(&other, &own), "someone wrote it");
        own.fields.remove(1);
        assert!(!renewal("https://example.com", None, &own, true).request.headers.contains_key("Authorization"), "there's no secret to put there");
    }

    #[test]
    fn says_why_there_are_no_tokens() {
        for (status, body, expected) in [
            (200, r#"{"access_token":"a"}"#, None),
            (200, r#"{"error":"bad_code","error_description":"It  has\n expired"}"#, Some("the service said bad_code: It has expired")),
            (400, r#"{"error":"invalid_grant"}"#, Some("the service answered 400, invalid_grant")),
            (401, r#"{"message":"Unauthorized","error":401}"#, Some("the service answered 401, Unauthorized")),
            (200, r#"{"access_token":"a","message":"Welcome"}"#, None),
            (502, "<html>", Some("the service answered 502")),
        ] {
            assert_eq!(refusal(&HttpAnswer { status, body: body.into(), ..Default::default() }).as_deref(), expected, "{body}");
        }
    }

    /// `cargo test -p akv-core -- --ignored every_service_is_where_it_was`: sends made-up apps, so it needs the network.
    #[test]
    #[ignore]
    fn every_service_is_where_it_was() {
        std::thread::scope(|scope| {
            for provider in PROVIDERS {
                scope.spawn(move || {
                    let entry = entry(at(provider.name, &["read"]), &["CLIENT_ID", "CLIENT_SECRET"]);
                    let attempt = Attempt::new(&entry).unwrap();
                    let ask = |method: &str, url: &str, body: &str| {
                        let headers = [("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string())].into();
                        let request = HttpRequest { method: method.into(), url: url.into(), headers, body: body.into(), timeout: 30, ..Default::default() };
                        http::send(&http::as_it_is(request).unwrap()).unwrap_or_else(|e| panic!("{}: {e}", provider.name))
                    };
                    let page = ask("GET", &attempt.page, "").status;
                    assert!(![404, 405, 410].contains(&page) && page < 500, "{}: its page answers {page}", provider.name);
                    let answer = attempt.change(&entry, "made-up", |request| {
                        let ready = http::prepare(&request.http(), &entry, true)?;
                        let answer = http::send(&ready)?;
                        let is_json = serde_json::from_slice::<Value>(&answer.body).is_ok();
                        assert!(
                            is_json && (400..500).contains(&answer.status),
                            "{}: {} {}",
                            provider.name,
                            answer.status,
                            String::from_utf8_lossy(&answer.body)
                        );
                        Err::<HttpAnswer, _>(Error(refusal(&answer).unwrap()))
                    });
                    println!("{}: {page}, {}", provider.name, answer.err().unwrap());
                });
            }
        });
    }
}
