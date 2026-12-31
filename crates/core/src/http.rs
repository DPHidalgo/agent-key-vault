//! Makes web requests on an agent's behalf. The agent writes placeholders and never receives the values.

use std::{collections::BTreeMap, io::Read, time::Duration};

use url::{Host, Url};

use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    Error, Result, bail,
    model::{Capability, Decision, Entry, Field, FieldKind},
    proto::{HttpAnswer, HttpRequest, Upload},
    redact::{Redactor, redact, redact_text},
    services,
    template::{fill, percent_encoded},
};

const LARGEST_ANSWER: u64 = 20 * 1024 * 1024;
/// How long a service has to start answering, if the agent doesn't say.
const TIMEOUT: u64 = 60;
/// Also how long a file can take to go up or come down.
const LONGEST: u64 = 60 * 60;

/// A request with its values filled in, ready to send.
pub struct Prepared {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The host as it would appear in an entry's list.
    pub host: String,
    pub host_allowed: bool,
    /// What the entry says about requests like this one.
    pub exception: Option<Decision>,
    pub capability: Capability,
    timeout: Duration,
    /// How large the file is that goes as the body, if there's one.
    upload: Option<u64>,
    fields: Vec<Field>,
    derived: Vec<String>,
}

/// What the service will get, which is what decides the permission it needs.
struct Seen<'a> {
    method: &'a str,
    url: &'a Url,
    headers: Vec<(String, &'a str)>,
    body: &'a [u8],
    upload: Option<&'a Upload>,
}

impl<'a> Seen<'a> {
    fn new(method: &'a str, url: &'a Url, headers: impl Iterator<Item = (&'a String, &'a String)>, body: &'a [u8], upload: Option<&'a Upload>) -> Self {
        Seen { method, url, headers: headers.map(|(name, value)| (name.to_lowercase(), value.trim())).collect(), body, upload }
    }

    fn all<'b>(&'b self, name: &'b str) -> impl Iterator<Item = &'a str> + 'b {
        self.headers.iter().filter(move |(n, _)| n == name).map(|(_, value)| *value)
    }

    /// `X-HTTP-Method-Override` and others like it.
    fn other_methods(&self) -> impl Iterator<Item = &'a str> {
        self.headers.iter().filter(|(name, _)| name.starts_with("x-http-method") || name == "x-method-override").map(|(_, value)| *value)
    }

    fn is_read(&self) -> bool {
        ["GET", "HEAD", "OPTIONS"].contains(&self.method)
    }

    /// What Git wants, if this is Git: `git-upload-pack` brings code and `git-receive-pack` sends it.
    fn git_service(&self) -> Option<&'static str> {
        let path = decoded(self.url.path());
        // Something hidden in the address isn't Git.
        let is_plain = !path.contains([';', '\\']) && path.matches('/').count() == self.url.path().matches('/').count();
        ["git-upload-pack", "git-receive-pack"].into_iter().filter(|_| is_plain && self.other_methods().next().is_none()).find(|service| {
            let kind = format!("application/x-{service}-request");
            let mut kinds = self.all("content-type").peekable();
            // Something else at an address that ends the same way wouldn't say it's this.
            let is_order = self.method == "POST" && self.url.query().is_none() && kinds.peek().is_some() && kinds.all(|k| k == kind);
            let is_question = self.method == "GET" && self.url.query() == Some(&format!("service={service}"));
            is_order && path.ends_with(&format!("/{service}")) || is_question && path.ends_with("/info/refs")
        })
    }

    fn capability(&self) -> Capability {
        match self.git_service() {
            Some("git-upload-pack") => Capability::Pull,
            Some(_) => Capability::Push,
            None if self.method == "DELETE" || self.deletes() => Capability::Delete,
            None if self.is_read() && self.other_methods().next().is_none() => Capability::Fetch,
            None => Capability::Send,
        }
    }

    /// Many services delete with an ordinary request: `POST /things/delete`, `status=DELETED` or a GraphQL mutation.
    fn deletes(&self) -> bool {
        let path = decoded(self.url.path());
        // The end says what to do. `/delete/123` too, if it isn't just looking.
        let mut parts = path.trim_end_matches('/').rsplit('/').take(if self.is_read() { 1 } else { 2 });
        if parts.any(orders_delete) || self.other_methods().any(orders_delete) || self.url.query().is_some_and(form_deletes) {
            return true;
        }
        if self.is_read() {
            return false;
        }
        let is_known = |encoding: &str| match encoding.to_lowercase().as_str() {
            "" | "identity" => true,
            "gzip" | "x-gzip" => self.upload.is_some() || self.body.starts_with(&GZIP),
            "deflate" => self.body.first() == Some(&ZLIB),
            _ => false,
        };
        // Nobody can tell what's in there.
        !self.all("content-encoding").all(is_known)
            || self.upload.map_or_else(|| body_deletes(self.body, &self.all("content-type").collect::<Vec<_>>()), |file| file.deletes)
    }
}

/// Whether it reads, changes or deletes something, as far as it can be told from the outside.
pub fn capability(request: &HttpRequest) -> Capability {
    // `{"id": {{ID}}}` can be read once there's something there, and what a line is called isn't an order.
    // An address nobody understands isn't sent either.
    let Ok(url) = address(&without_placeholders(&request.url)) else { return Capability::Delete };
    let body = std::str::from_utf8(&request.body).ok().filter(|text| !request.is_literal && text.contains("{{")).map(without_placeholders);
    let body = body.as_deref().map_or(&request.body[..], str::as_bytes);
    Seen::new(&request.method.to_uppercase(), &url, request.headers.iter(), body, request.upload.as_ref()).capability()
}

fn without_placeholders(text: &str) -> String {
    let mut parts = text.split("{{");
    let first = parts.next().unwrap_or_default().to_string();
    parts.fold(first, |all, part| match part.split_once("}}") {
        Some((_, rest)) => all + "0" + rest,
        None => all + "{{" + part,
    })
}

/// Whether Git is asking for code or sending it.
pub fn is_git(request: &HttpRequest) -> bool {
    capability(request).is_git()
}

/// The address as the service will get it. What wouldn't get there can't be in it, because the person would read it.
fn address(text: &str) -> Result<Url> {
    if text.contains(|c: char| c.is_control() || c == '#') {
        bail!("Write the URL without line breaks, tabs or #.");
    }
    Url::parse(text).map_err(|_| Error("That URL isn't valid.".into()))
}

/// The host in an address, as it would appear in an entry's list.
pub fn host_of(text: &str) -> Option<String> {
    listed(&address(&without_placeholders(text)).ok()?)
}

fn listed(url: &Url) -> Option<String> {
    let port = url.port().or((url.scheme() == "http").then_some(80));
    Some(format!("{}{}", url.host_str()?, port.map(|p| format!(":{p}")).unwrap_or_default()))
}

/// Whether a request has a placeholder with a word like this one. `{{basic USER:PASSWORD}}` has three.
fn has_word(request: &HttpRequest, is_it: impl Fn(&str) -> bool) -> bool {
    let body = String::from_utf8_lossy(&request.body);
    request.headers.values().map(String::as_str).chain([request.url.as_str(), &body]).any(|text| words_in(text).any(&is_it))
}

fn words_in(text: &str) -> impl Iterator<Item = &str> {
    text.split("{{").skip(1).filter_map(|t| t.split("}}").next()).flat_map(|t| t.split([' ', ':', '.']))
}

/// Whether a request uses this line.
pub fn mentions(request: &HttpRequest, field: &str) -> bool {
    has_word(request, |word| word == field)
}

/// Something that says who's asking. An account's number doesn't.
fn is_proof(word: &str, entry: &Entry) -> bool {
    ["jwt", "basic"].contains(&word) || entry.fields.iter().any(|f| f.name == word && f.kind != FieldKind::Text)
}

pub fn has_proof(text: &str, entry: &Entry) -> bool {
    words_in(text).any(|word| is_proof(word, entry))
}

/// Whether a request already says who's asking, or tries to.
pub fn is_signed_in(request: &HttpRequest, entry: &Entry) -> bool {
    has_header(request, "authorization") || has_word(request, |word| is_proof(word, entry))
}

fn has_header(request: &HttpRequest, name: &str) -> bool {
    request.headers.keys().any(|n| n.eq_ignore_ascii_case(name))
}

/// Puts the key where its service wants it, if the request says nothing about it. It's done before anything else, so the
/// person reads it with the rest.
pub fn sign_in(request: &mut HttpRequest, entry: &Entry) -> Result<()> {
    // Git has its own way.
    let Some(host) = host_of(&request.url).filter(|host| is_for(entry, host) && !is_signed_in(request, entry) && !is_git(request)) else { return Ok(()) };
    let Some(auth) = services::auth_of(entry, &host) else { return Ok(()) };
    let has_other = auth.headers.iter().any(|(name, value)| has_proof(value, entry) && has_header(request, name));
    if has_other || auth.query.split_once('=').is_some_and(|(name, _)| request.url.contains(&format!("{name}="))) {
        return Ok(());
    }
    if !auth.url.is_empty() {
        bail!("This service wants its key in the address, like this: {}", auth.url);
    }
    if !auth.automatic {
        bail!("“{}” has more than one key: {}. Say which, like this: {}", entry.name, auth.keys.join(", "), auth.parts().join(", "));
    }
    let missing: Vec<_> = auth.headers.into_iter().filter(|(name, _)| !has_header(request, name)).collect();
    request.headers.extend(missing);
    if !auth.query.is_empty() {
        let mark = if !request.url.contains('?') {
            "?"
        } else if request.url.ends_with(['?', '&']) {
            ""
        } else {
            "&"
        };
        request.url += &format!("{mark}{}", auth.query);
    }
    Ok(())
}

/// How compressed bodies start.
const GZIP: [u8; 2] = [0x1f, 0x8b];
const ZLIB: u8 = 0x78;
/// How much of a large body is looked at.
pub const LOOKED_AT: usize = 32 * 1024 * 1024;

/// Whether a body that goes as a file could be an order to delete something. `start` has at most a byte more than
/// [`LOOKED_AT`].
pub fn upload_deletes(start: &[u8], headers: &BTreeMap<String, String>) -> bool {
    let kinds = headers.iter().filter(|(name, _)| name.eq_ignore_ascii_case("content-type")).map(|(_, value)| value.as_str());
    body_deletes(start, &kinds.collect::<Vec<_>>())
}

/// `kinds` is what the request says it is, which only adds ways to read it: the service may not believe it.
fn body_deletes(body: &[u8], kinds: &[&str]) -> bool {
    let mut plain = Vec::new();
    let most = LOOKED_AT as u64 + 1;
    // What can't be unpacked isn't an order, because the service can't read it either.
    if body.starts_with(&GZIP) {
        let _ = flate2::read::MultiGzDecoder::new(body).take(most).read_to_end(&mut plain);
    } else if body.first() == Some(&ZLIB) {
        let _ = flate2::read::ZlibDecoder::new(body).take(most).read_to_end(&mut plain);
    }
    let body = if plain.is_empty() { body } else { &plain };
    // Some services take two bytes for each letter.
    let text = String::from_utf8_lossy(body).replace(['\0', '\u{feff}'], "");
    let text = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{fffd}');
    let is_kind = |kind: &str| kinds.iter().any(|k| k.to_lowercase().contains(kind));
    let (is_graphql, has_parts) = (is_kind("graphql"), is_kind("multipart"));
    if body.len() > LOOKED_AT {
        // Nobody can tell what the rest of an order that long says. A plain file isn't one.
        let start: String = text.chars().take(64).collect();
        let is_form = start.split_once('=').is_some_and(|(name, _)| name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.%[]+".contains(c)));
        return is_graphql || has_parts || is_form || start.is_empty() || start.starts_with(['{', '[']);
    }
    if (is_graphql || text.starts_with("mutation")) && mutation_deletes(text) || (has_parts || text.starts_with("--")) && parts_delete(text) {
        return true;
    }
    // Then what's in its files doesn't count.
    if let [kind] = kinds
        && text.starts_with("--")
        && kind.trim_start().to_lowercase().starts_with("multipart/")
        && !kind.contains(',')
    {
        return false;
    }
    // There can be several, one after another.
    for json in serde_json::Deserializer::from_str(text).into_iter::<Value>() {
        match json {
            Ok(json) if json_deletes(&json) => return true,
            Ok(_) => {}
            // The service may be able to read it. `[deploy] done` isn't an order in any case.
            Err(_) if text.starts_with(['{', '[']) => {
                let small = text.to_lowercase();
                let is_said = ["\\u", "\"deleted\"", "\"removed\""].iter().any(|word| small.contains(word));
                return is_said || text.split(|c: char| !c.is_ascii_alphanumeric()).any(orders_delete);
            }
            Err(_) => return form_deletes(text),
        }
    }
    false
}

/// A form with files: each part has its name in a header, and its value comes after an empty line.
fn parts_delete(text: &str) -> bool {
    let mut lines = text.split('\n').map(|line| line.trim_end_matches('\r'));
    while let Some(line) = lines.next() {
        if !is_disposition(line) {
            continue;
        }
        let mut heads = vec![line.to_string()];
        let mut is_same = true;
        for line in lines.by_ref().take_while(|line| !line.is_empty()) {
            match line.starts_with([' ', '\t']) {
                // It goes on in the next line.
                true if is_same => heads.last_mut().expect("never empty").push_str(line),
                true => {}
                false => {
                    is_same = is_disposition(line);
                    heads.extend(is_same.then(|| line.to_string()));
                }
            }
        }
        let value = lines.by_ref().take_while(|line| !line.starts_with("--")).collect::<Vec<_>>().join("\n");
        if heads.iter().flat_map(|head| part_names(head)).any(|name| pair_deletes(&name, value.trim_end())) {
            return true;
        }
    }
    false
}

fn is_disposition(line: &str) -> bool {
    line.split_once(':').is_some_and(|(name, _)| name.trim().eq_ignore_ascii_case("content-disposition"))
}

/// The name of a part, unless it's a file: `Content-Disposition: form-data; name="photo"; filename="a.png"`. If it has
/// several, any of them could be the one that counts.
fn part_names(head: &str) -> Vec<String> {
    let (mut is_quoted, mut was_slash) = (false, false);
    let parts = head.split(|c: char| {
        is_quoted ^= c == '"' && !was_slash;
        was_slash = c == '\\' && !was_slash;
        c == ';' && !is_quoted
    });
    let mut names = Vec::new();
    for (key, value) in parts.filter_map(|part| part.split_once('=')) {
        let value = value.trim().trim_matches('"').replace('\\', "");
        match key.trim().to_lowercase().as_str() {
            "filename" | "filename*" => return vec![],
            "name" => names.push(value),
            // `UTF-8''photo`.
            "name*" => names.push(percent_decoded(value.rsplit('\'').next().unwrap_or_default())),
            _ => {}
        }
    }
    names
}

const DELETING: [&str; 9] = ["delete", "remove", "destroy", "purge", "erase", "wipe", "drop", "truncate", "terminate"];

/// `volumeDelete` and `chat.delete` have the word on its own, and `deleted` doesn't.
fn words(text: &str) -> impl Iterator<Item = String> {
    let mut all = vec![String::new()];
    let mut was_small = false;
    for c in text.chars() {
        if !c.is_ascii_alphanumeric() || c.is_ascii_uppercase() && was_small {
            all.push(String::new());
        }
        if c.is_ascii_alphanumeric() {
            all.last_mut().expect("never empty").push(c.to_ascii_lowercase());
        }
        was_small = c.is_ascii_lowercase() || c.is_ascii_digit();
    }
    all.into_iter().filter(|w| !w.is_empty())
}

/// `delete`, `deleteWebhook` or `chat.delete`.
fn orders_delete(text: &str) -> bool {
    words(text).any(|w| DELETING.contains(&w.as_str()))
}

fn says_delete(name: &str, value: &str) -> bool {
    let name = name.to_lowercase();
    let is = |word: &str| name.trim_start_matches('_') == word || name.ends_with(&format!("_{word}"));
    let is_name = value.len() <= 64 && !value.contains(char::is_whitespace);
    is("status") && ["delete", "deleted", "remove", "removed"].iter().any(|word| value.eq_ignore_ascii_case(word))
        || ["method", "action", "op", "operation"].into_iter().any(is) && is_name && orders_delete(value)
}

/// One field of a form.
pub fn pair_deletes(name: &str, value: &str) -> bool {
    let name = &name.to_lowercase()[..];
    let has_json = value.starts_with(['[', '{']) && serde_json::from_str(value).is_ok_and(|json| json_deletes(&json));
    // `?delete`, with nothing else.
    let is_order = value.is_empty() && DELETING.contains(&name);
    is_order || says_delete(name, value) || has_json || name == "query" && mutation_deletes(value)
}

fn form_deletes(form: &str) -> bool {
    url::form_urlencoded::parse(form.as_bytes()).any(|(name, value)| pair_deletes(&name, &value))
}

fn json_deletes(json: &Value) -> bool {
    match json {
        Value::Array(items) => items.iter().any(json_deletes),
        Value::Object(items) => items.iter().any(|(name, value)| {
            // Some services don't mind how it's written.
            let name = &name.to_lowercase()[..];
            let is_order = ["remove", "delete"].contains(&name);
            match value {
                Value::String(text) => is_order || says_delete(name, text) || name == "query" && mutation_deletes(text),
                // What people and models say to each other isn't an order.
                _ if ["messages", "tools", "input", "contents", "functions"].contains(&name) => false,
                _ => is_order && !value.is_boolean() && !value.is_null() || json_deletes(value),
            }
        }),
        _ => false,
    }
}

fn mutation_deletes(query: &str) -> bool {
    let mut names = query.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
    names.clone().any(|name| name == "mutation") && names.any(orders_delete)
}

/// What a request does and where, without the part that changes each time: `GET api.example.com/v1/me`. It has the names of
/// the values it carries, as whoever wrote it did.
pub fn same(request: &HttpRequest) -> Option<String> {
    let url = request.url.trim().split(['?', '#']).next()?;
    let url = url.strip_prefix("https://").unwrap_or(url);
    (!url.is_empty()).then(|| format!("{} {url}", request.method.to_uppercase()))
}

/// What the entry says about this request, if it says something. The first rule that fits is the one that counts.
pub fn exception(entry: &Entry, method: &str, host: &str, path: &str, capability: Capability) -> Option<Decision> {
    let path = decoded(path);
    let short = resolved(&path);
    let bare = short.trim_end_matches('/');
    // Many services take all of these for the same address.
    let mut same = vec![path.clone(), short.clone(), bare.into(), format!("{bare}/")];
    let services = ["/git-upload-pack", "/git-receive-pack", "/info/refs"];
    if let Some(code) = services.iter().filter(|_| capability.is_git()).find_map(|service| bare.strip_suffix(service)) {
        let service = &bare[code.len()..];
        let code = code.strip_suffix(".git").unwrap_or(code);
        same.extend([code.into(), format!("{code}.git"), format!("{code}{service}"), format!("{code}.git{service}")]);
    }
    entry.exceptions.iter().filter(|rule| rule.methods.is_empty() || rule.methods.iter().any(|m| m == method)).find_map(|rule| {
        let fits = |path: &str| if rule.path.starts_with('/') { is_like(path, &rule.path) } else { is_like(&format!("{host}{path}"), &rule.path) };
        if rule.decision != Decision::Always {
            let (rule_path, host) = (rule.path.to_lowercase(), if rule.path.starts_with('/') { "" } else { host });
            let is_it = |path: &str| is_like(&format!("{host}{path}").to_lowercase(), &rule_path);
            return same.iter().any(|path| is_it(path)).then_some(rule.decision);
        }
        // “Always” for something else doesn't cover an order to delete that's hidden in it.
        let is_hidden = capability == Capability::Delete && method != "DELETE";
        if is_hidden && !(rule.methods.is_empty() || rule.methods.iter().any(|m| m == "DELETE") || orders_delete(&rule.path)) {
            return None;
        }
        match (fits(&path), fits(&short)) {
            (true, true) => Some(Decision::Always),
            (false, false) => None,
            // `/open/..%2Fclosed` may end up somewhere else.
            _ => Some(Decision::Ask),
        }
    })
}

/// `%64elete` is `delete`, and some servers read it more than once.
fn decoded(path: &str) -> String {
    (0..3).fold(path.to_string(), |path, _| percent_decoded(&path))
}

/// Without `..`, repeated slashes or what comes after a `;`, which is how some servers read it.
fn resolved(path: &str) -> String {
    let mut parts = Vec::new();
    for part in path.split(['/', '\\']) {
        match part.split(';').next().unwrap_or_default() {
            "" | "." => {}
            ".." => drop(parts.pop()),
            part => parts.push(part),
        }
    }
    let end = if path.ends_with(['/', '\\']) && !parts.is_empty() { "/" } else { "" };
    format!("/{}{end}", parts.join("/"))
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let (mut out, mut index) = (Vec::new(), 0);
    while index < bytes.len() {
        let code = (bytes[index] == b'%').then(|| text.get(index + 1..index + 3).and_then(|hex| u8::from_str_radix(hex, 16).ok())).flatten();
        out.push(code.unwrap_or(bytes[index]));
        index += if code.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).into()
}

/// `*` stands for anything.
fn is_like(text: &str, pattern: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut rest) = text.strip_prefix(parts.next().unwrap_or_default()) else { return false };
    let parts: Vec<_> = parts.collect();
    let Some((last, middle)) = parts.split_last() else { return rest.is_empty() };
    for part in middle {
        let Some(at) = rest.find(part) else { return false };
        rest = &rest[at + part.len()..];
    }
    rest.ends_with(last)
}

pub(crate) fn is_local(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

/// Accepts what people paste, such as a whole URL, and returns `host`, `*.host` or `host:port`.
pub fn clean_host(text: &str) -> Result<String> {
    let text = text.trim().to_lowercase();
    let text = text.split_once("://").map_or(text.as_str(), |(_, rest)| rest);
    let text = text.split(['/', '?', '#']).next().unwrap_or_default();
    let (star, name) = text.strip_prefix("*.").map_or(("", text), |rest| ("*.", rest));
    let invalid = || Error(format!("“{text}” isn't a host. It should look like api.example.com."));
    let url = Url::parse(&format!("https://{name}")).map_err(|_| invalid())?;
    let host = url.host_str().ok_or_else(invalid)?;
    let is_name = matches!(url.host(), Some(Host::Domain(d)) if (d.contains('.') && !d.ends_with('.')) || (d == "localhost" && star.is_empty()));
    let is_address = star.is_empty() && matches!(url.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)));
    if !(is_name || is_address) || host.contains('*') || !url.username().is_empty() || url.password().is_some() {
        return Err(invalid());
    }
    Ok(format!("{star}{host}{}", url.port().map(|p| format!(":{p}")).unwrap_or_default()))
}

pub fn is_allowed(rules: &[String], host: &str) -> bool {
    rules.iter().any(|rule| allows(rule, host))
}

/// The hosts on the entry's list, and the ones that are the same place: code is in `github.com` and the rest in
/// `api.github.com`, with the same token.
pub fn is_for(entry: &Entry, host: &str) -> bool {
    is_allowed(&entry.hosts, host) || ["github.com", "uploads.github.com"].contains(&host) && is_allowed(&entry.hosts, "api.github.com")
}

pub fn allows(rule: &str, host: &str) -> bool {
    match rule.strip_prefix('*') {
        Some(suffix) => host.len() > suffix.len() && host.ends_with(suffix),
        None => rule == host,
    }
}

/// Everything about where a value may go is decided here, after placeholders are filled.
/// `in_body` allows values in the body even if the entry doesn't.
pub fn prepare(request: &HttpRequest, entry: &Entry, in_body: bool) -> Result<Prepared> {
    let fields = entry.usable_fields()?;
    let filled = fill(&request.url, &fields, None, false, percent_encoded)?;
    let mut derived = filled.derived;
    let url = address(&filled.text)?;
    let (Some(name), Some(host)) = (url.host_str(), listed(&url)) else { bail!("That URL has no host.") };
    if !(url.scheme() == "https" || url.scheme() == "http" && is_local(name)) {
        bail!("Only https:// URLs are allowed, except on this computer.");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("Put the user and password in a header: Authorization: Basic {{{{basic USER:PASSWORD}}}}.");
    }
    let sign = services::sign_of(entry, &host);
    let method = request.method.to_uppercase();
    if !["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str()) {
        bail!("{method} isn't supported.");
    }
    let mut headers = Vec::new();
    for (name, value) in &request.headers {
        // Another Host could make a shared server hand the request to someone else's site.
        let is_token = !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
        let reserved = ["host", "connection", "transfer-encoding", "content-length", "proxy-authorization", "te", "upgrade"];
        if !is_token || reserved.contains(&name.to_lowercase().as_str()) {
            bail!("The header “{name}” can't be set.");
        }
        // The answer has to be readable, to hide values in it.
        if name.eq_ignore_ascii_case("accept-encoding") {
            continue;
        }
        let filled = fill(value, &fields, sign.as_ref(), false, str::to_string)?;
        if filled.text.chars().any(char::is_control) {
            bail!("The header “{name}” has a line break.");
        }
        derived.extend(filled.derived);
        headers.push((name.clone(), filled.text));
    }
    let mut body = request.body.clone();
    if let Ok(text) = std::str::from_utf8(&body).map(|text| if request.is_literal { "" } else { text }) {
        // A `+` or a `&` would be something else in a form.
        let is_form = |(name, value): &(String, String)| name.eq_ignore_ascii_case("content-type") && value.to_lowercase().contains("x-www-form-urlencoded");
        let filled = fill(text, &fields, sign.as_ref(), true, if headers.iter().any(is_form) { percent_encoded } else { str::to_string })?;
        if filled.changed {
            if !(entry.in_body || in_body) {
                bail!("“{}” doesn't allow values in the body of a request. Use a header, or ask the user to turn it on.", entry.name);
            }
            derived.extend(filled.derived);
            body = filled.text.into_bytes();
        }
    }
    let capability = Seen::new(&method, &url, headers.iter().map(|(name, value)| (name, value)), &body, request.upload.as_ref()).capability();
    Ok(Prepared {
        host_allowed: is_for(entry, &host),
        exception: exception(entry, &method, &host, url.path(), capability),
        capability,
        timeout: Duration::from_secs(if request.timeout == 0 { TIMEOUT } else { request.timeout.min(LONGEST) }),
        upload: request.upload.as_ref().map(|file| file.size),
        method,
        url,
        headers,
        body,
        host,
        fields,
        derived,
    })
}

/// A request that has none of the entry's values, so it goes as it is.
pub fn as_it_is(request: HttpRequest) -> Result<Prepared> {
    let capability = capability(&request);
    let url = address(&request.url)?;
    Ok(Prepared {
        capability,
        host: url.host_str().unwrap_or_default().into(),
        host_allowed: true,
        exception: None,
        timeout: Duration::from_secs(request.timeout.clamp(TIMEOUT, LONGEST)),
        upload: request.upload.map(|file| file.size),
        method: request.method,
        url,
        headers: request.headers.into_iter().collect(),
        body: request.body,
        fields: vec![],
        derived: vec![],
    })
}

/// An answer whose body hasn't been read yet.
pub struct Opened {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub cookies: Vec<String>,
    pub body: Box<dyn Read + Send>,
}

/// The raw answer, before anything is hidden.
pub fn send(request: &Prepared) -> Result<HttpAnswer> {
    read_all(open(request, None)?, request)
}

pub fn read_all(opened: Opened, request: &Prepared) -> Result<HttpAnswer> {
    let mut bytes = Vec::new();
    let failed = |e: std::io::Error| Error(redact_text(&format!("The request failed: {e}"), &request.fields, &request.derived));
    opened.body.take(LARGEST_ANSWER + 1).read_to_end(&mut bytes).map_err(failed)?;
    if bytes.len() as u64 > LARGEST_ANSWER {
        bail!("The answer is larger than 20 MB. Use `akv http` without --save, and -o FILE to keep it.");
    }
    Ok(HttpAnswer { status: opened.status, headers: opened.headers, body: bytes })
}

/// Sends it and returns as soon as the service starts answering. `upload` is the body if it's a file.
pub fn open(request: &Prepared, upload: Option<&mut dyn Read>) -> Result<Opened> {
    let longest = Some(Duration::from_secs(LONGEST));
    let config = ureq::Agent::config_builder()
        // A redirect could carry a key to another host, so the agent gets the 3xx answer instead.
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .allow_non_standard_methods(true)
        .timeout_connect(Some(Duration::from_secs(30)))
        .timeout_send_body(longest)
        .timeout_recv_response(Some(request.timeout))
        .timeout_recv_body(longest)
        // Something that stops halfway isn't worth waiting an hour for.
        .timeout_per_read(Some(request.timeout.max(Duration::from_secs(TIMEOUT))))
        // The tests that ask real services about made-up keys don't have to say who they are.
        .user_agent(if cfg!(test) { "curl/8.7.1" } else { "agent-key-vault" })
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
        .build();
    let hide = |text: String| Error(redact_text(&format!("The request failed: {text}"), &request.fields, &request.derived));
    let mut builder = ureq::http::Request::builder().method(request.method.as_str()).uri(request.url.as_str());
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    let agent = ureq::Agent::new_with_config(config);
    // Some servers refuse a GET that has a body, even an empty one, and others a POST that doesn't say how long it is.
    let has_no_body = request.body.is_empty() && !["POST", "PUT", "PATCH"].contains(&request.method.as_str());
    let answer = if let (Some(size), Some(file)) = (request.upload, upload) {
        // Nobody knows how long it is if it comes in pieces.
        let builder = if size == u64::MAX { builder } else { builder.header("Content-Length", size) };
        builder.body(ureq::SendBody::from_reader(file)).map(|message| agent.run(message))
    } else if has_no_body {
        builder.body(()).map(|message| agent.run(message))
    } else {
        builder.body(request.body.as_slice()).map(|message| agent.run(message))
    };
    let answer = answer.map_err(|e| hide(e.to_string()))?.map_err(|e| hide(e.to_string()))?;
    let (parts, body) = answer.into_parts();
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in &parts.headers {
        let value = String::from_utf8_lossy(value.as_bytes());
        headers.entry(name.to_string()).and_modify(|v| *v = format!("{v}, {value}")).or_insert(value.into());
    }
    // The ones the app can read aren't there any more.
    let packed = ["gzip", "x-gzip", "deflate", "br", "zstd", "compress", "x-compress"];
    let is_packed = |encoding: &String| encoding.to_lowercase().split(',').any(|e| packed.contains(&e.trim()));
    let is_unreadable = !request.fields.is_empty() && headers.get("content-encoding").is_some_and(is_packed);
    if is_unreadable && request.method != "HEAD" && ![204, 304].contains(&parts.status.as_u16()) {
        bail!("The request failed: the answer is compressed in a way the app can't read, so it couldn't hide values in it.");
    }
    let cookies = parts.headers.get_all("set-cookie").iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into()).collect();
    Ok(Opened { status: parts.status.as_u16(), headers, cookies, body: Box::new(body.into_reader()) })
}

/// The file the person said yes to. If it isn't that one any more, the request never gets to the end.
pub fn checked<'a>(from: Box<dyn Read + 'a>, file: &Upload) -> Box<dyn Read + 'a> {
    Box::new(Checked { from, left: file.size, hash: Sha256::new(), expected: file.hash.clone() })
}

struct Checked<'a> {
    from: Box<dyn Read + 'a>,
    left: u64,
    hash: Sha256,
    expected: String,
}

impl Read for Checked<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let count = self.from.read(buffer)?;
        self.hash.update(&buffer[..count]);
        let is_last = count as u64 >= self.left;
        self.left = self.left.saturating_sub(count as u64);
        let changed = || std::io::Error::other("the file changed while it was being sent");
        if count == 0 && self.left > 0 || is_last && count > 0 && hex(&self.hash.clone().finalize()) != self.expected {
            return Err(changed());
        }
        Ok(count)
    }
}

/// What a file's [`Upload::hash`] looks like.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Hides the request's values, and any that were just saved, in an answer.
pub fn hide(answer: HttpAnswer, request: &Prepared, saved: &[Field]) -> HttpAnswer {
    let mut fields = request.fields.clone();
    fields.extend_from_slice(saved);
    HttpAnswer {
        status: answer.status,
        headers: answer.headers.into_iter().map(|(name, value)| (name, redact_text(&value, &fields, &request.derived))).collect(),
        body: redact(&answer.body, &fields, &request.derived),
    }
}

/// Hides the request's values in something else about its answer.
pub fn hide_text(text: &str, request: &Prepared) -> String {
    redact_text(text, &request.fields, &request.derived)
}

/// Hides the request's values in an answer while it arrives.
pub fn hide_as_it_comes(opened: Opened, request: &Prepared) -> (HttpAnswer, Hidden) {
    let hidden = Hidden { from: opened.body, redactor: Redactor::new(&request.fields, &request.derived), ready: Vec::new(), start: 0, is_over: false };
    (hide(HttpAnswer { status: opened.status, headers: opened.headers, body: vec![] }, request, &[]), hidden)
}

/// Bytes without any of the values.
pub struct Hidden {
    from: Box<dyn Read + Send>,
    redactor: Redactor,
    ready: Vec<u8>,
    start: usize,
    is_over: bool,
}

impl Read for Hidden {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        while self.start == self.ready.len() && !self.is_over {
            let mut chunk = vec![0; 64 * 1024];
            let count = self.from.read(&mut chunk)?;
            self.is_over = count == 0;
            self.ready = if self.is_over { self.redactor.finish() } else { self.redactor.push(&chunk[..count]) };
            self.start = 0;
        }
        let count = buffer.len().min(self.ready.len() - self.start);
        buffer[..count].copy_from_slice(&self.ready[self.start..][..count]);
        self.start += count;
        Ok(count)
    }
}

/// Finds `data.items.0.token` in a JSON answer.
pub fn pick(body: &[u8], path: &str) -> Result<String> {
    let json: serde_json::Value = serde_json::from_slice(body).map_err(|_| Error("The answer isn't JSON, so nothing was saved.".into()))?;
    let mut value = &json;
    for part in path.split('.') {
        let next = part.parse::<usize>().ok().and_then(|index| value.get(index)).or_else(|| value.get(part));
        value = next.ok_or_else(|| Error(format!("The answer has no “{path}”, so nothing was saved.")))?;
    }
    match value {
        serde_json::Value::String(text) if !text.is_empty() => Ok(text.clone()),
        serde_json::Value::Number(number) => Ok(number.to_string()),
        _ => bail!("“{path}” in the answer isn't text, so nothing was saved."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::FieldKind;

    fn entry() -> Entry {
        let mut entry = Entry::new("Meta");
        for (name, value) in [("TOKEN", "to ken&1"), ("USER", "me"), ("BAD", "a\nb")] {
            entry.set(name, value, FieldKind::Secret, 0);
        }
        entry.hosts = vec!["graph.example.com".into(), "*.cdn.example.com".into(), "localhost:8080".into()];
        entry
    }

    fn get(url: &str, headers: &[(&str, &str)]) -> HttpRequest {
        let headers = headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
        HttpRequest { method: "get".into(), url: url.into(), headers, ..Default::default() }
    }

    #[test]
    fn fills_urls_and_headers() {
        let request = get("https://graph.example.com/me?t={{TOKEN}}", &[("A", "Bearer {{ TOKEN }}"), ("B", "Basic {{basic USER:TOKEN}}")]);
        let ready = prepare(&request, &entry(), false).unwrap();
        assert!(ready.host_allowed);
        assert_eq!(ready.url.as_str(), "https://graph.example.com/me?t=to%20ken%261");
        assert_eq!(ready.headers[0].1, "Bearer to ken&1");
        assert_eq!(ready.headers[1].1, "Basic bWU6dG8ga2VuJjE=");
        assert_eq!(ready.derived, ["bWU6dG8ga2VuJjE="]);
    }

    #[test]
    fn knows_which_hosts_are_allowed() {
        for (url, allowed) in [
            ("https://a.cdn.example.com/", true),
            ("https://GRAPH.example.com:443/", true),
            ("http://localhost:8080/", true),
            ("https://evil.com/{{TOKEN}}", false),
            ("https://graph.example.com.evil.com/", false),
            ("https://graph.example.com:8443/", false),
            ("https://cdn.example.com/", false),
            ("https://evilcdn.example.com/", false),
            ("https://{{USER}}.evil.com/", false),
            ("https://evil.com/?x=graph.example.com", false),
            ("https://evil.com\\@graph.example.com/", false),
            ("http://localhost:9090/", false),
        ] {
            assert_eq!(prepare(&get(url, &[]), &entry(), false).unwrap().host_allowed, allowed, "{url}");
        }
        for url in
            ["http://graph.example.com/", "https://graph.example.com@evil.com/", "ftp://graph.example.com/", "nope", "https://graph.example.com/{{MISSING}}"]
        {
            assert!(prepare(&get(url, &[]), &entry(), false).is_err(), "{url}");
        }
        for header in [("Host", "evil.com"), ("X", "{{BAD}}"), ("X: y\r\nHost", "z"), ("", "x")] {
            assert!(prepare(&get("https://graph.example.com/", &[header]), &entry(), false).is_err());
        }
    }

    #[test]
    fn tells_reading_from_changing_and_deleting() {
        use Capability::*;
        for (method, url, body, expected) in [
            ("GET", "/v1/things", "", Fetch),
            ("GET", "/v1/deleted-things?status=deleting", "", Fetch),
            ("GET", "/v1/things?_method=DELETE", "", Delete),
            ("GET", "/api/chat.delete?ts=1", "", Delete),
            ("GET", "/v1/delete/12", "", Fetch),
            ("POST", "/v1/delete/12", "", Delete),
            ("DELETE", "/v1/things/1", "", Delete),
            ("POST", "/v1/things", "{\"name\":\"delete me\"}", Send),
            ("POST", "/v1/things", "{\"status\":\"DELETED\"}", Delete),
            ("POST", "/v1/things", "{\"remove\":[\"a\"]}", Delete),
            ("POST", "/v1/things", "{\"delete\":false}", Send),
            ("POST", "/v1/messages", "{\"messages\":[{\"action\":\"delete\"}]}", Send),
            ("POST", "/v1/things", "name=a&_method=delete", Delete),
            ("POST", "/graphql", "{\"query\":\"mutation { volumeDelete(id: 1) }\"}", Delete),
            ("POST", "/graphql", "{\"query\":\"query { deletedVolumes { id } }\"}", Send),
            ("GET", "/me/code.git/info/refs?service=git-upload-pack", "", Pull),
            ("GET", "/me/code.git/info/refs?service=git-receive-pack", "", Push),
            ("GET", "/me/code.git/info/refs?service=git-upload-pack&a=1", "", Fetch),
            // The only thing that makes them Git is how they end.
            ("DELETE", "/repos/me/x/git-upload-pack", "", Delete),
            ("POST", "/v1/refunds/git-upload-pack", "", Send),
            ("GET", "/v1/deleteWebhook", "", Delete),
            ("GET", "/v1/%64eleteWebhook", "", Delete),
            ("GET", "/v1/%2564eleteWebhook", "", Delete),
            ("GET", "/v1/a%2Fdelete", "", Delete),
            ("POST", "/bucket?delete", "<Delete/>", Delete),
            ("POST", "/rpc", "{\"method\":\"chat.delete\"}", Delete),
            ("POST", "/_bulk", "{\"index\":{}}\n{\"a\":1}\n{\"delete\":{\"_id\":\"1\"}}\n", Delete),
            ("POST", "/graphql", "mutation { volumeDelete(id: 1) }", Delete),
            ("POST", "/form", "--b\r\nContent-Disposition: form-data; name=\"_method\"\r\n\r\ndelete\r\n--b--\r\n", Delete),
            ("POST", "/form", "--b\r\nContent-Disposition: form-data; name=a; filename=\"b\"\r\n\r\n{\"action\":\"delete\"}\r\n--b--\r\n", Send),
            // Nobody knows what's sent to an address like these, and the app doesn't send it.
            ("GET", "/me/x#/git-upload-pack", "", Delete),
            ("POST", "/graphql", r#"{"Query":"mutation { volumeDelete(id: 1) }"}"#, Delete),
            // What can't be read here may be readable there.
            ("POST", "/graphql", r#"{"a":1e999,"query":"mutation { volumeDelete(id: 1) }"}"#, Delete),
            ("POST", "/graphql", r#"{"a":1e999,"status":"Deleted"}"#, Delete),
            ("POST", "/graphql", r#"{"a":"\ud800","query":"mutation { volumeDelete(id: 1) }"}"#, Delete),
            ("POST", "/things", r#"{"id": {{ID}}, "name": "{{NAME}}"}"#, Send),
            ("POST", "/{{REMOVE_BG_KEY}}/upload", "", Send),
            // And what isn't an order at all is only text.
            ("POST", "/notes", "[deploy] done", Send),
            ("POST", "/notes", "[package]\nname = \"akv\"\n", Send),
            ("POST", "/notes", "{\"a\": 1, // the first\n}", Send),
            ("POST", "/notes", "{\"action\": \"delete\", // the first\n}", Delete),
            // Saying it's something else doesn't hide anything.
            ("POST", "/graphql", r#"{"query":"mutation { volumeDelete(id: 1) }","x":"content-disposition:"}"#, Delete),
            ("POST", "/", "_method=delete&x=content-disposition:", Delete),
            ("GET", "/v1/del\tete", "", Delete),
        ] {
            let request = HttpRequest { method: method.into(), url: format!("https://example.com{url}"), body: body.into(), ..Default::default() };
            assert_eq!(capability(&request), expected, "{method} {url} {body}");
        }

        let order = br#"{"query":"mutation { volumeDelete(id: 1) }"}"#;
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut packed, order).unwrap();
        let packed = packed.finish().unwrap();
        // It gets much larger once it's unpacked.
        let mut packed_zeros = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut packed_zeros, &vec![b' '; LOOKED_AT + 1]).unwrap();
        let packed_zeros = packed_zeros.finish().unwrap();
        let wide: Vec<u8> = order.iter().flat_map(|b| [*b, 0]).collect();
        let pack = "application/x-git-upload-pack-request";
        for (method, path, headers, body, expected) in [
            ("POST", "/me/code.git/git-upload-pack", &[("content-type", pack), ("Content-Encoding", "gzip")][..], &b"0014command=ls-refs"[..], Pull),
            ("POST", "/me/code.git/git-receive-pack", &[("Content-Type", "application/x-git-receive-pack-request")], b"", Push),
            ("POST", "/me/code.git/git-receive-pack", &[("Content-Type", pack)], b"", Send),
            ("POST", "/me/code.git/git-upload-pack", &[("Content-Type", pack), ("content-type", "application/json")], b"{}", Send),
            ("POST", "/me/code.git/git-upload-pack", &[("Content-Type", pack), ("X-HTTP-Method", "DELETE")], b"", Delete),
            ("POST", "/me/code.git/git-upload-pack?id=1", &[("Content-Type", pack)], b"", Send),
            ("GET", "/things/1", &[("X-HTTP-Method-Override", "DELETE")], b"", Delete),
            ("GET", "/things/1", &[("X-HTTP-Method-Override", "PUT")], b"", Send),
            ("POST", "/things/1", &[("X-HTTP-Method", "PATCH"), ("X-HTTP-Method-Override", "DELETE")], b"", Delete),
            ("POST", "/things/1", &[("X-HTTP-Method", "DELETE"), ("X-Method-Override", "PATCH")], b"", Delete),
            ("POST", "/x;y=%2Fgit-upload-pack", &[("Content-Type", pack)], b"", Send),
            ("POST", "/x;y=/git-upload-pack", &[("Content-Type", pack)], b"", Send),
            ("POST", "/x%2Fgit-upload-pack", &[("Content-Type", pack)], b"", Send),
            ("POST", "/graphql", &[("Content-Type", "application/graphql")], b"# hello\nmutation { volumeDelete(id: 1) }", Delete),
            (
                "POST",
                "/",
                &[("Content-Type", "multipart/form-data; boundary=x")],
                b"hi\r\n--x\r\ncontent-disposition: form-data; name=_METHOD\r\n\r\ndelete\r\n--x--",
                Delete,
            ),
            ("POST", "/", &[("Content-Type", "application/json; x=graphql")], br#"{"action":"delete"}"#, Delete),
            ("POST", "/", &[("Content-Type", "application/json; x=graphql")], br#"{"query":"\u006dutation { volumeDelete(id: 1) }"}"#, Delete),
            ("POST", "/", &[("Content-Type", "application/json; x=multipart/form-data")], br#"{"action":"delete"}"#, Delete),
            ("POST", "/", &[("Content-Type", "multipart/form-data")], br#"{"action":"delete"}"#, Delete),
            ("POST", "/", &[("Content-Type", "multipart/form-data"), ("content-type", "application/json")], br#"{"action":"delete"}"#, Delete),
            // A page in a file isn't an order.
            (
                "POST",
                "/",
                &[("Content-Type", "multipart/form-data; boundary=x")],
                b"--x\r\nContent-Disposition: form-data; name=a; filename=a\r\n\r\n?a=1&action=delete&b\r\n--x--",
                Send,
            ),
            ("POST", "/graphql", &[("Content-Encoding", "gzip")], &packed, Delete),
            ("POST", "/graphql", &[], &wide, Delete),
            ("POST", "/graphql", &[("Content-Encoding", "gzip")], b"not packed", Delete),
            ("POST", "/graphql", &[("Content-Encoding", "br")], b"who knows", Delete),
            ("POST", "/graphql", &[("Content-Encoding", "identity")], b"{}", Send),
        ] {
            let headers = headers.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect();
            let request = HttpRequest { method: method.into(), url: format!("https://example.com{path}"), headers, body: body.into(), ..Default::default() };
            assert_eq!(capability(&request), expected, "{method} {path} {:?}", request.headers);
        }

        // There are many ways to write the name of a part.
        for (head, expected) in [
            ("Content-Disposition: form-data; name=\"_method\"", true),
            ("Content-Disposition: form-data; name=\"_method\"\r\n--: x", true),
            ("Content-Disposition: form-data; name=\"_method\"\r\nX: filename", true),
            ("--: x\r\nContent-Type: text/plain\r\ncontent-disposition : form-data;\r\n\tname=_method", true),
            ("Content-Disposition: form-data; name=\"_method\"; x=\";filename=a\"", true),
            ("Content-Disposition: form-data; name=\"_method\"; x=\"\\\";filename=a\"", true),
            ("Content-Disposition: form-data; name*=UTF-8''%5fmethod", true),
            ("Content-Disposition: form-data; name=\"_method\"; name=\"x\"", true),
            ("Content-Disposition: form-data; filename=\"a;b\"; name=\"_method\"", false),
            ("Content-Disposition: form-data; name=\"title\"", false),
        ] {
            let body = format!("--x\r\nContent-Disposition: form-data; name=a\r\n\r\nb\r\n--x\r\n{head}\r\n\r\ndelete\r\n--x--\r\n");
            assert_eq!(body_deletes(body.as_bytes(), &["multipart/form-data; boundary=x"]), expected, "{head}");
        }

        // Nobody waits for a body made to take long.
        let start = std::time::Instant::now();
        for body in
            ["content-disposition:", "content-disposition: name=a\n\n", "\n--\n\n", "content-disposition: name=a\n", "content-disposition: name=a\n\n\n--\n"]
                .map(|text| text.repeat(1024 * 1024 / text.len()))
        {
            assert!(!body_deletes(body.as_bytes(), &["multipart/form-data", "application/json"]));
        }
        assert!(start.elapsed().as_secs() < 5, "{:?}", start.elapsed());

        // Large ones are looked at before they're sent.
        let padded = |start: &[u8], size: usize| [start, &vec![b' '; size]].concat();
        for (body, expected) in [
            (padded(order, 2 * 1024 * 1024), true),
            (padded(b"{\"name\":\"a\"}", 2 * 1024 * 1024), false),
            (padded(b"{\"name\":\"a\"}", LOOKED_AT), true),
            (padded(b"\x89PNG", LOOKED_AT), false),
            (padded(b"", LOOKED_AT + 1), true),
            (padded(b"id=1&a=", LOOKED_AT), true),
            (padded(b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb", LOOKED_AT), true),
            (padded(b"--\n-- PostgreSQL database dump\n--\n", LOOKED_AT), false),
            (packed_zeros, true),
        ] {
            let kind = if body.starts_with(b"--x") { "multipart/form-data; boundary=x" } else { "application/json" };
            assert_eq!(upload_deletes(&body, &[("Content-type".into(), kind.into())].into()), expected, "{} bytes", body.len());
            let upload = Some(Upload { deletes: expected, ..Default::default() });
            let request = HttpRequest { method: "POST".into(), url: "https://example.com/".into(), upload, ..Default::default() };
            assert_eq!(capability(&request) == Delete, expected);
        }
    }

    #[test]
    fn values_dont_change_what_it_does() {
        let mut entry = entry();
        entry.set("WORD", "delete", FieldKind::Text, 0);
        let request = |url: &str| HttpRequest { method: "POST".into(), url: url.into(), ..Default::default() };
        for (url, expected) in [("https://graph.example.com/{{TOKEN}}/a", Capability::Send), ("https://graph.example.com/a/{{WORD}}", Capability::Delete)] {
            assert_eq!(capability(&request(url)), Capability::Send);
            assert_eq!(prepare(&request(url), &entry, false).unwrap().capability, expected, "{url}");
        }
    }

    #[test]
    fn exceptions_are_for_some_addresses() {
        use Decision::*;
        let mut entry = Entry::new("E");
        let rule = |methods: &[&str], path: &str, decision| crate::model::Exception {
            methods: methods.iter().map(|m| m.to_string()).collect(),
            path: path.into(),
            decision,
        };
        entry.exceptions = vec![
            rule(&["GET"], "/v1/open/*", Always),
            rule(&[], "/v1/*/secret", Never),
            rule(&["POST", "PUT"], "api.example.com/v1/*", Ask),
            rule(&[], "/exact", Always),
            rule(&[], "/v2/refunds", Never),
            rule(&[], "/me/prod.git/*", Ask),
        ];
        for (method, host, path, expected) in [
            ("GET", "api.example.com", "/v1/open/12", Some(Always)),
            ("POST", "other.example.com", "/v1/open/12", None),
            ("POST", "api.example.com", "/v1/open/12", Some(Ask)),
            ("GET", "api.example.com", "/v1/a/b/secret", Some(Never)),
            ("GET", "api.example.com", "/v1/a/%73ecret", Some(Never)),
            ("GET", "api.example.com", "/exact", Some(Always)),
            ("GET", "api.example.com", "/exact/not", None),
            // The first one that fits counts, except to get somewhere else through it.
            ("GET", "api.example.com", "/v1/open/secret", Some(Always)),
            ("GET", "api.example.com", "/v1/open/..%2Fclosed", Some(Ask)),
            ("GET", "api.example.com", "/v1/open/%252e%252e%252fclosed", Some(Ask)),
            ("GET", "api.example.com", "//v1/open/12", Some(Ask)),
            // Many services take these for the same address.
            ("GET", "a.com", "/v2/refunds", Some(Never)),
            ("GET", "a.com", "/v2/refunds/", Some(Never)),
            ("GET", "a.com", "//v2//refunds", Some(Never)),
            ("GET", "a.com", "/v2/x/..%2Frefunds", Some(Never)),
            ("GET", "a.com", "/V2/Refunds;a=1", Some(Never)),
            ("GET", "a.com", "/v2%5Crefunds", Some(Never)),
            ("GET", "a.com", "/v2/refunds/12", None),
            ("POST", "a.com", "/me/prod.git/git-receive-pack", Some(Ask)),
        ] {
            assert_eq!(exception(&entry, method, host, path, Capability::Fetch), expected, "{method} {host}{path}");
        }
        // Services take the address of a repository with and without `.git`.
        entry.exceptions = vec![rule(&[], "/me/prod.git/*", Ask), rule(&[], "/me/old", Never), rule(&[], "/me/*", Always)];
        for (path, expected) in [
            ("/me/prod.git/git-receive-pack", Ask),
            ("/me/prod/git-receive-pack", Ask),
            ("/me/prod/info/refs", Ask),
            ("/me/old.git/git-receive-pack", Never),
            ("/me/old/info/refs", Never),
            ("/me/older/git-receive-pack", Always),
        ] {
            assert_eq!(exception(&entry, "POST", "a.com", path, Capability::Push), Some(expected), "{path}");
        }
        // An order to delete that's hidden in something else needs a rule that says so.
        entry.exceptions = vec![rule(&["GET", "POST"], "/v1/*", Always), rule(&["POST"], "/v2/*/delete", Always), rule(&[], "/v3/*", Always)];
        for (method, path, capability, expected) in [
            ("GET", "/v1/a", Capability::Fetch, Some(Always)),
            ("GET", "/v1/a", Capability::Delete, None),
            ("POST", "/v2/a/delete", Capability::Delete, Some(Always)),
            ("DELETE", "/v3/a", Capability::Delete, Some(Always)),
            ("POST", "/v3/a", Capability::Delete, Some(Always)),
        ] {
            assert_eq!(exception(&entry, method, "a.com", path, capability), expected, "{method} {path}");
        }
    }

    #[test]
    fn values_in_bodies_need_permission() {
        let mut request = get("https://graph.example.com/", &[]);
        request.method = "POST".into();
        request.body = br#"{"t":"{{TOKEN}}","x":{"y":{"z":1}},"u":"{{other}}"}"#.to_vec();
        let mut entry = entry();
        assert!(prepare(&request, &entry, false).is_err());
        entry.in_body = true;
        assert_eq!(prepare(&request, &entry, false).unwrap().body, br#"{"t":"to ken&1","x":{"y":{"z":1}},"u":"{{other}}"}"#);
        request.body = br#"{"x":"{{other}}"}"#.to_vec();
        entry.in_body = false;
        assert!(prepare(&request, &entry, false).is_ok());
    }

    #[test]
    fn cleans_hosts() {
        for (typed, host) in [
            ("https://API.example.com/v1?x", "api.example.com"),
            (" *.example.com ", "*.example.com"),
            ("localhost:3000", "localhost:3000"),
            ("example.com:443", "example.com"),
            ("192.168.1.2:81", "192.168.1.2:81"),
        ] {
            assert_eq!(clean_host(typed).unwrap(), host);
        }
        for typed in ["", "*", "*.com.", "com", "*.localhost", "a b.com", "x@example.com", "*.*.com"] {
            assert!(clean_host(typed).is_err(), "{typed}");
        }
    }

    #[test]
    fn picks_from_json() {
        let body = br#"{"data":{"items":[{"token":"abc"}],"n":5,"empty":""}}"#;
        assert_eq!(pick(body, "data.items.0.token").unwrap(), "abc");
        assert_eq!(pick(body, "data.n").unwrap(), "5");
        assert!(pick(body, "data.empty").is_err() && pick(body, "data.items").is_err() && pick(body, "nope").is_err() && pick(b"x", "a").is_err());
    }
}
