//! Makes web requests on an agent's behalf. The agent writes placeholders and never receives the values.

use std::{collections::BTreeMap, io::Read, time::Duration};

use url::{Host, Url};

use crate::{
    Error, Result, bail,
    model::{Capability, Entry, Field},
    proto::{HttpAnswer, HttpRequest},
    redact::{redact, redact_text},
    template::{fill, percent_encoded},
};

const LARGEST_ANSWER: u64 = 20 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(60);

/// A request with its values filled in, ready to send.
pub struct Prepared {
    pub method: String,
    pub url: Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The host as it would appear in an entry's list.
    pub host: String,
    pub host_allowed: bool,
    fields: Vec<Field>,
    derived: Vec<String>,
}

pub fn capability(method: &str) -> Capability {
    if ["GET", "HEAD", "OPTIONS"].contains(&method.to_uppercase().as_str()) { Capability::Fetch } else { Capability::Send }
}

fn is_local(host: &str) -> bool {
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

fn allows(rule: &str, host: &str) -> bool {
    match rule.strip_prefix('*') {
        Some(suffix) => host.len() > suffix.len() && host.ends_with(suffix),
        None => rule == host,
    }
}

/// Everything about where a value may go is decided here, after placeholders are filled.
/// `in_body` allows values in the body even if the entry doesn't.
pub fn prepare(request: &HttpRequest, entry: &Entry, in_body: bool) -> Result<Prepared> {
    let fields = entry.usable_fields()?;
    let filled = fill(&request.url, &fields, false, percent_encoded)?;
    let mut derived = filled.derived;
    let url = Url::parse(&filled.text).map_err(|_| Error("That URL isn't valid.".into()))?;
    let name = url.host_str().ok_or_else(|| Error("That URL has no host.".into()))?;
    if !(url.scheme() == "https" || url.scheme() == "http" && is_local(name)) {
        bail!("Only https:// URLs are allowed, except on this computer.");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("Put the user and password in a header: Authorization: Basic {{{{basic USER:PASSWORD}}}}.");
    }
    let port = url.port().or((url.scheme() == "http").then_some(80));
    let host = format!("{name}{}", port.map(|p| format!(":{p}")).unwrap_or_default());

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
        let filled = fill(value, &fields, false, str::to_string)?;
        if filled.text.chars().any(char::is_control) {
            bail!("The header “{name}” has a line break.");
        }
        derived.extend(filled.derived);
        headers.push((name.clone(), filled.text));
    }
    let mut body = request.body.clone();
    if let Ok(text) = std::str::from_utf8(&body) {
        let filled = fill(text, &fields, true, str::to_string)?;
        if filled.changed {
            if !(entry.in_body || in_body) {
                bail!("“{}” doesn't allow values in the body of a request. Use a header, or ask the user to turn it on.", entry.name);
            }
            derived.extend(filled.derived);
            body = filled.text.into_bytes();
        }
    }
    Ok(Prepared { host_allowed: is_allowed(&entry.hosts, &host), method, url, headers, body, host, fields, derived })
}

/// The raw answer, before anything is hidden.
pub fn send(request: &Prepared) -> Result<HttpAnswer> {
    let config = ureq::Agent::config_builder()
        // A redirect could carry a key to another host, so the agent gets the 3xx answer instead.
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .allow_non_standard_methods(true)
        .timeout_global(Some(TIMEOUT))
        .user_agent("agent-key-vault")
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
        .build();
    let hide = |text: String| Error(redact_text(&format!("The request failed: {text}"), &request.fields, &request.derived));
    let mut builder = ureq::http::Request::builder().method(request.method.as_str()).uri(request.url.as_str());
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    let agent = ureq::Agent::new_with_config(config);
    // Some servers refuse a GET that has a body, even an empty one.
    let answer = if request.body.is_empty() {
        builder.body(()).map(|message| agent.run(message))
    } else {
        builder.body(request.body.as_slice()).map(|message| agent.run(message))
    };
    let answer = answer.map_err(|e| hide(e.to_string()))?.map_err(|e| hide(e.to_string()))?;
    let (parts, body) = answer.into_parts();
    let mut bytes = Vec::new();
    body.into_reader().take(LARGEST_ANSWER + 1).read_to_end(&mut bytes).map_err(|e| hide(e.to_string()))?;
    if bytes.len() as u64 > LARGEST_ANSWER {
        bail!("The answer is larger than 20 MB.");
    }
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in &parts.headers {
        let value = String::from_utf8_lossy(value.as_bytes());
        headers.entry(name.to_string()).and_modify(|v| *v = format!("{v}, {value}")).or_insert(value.into());
    }
    Ok(HttpAnswer { status: parts.status.as_u16(), headers, body: bytes })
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
        HttpRequest { method: "get".into(), url: url.into(), headers, body: vec![] }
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
