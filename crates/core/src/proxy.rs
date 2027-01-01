//! A web proxy that lives while one command runs. It reads what the command says to the hosts of some entries, so the
//! real values can go in there, and lets everything else through without looking.
//!
//! It only listens on this computer, and only to whoever has its password. The command trusts a certificate made for this
//! run, whose key is never written anywhere.

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::{ServerConfig, ServerConnection, StreamOwned, pki_types::PrivateKeyDer};
use url::Position;

use crate::{
    Error, Result, http,
    ipc::{self, Side},
    new_id,
    proto::{HttpRequest, Proxy, Upload},
};

const LARGEST_HEAD: usize = 64 * 1024;
/// A larger body goes through as it arrives, without looking for values in it.
pub const LARGEST_BODY: usize = 1024 * 1024;
/// Shorter answers say how long they are, because some programs want to know.
const SHORT_ANSWER: u64 = 64 * 1024;
const PIECE: usize = 32 * 1024;
const CONNECT_WAIT: Duration = Duration::from_secs(20);
/// How long an open connection can do nothing.
const IDLE: Duration = Duration::from_secs(5 * 60);
const USER: &str = "akv";

/// Who decides what happens with each request.
pub trait Service: Send + Sync + 'static {
    /// Whether to read what's said to this host. Without a port if it's the usual one.
    fn reads(&self, host: &str) -> bool;

    /// Whether everything else goes through too. A command in another computer has its own way out.
    fn lets_through(&self) -> bool {
        true
    }

    /// The way to whoever reads it, if it isn't this one.
    #[cfg(unix)]
    fn next(&self) -> Option<std::io::Result<ipc::Stream>> {
        None
    }

    fn answer(&self, request: HttpRequest, upload: Option<&mut dyn Read>, is_connected: &dyn Fn() -> bool) -> Answer;
}

pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Box<dyn Read + Send>,
}

impl Answer {
    /// Something the app says itself.
    pub fn text(status: u16, text: &str) -> Self {
        let text = format!("Agent Key Vault: {text}\n").into_bytes();
        let headers = [("Content-Type", "text/plain; charset=utf-8"), ("Agent-Key-Vault", "refused"), ("Content-Length", &text.len().to_string())];
        Answer { status, headers: headers.map(|(n, v)| (n.into(), v.into())).into(), body: Box::new(std::io::Cursor::new(text)) }
    }
}

/// Stops the proxy when it's dropped.
pub struct Running {
    pub proxy: Proxy,
    address: SocketAddr,
    is_over: Arc<AtomicBool>,
    open: Arc<Open>,
}

/// The connections there are, to close them when the command ends.
#[derive(Default)]
struct Open {
    streams: Mutex<HashMap<usize, TcpStream>>,
    last: AtomicUsize,
}

/// One of them, while it's in use.
struct Kept<'a>(&'a Open, usize);

impl Open {
    fn keep(&self, stream: &TcpStream) -> Option<Kept<'_>> {
        let id = self.last.fetch_add(1, Ordering::Relaxed);
        self.streams.lock().unwrap_or_else(PoisonError::into_inner).insert(id, stream.try_clone().ok()?);
        Some(Kept(self, id))
    }

    fn close(&self) {
        for (_, stream) in self.streams.lock().unwrap_or_else(PoisonError::into_inner).drain() {
            let _ = stream.shutdown(Shutdown::Both);
        }
    }
}

impl Drop for Kept<'_> {
    fn drop(&mut self) {
        self.0.streams.lock().unwrap_or_else(PoisonError::into_inner).remove(&self.1);
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.is_over.store(true, Ordering::Relaxed);
        self.open.close();
        // It's waiting for someone to connect.
        let _ = TcpStream::connect_timeout(&self.address, Duration::from_secs(1));
    }
}

struct Shared {
    service: Box<dyn Service>,
    password: String,
    issuer: Issuer<'static, KeyPair>,
    /// By host.
    certificates: Mutex<HashMap<String, Arc<ServerConfig>>>,
    is_over: Arc<AtomicBool>,
    open: Arc<Open>,
}

pub fn start(service: Box<dyn Service>) -> Result<Running> {
    start_with(service, new_id())
}

/// What a command uses in a computer that the vault is shared with. The app is in another one, and `connect` is the way to
/// its proxy, which does the reading: what goes to the hosts of the entries goes there as it is, still closed. The rest goes
/// out from here.
#[cfg(unix)]
pub fn pass_on(proxy: &Proxy, connect: impl Fn() -> std::io::Result<ipc::Stream> + Send + Sync + 'static) -> Result<Running> {
    struct Elsewhere<F>(crate::model::Entry, F);
    impl<F: Fn() -> std::io::Result<ipc::Stream> + Send + Sync + 'static> Service for Elsewhere<F> {
        fn reads(&self, host: &str) -> bool {
            http::is_for(&self.0, host)
        }

        fn next(&self) -> Option<std::io::Result<ipc::Stream>> {
            Some(self.1())
        }

        fn answer(&self, _: HttpRequest, _: Option<&mut dyn Read>, _: &dyn Fn() -> bool) -> Answer {
            Answer::text(502, "that's for the computer with the app.")
        }
    }
    let password = url::Url::parse(&proxy.url).ok().and_then(|url| url.password().map(String::from)).unwrap_or_default();
    let hosts = crate::model::Entry { hosts: proxy.hosts.clone(), ..Default::default() };
    let mut running = start_with(Box::new(Elsewhere(hosts, connect)), password)?;
    running.proxy.certificate.clone_from(&proxy.certificate);
    Ok(running)
}

fn start_with(service: Box<dyn Service>, password: String) -> Result<Running> {
    let failed = |e: &dyn std::fmt::Display| Error(format!("Couldn't start the proxy: {e}"));
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|e| failed(&e))?;
    let address = listener.local_addr().map_err(|e| failed(&e))?;

    let key = KeyPair::generate().map_err(|e| failed(&e))?;
    let mut params = CertificateParams::default();
    params.distinguished_name.push(DnType::CommonName, "Agent Key Vault, only for one command");
    params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    (params.not_before, params.not_after) = days(1, 365);
    let certificate = params.self_signed(&key).map_err(|e| failed(&e))?.pem();

    let is_over = Arc::new(AtomicBool::new(false));
    let proxy = Proxy { url: format!("http://{USER}:{password}@{address}"), certificate, ..Default::default() };
    let open = Arc::new(Open::default());
    let (issuer, certificates) = (Issuer::new(params, key), Mutex::default());
    let shared = Arc::new(Shared { service, password, issuer, certificates, is_over: is_over.clone(), open: open.clone() });
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            if shared.is_over.load(Ordering::Relaxed) {
                break;
            }
            let Ok(stream) = stream else { continue };
            let shared = shared.clone();
            std::thread::spawn(move || shared.connected(stream));
        }
    });
    Ok(Running { proxy, address, is_over, open })
}

/// The certificates this computer trusts and the proxy's, in one file, because most programs only take one.
pub fn trusted(certificate: &str) -> String {
    let mut all = String::from(certificate);
    for root in rustls_native_certs::load_native_certs().certs {
        let text = BASE64.encode(&root);
        let lines: Vec<_> = text.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).expect("base64")).collect();
        all += &format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"));
    }
    all
}

fn days(before: u64, after: u64) -> (time::OffsetDateTime, time::OffsetDateTime) {
    let now = time::OffsetDateTime::now_utc();
    (now - Duration::from_secs(before * 86400), now + Duration::from_secs(after * 86400))
}

impl Shared {
    fn connected(&self, stream: TcpStream) -> Option<()> {
        stream.set_read_timeout(Some(IDLE)).ok()?;
        stream.set_nodelay(true).ok()?;
        let _kept = self.open.keep(&stream)?;
        let mut reader = BufReader::new(stream);
        let mut head = read_head(&mut reader)?;
        // Some programs only say the password when they're asked for it.
        while !self.knows_password(&head) {
            let refusal = "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"Agent Key Vault\"\r\nContent-Length: 0\r\n\r\n";
            reader.get_mut().write_all(refusal.as_bytes()).ok()?;
            head = read_head(&mut reader)?;
        }
        if head.method != "CONNECT" {
            return self.plain(reader, head);
        }
        let (name, port) = head.target.rsplit_once(':')?;
        let port: u16 = port.parse().ok()?;
        let name = name.to_lowercase();
        let host = if port == 443 { name.clone() } else { format!("{name}:{port}") };
        let is_ours = self.service.reads(&host);
        #[cfg(unix)]
        if is_ours && let Some(next) = self.service.next() {
            let password = BASE64.encode(format!("{USER}:{}", self.password));
            let call = format!("CONNECT {} HTTP/1.1\r\nProxy-Authorization: Basic {password}\r\n\r\n", head.target);
            let Ok(next) = next.and_then(|mut next| next.write_all(call.as_bytes()).map(|_| next)) else {
                write_answer(reader.get_mut(), Answer::text(502, "lost the connection to the computer with the app."), false, true).ok()?;
                return None;
            };
            return self.join(reader, next);
        }
        if !is_ours && !self.service.lets_through() {
            return refuse(reader.get_mut());
        }
        // Before saying yes, so the command knows if there's nobody there.
        let other = if is_ours { None } else { Some(connect(name.trim_matches(['[', ']']), port)) };
        if let Some(Err(error)) = &other {
            write_answer(reader.get_mut(), Answer::text(502, &format!("couldn't connect to {host}: {error}")), false, true).ok()?;
            return None;
        }
        reader.get_mut().write_all(b"HTTP/1.1 200 Connection established\r\n\r\n").ok()?;
        match other {
            Some(other) => self.go_out(reader, other.ok()?),
            None => {
                let config = self.certificate(name.trim_matches(['[', ']']))?;
                let stream = reader.into_inner();
                let mut secure = BufReader::new(StreamOwned::new(ServerConnection::new(config).ok()?, stream));
                while self.next(&mut secure, &host)? {}
                secure.get_mut().conn.send_close_notify();
                let _ = secure.get_mut().flush();
                Some(())
            }
        }
    }

    fn knows_password(&self, head: &Head) -> bool {
        let expected = BASE64.encode(format!("{USER}:{}", self.password));
        head.header("proxy-authorization").and_then(|v| v.split_once(' ')).is_some_and(|(kind, value)| {
            let is_same = value.trim().len() == expected.len() && value.trim().bytes().zip(expected.bytes()).fold(0, |sum, (a, b)| sum | (a ^ b)) == 0;
            kind.eq_ignore_ascii_case("basic") && is_same
        })
    }

    /// A certificate for one host, that only the command trusts.
    fn certificate(&self, name: &str) -> Option<Arc<ServerConfig>> {
        let mut known = self.certificates.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(config) = known.get(name) {
            return Some(config.clone());
        }
        let key = KeyPair::generate().ok()?;
        let mut params = CertificateParams::new(vec![name.to_string()]).ok()?;
        params.distinguished_name = Default::default();
        params.distinguished_name.push(DnType::CommonName, name.chars().take(64).collect::<String>());
        params.use_authority_key_identifier_extension = true;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        (params.not_before, params.not_after) = days(1, 300);
        let certificate = params.signed_by(&key, &self.issuer).ok()?;
        let mut config = ServerConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
            .with_safe_default_protocol_versions()
            .ok()?
            .with_no_client_auth()
            .with_single_cert(vec![certificate.der().clone()], PrivateKeyDer::Pkcs8(key.serialize_der().into()))
            .ok()?;
        config.alpn_protocols = vec![b"http/1.1".into()];
        Some(known.entry(name.into()).or_insert(Arc::new(config)).clone())
    }

    /// Answers one request. Returns whether there can be another one after it.
    fn next(&self, stream: &mut BufReader<StreamOwned<ServerConnection, TcpStream>>, host: &str) -> Option<bool> {
        let head = read_head(stream)?;
        if head.header("upgrade").is_some() {
            let text = "WebSockets don't work with fake values. Run the command without --fake if it needs them.";
            write_answer(stream.get_mut(), Answer::text(501, text), false, true).ok()?;
            return None;
        }
        let is_last = head.is_old || head.header("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
        if head.header("expect").is_some_and(|v| v.eq_ignore_ascii_case("100-continue")) {
            stream.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n").and_then(|_| stream.get_mut().flush()).ok()?;
        }
        let size = head.header("content-length").and_then(|v| v.trim().parse::<u64>().ok());
        let is_chunked = head.header("transfer-encoding").is_some_and(|v| v.to_lowercase().contains("chunked"));
        let connection = stream.get_ref().sock.try_clone().ok()?;
        let mut body = Body { from: stream, left: if is_chunked { Left::Chunks } else { Left::Bytes(size.unwrap_or(0)) } };
        let mut start = Vec::new();
        body.by_ref().take(LARGEST_BODY as u64 + 1).read_to_end(&mut start).ok()?;

        // Tests have nobody to sign their certificates.
        let scheme = if cfg!(test) && host.starts_with("localhost:") { "http" } else { "https" };
        let mut request = HttpRequest { method: head.method.clone(), url: format!("{scheme}://{host}{}", head.target), ..Default::default() };
        for (name, value) in head.headers {
            if !HOP.contains(&name.to_lowercase().as_str()) {
                let glue = if name.eq_ignore_ascii_case("cookie") { "; " } else { ", " };
                request.headers.entry(name).and_modify(|v| *v = format!("{v}{glue}{value}")).or_insert(value);
            }
        }
        // Services don't take as long as people do to say yes, and some answers take a while.
        request.timeout = 10 * 60;
        let is_large = start.len() > LARGEST_BODY;
        // Whoever waits for an answer says nothing, except that it's leaving.
        let is_connected = || {
            let _ = connection.set_nonblocking(true);
            let seen = connection.peek(&mut [0]);
            let _ = connection.set_nonblocking(false);
            match seen {
                Ok(count) => count > 0 && is_large,
                Err(error) => error.kind() == std::io::ErrorKind::WouldBlock,
            }
        };
        let answer = if self.is_over.load(Ordering::Relaxed) {
            Answer::text(403, "the command this was for has ended.")
        } else if is_large {
            let most = (http::LOOKED_AT + 1 - start.len()) as u64;
            body.by_ref().take(most).read_to_end(&mut start).ok()?;
            let deletes = http::upload_deletes(&start, &request.headers);
            request.upload = Some(Upload { name: "a large body".into(), size: size.unwrap_or(u64::MAX), hash: String::new(), deletes });
            self.service.answer(request, Some(&mut start.as_slice().chain(&mut body)), &is_connected)
        } else {
            request.body = start;
            self.service.answer(request, None, &is_connected)
        };
        // Without reading it all, what's left would look like the next request.
        let is_last = is_last || !body.is_over();
        write_answer(stream.get_mut(), answer, head.method == "HEAD", is_last).ok()?;
        Some(!is_last)
    }
}

/// What's only between two computers and not for the service.
const HOP: [&str; 12] = [
    "host",
    "connection",
    "proxy-connection",
    "proxy-authorization",
    "keep-alive",
    "te",
    "trailer",
    "transfer-encoding",
    "content-length",
    "upgrade",
    "expect",
    // The answer has to be readable, to hide values in it.
    "accept-encoding",
];

struct Head {
    method: String,
    target: String,
    /// HTTP/1.0, which closes after each answer.
    is_old: bool,
    headers: Vec<(String, String)>,
}

impl Head {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, value)| value.as_str())
    }
}

fn read_head(stream: &mut impl BufRead) -> Option<Head> {
    let mut bytes = Vec::new();
    while !bytes.ends_with(b"\r\n\r\n") {
        let left = LARGEST_HEAD.checked_sub(bytes.len()).filter(|left| *left > 0)?;
        if stream.by_ref().take(left as u64).read_until(b'\n', &mut bytes).ok()? == 0 {
            return None;
        }
        // Some programs send an empty line after a body.
        if bytes == b"\r\n" {
            bytes.clear();
        }
    }
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut headers);
    request.parse(&bytes).ok()?.is_complete().then_some(())?;
    Some(Head {
        method: request.method?.into(),
        target: request.path?.into(),
        is_old: request.version == Some(0),
        headers: request.headers.iter().map(|h| (h.name.into(), String::from_utf8_lossy(h.value).into())).collect(),
    })
}

enum Left {
    Bytes(u64),
    /// Between two pieces.
    Chunks,
    Chunk(u64),
}

struct Body<'a, R> {
    from: &'a mut R,
    left: Left,
}

impl<R: BufRead> Body<'_, R> {
    fn is_over(&self) -> bool {
        matches!(self.left, Left::Bytes(0))
    }

    fn line(&mut self) -> std::io::Result<String> {
        let mut line = String::new();
        self.from.by_ref().take(4096).read_line(&mut line)?;
        if line.ends_with('\n') { Ok(line.trim().into()) } else { Err(std::io::ErrorKind::UnexpectedEof.into()) }
    }
}

impl<R: BufRead> Read for Body<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if let Left::Chunks = self.left {
            let line = self.line()?;
            let size = u64::from_str_radix(line.split(';').next().unwrap_or_default().trim(), 16).map_err(|_| std::io::ErrorKind::InvalidData)?;
            self.left = if size == 0 { Left::Bytes(0) } else { Left::Chunk(size) };
            // After the last piece there can be more headers.
            while size == 0 && !self.line()?.is_empty() {}
        }
        let (Left::Bytes(left) | Left::Chunk(left)) = &mut self.left else { return Ok(0) };
        if *left == 0 || buffer.is_empty() {
            return Ok(0);
        }
        let most = buffer.len().min((*left).try_into().unwrap_or(usize::MAX));
        let count = self.from.read(&mut buffer[..most])?;
        if count == 0 {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        *left -= count as u64;
        if let Left::Chunk(0) = self.left {
            self.line()?;
            self.left = Left::Chunks;
        }
        Ok(count)
    }
}

fn write_answer(to: &mut impl Write, mut answer: Answer, is_head: bool, is_last: bool) -> std::io::Result<()> {
    let has_body = !is_head && answer.status >= 200 && ![204, 304].contains(&answer.status);
    let size = answer.headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("content-length")).and_then(|(_, size)| size.trim().parse::<u64>().ok());
    // The rest goes out as it comes: some services answer little by little, and the person is reading it.
    let is_short = !has_body || size.is_some_and(|size| size <= SHORT_ANSWER);
    let mut start = Vec::new();
    if has_body && is_short {
        answer.body.read_to_end(&mut start)?;
    }
    let mut head = format!("HTTP/1.1 {} \r\n", answer.status);
    for (name, value) in &answer.headers {
        let name = name.to_lowercase();
        // Only an answer without a body can say how long it would have been.
        let is_size = name == "content-length" && is_head;
        if is_size || !["content-length", "transfer-encoding", "connection", "keep-alive", "alt-svc"].contains(&name.as_str()) {
            head += &format!("{name}: {}\r\n", value.replace(['\r', '\n'], " "));
        }
    }
    head += &match (has_body, is_short) {
        (false, _) => String::new(),
        (true, true) => format!("content-length: {}\r\n", start.len()),
        (true, false) => "transfer-encoding: chunked\r\n".into(),
    };
    if is_last {
        head += "connection: close\r\n";
    }
    to.write_all(head.as_bytes())?;
    to.write_all(b"\r\n")?;
    if is_short {
        to.write_all(&start)?;
        return to.flush();
    }
    to.flush()?;
    let mut piece = vec![0; PIECE];
    loop {
        let count = answer.body.read(&mut piece)?;
        if count == 0 {
            break;
        }
        to.write_all(format!("{count:x}\r\n").as_bytes())?;
        to.write_all(&piece[..count])?;
        to.write_all(b"\r\n")?;
        to.flush()?;
    }
    to.write_all(b"0\r\n\r\n")?;
    to.flush()
}

fn connect(name: &str, port: u16) -> std::io::Result<TcpStream> {
    let mut result = Err(std::io::ErrorKind::NotFound.into());
    for address in (name, port).to_socket_addrs()? {
        result = TcpStream::connect_timeout(&address, CONNECT_WAIT);
        if result.is_ok() {
            break;
        }
    }
    result
}

impl Shared {
    /// Some programs only use a proxy if it's also for `http://` addresses. Those go through as they are, without real values.
    fn plain(&self, mut reader: BufReader<TcpStream>, head: Head) -> Option<()> {
        if !self.service.lets_through() {
            return refuse(reader.get_mut());
        }
        let url = url::Url::parse(&head.target).ok().filter(|url| url.scheme() == "http");
        let Some((url, name)) = url.as_ref().and_then(|url| Some((url, url.host_str()?))) else {
            write_answer(reader.get_mut(), Answer::text(400, "that isn't an address."), false, true).ok()?;
            return None;
        };
        let mut other = match connect(name.trim_matches(['[', ']']), url.port_or_known_default()?) {
            Ok(other) => other,
            Err(error) => {
                write_answer(reader.get_mut(), Answer::text(502, &format!("couldn't connect to {name}: {error}")), false, true).ok()?;
                return None;
            }
        };
        // One request for each connection, because the next one could be for somewhere else.
        let mut text = format!("{} {} HTTP/1.1\r\nconnection: close\r\n", head.method, &url[Position::BeforePath..Position::AfterQuery]);
        for (name, value) in
            head.headers.iter().filter(|(name, _)| !["connection", "proxy-connection", "proxy-authorization"].contains(&name.to_lowercase().as_str()))
        {
            text += &format!("{name}: {value}\r\n");
        }
        other.write_all(format!("{text}\r\n").as_bytes()).ok()?;
        self.go_out(reader, other)
    }

    fn go_out(&self, reader: BufReader<TcpStream>, other: TcpStream) -> Option<()> {
        other.set_nodelay(true).ok()?;
        let _kept = self.open.keep(&other)?;
        self.join(reader, other)
    }

    /// Takes bytes from one to the other and back until both have finished.
    fn join(&self, from: BufReader<TcpStream>, mut other: impl Side) -> Option<()> {
        let early = from.buffer().to_vec();
        let stream = from.into_inner();
        stream.set_read_timeout(None).ok()?;
        if self.is_over.load(Ordering::Relaxed) {
            return None;
        }
        other.write_all(&early).ok()?;
        ipc::join(stream, other)
    }
}

/// The command is in another computer, and this is only the way to a few places.
fn refuse(stream: &mut TcpStream) -> Option<()> {
    write_answer(stream, Answer::text(403, "only requests to the hosts of its entries go through here."), false, true).ok()
}
