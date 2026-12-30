//! `akv http`: web requests, with files of any size.

use std::{
    collections::BTreeMap,
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
};

use akv_core::{
    Error, Result, bail,
    http::{LOOKED_AT, hex, pair_deletes, upload_deletes},
    ipc,
    proto::{HttpRequest, Op, Upload},
};
use sha2::{Digest, Sha256};

use crate::{Arguments, ask_with, read_input};

/// Larger ones go through as they are, without looking for placeholders in them.
const LARGEST_BODY: usize = 1024 * 1024;
/// How long to wait for an answer to start, in seconds.
const PATIENCE: u64 = 300;

/// What a request takes with it.
#[derive(Default)]
struct Sent {
    body: Vec<u8>,
    /// Instead of the body.
    file: Option<std::fs::File>,
    name: String,
    /// Whether it's an order to delete something, if that's already known.
    deletes: Option<bool>,
}

pub fn http(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut positional, mut show_head, mut output, mut form) = (Vec::new(), false, None, Vec::new());
    let mut request = HttpRequest { timeout: PATIENCE, ..Default::default() };
    let (mut save, mut sent) = (BTreeMap::new(), Sent::default());
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "-H" => {
                let header = arguments.value("-H")?;
                let (name, value) = header.split_once(':').ok_or_else(|| Error("-H needs 'Name: value'.".into()))?;
                request.headers.insert(name.trim().into(), value.trim().into());
            }
            "-d" => sent = body(&arguments.value("-d")?)?,
            "-F" => form.push(arguments.value("-F")?),
            "-o" => output = Some(arguments.value("-o")?).filter(|path| !["-", "/dev/stdout"].contains(&path.as_str())).map(PathBuf::from),
            "--timeout" => {
                let seconds = arguments.value("--timeout")?.parse::<u64>().ok().filter(|s| (1..=3600).contains(s));
                request.timeout = seconds.ok_or_else(|| Error("--timeout needs a number of seconds, up to 3600.".into()))?;
            }
            "--save" => {
                let pair = arguments.value("--save")?;
                let (field, path) = pair.split_once('=').ok_or_else(|| Error("--save needs FIELD=path.in.json.".into()))?;
                save.insert(field.into(), path.into());
            }
            "-i" => show_head = true,
            option if option.starts_with('-') => bail!("Unknown option {option}."),
            _ => positional.push(argument),
        }
    }
    let [entry, method, url] = <[String; 3]>::try_from(positional).map_err(|_| Error("Usage: akv http ENTRY METHOD URL".into()))?;
    (request.method, request.url) = (method, url);
    if !form.is_empty() {
        if !sent.body.is_empty() || sent.file.is_some() {
            bail!("Use -d or -F, not both.");
        }
        let boundary = format!("akv-{}", akv_core::new_id());
        sent = multipart(&form, &boundary)?;
        request.headers.insert("Content-Type".into(), format!("multipart/form-data; boundary={boundary}"));
    }
    request.body = sent.body;
    if let Some(file) = &mut sent.file {
        let (size, hash, start) = look_at(file)?;
        let deletes = sent.deletes.unwrap_or_else(|| upload_deletes(&start, &request.headers));
        request.upload = Some(Upload { name: sent.name, size, hash, deletes });
    }
    // Before asking for anything: a request may not be worth repeating.
    let target = output.map(|path| Target::new(&path)).transpose()?;
    let stream = save.is_empty();
    let (reply, connection) = ask_with(Op::Http { entry, request, save, stream }, wait, sent.file.as_mut())?;
    let Some(answer) = reply.http else { bail!("The app sent no answer.") };
    let mut screen = std::io::stdout().lock();
    if show_head {
        writeln!(screen, "HTTP {}", answer.status)?;
        for (name, value) in &answer.headers {
            writeln!(screen, "{name}: {value}")?;
        }
        writeln!(screen)?;
    }
    let mut body: Box<dyn Read> = if reply.has_more { Box::new(ipc::receive(&connection)) } else { Box::new(&answer.body[..]) };
    match target.filter(|_| answer.status < 400) {
        Some(target) => {
            let name = target.name.clone();
            let size = target.save(&mut body)?;
            eprintln!("akv: saved {size} bytes in {name}");
        }
        None => {
            let mut chunk = vec![0; 64 * 1024];
            loop {
                match body.read(&mut chunk) {
                    Ok(0) => break,
                    // Some answers come little by little, and whoever reads them wants to see it.
                    Ok(count) => screen.write_all(&chunk[..count]).and_then(|_| screen.flush())?,
                    Err(error) => bail!("The answer was cut off: {error}"),
                }
            }
        }
    }
    screen.flush()?;
    if let Some(message) = reply.message {
        eprintln!("\nakv: {message}");
    }
    if answer.status >= 400 {
        eprintln!("\nakv: the server answered {}", answer.status);
        return Ok(22);
    }
    Ok(0)
}

/// Where an answer goes. Half a file is worse than none, so it only gets its name once it's whole.
struct Target {
    /// As it was written.
    name: String,
    /// Where the links go.
    path: PathBuf,
}

impl Target {
    /// Finds out if it can be saved there.
    fn new(path: &Path) -> Result<Self> {
        let mut target = Target { name: path.display().to_string(), path: path.into() };
        // A link stays a link, even if there's nothing yet where it goes. `/dev/stdout` is one that goes nowhere.
        let is_file = std::fs::metadata(path).map_or(true, |m| m.is_file() || m.is_dir());
        for _ in 0..if is_file { 8 } else { 0 } {
            let Ok(next) = std::fs::read_link(&target.path) else { break };
            target.path = target.folder().join(next);
        }
        match std::fs::metadata(&target.path) {
            Ok(known) if known.is_dir() => bail!("{} is a folder.", target.name),
            Ok(known) if !known.is_file() => drop(target.other()?),
            _ => drop(target.temporary()?),
        }
        Ok(target)
    }

    fn folder(&self) -> &Path {
        self.path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."))
    }

    fn failed(&self, error: std::io::Error) -> Error {
        Error(format!("Couldn't save {}: {error}", self.name))
    }

    /// Something that isn't a file, such as `/dev/null`.
    fn other(&self) -> Result<std::fs::File> {
        std::fs::OpenOptions::new().write(true).open(&self.path).map_err(|e| self.failed(e))
    }

    fn temporary(&self) -> Result<tempfile::NamedTempFile> {
        let mut builder = tempfile::Builder::new();
        builder.prefix(".akv-");
        // Like any other new file. Temporary ones are only for this user.
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o666));
        builder.tempfile_in(self.folder()).map_err(|e| self.failed(e))
    }

    fn save(self, body: &mut dyn Read) -> Result<u64> {
        let cut = |e: std::io::Error| Error(format!("The answer was cut off, so nothing was saved: {e}"));
        let known = std::fs::metadata(&self.path).ok();
        if known.as_ref().is_some_and(|m| !m.is_file()) {
            return std::io::copy(body, &mut self.other()?).map_err(cut);
        }
        let mut file = self.temporary()?;
        // On Windows the only one there is says nobody can write in it.
        if let Some(known) = known.filter(|_| cfg!(unix)) {
            file.as_file().set_permissions(known.permissions()).map_err(|e| self.failed(e))?;
        }
        let size = std::io::copy(body, &mut file).map_err(cut)?;
        file.persist(&self.path).map_err(|e| self.failed(e.error))?;
        Ok(size)
    }
}

fn open(path: &str) -> Result<std::fs::File> {
    std::fs::File::open(path).map_err(|e| Error(format!("Couldn't read {path}: {e}")))
}

fn name_of(path: &str) -> String {
    Path::new(path).file_name().map_or_else(|| path.into(), |n| n.to_string_lossy().into_owned())
}

/// `DATA`, `@FILE` or `@-`.
fn body(data: &str) -> Result<Sent> {
    let (bytes, name) = match data.strip_prefix('@') {
        None => return Ok(Sent { body: data.into(), ..Default::default() }),
        Some("-") => (read_input()?, "standard input".to_string()),
        Some(path) => {
            let mut file = open(path)?;
            if file.metadata()?.len() > LARGEST_BODY as u64 {
                return Ok(Sent { file: Some(file), name: name_of(path), ..Default::default() });
            }
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            (bytes, name_of(path))
        }
    };
    if bytes.len() <= LARGEST_BODY {
        return Ok(Sent { body: bytes, ..Default::default() });
    }
    let mut file = tempfile::tempfile()?;
    file.write_all(&bytes)?;
    Ok(Sent { file: Some(file), name, ..Default::default() })
}

/// The size of a file, its hash and how it starts. All from the same look, because it could change after it.
fn look_at(file: &mut std::fs::File) -> Result<(u64, String, Vec<u8>)> {
    let (mut size, mut hash, mut start) = (0, Sha256::new(), Vec::new());
    file.rewind()?;
    let mut chunk = vec![0; 1024 * 1024];
    loop {
        let count = file.read(&mut chunk)?;
        if count == 0 {
            break;
        }
        size += count as u64;
        hash.update(&chunk[..count]);
        start.extend(&chunk[..count.min(LOOKED_AT + 1 - start.len())]);
    }
    file.rewind()?;
    Ok((size, hex(&hash.finalize()), start))
}

/// The form a browser would send: `name=value`, `name=@photo.png` or `name=@data;type=text/csv`.
fn multipart(parts: &[String], boundary: &str) -> Result<Sent> {
    let mut whole = tempfile::tempfile()?;
    let (mut names, mut has_placeholder, mut deletes) = (Vec::new(), false, false);
    let quoted = |text: &str| text.replace('"', "%22").replace(['\r', '\n'], " ");
    for part in parts {
        let (name, value) = part.split_once('=').ok_or_else(|| Error("-F needs name=value or name=@FILE.".into()))?;
        write!(whole, "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"", quoted(name))?;
        match value.strip_prefix('@') {
            Some(path) => {
                let (path, kind) = path.split_once(";type=").map_or_else(|| (path, kind_of(path)), |(path, kind)| (path, kind));
                let file_name = name_of(path);
                write!(whole, "; filename=\"{}\"\r\nContent-Type: {}\r\n\r\n", quoted(&file_name), quoted(kind))?;
                std::io::copy(&mut open(path)?, &mut whole)?;
                names.push(file_name);
            }
            None => {
                has_placeholder |= value.contains("{{");
                deletes |= pair_deletes(name, value);
                write!(whole, "\r\n\r\n{value}")?;
            }
        }
        write!(whole, "\r\n")?;
    }
    write!(whole, "--{boundary}--\r\n")?;
    if names.is_empty() {
        let mut body = Vec::new();
        whole.rewind()?;
        whole.read_to_end(&mut body)?;
        return Ok(Sent { body, ..Default::default() });
    }
    if has_placeholder {
        bail!("A form with files can't have placeholders in it. Put the value in a header or the URL.");
    }
    Ok(Sent { file: Some(whole), name: names.join(", "), deletes: Some(deletes), ..Default::default() })
}

fn kind_of(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or_default().to_lowercase().as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "pdf" => "application/pdf",
        "json" => "application/json",
        "jsonl" => "application/jsonl",
        "zip" => "application/zip",
        "csv" => "text/csv",
        "txt" | "md" => "text/plain",
        "html" => "text/html",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "ogg" => "audio/ogg",
        "mp4" => "video/mp4",
        "mov" => "video/quicktime",
        "webm" => "video/webm",
        _ => "application/octet-stream",
    }
}
