//! Runs a command with values in its environment and hides them in its output, or with fake ones. They come from entries,
//! and from links in a file or in the environment this was started with, such as the one that an agent gives its MCP servers.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::Path,
    process::{Command, Stdio},
    sync::mpsc::channel,
    time::Duration,
};

use akv_core::{
    Error, Result, bail, dotenv,
    model::{Field, FieldKind},
    proto::{Op, Proxy},
    proxy,
    redact::Redactor,
};

use crate::{Arguments, ask_with};

pub fn run(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut entries, mut env_files, mut as_files, mut command) = (vec![], vec![], vec![], vec![]);
    let mut is_fake = false;
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--" => {
                command = arguments.0.by_ref().collect();
                break;
            }
            "--fake" => is_fake = true,
            "-e" => entries.push(arguments.value("-e")?),
            "--env-file" => env_files.push(arguments.value("--env-file")?),
            "--file" => as_files.push(arguments.value("--file")?),
            other => bail!("Unknown option {other}. Put -- before the command."),
        }
    }
    let mut variables = BTreeMap::new();
    let mut references = Vec::new();
    // What a file says goes before what was already there, and the last file before the others.
    let mut said: BTreeMap<_, _> = std::env::vars_os().filter_map(|(n, v)| Some((n.into_string().ok()?, v.into_string().ok()?))).collect();
    said.retain(|_, value| value.starts_with("akv://"));
    for path in env_files {
        let text = std::fs::read_to_string(&path).map_err(|e| Error(format!("Couldn't read {path}: {e}")))?;
        said.extend(dotenv::parse(&text));
    }
    for (name, value) in said {
        match dotenv::reference(&name, &value) {
            Some(reference) => references.push(reference),
            None if value.starts_with("akv://") => bail!("{name} should look like akv://Entry/FIELD."),
            None => _ = variables.insert(name, value),
        }
    }
    if command.is_empty() {
        bail!("Usage: akv run -e ENTRY -- COMMAND");
    }
    if entries.is_empty() && references.is_empty() {
        bail!("Nothing says what the command needs: use -e ENTRY, --env-file FILE, or a link in its environment, such as KEY=akv://Entry/FIELD.");
    }
    let directory = std::env::current_dir()?.to_string_lossy().into_owned();
    let called = command.clone();
    let op = if is_fake { Op::Fake { entries, references, command, directory } } else { Op::Run { entries, references, command, directory } };
    // With fake values, the app stops listening when this connection ends.
    let (reply, _connection) = ask_with(op, wait, None)?;
    #[cfg(unix)]
    let (reply, _passing) = crate::share::bring_proxy(reply, &_connection)?;
    let command = called;
    let mut values = reply.values.unwrap_or_default();
    if let Some(message) = reply.message {
        eprintln!("akv: {message}");
    }

    let folder = tempfile::Builder::new().prefix("akv-").tempdir()?; // Only this user can open it. Deleted at the end.
    for name in &as_files {
        if !values.iter().any(|f| f.name == *name) {
            bail!("There's no field named {name}.");
        }
    }
    for field in &values {
        let value = if field.kind == FieldKind::File || as_files.contains(&field.name) { write(folder.path(), field)? } else { field.value.clone() };
        variables.insert(field.name.clone(), value);
    }
    if let Some(proxy) = reply.proxy {
        variables.extend(trusting(&proxy, folder.path())?);
        // Fake ones can be seen by anyone, and hiding them would only confuse.
        values.clear();
    }

    let mut child = program(&command[0]);
    child.args(&command[1..]).envs(&variables).stdout(Stdio::piped()).stderr(Stdio::piped());
    signals::prepare(&mut child);
    let mut child = child.spawn().map_err(|e| Error(format!("Couldn't run {}: {e}", command[0])))?;
    signals::pass_on(child.id());

    let (done, readers) = channel();
    let copy = |mut from: Box<dyn Read + Send>, mut to: Box<dyn Write + Send>| {
        let (done, mut redactor) = (done.clone(), Redactor::new(&values, &[]));
        std::thread::spawn(move || {
            let mut chunk = vec![0; 64 * 1024];
            while let Ok(count @ 1..) = from.read(&mut chunk) {
                let _ = to.write_all(&redactor.push(&chunk[..count])).and_then(|_| to.flush());
            }
            let _ = to.write_all(&redactor.finish()).and_then(|_| to.flush());
            let _ = done.send(());
        });
    };
    copy(Box::new(child.stdout.take().expect("piped")), Box::new(std::io::stdout()));
    copy(Box::new(child.stderr.take().expect("piped")), Box::new(std::io::stderr()));
    let status = child.wait()?;
    signals::pass_on(0);
    // Something left in the background may hold the output open; don't wait for it forever.
    for _ in 0..2 {
        let _ = readers.recv_timeout(Duration::from_secs(2));
    }
    drop(folder);
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return Ok(128 + signal as u8);
    }
    Ok(status.code().unwrap_or(1) as u8)
}

/// Puts a value in a file of its own and returns where. A certificate keeps its name, because some programs look at it.
fn write(folder: &Path, field: &Field) -> Result<String> {
    let name = Path::new(&field.file).file_name().map_or_else(|| field.name.clone().into(), ToOwned::to_owned);
    let folder = folder.join(&field.name);
    std::fs::create_dir_all(&folder)?;
    let path = folder.join(name);
    std::fs::write(&path, field.bytes())?;
    // SSH refuses private keys that others could read.
    #[cfg(unix)]
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    Ok(path.to_string_lossy().into_owned())
}

/// What makes programs send their web requests through the app, and trust it. Each one has its own way.
fn trusting(proxy: &Proxy, folder: &Path) -> Result<BTreeMap<String, String>> {
    let (all, only) = (folder.join("certificates.pem"), folder.join("certificate.pem"));
    std::fs::write(&all, proxy::trusted(&proxy.certificate))?;
    std::fs::write(&only, &proxy.certificate)?;
    let (all, only) = (all.to_string_lossy().into_owned(), only.to_string_lossy().into_owned());
    let mut variables = BTreeMap::new();
    // Ruby looks at the second one also for https.
    for name in ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"] {
        variables.insert(name.to_string(), proxy.url.clone());
    }
    for name in ["NO_PROXY", "no_proxy"] {
        variables.insert(name.into(), "localhost,127.0.0.1,::1".into());
    }
    variables.insert("NODE_USE_ENV_PROXY".into(), "1".into());
    variables.insert("NODE_EXTRA_CA_CERTS".into(), only);
    for name in ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "GIT_SSL_CAINFO", "AWS_CA_BUNDLE", "DENO_CERT", "CARGO_HTTP_CAINFO", "PIP_CERT"] {
        variables.insert(name.into(), all.clone());
    }
    Ok(variables)
}

#[cfg(not(windows))]
fn program(name: &str) -> Command {
    Command::new(name)
}

/// Finds scripts such as `npm.cmd`, which Windows only finds from a shell.
#[cfg(windows)]
fn program(name: &str) -> Command {
    Command::new(which::which(name).unwrap_or_else(|_| name.into()))
}

/// Ctrl-C reaches the command directly. Stay alive to clean up, and pass on requests to stop.
#[cfg(unix)]
mod signals {
    use std::{
        os::unix::process::CommandExt,
        process::Command,
        sync::atomic::{AtomicI32, Ordering},
    };

    static CHILD: AtomicI32 = AtomicI32::new(0);
    const SIGNALS: [i32; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

    extern "C" fn forward(signal: i32) {
        let child = CHILD.load(Ordering::Relaxed);
        if child > 0 {
            // SAFETY: `kill` is allowed in a signal handler.
            unsafe { libc::kill(child, signal) };
        }
    }

    pub fn prepare(command: &mut Command) {
        // SAFETY: `signal` is allowed between fork and exec, and the handler only makes one safe call.
        unsafe {
            command.pre_exec(|| {
                for signal in SIGNALS {
                    libc::signal(signal, libc::SIG_DFL);
                }
                Ok(())
            });
            libc::signal(libc::SIGINT, libc::SIG_IGN);
            libc::signal(libc::SIGTERM, forward as *const () as libc::sighandler_t);
            libc::signal(libc::SIGHUP, forward as *const () as libc::sighandler_t);
        }
    }

    pub fn pass_on(child: u32) {
        CHILD.store(child as i32, Ordering::Relaxed);
    }
}

#[cfg(not(unix))]
mod signals {
    pub fn prepare(_: &mut std::process::Command) {}
    pub fn pass_on(_: u32) {}
}
