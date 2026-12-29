//! Runs a command with values in its environment and hides them in its output.

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    process::{Command, Stdio},
    sync::mpsc::channel,
    time::Duration,
};

use akv_core::{Error, Result, bail, dotenv, proto::Op, redact::Redactor};

use crate::{Arguments, ask};

pub fn run(mut arguments: Arguments, wait: u64) -> Result<u8> {
    let (mut entries, mut env_files, mut as_files, mut command) = (vec![], vec![], vec![], vec![]);
    while let Some(argument) = arguments.next() {
        match argument.as_str() {
            "--" => {
                command = arguments.0.by_ref().collect();
                break;
            }
            "-e" => entries.push(arguments.value("-e")?),
            "--env-file" => env_files.push(arguments.value("--env-file")?),
            "--file" => as_files.push(arguments.value("--file")?),
            other => bail!("Unknown option {other}. Put -- before the command."),
        }
    }
    let mut variables = BTreeMap::new();
    let mut references = Vec::new();
    for path in env_files {
        let text = std::fs::read_to_string(&path).map_err(|e| Error(format!("Couldn't read {path}: {e}")))?;
        for (name, value) in dotenv::parse(&text) {
            match dotenv::reference(&name, &value) {
                Some(reference) => references.push(reference),
                None if value.starts_with("akv://") => bail!("{name} should look like akv://Entry/FIELD."),
                None => _ = variables.insert(name, value),
            }
        }
    }
    if command.is_empty() || (entries.is_empty() && references.is_empty()) {
        bail!("Usage: akv run -e ENTRY -- COMMAND");
    }
    let directory = std::env::current_dir()?.to_string_lossy().into_owned();
    let values = ask(Op::Run { entries, references, command: command.clone(), directory }, wait)?.values.unwrap_or_default();

    variables.extend(values.iter().map(|f| (f.name.clone(), f.value.clone())));
    let folder = tempfile::Builder::new().prefix("akv-").tempdir()?; // Only this user can open it. Deleted at the end.
    for name in as_files {
        let field = values.iter().find(|f| f.name == name).ok_or_else(|| Error(format!("There's no field named {name}.")))?;
        let path = folder.path().join(&name);
        std::fs::write(&path, &field.value)?;
        variables.insert(name, path.to_string_lossy().into_owned());
    }

    let mut child = program(&command[0]);
    child.args(&command[1..]).envs(&variables).stdout(Stdio::piped()).stderr(Stdio::piped());
    signals::prepare(&mut child);
    let mut child = child.spawn().map_err(|e| Error(format!("Couldn't run {}: {e}", command[0])))?;
    signals::pass_on(child.id());

    let (done, readers) = channel();
    let mut copy = |mut from: Box<dyn Read + Send>, mut to: Box<dyn Write + Send>| {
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
