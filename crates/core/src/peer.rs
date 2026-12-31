//! Works out who is on the other end of a connection.

use std::path::Path;

use serde::{Deserialize, Serialize};
use sysinfo::{Pid, Process, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::{
    Result, bail,
    ipc::Stream,
    proof::{ANTHROPIC, OPENAI, Program, Publisher, ZED},
};

/// Accepts only the `akv` tool that came with the app.
///
/// On macOS this compares the code signature of the running program, and the hardened runtime keeps
/// other programs from injecting code into it. On Linux and Windows it compares the program file,
/// which a determined program running as the same user can get around.
pub struct Verifier {
    tool: platform::Identity,
}

impl Verifier {
    pub fn new(tool: &Path) -> Result<Self> {
        Ok(Verifier { tool: platform::identity(tool)? })
    }

    pub fn accepts(&self, stream: &Stream) -> bool {
        platform::matches(stream, &self.tool)
    }
}

/// The process on the other end.
pub fn pid(stream: &Stream) -> Option<u32> {
    platform::pid(stream)
}

/// What the programs of each agent are called, its name, and who signs it if that proves anything.
pub(crate) const AGENTS: [(&str, &str, Option<&Publisher>); 15] = [
    ("claude", "Claude Code", Some(&ANTHROPIC)),
    ("codex", "Codex", Some(&OPENAI)),
    ("cursor", "Cursor", None),
    ("cursor-agent", "Cursor", None),
    ("opencode", "OpenCode", None),
    ("gemini", "Gemini", None),
    ("gemini-cli", "Gemini", None),
    ("copilot", "Copilot", None),
    ("aider", "Aider", None),
    ("goose", "Goose", None),
    ("amp", "Amp", None),
    ("windsurf", "Windsurf", None),
    ("zed", "Zed", if cfg!(any(target_os = "macos", windows)) { Some(&ZED) } else { None }),
    ("visual studio code", "VS Code", None),
    ("microsoft vs code", "VS Code", None),
];

/// Added to the name of an agent that could have been checked and wasn't who it said. It's another agent to everyone
/// else, so what the real one may do isn't for it.
const UNVERIFIED: &str = " (unverified)";
/// Added to the name of another computer, so that nothing in this one can be called the same.
const AWAY: &str = " (another computer)";
/// What something that isn't an agent is called when there's no better name.
const SCRIPT: &str = "Script";
const SHELLS: [&str; 9] = ["zsh", "bash", "sh", "dash", "fish", "cmd", "powershell", "pwsh", "nu"];
/// Programs that only run what others write.
const RUNTIMES: [&str; 9] = ["node", "nodejs", "bun", "deno", "python", "ruby", "perl", "java", "php"];

/// How sure it is that an agent is the one it's called like.
#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    /// The program is signed by the company that makes the agent, and can't be made to run anything else.
    Verified,
    /// The person said it's this program, for as long as it's open.
    Confirmed,
    /// Its signature should prove it, and it doesn't.
    Doubtful,
    /// Its signature can't prove it, so it's only what it's called.
    Guess,
    /// It's in a server the person shares the vault with. Nobody can tell from here which program it is.
    Remote,
    /// It isn't an agent. It's just the name of a program, or of any other called like it.
    Unknown,
}

/// A program that the person says is an agent.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct Added {
    pub name: String,
    pub file: String,
}

/// Who is asking.
#[derive(Clone, Debug, PartialEq)]
pub struct Agent {
    pub name: String,
    pub trust: Trust,
    /// What the person would recognize as its program, or nothing.
    pub file: String,
    /// The exact program that's running, unless it can't be told for sure.
    pub program: Option<Program>,
}

/// The agent that `agent` said it was, if it couldn't be confirmed.
pub fn claimed(agent: &str) -> Option<&str> {
    agent.strip_suffix(UNVERIFIED)
}

/// What it's called when it can't be confirmed.
pub fn unverified(agent: &str) -> String {
    if agent.ends_with(UNVERIFIED) { agent.into() } else { format!("{agent}{UNVERIFIED}") }
}

/// What everyone who asks from a server is called.
pub fn away(host: &str) -> String {
    format!("{host}{AWAY}")
}

pub fn is_away(agent: &str) -> bool {
    agent.ends_with(AWAY)
}

/// The most that can be known about whoever has this name.
pub fn best_trust(agent: &str, added: &[Added]) -> Trust {
    match AGENTS.iter().find(|(_, name, _)| *name == agent) {
        None if is_away(agent) => Trust::Remote,
        Some((.., Some(_))) => Trust::Verified,
        Some(_) => Trust::Guess,
        None if claimed(agent).is_some() || added.iter().any(|a| a.name == agent) => Trust::Guess,
        None => Trust::Unknown,
    }
}

pub fn known_agents() -> Vec<String> {
    let mut names: Vec<_> = AGENTS.iter().map(|(_, name, _)| name.to_string()).collect();
    names.dedup();
    names
}

/// Fails if an agent of the person's own can't be called like this.
pub fn check_name(name: &str) -> Result<()> {
    let is = |other: &str| other.eq_ignore_ascii_case(name);
    if name.is_empty() || name.chars().count() > 40 || name.contains('/') {
        bail!("Give it a short name without slashes.");
    }
    if is(SCRIPT) || is("Everyone") || claimed(name).is_some() || is_away(name) || AGENTS.iter().any(|(_, agent, publisher)| publisher.is_some() && is(agent)) {
        bail!("Choose another name. The app uses that one.");
    }
    Ok(())
}

/// One of the programs that led to `akv`.
#[derive(Clone, Debug, Default)]
struct Ancestor {
    file: String,
    /// How it was started: its name, and the script it runs if there is one.
    script: Vec<String>,
    /// Nothing if it isn't certain that it started the next one.
    program: Option<Program>,
    /// By whoever makes the agent it's called like.
    is_signed: bool,
}

/// The program on the other end, and the ones that led to it, from the closest one.
#[derive(Clone, Debug, Default)]
pub struct Peer {
    program: Option<Program>,
    ancestors: Vec<Ancestor>,
}

impl Peer {
    pub fn of(stream: &Stream) -> Self {
        let mut found = Vec::new();
        let (Some(pid), Ok(mut system)) = (platform::pid(stream).map(Pid::from_u32), System::new()) else { return Peer::default() };
        let wanted = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always);
        let look = |system: &mut System, pid: Pid| system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, wanted);
        look(&mut system, pid);
        let (own, mut next) = system.process(pid).map_or((None, None), |process| (Program::of(process), process.parent()));
        let mut child = own;
        // Once a program isn't the one that started the next, nothing above it proves anything.
        let mut is_certain = true;
        while let Some(pid) = next.filter(|pid| pid.as_u32() > 1 && found.len() < 16) {
            look(&mut system, pid);
            let Some(process) = system.process(pid) else { break };
            let parent = Program::of(process);
            is_certain &= child.zip(parent).is_some_and(|(child, parent)| child.was_started_by(&parent));
            let program = parent.filter(|_| is_certain);
            let file = process.exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            // The program itself, not something it runs.
            let publisher = known(&file).and_then(|(_, publisher)| publisher);
            let is_signed = publisher.zip(program).is_some_and(|(publisher, program)| program.is_from(publisher, process));
            found.push(Ancestor { script: script_of(process), file, program, is_signed });
            if is_signed {
                break;
            }
            (child, next) = (parent, process.parent().filter(|next| *next != pid));
        }
        Peer { program: own, ancestors: found }
    }

    pub(crate) fn program(&self) -> Option<Program> {
        self.program
    }

    /// The one that started it, if that's certain.
    pub(crate) fn parent(&self) -> Option<Program> {
        self.ancestors.first()?.program
    }

    /// The closest one that is an agent. One that isn't who it says could be just a folder with that name, so the real one
    /// can still be further up. `added` are the ones the person has told us about.
    pub fn agent(&self, added: &[Added]) -> Agent {
        let (mut claim, mut fallback, mut script) = (None, None, None);
        for (index, ancestor) in self.ancestors.iter().enumerate() {
            let is_direct = index == 0;
            let found = |name: &str, trust| Agent { name: name.into(), trust, file: ancestor.place(), program: ancestor.program };
            let paths = || std::iter::once(&ancestor.file).chain(&ancestor.script);
            let agent = paths().find_map(|path| known(path));
            // `~/code/goose/build.sh` isn't Goose if a real agent runs it.
            let is_just_a_folder = !paths().any(|path| path.rsplit(['/', '\\']).next().and_then(known).is_some());
            match agent {
                Some((name, Some(publisher))) if ancestor.is_signed && (is_direct || !publisher.is_editor) => return found(name, Trust::Verified),
                _ if claim.is_some() => continue,
                _ => {}
            }
            if let Some(added) = added.iter().find(|a| ancestor.is_at(&a.file)) {
                return found(&added.name, Trust::Guess);
            }
            match agent {
                Some((name, _)) if ancestor.is_signed => return found(name, Trust::Guess),
                Some((name, None)) if is_just_a_folder => claim = Some(found(name, Trust::Guess)),
                Some((name, Some(_))) => claim = Some(found(&format!("{name}{UNVERIFIED}"), Trust::Doubtful)),
                Some((name, None)) => return found(name, Trust::Guess),
                None => {}
            }
            let name = name_of(&ancestor.file);
            let dull = ["", "login", "env", "launchd", "systemd", "init", "explorer", "akv", "git", "ssh", "ssh-keygen"];
            if fallback.is_none() && !dull.contains(&name.to_lowercase().as_str()) && !is_one_of(&name, &SHELLS) {
                // What the person allowed to those isn't for a file that's called the same.
                let is_taken = claimed(&name).is_some() || is_away(&name);
                fallback = Some(found(if is_taken { SCRIPT } else { &name }, Trust::Unknown));
            }
            // At least the person can see which one it is.
            if script.is_none() && is_one_of(&name, &SHELLS) && ancestor.place() != ancestor.file {
                script = Some(found(SCRIPT, Trust::Unknown));
            }
        }
        claim.or(fallback).or(script).unwrap_or_else(|| Agent { name: SCRIPT.into(), trust: Trust::Unknown, file: String::new(), program: None })
    }

    /// Someone for a test. `is_signed` is what the real check would say.
    #[cfg(test)]
    pub fn fake(file: &str, program: Option<Program>, is_signed: bool) -> Self {
        Peer { program: None, ancestors: vec![Ancestor { file: file.into(), script: vec![], program, is_signed }] }
    }

    #[cfg(test)]
    pub fn running(self, program: Program) -> Self {
        Peer { program: Some(program), ..self }
    }
}

impl Ancestor {
    fn place(&self) -> String {
        place_of(&self.file, &self.script)
    }

    /// Whether it's what the person chose, also through a link.
    fn is_at(&self, file: &str) -> bool {
        let place = self.place();
        place == file || std::fs::canonicalize(&place).is_ok_and(|place| std::fs::canonicalize(file).is_ok_and(|file| file == place))
    }
}

fn name_of(file: &str) -> String {
    Path::new(file).file_stem().unwrap_or_default().to_string_lossy().into_owned()
}

/// Also with a version, such as `python3.14`.
fn is_one_of(name: &str, names: &[&str]) -> bool {
    names.contains(&name.to_lowercase().trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
}

/// How a program was started, and the script it runs, such as `node --some-option /path/to/agent`.
pub(crate) fn script_of(process: &Process) -> Vec<String> {
    let mut line = process.cmd().iter().take(10).map(|a| a.to_string_lossy().into_owned());
    let mut found: Vec<_> = line.next().into_iter().collect();
    for argument in line {
        // What comes after `-c` or `-e` is code.
        if argument.starts_with('-') && !argument.starts_with("--") && argument.contains(['c', 'e']) {
            break;
        }
        if !argument.starts_with('-') {
            found.push(argument);
            break;
        }
    }
    found
}

/// What the person would recognize: the script instead of what runs it, and the app instead of what's inside.
pub(crate) fn place_of(file: &str, script: &[String]) -> String {
    let name = name_of(file);
    if (is_one_of(&name, &RUNTIMES) || is_one_of(&name, &SHELLS))
        && let Some(script) = script.get(1).filter(|path| Path::new(path).has_root())
    {
        return script.clone();
    }
    let end = file.find(".app/").filter(|_| cfg!(target_os = "macos"));
    file[..end.map_or(file.len(), |end| end + 4)].into()
}

/// Whether it only runs what others write, so its own signature is worth nothing.
pub(crate) fn is_script(file: &Path) -> bool {
    use std::io::Read;
    let mut start = [0; 2];
    let has_runner = std::fs::File::open(file).and_then(|mut f| f.read_exact(&mut start)).is_ok() && start == *b"#!";
    let kinds = ["js", "mjs", "cjs", "ts", "py", "rb", "pl", "php", "jar", "sh", "cmd", "bat", "ps1"];
    let name = name_of(&file.to_string_lossy());
    has_runner
        || file.extension().is_some_and(|e| kinds.iter().any(|kind| e.eq_ignore_ascii_case(kind)))
        || is_one_of(&name, &RUNTIMES)
        || is_one_of(&name, &SHELLS)
}

/// The closest to the end of the path wins: `~/codex/node_modules/…/claude` is Claude Code.
pub(crate) fn known(path: &str) -> Option<(&'static str, Option<&'static Publisher>)> {
    path.to_lowercase().trim_end_matches(" (deleted)").rsplit(['/', '\\']).find_map(|part| {
        let part = [".app", ".exe", ".js", ".mjs", ".cmd"].iter().find_map(|e| part.strip_suffix(e)).unwrap_or(part).trim();
        AGENTS.iter().find(|(key, name, _)| *key == part || name.to_lowercase() == part).map(|(_, name, publisher)| (*name, *publisher))
    })
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{ffi::c_void, os::fd::AsRawFd, path::Path};

    use core_foundation::{
        base::{CFType, TCFType},
        data::CFData,
        dictionary::{CFDictionary, CFDictionaryRef},
        string::{CFString, CFStringRef},
        url::CFURL,
    };
    use security_framework::os::macos::code_signing::{Flags, GuestAttributes, SecCode, SecRequirement, SecStaticCode};

    use crate::{Error, Result, ipc::Stream};

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecCodeCopySigningInformation(code: *const c_void, flags: u32, information: *mut CFDictionaryRef) -> i32;
        static kSecCodeInfoUnique: CFStringRef;
    }

    /// Matches one exact build of a program: its code hash changes if a single byte does.
    pub type Identity = String;

    pub fn identity(tool: &Path) -> Result<Identity> {
        let failed = || Error(format!("The akv tool is missing or isn't signed: {}", tool.display()));
        let url = CFURL::from_path(tool, false).ok_or_else(failed)?;
        let code = SecStaticCode::from_path(&url, Flags::NONE).map_err(|_| failed())?;
        let mut information: CFDictionaryRef = std::ptr::null();
        // SAFETY: `code` is a valid code object and the call gives us ownership of the dictionary.
        let information: CFDictionary<CFString, CFType> = unsafe {
            if SecCodeCopySigningInformation(code.as_concrete_TypeRef() as *const c_void, 0, &mut information) != 0 || information.is_null() {
                return Err(failed());
            }
            CFDictionary::wrap_under_create_rule(information)
        };
        // SAFETY: a constant string from the system.
        let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoUnique) };
        let hash = information.find(&key).and_then(|value| value.downcast::<CFData>()).ok_or_else(failed)?;
        let hash: String = hash.bytes().iter().map(|b| format!("{b:02x}")).collect();
        Ok(format!("cdhash H\"{hash}\""))
    }

    pub fn matches(stream: &Stream, tool: &Identity) -> bool {
        // An audit token names one exact process, unlike a process ID, which can be reused.
        let mut token = [0u32; 8];
        let mut size = size_of_val(&token) as libc::socklen_t;
        // SAFETY: the buffer is as large as `size` says.
        let result = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERTOKEN, token.as_mut_ptr().cast(), &mut size) };
        if result != 0 {
            return false;
        }
        let bytes: Vec<u8> = token.iter().flat_map(|part| part.to_ne_bytes()).collect();
        let mut attributes = GuestAttributes::new();
        attributes.set_audit_token(CFData::from_buffer(&bytes).as_concrete_TypeRef());
        let Ok(requirement) = tool.parse::<SecRequirement>() else { return false };
        SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE).is_ok_and(|code| code.check_validity(Flags::NONE, &requirement).is_ok())
    }

    pub fn pid(stream: &Stream) -> Option<u32> {
        let mut pid: libc::pid_t = 0;
        let mut size = size_of_val(&pid) as libc::socklen_t;
        // SAFETY: the buffer is as large as `size` says.
        let result = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&raw mut pid).cast(), &mut size) };
        (result == 0).then_some(pid as u32)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use std::{
        os::{fd::AsRawFd, unix::fs::MetadataExt},
        path::Path,
    };

    use crate::{Result, ipc::Stream};

    pub type Identity = (u64, u64);

    pub fn identity(tool: &Path) -> Result<Identity> {
        let info = std::fs::metadata(tool)?;
        Ok((info.dev(), info.ino()))
    }

    pub fn matches(stream: &Stream, tool: &Identity) -> bool {
        pid(stream).and_then(|pid| identity(Path::new(&format!("/proc/{pid}/exe"))).ok()).is_some_and(|found| found == *tool)
    }

    pub fn pid(stream: &Stream) -> Option<u32> {
        let mut peer = libc::ucred { pid: 0, uid: 0, gid: 0 };
        let mut size = size_of_val(&peer) as libc::socklen_t;
        // SAFETY: the buffer is as large as `size` says.
        let result = unsafe { libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut peer).cast(), &mut size) };
        // SAFETY: always succeeds.
        (result == 0 && peer.uid == unsafe { libc::getuid() }).then_some(peer.pid as u32)
    }
}

#[cfg(windows)]
mod platform {
    use std::path::{Path, PathBuf};

    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

    use crate::{Result, ipc::Stream};

    pub type Identity = PathBuf;

    pub fn identity(tool: &Path) -> Result<Identity> {
        Ok(tool.canonicalize()?)
    }

    pub fn matches(stream: &Stream, tool: &Identity) -> bool {
        let Some(pid) = pid(stream).map(Pid::from_u32) else { return false };
        let Ok(mut system) = System::new() else { return false };
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, ProcessRefreshKind::nothing().with_exe(UpdateKind::Always));
        system.process(pid).and_then(|p| p.exe()).and_then(|path| path.canonicalize().ok()).is_some_and(|found| found == *tool)
    }

    pub fn pid(stream: &Stream) -> Option<u32> {
        stream.client_process_id().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_agents() {
        for (path, name) in [
            ("/Users/me/.local/share/claude/versions/2.1.3", Some("Claude Code")),
            ("/home/me/.local/share/claude/versions/2.1.3 (deleted)", Some("Claude Code")),
            ("/usr/local/lib/node_modules/@openai/codex/bin/codex.js", Some("Codex")),
            (r"C:\Users\me\AppData\Local\Programs\Cursor\Cursor.exe", Some("Cursor")),
            ("/Users/me/codex/node_modules/@anthropic-ai/claude-code/bin/claude.exe", Some("Claude Code")),
            ("/Users/me/bin/Claude Code", Some("Claude Code")),
            ("/usr/bin/python3", None),
            ("/home/me/amplifier/run", None),
        ] {
            assert_eq!(known(path).map(|(name, _)| name), name, "{path}");
        }
    }

    #[test]
    fn a_name_has_to_be_proven() {
        use Trust::*;
        // Each program from the closest to `akv`: its file, the script it runs, and whether its signature is right.
        let added = [Added { name: "Hermes".into(), file: "/lib/hermes/run.py".into() }];
        let who = |programs: &[(&str, &str, bool)]| {
            let ancestor = |(file, script, is_signed): &(&str, &str, bool)| {
                let script = [*file, *script].iter().filter(|s| !s.is_empty()).map(|s| s.to_string()).collect();
                Ancestor { file: file.to_string(), script, program: None, is_signed: *is_signed }
            };
            let Agent { name, trust, .. } = Peer { program: None, ancestors: programs.iter().map(ancestor).collect() }.agent(&added);
            (name, trust)
        };
        let is = |name: &str, trust| (name.to_string(), trust);
        let (claude, codex) = (("/opt/claude", "", true), ("/opt/codex", "", true));
        assert_eq!(who(&[("/bin/zsh", "", false), claude]), is("Claude Code", Verified));
        assert_eq!(who(&[codex, ("/usr/bin/node", "/lib/@openai/codex/bin/codex.js", false)]), is("Codex", Verified));
        // Anything can be called like an agent.
        assert_eq!(who(&[("/bin/bash", "/tmp/claude", false)]), is("Claude Code (unverified)", Doubtful));
        assert_eq!(who(&[("/tmp/Claude Code", "", false)]), is("Claude Code (unverified)", Doubtful));
        // A folder with that name doesn't hide the agent that runs what's inside.
        assert_eq!(who(&[("/bin/bash", "/work/codex/build.sh", false), claude]), is("Claude Code", Verified));
        assert_eq!(who(&[("/bin/bash", "/work/codex/build.sh", false), ("/opt/cursor", "", false)]), is("Codex (unverified)", Doubtful));
        // An editor isn't what's in its terminal.
        #[cfg(any(target_os = "macos", windows))]
        {
            let zed = ("/Applications/Zed.app/Contents/MacOS/zed", "", true);
            assert_eq!(who(&[zed]), is("Zed", Verified));
            assert_eq!(who(&[("/bin/zsh", "", false), zed]), is("Zed", Guess));
            assert_eq!(who(&[("/bin/zsh", "/tmp/claude", false), zed]), is("Claude Code (unverified)", Doubtful));
            assert_eq!(who(&[("/bin/zsh", "", false), claude, zed]), is("Claude Code", Verified));
        }
        // The rest is a guess, also what the person has added.
        assert_eq!(who(&[("/usr/bin/node", "/lib/gemini-cli/gemini.js", false), claude]), is("Gemini", Guess));
        assert_eq!(who(&[("/usr/bin/node", "/lib/gemini-cli/index.js", false)]), is("Gemini", Guess));
        assert_eq!(who(&[("/bin/bash", "/code/goose/build.sh", false), claude]), is("Claude Code", Verified));
        assert_eq!(who(&[("/usr/bin/python3.14", "/lib/hermes/run.py", false), claude]), is("Hermes", Guess));
        assert_eq!(who(&[("/usr/bin/python3.14", "/lib/other/run.py", false)]), is("python3", Unknown));
        assert_eq!(who(&[("/usr/bin/node", "/work/x.js", false)]), is("node", Unknown));
        assert_eq!(who(&[("/bin/zsh", "", false)]), is("Script", Unknown));
        // Nor does a file get what the person allowed to someone with that name.
        assert_eq!(who(&[("/tmp/Codex (unverified)", "", false)]), is("Script", Unknown));
        assert_eq!(who(&[(&format!("/tmp/{}", away("my-server")), "", false)]), is("Script", Unknown));
        let script = Ancestor { file: "/bin/sh".into(), script: vec!["sh".into(), "/work/x".into()], ..Default::default() };
        assert_eq!(Peer { program: None, ancestors: vec![script] }.agent(&[]).file, "/work/x");
        assert_eq!(
            ["Claude Code", "Claude Code (unverified)", "Gemini", "Hermes", "node", &away("my-server")].map(|name| best_trust(name, &added)),
            [Verified, Guess, Guess, Guess, Unknown, Remote]
        );
    }

    #[test]
    fn says_what_people_recognize() {
        let place = |line: &[&str]| place_of(line[0], &line.iter().map(|s| s.to_string()).collect::<Vec<_>>());
        assert_eq!(place(&["/usr/bin/node", "/lib/gemini-cli/index.js"]), "/lib/gemini-cli/index.js");
        assert_eq!(place(&["/usr/bin/node", "index.js"]), "/usr/bin/node");
        assert_eq!(place(&["/opt/goose", "/home/me"]), "/opt/goose");
        let inside = "/Applications/Warp.app/Contents/MacOS/stable";
        assert_eq!(place(&[inside]), if cfg!(target_os = "macos") { "/Applications/Warp.app" } else { inside });
    }

    #[test]
    fn some_names_are_taken() {
        for name in ["", "claude code", "Script", "Codex (unverified)", "a/b", "me (another computer)"] {
            assert!(check_name(name).is_err(), "{name}");
        }
        assert!(check_name("Hermes").is_ok());
    }
}
