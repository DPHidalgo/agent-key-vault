//! Works out who is on the other end of a connection.

use std::{cell::RefCell, path::Path};

use serde::Serialize;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::{
    Result,
    ipc::Stream,
    proof::{ANTHROPIC, OPENAI, Program, Publisher},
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

/// What the programs of each agent are called, its name, and who signs it if that can be checked.
const AGENTS: [(&str, &str, Option<&Publisher>); 13] = [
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
    ("zed", "Zed", None),
];

/// Added to the name of an agent that could have been checked and wasn't who it said. It's another agent to everyone
/// else, so what the real one may do isn't for it.
const UNVERIFIED: &str = " (unverified)";

/// How much there is behind an agent's name.
#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    /// The program is signed by the company that makes the agent.
    Verified,
    /// It should be, and it isn't.
    Doubtful,
    /// A guess, because there's nothing to check.
    Guess,
}

pub fn trust(agent: &str) -> Trust {
    if claimed(agent).is_some() {
        Trust::Doubtful
    } else if AGENTS.iter().any(|(_, name, publisher)| *name == agent && publisher.is_some()) {
        Trust::Verified
    } else {
        Trust::Guess
    }
}

/// The agent that `agent` said it was, if it couldn't be confirmed.
pub fn claimed(agent: &str) -> Option<&str> {
    agent.strip_suffix(UNVERIFIED)
}

pub fn known_agents() -> Vec<String> {
    let mut names: Vec<_> = AGENTS.iter().map(|(_, name, _)| name.to_string()).collect();
    names.dedup();
    names
}

/// One of the programs that led to `akv`: its file, the script it runs, and whether it really is from someone.
struct Ancestor<'a> {
    program: String,
    script: Vec<String>,
    is_from: Box<dyn Fn(&Publisher) -> bool + 'a>,
}

/// Which agent is asking, from the programs that started this one.
pub fn agent_name(stream: &Stream) -> String {
    let Some(pid) = platform::pid(stream) else { return "Unknown".into() };
    let Ok(system) = System::new() else { return "Unknown".into() };
    let system = &RefCell::new(system);
    let wanted = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always);
    let look = |pid: Pid| {
        let mut system = system.borrow_mut();
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, wanted);
        system.process(pid).map(|process| (Program::of(process), process.parent()))
    };
    let Some((mut child, mut parent)) = look(Pid::from_u32(pid)) else { return "Unknown".into() };
    // Once a program isn't the one that started the next, nothing above it proves anything.
    let mut is_certain = true;
    let ancestors = std::iter::from_fn(|| {
        let pid = parent.filter(|pid| pid.as_u32() > 1)?;
        let (program, next) = look(pid)?;
        is_certain &= child.zip(program).is_some_and(|(child, parent)| child.was_started_by(&parent));
        (child, parent) = (program, next.filter(|next| *next != pid));
        let borrowed = system.borrow();
        let process = borrowed.process(pid)?;
        let certain = program.filter(|_| is_certain);
        Some(Ancestor {
            program: process.exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default(),
            // Agents written in a script language run as `node /path/to/agent`.
            script: process.cmd().iter().take(2).map(|a| a.to_string_lossy().into_owned()).collect(),
            is_from: Box::new(move |publisher| certain.is_some_and(|program| system.borrow().process(pid).is_some_and(|p| program.is_from(publisher, p)))),
        })
    });
    name_from(ancestors.take(16))
}

/// The closest one that is an agent. One that isn't who it says could be just a folder with that name, so the real one
/// can still be further up.
fn name_from<'a>(ancestors: impl Iterator<Item = Ancestor<'a>>) -> String {
    let (mut claim, mut fallback) = (None, None);
    for Ancestor { program, script, is_from } in ancestors {
        let own = known(&program);
        match own.or_else(|| script.iter().find_map(|path| known(path))) {
            // The program itself, not something it runs.
            Some((name, Some(publisher))) if own.is_some() && is_from(publisher) => return name.into(),
            Some((name, Some(_))) => claim = claim.or_else(|| Some(format!("{name}{UNVERIFIED}"))),
            Some((name, None)) if claim.is_none() => return name.into(),
            _ => {}
        }
        let name = Path::new(&program).file_stem().unwrap_or_default().to_string_lossy().into_owned();
        let dull = ["", "zsh", "bash", "sh", "dash", "fish", "login", "env", "launchd", "systemd", "init", "cmd", "powershell", "pwsh", "explorer", "akv"];
        if fallback.is_none() && !dull.contains(&name.to_lowercase().as_str()) {
            fallback = Some(name);
        }
    }
    claim.or(fallback).unwrap_or_else(|| "Script".into())
}

/// The closest to the end of the path wins: `~/codex/node_modules/…/claude` is Claude Code.
fn known(path: &str) -> Option<(&'static str, Option<&'static Publisher>)> {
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
        // Each program from the closest to `akv`: its file, the script it runs, and who signed it.
        let name = |programs: &[(&str, &str, Option<&'static Publisher>)]| {
            name_from(programs.iter().map(|(program, script, signer)| Ancestor {
                program: program.to_string(),
                script: vec![program.to_string(), script.to_string()],
                is_from: Box::new(|publisher| signer.is_some_and(|s| s.company == publisher.company)),
            }))
        };
        let (claude, codex) = (("/opt/claude", "", Some(&ANTHROPIC)), ("/opt/codex", "", Some(&OPENAI)));
        assert_eq!(name(&[("/bin/zsh", "-c", None), claude]), "Claude Code");
        assert_eq!(name(&[codex, ("/usr/bin/node", "/lib/@openai/codex/bin/codex.js", None)]), "Codex");
        // Anything can be called like an agent.
        assert_eq!(name(&[("/bin/bash", "/tmp/claude", None)]), "Claude Code (unverified)");
        assert_eq!(name(&[("/bin/bash", "/tmp/claude", Some(&ANTHROPIC))]), "Claude Code (unverified)");
        assert_eq!(name(&[("/tmp/Claude Code", "", None)]), "Claude Code (unverified)");
        assert_eq!(name(&[("/tmp/claude", "", Some(&OPENAI))]), "Claude Code (unverified)");
        // A folder with that name doesn't hide the agent that runs what's inside.
        assert_eq!(name(&[("/bin/bash", "/work/codex/build.sh", None), claude]), "Claude Code");
        assert_eq!(name(&[("/bin/bash", "/work/codex/build.sh", None), ("/opt/cursor", "", None)]), "Codex (unverified)");
        // The rest is a guess, as before.
        assert_eq!(name(&[("/usr/bin/node", "/lib/gemini-cli/index.js", None), claude]), "Gemini");
        assert_eq!(name(&[("/usr/bin/node", "/work/x.js", None)]), "node");
        assert_eq!(name(&[("/bin/zsh", "", None)]), "Script");
        assert_eq!(["Claude Code", "Claude Code (unverified)", "Gemini", "node"].map(trust), [Trust::Verified, Trust::Doubtful, Trust::Guess, Trust::Guess]);
    }
}
