//! Works out who is on the other end of a connection.

use std::path::Path;

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

use crate::{Result, ipc::Stream};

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

const AGENTS: [(&str, &str); 13] = [
    ("claude", "Claude Code"),
    ("codex", "Codex"),
    ("cursor", "Cursor"),
    ("cursor-agent", "Cursor"),
    ("opencode", "OpenCode"),
    ("gemini", "Gemini"),
    ("gemini-cli", "Gemini"),
    ("copilot", "Copilot"),
    ("aider", "Aider"),
    ("goose", "Goose"),
    ("amp", "Amp"),
    ("windsurf", "Windsurf"),
    ("zed", "Zed"),
];

pub fn known_agents() -> Vec<String> {
    let mut names: Vec<_> = AGENTS.iter().map(|(_, name)| name.to_string()).collect();
    names.dedup();
    names
}

/// A best guess from the programs that started this one. Any program can start itself under another name.
pub fn agent_name(stream: &Stream) -> String {
    let Some(pid) = platform::pid(stream) else { return "Unknown".into() };
    let Ok(mut system) = System::new() else { return "Unknown".into() };
    let mut pid = Pid::from_u32(pid);
    let mut fallback = None;
    for depth in 0..16 {
        let wanted = ProcessRefreshKind::nothing().with_exe(UpdateKind::Always).with_cmd(UpdateKind::Always);
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, wanted);
        let Some(process) = system.process(pid) else { break };
        if depth > 0 {
            let program = process.exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
            // Agents written in a script language run as `node /path/to/agent`.
            let script = process.cmd().iter().take(2).map(|a| a.to_string_lossy().into_owned());
            if let Some(name) = std::iter::once(program.clone()).chain(script).find_map(|path: String| known(&path)) {
                return name.into();
            }
            let name = Path::new(&program).file_stem().unwrap_or_default().to_string_lossy().into_owned();
            let dull = ["", "zsh", "bash", "sh", "dash", "fish", "login", "env", "launchd", "systemd", "init", "cmd", "powershell", "pwsh", "explorer", "akv"];
            if fallback.is_none() && !dull.contains(&name.to_lowercase().as_str()) {
                fallback = Some(name);
            }
        }
        match process.parent() {
            Some(parent) if parent != pid && parent.as_u32() > 1 => pid = parent,
            _ => break,
        }
    }
    fallback.unwrap_or_else(|| "Script".into())
}

fn known(path: &str) -> Option<&'static str> {
    path.to_lowercase().split(['/', '\\']).find_map(|part| {
        let part = [".app", ".exe", ".js", ".mjs", ".cmd"].iter().find_map(|e| part.strip_suffix(e)).unwrap_or(part);
        AGENTS.iter().find(|(key, _)| *key == part).map(|(_, name)| *name)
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
    use super::known;

    #[test]
    fn recognizes_agents() {
        for (path, name) in [
            ("/Users/me/.local/share/claude/versions/2.1.3", Some("Claude Code")),
            ("/usr/local/lib/node_modules/@openai/codex/bin/codex.js", Some("Codex")),
            (r"C:\Users\me\AppData\Local\Programs\Cursor\Cursor.exe", Some("Cursor")),
            ("/usr/bin/python3", None),
            ("/home/me/amplifier/run", None),
        ] {
            assert_eq!(known(path), name, "{path}");
        }
    }
}
