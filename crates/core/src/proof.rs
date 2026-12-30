//! Checks that a program is really the agent it's called like, because anyone can name a script “claude”.
//!
//! - On macOS and Windows, companies sign their programs. A copy with one byte changed doesn't pass.
//! - On Linux nobody does, so it has to be a file only the administrator could install, or one whose contents are on
//!   the list its company publishes.
//!
//! It says which program it is, not who told it what to do: a script can start the real agent, and an agent runs scripts.

use std::{
    collections::HashMap,
    path::Path,
    sync::{Mutex, PoisonError},
};

use sysinfo::{Pid, Process, ProcessRefreshKind, ProcessesToUpdate, System};

/// Who makes an agent, and how to recognize what they publish.
///
/// Only for programs that can't be told to run somebody else's code with an environment variable or a file next to
/// them, tried one by one. Copilot can (`COPILOT_CLI_DIST_DIR`), editors made with Electron can, and so can agents that
/// run in Node or Python, no matter who signs them.
pub struct Publisher {
    /// Apple's ID for the company, and what it calls the program.
    #[cfg_attr(not(target_os = "macos"), expect(dead_code))]
    pub team: &'static str,
    #[cfg_attr(not(target_os = "macos"), expect(dead_code))]
    pub programs: &'static [&'static str],
    /// What the program's file is called when the administrator installs it on Linux.
    #[cfg_attr(not(all(unix, not(target_os = "macos"))), expect(dead_code))]
    pub file: &'static str,
    /// The company's name in its Windows certificate.
    #[cfg_attr(not(windows), expect(dead_code))]
    pub company: &'static str,
    /// Where to read the SHA-256 of a version's programs for Linux.
    #[cfg_attr(not(any(test, all(unix, not(target_os = "macos")))), expect(dead_code))]
    pub list: fn(version: &str) -> Vec<String>,
    /// An editor also runs what the person types in its terminal and what each project brings, so only what it does
    /// itself counts as the agent.
    pub is_editor: bool,
}

pub const ANTHROPIC: Publisher = Publisher {
    team: "Q6L2SF6YDW",
    // The second one is the desktop app, which starts MCP servers too.
    programs: &["com.anthropic.claude-code", "com.anthropic.claudefordesktop"],
    file: "claude",
    company: "Anthropic, PBC",
    list: |version| vec![format!("https://downloads.claude.ai/claude-code-releases/{version}/manifest.json")],
    is_editor: false,
};

pub const OPENAI: Publisher = Publisher {
    team: "2DC432GLL2",
    programs: &["codex"],
    file: "codex",
    company: "OpenAI OpCo, LLC",
    list: |version| {
        let machine = std::env::consts::ARCH;
        vec![format!("https://github.com/openai/codex/releases/download/rust-v{version}/codex-{machine}-unknown-linux-musl.sigstore")]
    },
    is_editor: false,
};

/// An editor that's also an agent. Nobody publishes what its programs for Linux should be like.
pub const ZED: Publisher =
    Publisher { team: "MQ55VZLNZQ", programs: &["dev.zed.Zed"], file: "zed-editor", company: "Zed Industries Inc", list: |_| vec![], is_editor: true };

/// One exact running program, which a process ID alone doesn't say: the system uses them again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Program(platform::Id);

impl Program {
    pub(crate) fn of(process: &Process) -> Option<Self> {
        platform::identify(process).map(Program)
    }

    pub(crate) fn is_running(&self) -> bool {
        let pid = Pid::from_u32(platform::pid(&self.0));
        let Ok(mut system) = System::new() else { return false };
        system.refresh_processes_specifics(ProcessesToUpdate::Some(&[pid]), false, ProcessRefreshKind::nothing());
        system.process(pid).and_then(Program::of).is_some_and(|now| now == *self)
    }

    /// False if `parent` isn't the program that started this one, but another that took its place.
    pub(crate) fn was_started_by(&self, parent: &Program) -> bool {
        platform::is_child(&self.0, &parent.0)
    }

    /// Remembered while the program runs, because reading all of it takes a moment.
    pub(crate) fn is_from(&self, publisher: &Publisher, process: &Process) -> bool {
        static CHECKED: Mutex<Option<HashMap<Program, bool>>> = Mutex::new(None);
        let mut checked = CHECKED.lock().unwrap_or_else(PoisonError::into_inner);
        let checked = checked.get_or_insert_default();
        if let Some(known) = checked.get(self) {
            return *known;
        }
        // Not being able to tell isn't an answer to remember.
        let Some(answer) = platform::is_from(&self.0, publisher, process) else { return false };
        if checked.len() > 1000 {
            checked.clear();
        }
        checked.insert(*self, answer);
        answer
    }
}

/// Whether a file is one of a company's programs. What's running is checked with [`Program::is_from`].
pub fn is_published(file: &Path, publisher: &Publisher) -> bool {
    platform::is_published(file, publisher)
}

/// Who signs a program, if it's a company the system trusts. It says nothing about what the program can be made to do.
pub fn signer(file: &Path) -> Option<String> {
    platform::company(file)
}

#[cfg(target_os = "macos")]
mod platform {
    use std::{ffi::c_void, path::Path};

    use core_foundation::{
        array::CFArray,
        base::{CFType, TCFType},
        dictionary::{CFDictionary, CFDictionaryRef},
        string::{CFString, CFStringRef},
        url::CFURL,
    };
    use security_framework::{
        certificate::SecCertificate,
        os::macos::code_signing::{Flags, GuestAttributes, SecCode, SecRequirement, SecStaticCode},
    };
    use sysinfo::Process;

    use super::Publisher;

    const IDENTITY: libc::c_int = 17;
    const STATUS: libc::c_uint = 0;
    const IS_VALID: u32 = 0x1;
    /// With it, macOS doesn't let other programs put code in this one.
    const IS_HARDENED: u32 = 0x1_0000;
    const WAS_DEBUGGED: u32 = 0x1000_0000;

    const SIGNING_INFORMATION: u32 = 1 << 1;

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecCodeCopySigningInformation(code: *const c_void, flags: u32, information: *mut CFDictionaryRef) -> i32;
        static kSecCodeInfoCertificates: CFStringRef;
    }

    unsafe extern "C" {
        fn csops(pid: libc::pid_t, operation: libc::c_uint, to: *mut c_void, size: usize) -> libc::c_int;
    }

    /// `proc_uniqidentifierinfo` in macOS. The numbers are never used again until the computer restarts, and `version`
    /// changes when a process turns into another program.
    #[repr(C)]
    #[derive(Default)]
    struct Identity {
        file: [u8; 16],
        process: u64,
        parent: u64,
        version: i32,
        parent_version: i32,
        reserved: [u64; 2],
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct Id {
        pid: i32,
        process: u64,
        parent: u64,
        version: i32,
        parent_version: i32,
    }

    fn id(pid: i32) -> Option<Id> {
        let mut found = Identity::default();
        let size = size_of::<Identity>() as libc::c_int;
        // SAFETY: the buffer is as large as `size` says.
        let read = unsafe { libc::proc_pidinfo(pid, IDENTITY, 0, (&raw mut found).cast(), size) };
        let Identity { process, parent, version, parent_version, .. } = found;
        (read == size).then_some(Id { pid, process, parent, version, parent_version })
    }

    pub fn identify(process: &Process) -> Option<Id> {
        id(process.pid().as_u32() as i32)
    }

    pub fn pid(program: &Id) -> u32 {
        program.pid as u32
    }

    /// Otherwise a script could start `akv` and then turn into the agent.
    pub fn is_child(child: &Id, parent: &Id) -> bool {
        // Older versions of macOS leave the last one empty.
        child.parent == parent.process && (child.parent_version == 0 || child.parent_version == parent.version)
    }

    pub fn is_from(program: &Id, publisher: &Publisher, _: &Process) -> Option<bool> {
        let mut status = 0u32;
        // SAFETY: the buffer is as large as we say.
        if unsafe { csops(program.pid, STATUS, (&raw mut status).cast(), size_of_val(&status)) } != 0 {
            return None;
        }
        if status & (IS_VALID | IS_HARDENED | WAS_DEBUGGED) != IS_VALID | IS_HARDENED {
            return Some(false);
        }
        let mut attributes = GuestAttributes::new();
        attributes.set_pid(program.pid);
        let code = SecCode::copy_guest_with_attribues(None, &attributes, Flags::NONE).ok()?;
        let is_valid = code.check_validity(Flags::NONE, &requirement(publisher)?).is_ok();
        // It has to be the same program after looking as before.
        (id(program.pid)? == *program).then_some(is_valid)
    }

    /// Signed with an Apple certificate for apps outside the App Store, and without the permissions that would let others in.
    fn requirement(publisher: &Publisher) -> Option<SecRequirement> {
        let programs: Vec<_> = publisher.programs.iter().map(|name| format!("identifier \"{name}\"")).collect();
        let requirement = format!(
            "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists \
             and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"{}\" and ({}) \
             and ! entitlement[\"com.apple.security.cs.allow-dyld-environment-variables\"] exists \
             and ! entitlement[\"com.apple.security.get-task-allow\"] exists",
            publisher.team,
            programs.join(" or ")
        );
        requirement.parse().ok()
    }

    fn code_of(file: &Path) -> Option<SecStaticCode> {
        // Tools are often a link to the real one.
        let file = file.canonicalize().ok()?;
        SecStaticCode::from_path(&CFURL::from_path(&file, file.is_dir())?, Flags::NONE).ok()
    }

    pub fn is_published(file: &Path, publisher: &Publisher) -> bool {
        code_of(file).zip(requirement(publisher)).is_some_and(|(code, requirement)| code.check_validity(Flags::DO_NOT_VALIDATE_RESOURCES, &requirement).is_ok())
    }

    pub fn company(file: &Path) -> Option<String> {
        let code = code_of(file)?;
        code.check_validity(Flags::DO_NOT_VALIDATE_RESOURCES, &"anchor apple generic".parse().ok()?).ok()?;
        let mut information: CFDictionaryRef = std::ptr::null();
        // SAFETY: `code` is a valid code object and the call gives us ownership of the dictionary.
        let information: CFDictionary<CFString, CFType> = unsafe {
            if SecCodeCopySigningInformation(code.as_concrete_TypeRef() as *const c_void, SIGNING_INFORMATION, &mut information) != 0 || information.is_null() {
                return None;
            }
            CFDictionary::wrap_under_create_rule(information)
        };
        // SAFETY: a constant string from the system.
        let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoCertificates) };
        let certificates = information.find(&key)?.downcast::<CFArray>()?;
        // SAFETY: that list only has certificates, and this one stays alive with it.
        let name = unsafe { SecCertificate::wrap_under_get_rule(*certificates.get(0)? as _) }.subject_summary();
        // “Developer ID Application: Example Inc. (AB12CD34EF)”
        let name = name.split_once(": ").map_or(name.as_str(), |(_, name)| name);
        Some(name.rsplit_once(" (").map_or(name, |(name, _)| name).into())
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
mod platform {
    use std::{collections::HashSet, fs::File, os::unix::fs::MetadataExt, path::Path, sync::Mutex};

    use sysinfo::Process;

    use super::{Publisher, published};

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct Id {
        pid: u32,
        started: u64,
        file: (u64, u64),
    }

    pub fn identify(process: &Process) -> Option<Id> {
        let pid = process.pid().as_u32();
        let file = std::fs::metadata(format!("/proc/{pid}/exe")).ok()?;
        Some(Id { pid, started: process.start_time(), file: (file.dev(), file.ino()) })
    }

    pub fn pid(program: &Id) -> u32 {
        program.pid
    }

    /// Linux doesn't tell when a process turned into another program after starting this one.
    pub fn is_child(child: &Id, parent: &Id) -> bool {
        parent.started <= child.started
    }

    pub fn is_from(program: &Id, publisher: &Publisher, _: &Process) -> Option<bool> {
        let link = format!("/proc/{}/exe", program.pid);
        let path = std::fs::read_link(&link).ok()?;
        let path = path.to_str()?.trim_end_matches(" (deleted)");
        let mut file = File::open(&link).ok()?;
        let info = file.metadata().ok()?;
        if (info.dev(), info.ino()) != program.file {
            return None;
        }
        let path = Path::new(path);
        // By its own name, because the shell that runs a script is installed by the administrator too.
        if path.file_stem().is_some_and(|name| name == publisher.file) && only_root_could_put(path, program.file) {
            return Some(true);
        }
        /// So the company is asked once for each version, and it works without a connection after that.
        static CONFIRMED: Mutex<Option<HashSet<String>>> = Mutex::new(None);
        let digest = published::digest(&mut file).ok()?;
        let mut confirmed = CONFIRMED.lock().unwrap_or_else(|p| p.into_inner());
        let confirmed = confirmed.get_or_insert_default();
        if !confirmed.contains(&digest) {
            if !published::is_listed(&digest, path, publisher.list)? {
                return Some(false);
            }
            confirmed.insert(digest);
        }
        Some(true)
    }

    pub fn is_published(_: &Path, _: &Publisher) -> bool {
        false
    }

    /// Nobody signs programs on Linux.
    pub fn company(_: &Path) -> Option<String> {
        None
    }

    /// Whether nobody else can change the file or any folder on the way to it. `file` is what's running, since a program
    /// can be shown a different disk than we see.
    pub fn only_root_could_put(path: &Path, file: (u64, u64)) -> bool {
        // SAFETY: always succeeds.
        let are_we_root = unsafe { libc::getuid() } == 0;
        !are_we_root
            && path.is_absolute()
            && std::fs::symlink_metadata(path).is_ok_and(|info| (info.dev(), info.ino()) == file)
            && path.ancestors().all(|part| std::fs::symlink_metadata(part).is_ok_and(|info| info.uid() == 0 && !info.is_symlink() && info.mode() & 0o022 == 0))
    }
}

/// What each company says it has published for Linux.
#[cfg(any(test, all(unix, not(target_os = "macos"))))]
mod published {
    use std::{io::Read, path::Path, time::Duration};

    use base64::{Engine, prelude::BASE64_STANDARD};
    use serde_json::Value;
    use sha2::{Digest, Sha256};

    pub fn digest(file: &mut impl Read) -> std::io::Result<String> {
        let mut hash = Sha256::new();
        let mut part = vec![0; 1 << 20];
        loop {
            match file.read(&mut part)? {
                0 => return Ok(hash.finalize().iter().map(|b| format!("{b:02x}")).collect()),
                read => hash.update(&part[..read]),
            }
        }
    }

    /// None if there was nobody to ask.
    pub fn is_listed(digest: &str, path: &Path, list: fn(&str) -> Vec<String>) -> Option<bool> {
        let mut is_certain = true;
        for url in versions(path).iter().flat_map(|version| list(version)) {
            match get(&url) {
                Ok(Some(list)) if digests(&list).iter().any(|d| d == digest) => return Some(true),
                Ok(_) => {}
                Err(_) => is_certain = false,
            }
        }
        is_certain.then_some(false)
    }

    /// Which versions the program could be, from its folder and from npm. A wrong one does no harm: the contents wouldn't match.
    pub fn versions(path: &Path) -> Vec<String> {
        let mut found: Vec<String> = path.iter().rev().filter_map(|part| version_in(&part.to_string_lossy())).collect();
        let read = |file: &Path, key: &str| {
            let json: Value = serde_json::from_slice(&std::fs::read(file).ok()?).ok()?;
            version_in(json[key].as_str()?)
        };
        for folder in path.ancestors().skip(1).take(5) {
            found.extend(read(&folder.join("package.json"), "version"));
            // The SDK has its own numbers.
            found.extend(read(&folder.join("../claude-agent-sdk/package.json"), "claudeCodeVersion"));
        }
        let mut seen = std::collections::HashSet::new();
        found.retain(|version| seen.insert(version.clone()));
        found.truncate(4);
        found
    }

    /// The `1.2.3` in a name such as `v1.2.3-linux-x64`.
    fn version_in(name: &str) -> Option<String> {
        let start = name.find(|c: char| c.is_ascii_digit())?;
        let mut numbers = name[start..].split('.');
        let (major, minor) = (numbers.next()?, numbers.next()?);
        let patch: String = numbers.next()?.chars().take_while(char::is_ascii_digit).collect();
        let is_number = |text: &str| (1..=6).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_digit());
        [major, minor, &patch].iter().all(|n| is_number(n)).then(|| format!("{major}.{minor}.{patch}"))
    }

    /// None if that version doesn't exist.
    fn get(url: &str) -> Result<Option<Vec<u8>>, ureq::Error> {
        let config = ureq::Agent::config_builder()
            .https_only(true)
            .http_status_as_error(false)
            .timeout_global(Some(Duration::from_secs(5)))
            .user_agent("agent-key-vault")
            .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
            .build();
        let mut answer = ureq::Agent::new_with_config(config).get(url).call()?;
        match answer.status().as_u16() {
            200 => answer.body_mut().with_config().limit(1 << 20).read_to_vec().map(Some),
            403 | 404 => Ok(None),
            status => Err(ureq::Error::StatusCode(status)),
        }
    }

    /// The SHA-256 in Anthropic's list of programs, or in the public record of a signature that OpenAI attaches to each of its own.
    pub fn digests(list: &[u8]) -> Vec<String> {
        let read = |json: &Value| -> Option<Vec<String>> {
            if let Some(platforms) = json["platforms"].as_object() {
                return Some(platforms.values().filter_map(|p| p["checksum"].as_str().map(Into::into)).collect());
            }
            let record = BASE64_STANDARD.decode(json["rekorBundle"]["Payload"]["body"].as_str()?).ok()?;
            let record: Value = serde_json::from_slice(&record).ok()?;
            let hash = &record["spec"]["data"]["hash"];
            (hash["algorithm"] == "sha256").then(|| hash["value"].as_str().map(Into::into).into_iter().collect())
        };
        serde_json::from_slice(list).ok().and_then(|json| read(&json)).unwrap_or_default()
    }
}

#[cfg(windows)]
mod platform {
    use std::{
        fs::File,
        os::windows::{ffi::OsStrExt, fs::OpenOptionsExt, io::AsRawHandle},
        path::Path,
        ptr::null_mut,
    };

    use sysinfo::Process;
    use windows_sys::Win32::{
        Security::{
            Cryptography::{CERT_NAME_ATTR_TYPE, CertGetNameStringW, szOID_ORGANIZATION_NAME},
            WinTrust::{
                WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
                WTD_STATEACTION_VERIFY, WTD_UI_NONE, WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
                WinVerifyTrust,
            },
        },
        Storage::FileSystem::FILE_SHARE_READ,
    };

    use super::Publisher;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub struct Id {
        pid: u32,
        started: u64,
    }

    pub fn identify(process: &Process) -> Option<Id> {
        Some(Id { pid: process.pid().as_u32(), started: process.start_time() })
    }

    pub fn pid(program: &Id) -> u32 {
        program.pid
    }

    pub fn is_child(child: &Id, parent: &Id) -> bool {
        parent.started <= child.started
    }

    pub fn is_from(_: &Id, publisher: &Publisher, process: &Process) -> Option<bool> {
        Some(is_published(process.exe()?, publisher))
    }

    pub fn is_published(file: &Path, publisher: &Publisher) -> bool {
        company(file).is_some_and(|company| company == publisher.company)
    }

    /// Who signed the program, if Windows trusts the signature and nothing changed after it.
    pub fn company(path: &Path) -> Option<String> {
        // Nobody can write to it or take it away while it's open like this.
        let file: File = File::options().read(true).share_mode(FILE_SHARE_READ).open(path).ok()?;
        let name: Vec<u16> = path.as_os_str().encode_wide().chain([0]).collect();
        let mut about = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: name.as_ptr(),
            hFile: file.as_raw_handle(),
            pgKnownSubject: null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut about },
            dwStateAction: WTD_STATEACTION_VERIFY,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: every pointer is valid until the second call, which frees what the first one kept in `data`.
        unsafe {
            let is_valid = WinVerifyTrust(null_mut(), &mut action, (&raw mut data).cast()) == 0;
            let company = is_valid.then(|| signer(&data)).flatten();
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(null_mut(), &mut action, (&raw mut data).cast());
            company
        }
    }

    /// SAFETY: `data` has to come from a check that hasn't been closed.
    unsafe fn signer(data: &WINTRUST_DATA) -> Option<String> {
        // SAFETY: each one is checked before it's used, and they last until the check is closed.
        unsafe {
            let found = WTHelperProvDataFromStateData(data.hWVTStateData);
            let signer = if found.is_null() { null_mut() } else { WTHelperGetProvSignerFromChain(found, 0, 0, 0) };
            let certificate = if signer.is_null() { null_mut() } else { WTHelperGetProvCertFromChain(signer, 0) };
            if certificate.is_null() {
                return None;
            }
            let mut name = [0u16; 256];
            let organization = szOID_ORGANIZATION_NAME.cast();
            let length = CertGetNameStringW((*certificate).pCert, CERT_NAME_ATTR_TYPE, 0, organization, name.as_mut_ptr(), name.len() as u32);
            Some(String::from_utf16_lossy(&name[..(length as usize).saturating_sub(1)]))
        }
    }

    #[cfg(test)]
    mod tests {
        use super::company;

        #[test]
        fn reads_who_signed_a_program() {
            assert_eq!(company(&std::env::current_exe().unwrap()), None);
            let explorer = std::path::Path::new(&std::env::var("SystemRoot").unwrap()).join("explorer.exe");
            assert_eq!(company(&explorer).as_deref(), Some("Microsoft Corporation"));
            // The same program with one more byte isn't the same program.
            let folder = tempfile::tempdir().unwrap();
            let copy = folder.path().join("claude.exe");
            let mut bytes = std::fs::read(&explorer).unwrap();
            let middle = bytes.len() / 2;
            bytes[middle] ^= 1;
            std::fs::write(&copy, bytes).unwrap();
            assert_eq!(company(&copy), None);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{published::*, *};

    #[test]
    fn finds_the_version_of_a_program() {
        let folder = tempfile::tempdir().unwrap();
        let npm = folder.path().join("node_modules/@openai/codex");
        std::fs::create_dir_all(npm.join("vendor/x86_64-unknown-linux-musl/bin")).unwrap();
        std::fs::write(npm.join("package.json"), r#"{"version":"0.180.0-linux-x64"}"#).unwrap();
        let sdk = folder.path().join("node_modules/@anthropic-ai");
        std::fs::create_dir_all(sdk.join("claude-agent-sdk")).unwrap();
        std::fs::create_dir_all(sdk.join("claude-agent-sdk-linux-x64")).unwrap();
        std::fs::write(sdk.join("claude-agent-sdk/package.json"), r#"{"version":"0.3.358","claudeCodeVersion":"2.1.358"}"#).unwrap();
        for (path, version) in [
            (Path::new("/home/me/.local/share/claude/versions/2.1.358"), Some("2.1.358")),
            (Path::new("/home/linuxbrew/.linuxbrew/Cellar/codex/0.180.0/bin/codex"), Some("0.180.0")),
            (&npm.join("vendor/x86_64-unknown-linux-musl/bin/codex"), Some("0.180.0")),
            (&sdk.join("claude-agent-sdk-linux-x64/claude"), Some("2.1.358")),
            (Path::new("/home/me/../x/1.2/claude"), None),
        ] {
            assert_eq!(versions(path).first().map(String::as_str), version, "{}", path.display());
        }
    }

    #[test]
    fn reads_what_each_company_publishes() {
        let anthropic = r#"{"version":"2.1.358","platforms":{"linux-x64":{"checksum":"aa"},"linux-arm64":{"checksum":"bb"}}}"#;
        assert_eq!(digests(anthropic.as_bytes()), ["bb", "aa"]);
        // {"spec":{"data":{"hash":{"algorithm":"sha256","value":"cc"}}}}
        let openai = r#"{"rekorBundle":{"Payload":{"body":"eyJzcGVjIjp7ImRhdGEiOnsiaGFzaCI6eyJhbGdvcml0aG0iOiJzaGEyNTYiLCJ2YWx1ZSI6ImNjIn19fX0="}}}"#;
        assert_eq!(digests(openai.as_bytes()), ["cc"]);
        assert!(digests(b"not json").is_empty());
        assert_eq!(digest(&mut &b"abc"[..]).unwrap(), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    /// Run it by hand with `cargo test -p akv-core published -- --ignored` to see if they still publish it the same way.
    #[test]
    #[ignore = "needs the internet"]
    fn knows_what_was_published() {
        let claude = Path::new("/versions/2.1.358");
        assert_eq!(is_listed("b4867406bbf4053e627d466a46dde08b509962e4f0cd240deefc08ed440617d5", claude, ANTHROPIC.list), Some(true));
        assert_eq!(is_listed("b4867406bbf4053e627d466a46dde08b509962e4f0cd240deefc08ed440617d6", claude, ANTHROPIC.list), Some(false));
        assert_eq!(is_listed("00", Path::new("/versions/2.1.999999"), ANTHROPIC.list), Some(false));
        let list = |version: &str| vec![format!("https://github.com/openai/codex/releases/download/rust-v{version}/codex-x86_64-unknown-linux-musl.sigstore")];
        assert_eq!(is_listed("046cfe6da4cb02263537141873d63f8a7b457062aabc4a47d99a08c37ccec51b", Path::new("/codex/0.180.0/codex"), list), Some(true));
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn trusts_what_the_administrator_installed() {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: always succeeds.
        if unsafe { libc::getuid() } == 0 {
            return;
        }
        let of = |path: &Path| std::fs::metadata(path).map(|info| (info.dev(), info.ino())).unwrap();
        let system = Path::new("/usr/bin/env").canonicalize().unwrap();
        assert!(platform::only_root_could_put(&system, of(&system)));
        // What runs isn't what's there.
        assert!(!platform::only_root_could_put(&system, of(Path::new("/"))));
        let mine = std::env::current_exe().unwrap();
        assert!(!platform::only_root_could_put(&mine, of(&mine)));
    }
}
