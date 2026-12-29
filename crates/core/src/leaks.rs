//! Finds copies of the values in the vault that are in plain text on this computer: in projects, in the history of
//! the terminal and in what agents keep of their conversations. It knows the exact values, so it doesn't guess.

use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

use aho_corasick::{AhoCorasick, MatchKind};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{redact::forms, scan};

/// Shorter values turn up everywhere by chance.
const SHORTEST: usize = 8;
const CHUNK: usize = 1024 * 1024;
/// Anything bigger in a project is data, not something a person or an agent wrote.
const LARGEST_FILE: u64 = 20 * 1024 * 1024;
/// Databases this big change all the time, and reading them whole every day isn't worth it.
const LARGEST_DATABASE: u64 = 512 * 1024 * 1024;

pub struct Secret {
    pub vault: String,
    pub entry: String,
    pub field: String,
    pub value: Zeroizing<String>,
    /// It has been replaced, but the service may still accept it.
    pub is_old: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    /// A `.env` file, where a link can take its place.
    Env,
    /// What was typed in a terminal.
    History,
    /// What an agent or an editor keeps of its conversations.
    Conversation,
    File,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Leak {
    pub vault: String,
    pub entry: String,
    pub field: String,
    pub path: PathBuf,
    pub place: Place,
    /// Whose conversation it is.
    #[serde(default)]
    pub agent: String,
    /// The first one. 0 in files without lines.
    pub line: u64,
    pub count: u32,
    #[serde(default)]
    pub is_old: bool,
}

impl Leak {
    fn is_of(&self, secret: &Secret) -> bool {
        self.entry == secret.entry && self.field == secret.field && self.is_old == secret.is_old
    }
}

pub struct Hit {
    pub secret: usize,
    pub start: u64,
    pub end: u64,
}

pub struct Finder {
    automaton: AhoCorasick,
    /// Which secret each pattern belongs to.
    owners: Vec<usize>,
    longest: usize,
    pub secrets: Vec<Secret>,
}

impl Finder {
    /// Nil if there's nothing worth looking for.
    pub fn new(secrets: Vec<Secret>) -> Option<Self> {
        let mut patterns: Vec<Zeroizing<String>> = Vec::new();
        let mut owners = Vec::new();
        for (index, secret) in secrets.iter().enumerate().filter(|(_, s)| is_distinctive(&s.value)) {
            let one_line = distinctive_line(&secret.value);
            for form in forms(&secret.value).into_iter().chain(one_line).map(Zeroizing::new) {
                if form.len() >= SHORTEST && !patterns.contains(&form) {
                    patterns.push(form);
                    owners.push(index);
                }
            }
        }
        if patterns.is_empty() {
            return None;
        }
        let longest = patterns.iter().map(|p| p.len()).max().unwrap_or_default();
        let automaton = AhoCorasick::builder().match_kind(MatchKind::LeftmostLongest).build(patterns.iter().map(|p| p.as_bytes())).ok()?;
        Some(Finder { automaton, owners, longest, secrets })
    }

    pub fn in_text(&self, text: &[u8]) -> Vec<Hit> {
        self.automaton.find_iter(text).map(|m| Hit { secret: self.owners[m.pattern().as_usize()], start: m.start() as u64, end: m.end() as u64 }).collect()
    }

    /// `goes_on` is asked between pieces, because some files are huge.
    fn in_reader(&self, mut reader: impl Read, goes_on: &dyn Fn(u64) -> bool) -> std::io::Result<Vec<Hit>> {
        let mut hits: Vec<Hit> = Vec::new();
        let mut buffer = Zeroizing::new(vec![0; CHUNK + self.longest]);
        // What's in the buffer from before, and where the buffer starts in the file.
        let (mut kept, mut start) = (0, 0u64);
        loop {
            let mut filled = kept;
            while filled < buffer.len() {
                match reader.read(&mut buffer[filled..])? {
                    0 => break,
                    count => filled += count,
                }
            }
            let is_last = filled < buffer.len();
            // One that begins near the end may be longer than what has been read, so it waits for the next piece.
            let settled = if is_last { filled } else { filled - self.longest + 1 };
            let mut next = settled;
            for hit in self.automaton.find_iter(&buffer[..filled]).take_while(|m| m.start() < settled) {
                hits.push(Hit { secret: self.owners[hit.pattern().as_usize()], start: start + hit.start() as u64, end: start + hit.end() as u64 });
                next = next.max(hit.end());
            }
            if is_last || !goes_on((filled - kept) as u64) {
                return Ok(hits);
            }
            buffer.copy_within(next..filled, 0);
            (kept, start) = (filled - next, start + next as u64);
        }
    }

    fn in_file(&self, path: &Path, goes_on: &dyn Fn(u64) -> bool) -> std::io::Result<Vec<Hit>> {
        let file = File::open(path)?;
        if is_compressed(path) {
            let reader = ruzstd::decoding::StreamingDecoder::new(BufReader::new(file)).map_err(|e| std::io::Error::other(e.to_string()))?;
            self.in_reader(reader, goes_on)
        } else {
            self.in_reader(file, goes_on)
        }
    }

    /// What `hits` in one place come to, one for each value.
    fn summed(&self, hits: &[Hit], path: &Path, place: Place, agent: &str) -> Vec<Leak> {
        let mut leaks: Vec<Leak> = Vec::new();
        for hit in hits {
            let secret = &self.secrets[hit.secret];
            match leaks.iter_mut().find(|l| l.is_of(secret)) {
                Some(known) => known.count += 1,
                None => leaks.push(Leak {
                    vault: secret.vault.clone(),
                    entry: secret.entry.clone(),
                    field: secret.field.clone(),
                    path: path.into(),
                    place: place.clone(),
                    agent: agent.into(),
                    line: 0,
                    count: 1,
                    is_old: secret.is_old,
                }),
            }
        }
        leaks
    }
}

/// Random enough that finding it somewhere else can't be a coincidence.
fn is_distinctive(value: &str) -> bool {
    let value = value.trim();
    let kinds = value.chars().collect::<BTreeSet<_>>().len();
    let is_a_word = value.len() < 16 && value.chars().all(char::is_alphabetic);
    value.len() >= SHORTEST && kinds >= 5 && !is_a_word
}

/// A key with several lines is often pasted with other line breaks or spaces before them, so one of them is enough.
fn distinctive_line(value: &str) -> Option<String> {
    let lines = value.trim().lines().map(str::trim).filter(|l| !l.starts_with("-----") && l.len() >= 32);
    let longest = lines.max_by_key(|l| l.len())?;
    (value.trim() != longest).then(|| longest.into())
}

fn is_compressed(path: &Path) -> bool {
    path.extension().is_some_and(|e| e == "zst")
}

fn is_database(path: &Path) -> bool {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    [".sqlite", ".db", ".vscdb"].iter().any(|kind| name.contains(kind))
}

/// Whether the value can be crossed out in it, without breaking the file.
pub fn can_be_crossed_out(path: &Path) -> bool {
    !is_compressed(path) && !is_database(path)
}

struct Candidate {
    path: PathBuf,
    place: Place,
    agent: String,
}

/// Lets another thread see how far a search has got, and stop it.
#[derive(Default)]
pub struct Progress {
    pub files: AtomicUsize,
    pub bytes: AtomicU64,
    pub stop: AtomicBool,
}

pub struct Looked {
    pub leaks: Vec<Leak>,
    /// Folders and files left out, in words.
    pub skipped: Vec<String>,
}

pub struct Search<'a> {
    /// Nil looks in the usual places.
    pub paths: &'a [PathBuf],
    pub home: &'a Path,
    /// Leaves out what hasn't changed since then, in milliseconds since 1970.
    pub since: u64,
    /// The agents' conversations as well. They can be many gigabytes.
    pub conversations: bool,
    /// Takes its time so nobody notices.
    pub gently: bool,
    /// The app's own folder and the vaults'.
    pub ours: &'a [PathBuf],
}

impl Search<'_> {
    pub fn run(&self, finder: &Finder, progress: &Progress) -> Looked {
        let mut skipped = Vec::new();
        let candidates = self.candidates(&mut skipped);
        let next = AtomicUsize::new(0);
        let (leaks, large) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        let threads = if self.gently { 1 } else { (cores / 2).clamp(1, 6) };
        let work = || {
            if self.gently {
                be_gentle();
            }
            while let Some(Candidate { path, place, agent }) = candidates.get(next.fetch_add(1, Ordering::Relaxed)) {
                if progress.stop.load(Ordering::Relaxed) {
                    return;
                }
                progress.files.fetch_add(1, Ordering::Relaxed);
                let Ok(info) = fs::metadata(path) else { continue };
                if self.is_old(&info) || is_only_in_the_cloud(&info) {
                    continue;
                }
                let is_too_big = match place {
                    Place::File | Place::Env => info.len() > LARGEST_FILE && self.paths.is_empty(),
                    Place::Conversation => self.gently && is_database(path) && info.len() > LARGEST_DATABASE,
                    Place::History => false,
                };
                if is_too_big {
                    if *place == Place::Conversation {
                        large.lock().unwrap_or_else(|p| p.into_inner()).push(scan::short(path, self.home));
                    }
                    continue;
                }
                let goes_on = |bytes: u64| {
                    progress.bytes.fetch_add(bytes, Ordering::Relaxed);
                    !progress.stop.load(Ordering::Relaxed)
                };
                let Ok(hits) = finder.in_file(path, &goes_on) else { continue };
                if hits.is_empty() {
                    continue;
                }
                let mut found = finder.summed(&hits, path, place.clone(), agent);
                if !is_compressed(path) && !is_database(path) {
                    number_lines(&mut found, finder, &hits, path);
                }
                leaks.lock().unwrap_or_else(|p| p.into_inner()).extend(found);
            }
        };
        std::thread::scope(|scope| {
            for _ in 0..threads {
                scope.spawn(work);
            }
        });
        let mut leaks = leaks.into_inner().unwrap_or_else(|p| p.into_inner());
        leaks.sort_by(|a: &Leak, b| (&a.place, &a.path, &a.field).cmp(&(&b.place, &b.path, &b.field)));
        skipped.extend(large.into_inner().unwrap_or_else(|p| p.into_inner()));
        Looked { leaks, skipped }
    }

    fn is_old(&self, info: &fs::Metadata) -> bool {
        let changed = info.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(u64::MAX, |d| d.as_millis() as u64);
        changed < self.since
    }

    fn candidates(&self, skipped: &mut Vec<String>) -> Vec<Candidate> {
        let mut found: Vec<Candidate> = Vec::new();
        let agents = agents(self.home);
        let add = |path: PathBuf, found: &mut Vec<Candidate>| {
            // Names that aren't text can't be written down.
            if self.ours.iter().any(|ours| path.starts_with(ours)) || path.to_str().is_none() {
                return;
            }
            let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let (place, agent) = if is_history(&name) {
                (Place::History, String::new())
            } else if scan::is_env_file(&path) {
                (Place::Env, String::new())
            } else if let Some((_, agent)) = agents.iter().find(|(folder, _)| path.starts_with(folder)) {
                // The settings next to the conversations aren't one.
                let is_settings =
                    ["json", "toml"].iter().any(|e| path.extension().is_some_and(|x| x == *e)) && agents.iter().any(|(f, _)| path.parent() == Some(f));
                if is_settings { (Place::File, String::new()) } else { (Place::Conversation, agent.to_string()) }
            } else {
                (Place::File, String::new())
            };
            found.push(Candidate { path, place, agent });
        };
        let is_talk = |folder: &Path| agents.iter().any(|(talk, _)| talk == folder);
        if self.paths.is_empty() {
            for file in scan::direct_files(self.home).filter(|p| !is_media(p)) {
                add(file, &mut found);
            }
            for folder in scan::subfolders(self.home) {
                let name = folder.file_name().unwrap_or_default().to_string_lossy().into_owned();
                if scan::ASKED_ABOUT.contains(&name.as_str()) {
                    skipped.push(scan::short(&folder, self.home));
                } else if !is_ignored(&name) {
                    walk(&folder, &is_talk, &mut |path| add(path, &mut found));
                }
            }
            for (folder, _) in agents.iter().filter(|_| self.conversations) {
                walk(folder, &|_| false, &mut |path| add(path, &mut found));
            }
            for path in HISTORIES.iter().map(|p| self.home.join(p)).filter(|p| p.is_file()) {
                add(path, &mut found);
            }
        }
        for path in self.paths {
            if path.is_file() {
                add(path.clone(), &mut found);
            } else {
                walk(path, &|_| false, &mut |path| add(path, &mut found));
            }
        }
        let mut seen = BTreeSet::new();
        found.retain(|c| seen.insert(c.path.clone()));
        found
    }
}

/// Where agents and editors keep what was said, and what to call them.
fn agents(home: &Path) -> Vec<(PathBuf, &'static str)> {
    let mut found = vec![
        (home.join(".claude"), "Claude Code"),
        (home.join(".codex"), "Codex"),
        (home.join(".cursor"), "Cursor"),
        (home.join(".gemini"), "Gemini"),
        (home.join(".copilot"), "Copilot"),
        (home.join(".t3/userdata"), "T3 Code"),
        (home.join(".local/share/opencode"), "OpenCode"),
    ];
    let settings = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else if cfg!(windows) {
        home.join("AppData/Roaming")
    } else {
        home.join(".config")
    };
    for (folder, agent) in [
        ("Claude/claude-code-sessions", "Claude"),
        ("Claude/local-agent-mode-sessions", "Claude"),
        ("Cursor/User", "Cursor"),
        ("Code/User", "VS Code"),
        ("Windsurf/User", "Windsurf"),
        ("Zed", "Zed"),
    ] {
        found.push((settings.join(folder), agent));
    }
    found.retain(|(folder, _)| folder.is_dir());
    found
}

/// The ones in folders that are otherwise left out.
const HISTORIES: &[&str] = &[".local/share/fish/fish_history", "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"];

fn is_history(name: &str) -> bool {
    let known = ["fish_history", "ConsoleHost_history.txt"].contains(&name);
    known || name.starts_with('.') && name.ends_with("_history") || name.ends_with(".history") || name.ends_with(".historynew")
}

/// Folders of downloaded or built things, on top of the ones [`scan`] leaves out.
fn is_ignored(name: &str) -> bool {
    const ALSO: &[&str] = &[
        ".git",
        ".hg",
        ".svn",
        ".Trash",
        ".cache",
        ".cargo",
        ".rustup",
        ".npm",
        ".nvm",
        ".pnpm-store",
        ".yarn",
        ".bun",
        ".gradle",
        ".android",
        ".cocoapods",
        ".pub-cache",
        ".ollama",
        ".venv",
        ".tox",
        ".next",
        ".nuxt",
        ".turbo",
        ".terraform",
        ".swiftpm",
        ".build",
    ];
    scan::IGNORED.contains(&name) || ALSO.contains(&name) || name.ends_with(".app") || name.ends_with(".xcarchive")
}

fn is_media(path: &Path) -> bool {
    const MEDIA: &[&str] = &[
        "png",
        "jpg",
        "jpeg",
        "gif",
        "webp",
        "heic",
        "ico",
        "icns",
        "bmp",
        "tiff",
        "psd",
        "mp3",
        "m4a",
        "wav",
        "aac",
        "flac",
        "ogg",
        "pcm",
        "mp4",
        "mov",
        "mkv",
        "webm",
        "avi",
        "zip",
        "gz",
        "tgz",
        "bz2",
        "xz",
        "7z",
        "rar",
        "dmg",
        "iso",
        "img",
        "pkg",
        "ipa",
        "apk",
        "aab",
        "jar",
        "o",
        "a",
        "so",
        "dylib",
        "dll",
        "exe",
        "rlib",
        "rmeta",
        "wasm",
        "pack",
        "idx",
        "ttf",
        "otf",
        "woff",
        "woff2",
        "pdf",
        "blend",
        "glb",
        "usdz",
        "onnx",
        "safetensors",
        "gguf",
        "akv",
        "pyc",
        "class",
        "node",
    ];
    path.extension().and_then(|e| e.to_str()).is_some_and(|e| MEDIA.contains(&e.to_ascii_lowercase().as_str()))
}

/// Links aren't followed, so nothing is read twice and nothing loops.
fn walk(folder: &Path, leaves_out: &dyn Fn(&Path) -> bool, add: &mut dyn FnMut(PathBuf)) {
    let mut folders = vec![folder.to_path_buf()];
    while let Some(folder) = folders.pop() {
        if leaves_out(&folder) {
            continue;
        }
        // A browser's profile is full of tokens that only mean something to it.
        if ["Local State", "cookies.sqlite"].iter().any(|file| folder.join(file).is_file()) {
            continue;
        }
        for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
            let Ok(kind) = entry.file_type() else { continue };
            let path = entry.path();
            if kind.is_dir() && !is_ignored(&entry.file_name().to_string_lossy()) {
                folders.push(path);
            } else if kind.is_file() && !is_media(&path) {
                add(path);
            }
        }
    }
}

fn number_lines(leaks: &mut [Leak], finder: &Finder, hits: &[Hit], path: &Path) {
    let Ok(mut file) = File::open(path) else { return };
    let (mut line, mut at) = (1, 0u64);
    let mut buffer = vec![0; CHUNK];
    for hit in hits {
        let secret = &finder.secrets[hit.secret];
        let Some(leak) = leaks.iter_mut().find(|l| l.line == 0 && l.is_of(secret)) else { continue };
        while at < hit.start {
            let want = ((hit.start - at) as usize).min(buffer.len());
            let Ok(count @ 1..) = file.read(&mut buffer[..want]) else { return };
            line += buffer[..count].iter().filter(|b| **b == b'\n').count() as u64;
            at += count as u64;
        }
        leak.line = line;
    }
}

/// Writes asterisks over every copy, so the file keeps its size and whatever uses it doesn't notice. Returns how many.
pub fn cross_out(path: &Path, finder: &Finder) -> std::io::Result<usize> {
    let hits = finder.in_file(path, &|_| true)?;
    if hits.is_empty() {
        return Ok(0);
    }
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let changed = file.metadata()?.modified();
    for hit in &hits {
        file.seek(SeekFrom::Start(hit.start))?;
        // A key can have several lines, and they stay as many.
        let mut old = Zeroizing::new(vec![0; (hit.end - hit.start) as usize]);
        file.read_exact(&mut old)?;
        old.iter_mut().filter(|b| !b"\r\n".contains(b)).for_each(|b| *b = b'*');
        file.seek(SeekFrom::Start(hit.start))?;
        file.write_all(&old)?;
    }
    file.sync_all()?;
    // Agents sort their conversations by date, and this isn't something that was said.
    if let Ok(changed) = changed {
        let _ = file.set_modified(changed);
    }
    Ok(hits.len())
}

/// Reading a file that iCloud has evicted would download it.
#[cfg(target_os = "macos")]
fn is_only_in_the_cloud(info: &fs::Metadata) -> bool {
    std::os::macos::fs::MetadataExt::st_flags(info) & 0x4000_0000 != 0
}

#[cfg(not(target_os = "macos"))]
fn is_only_in_the_cloud(_: &fs::Metadata) -> bool {
    false
}

/// Lets everything else on this computer go first.
fn be_gentle() {
    // SAFETY: changes only this thread's own priority.
    #[cfg(target_os = "macos")]
    unsafe {
        libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_BACKGROUND, 0);
    }
    // SAFETY: on Linux, 0 means only the thread that calls it.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS as _, 0, 19);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finder(values: &[&str]) -> Finder {
        let secret = |(n, value): (usize, &&str)| Secret {
            vault: "v".into(),
            entry: format!("e{n}"),
            field: "KEY".into(),
            value: value.to_string().into(),
            is_old: false,
        };
        Finder::new(values.iter().enumerate().map(secret).collect()).unwrap()
    }

    #[test]
    fn finds_exact_values_in_any_form() {
        let pem = "-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQgabcdefghijklmnop\nQRSTUVWXYZ\n-----END PRIVATE KEY-----\n";
        let finder = finder(&["sk/live+9f8e7d6c5b", "password", "short", pem, "aaaaaaaaaaaa"]);
        let found = |text: &str| finder.in_text(text.as_bytes()).iter().map(|h| h.secret).collect::<Vec<_>>();
        assert_eq!(found("KEY=sk/live+9f8e7d6c5b"), [0]);
        assert_eq!(found("?k=sk%2Flive%2B9f8e7d6c5b&b=c2svbGl2ZSs5ZjhlN2Q2YzVi"), [0, 0]);
        assert_eq!(found("password short aaaaaaaaaaaa sk/live+9f8e7d6c5"), [] as [usize; 0], "words and almost the same don't count");
        assert_eq!(found(pem), [3], "once, not once for each of its lines");
        assert_eq!(found(&serde_json::json!({ "key": pem }).to_string()), [3]);
        assert_eq!(found(&pem.replace('\n', "\r\n    ")), [3]);
    }

    #[test]
    fn reads_in_pieces_without_missing_any() {
        let (one, two) = ("sk-0123456789abcdef", "0123456789abcdefghij");
        let finder = finder(&[one, two]);
        for before in [0, 1, CHUNK - 25, CHUNK - 19, CHUNK - 10, CHUNK, CHUNK + 5, 2 * CHUNK + 3] {
            let text = [vec![b'x'; before], one.into(), b"\n".into(), two.into(), vec![b'y'; CHUNK]].concat();
            let hits = finder.in_reader(&text[..], &|_| true).unwrap();
            let places: Vec<_> = hits.iter().map(|h| (h.secret, h.start as usize)).collect();
            assert_eq!(places, [(0, before), (1, before + one.len() + 1)], "{before}");
        }
    }

    #[test]
    fn looks_where_keys_end_up() {
        let folder = tempfile::tempdir().unwrap();
        let home = folder.path();
        let key = "sk-0123456789abcdef";
        let write = |path: &str, text: &str| {
            let path = home.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write("code/shop/.env", &format!("A=1\nKEY={key}\n"));
        write("code/shop/deploy.sh", &format!("curl -H 'x: {key}'\ncurl {key}"));
        write("code/shop/node_modules/x/index.js", key);
        write("code/shop/logo.png", key);
        write(".zsh_history", &format!(": 1:0;export KEY={key}\n"));
        write(".claude/projects/shop/one.jsonl", &format!("{{\"a\":1}}\n{{\"text\":\"{key}\"}}\n"));
        write(".zsh_sessions/1.history", &format!("export KEY={key}\n"));
        write(".t3/projects/app/key.txt", key);
        write("vaults/Main.txt", key);
        write("Downloads/notes.txt", key);
        let finder = finder(&[key]);
        let search = |paths: &[PathBuf], since, conversations| {
            let ours = [home.join("vaults")];
            let looked = Search { paths, home, since, conversations, gently: false, ours: &ours }.run(&finder, &Progress::default());
            let line = |l: &Leak| format!("{:?} {}:{} x{} {}", l.place, scan::short(&l.path, home), l.line, l.count, l.agent).trim_end().to_string();
            (looked.leaks.iter().map(line).collect::<Vec<_>>(), looked.skipped)
        };
        let mut expected = vec![
            "Env ~/code/shop/.env:2 x1",
            "History ~/.zsh_history:1 x1",
            "History ~/.zsh_sessions/1.history:1 x1",
            "Conversation ~/.claude/projects/shop/one.jsonl:2 x1 Claude Code",
            "File ~/.t3/projects/app/key.txt:1 x1",
            "File ~/code/shop/deploy.sh:1 x2",
        ];
        let (found, skipped) = search(&[], 0, true);
        if cfg!(target_os = "macos") {
            assert_eq!((found, skipped), (expected.iter().map(|s| s.to_string()).collect(), vec!["~/Downloads".to_string()]));
        } else {
            expected.insert(5, "File ~/Downloads/notes.txt:1 x1");
            assert_eq!(found, expected);
        }
        assert_eq!(search(&[], 0, false).0.len(), expected.len() - 1);
        assert!(search(&[], crate::now() + 60_000, true).0.is_empty(), "nothing has changed since");
        assert_eq!(search(&[home.join("Downloads")], 0, true).0, ["File ~/Downloads/notes.txt:1 x1"]);

        let talk = home.join(".claude/projects/shop/one.jsonl");
        let before = fs::metadata(&talk).unwrap();
        assert_eq!(cross_out(&talk, &finder).unwrap(), 1);
        assert_eq!(fs::read_to_string(&talk).unwrap(), format!("{{\"a\":1}}\n{{\"text\":\"{}\"}}\n", "*".repeat(key.len())));
        assert_eq!(fs::metadata(&talk).unwrap().modified().unwrap(), before.modified().unwrap());
        assert_eq!(cross_out(&talk, &finder).unwrap(), 0);
    }
}
