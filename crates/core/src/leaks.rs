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

use crate::{mcp, model::Field, redact::forms, scan};

/// Shorter values turn up everywhere by chance.
pub const SHORTEST: usize = 8;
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

impl Secret {
    /// Nil if there's nothing to look for.
    pub fn of(vault: &str, entry: &str, field: &Field, is_old: bool) -> Option<Self> {
        Some(Secret { vault: vault.into(), entry: entry.into(), field: field.name.clone(), value: field.plain_copy()?, is_old })
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Place {
    /// A `.env` file, or a server in the settings of an agent, where a link can take its place.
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
    pub fn is_of(&self, secret: &Secret) -> bool {
        self.entry == secret.entry && self.field == secret.field && self.is_old == secret.is_old
    }
}

pub struct Hit {
    pub secret: usize,
    pub start: u64,
    pub end: u64,
    /// Only one of its lines.
    is_part: bool,
}

pub struct Finder {
    automaton: AhoCorasick,
    /// Which secret each pattern belongs to, and whether it's only one of its lines.
    owners: Vec<(usize, bool)>,
    longest: usize,
    pub secrets: Vec<Secret>,
}

impl Finder {
    /// Nil if there's nothing worth looking for.
    pub fn new(secrets: Vec<Secret>) -> Option<Self> {
        let mut patterns: Vec<Zeroizing<String>> = Vec::new();
        let mut owners = Vec::new();
        for (index, secret) in secrets.iter().enumerate().filter(|(_, s)| is_distinctive(&s.value)) {
            let whole = forms(&secret.value).into_iter().map(|form| (form, false));
            let lines = distinctive_lines(&secret.value).into_iter().map(|line| (line.to_string(), true));
            for (form, is_part) in whole.chain(lines) {
                let form = Zeroizing::new(form);
                if form.len() >= SHORTEST && !patterns.contains(&form) {
                    patterns.push(form);
                    owners.push((index, is_part));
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

    /// `start` is where the text begins in its file.
    fn hit(&self, found: aho_corasick::Match, start: u64) -> Hit {
        let (secret, is_part) = self.owners[found.pattern().as_usize()];
        Hit { secret, start: start + found.start() as u64, end: start + found.end() as u64, is_part }
    }

    pub fn in_text(&self, text: &[u8]) -> Vec<Hit> {
        self.automaton.find_iter(text).map(|m| self.hit(m, 0)).collect()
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
                hits.push(self.hit(hit, start));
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
    pub fn summed(&self, hits: &[Hit], path: &Path, place: Place, agent: &str) -> Vec<Leak> {
        let mut leaks: Vec<Leak> = Vec::new();
        for (n, hit) in hits.iter().enumerate() {
            // The lines of one copy are one after the other, with little between them.
            if n > 0 && hit.is_part && hits[n - 1].is_part && hits[n - 1].secret == hit.secret && hit.start - hits[n - 1].end < 200 {
                continue;
            }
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
pub fn is_distinctive(value: &str) -> bool {
    let value = value.trim();
    let kinds = value.chars().collect::<BTreeSet<_>>().len();
    let is_a_word = value.len() < 16 && value.chars().all(char::is_alphabetic);
    value.len() >= SHORTEST && kinds >= 5 && !is_a_word
}

/// Whether trying many values could come across this one. An agent mustn't hear that one of those is in a file, because
/// it could have written the file itself, with a guess on each line.
pub fn can_be_guessed(value: &str) -> bool {
    let value = value.trim();
    if let Some(password) = url::Url::parse(value).ok().as_ref().and_then(|link| link.password()) {
        return can_be_guessed(password);
    }
    let kind = |c: char| (c.is_ascii_digit(), c.is_lowercase(), c.is_uppercase());
    let changes = value.chars().zip(value.chars().skip(1)).filter(|(a, b)| kind(*a) != kind(*b)).count();
    // Random text goes back and forth between letters and digits. What people make up doesn't.
    !value.starts_with("-----BEGIN") && (value.contains(char::is_whitespace) || value.len() + changes < 22)
}

/// A key with several lines is often pasted with other line breaks, or with something before each line. So each line
/// counts, except the ones that other keys can have too.
fn distinctive_lines(value: &str) -> Vec<&str> {
    const HEADER_OF_SSH: &str = "b3BlbnNzaC1rZXkt";
    let (mut lines, mut is_public) = (Vec::new(), false);
    for line in value.trim().lines().map(str::trim) {
        if line.starts_with("-----") {
            is_public = line.contains("CERTIFICATE") || line.contains("PUBLIC");
        } else if !is_public && line.len() >= 32 && line != value.trim() && !line.starts_with(HEADER_OF_SSH) {
            lines.push(line);
        }
    }
    let is_code = |line: &str| line.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b));
    if lines.iter().any(|line| is_code(line)) {
        lines.retain(|line| is_code(line));
        return lines;
    }
    lines.into_iter().max_by_key(|line| line.len()).into_iter().collect()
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
    /// Files that are there but weren't read.
    pub unread: Vec<PathBuf>,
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
        let (leaks, large, unread) = (Mutex::new(Vec::new()), Mutex::new(Vec::new()), Mutex::new(Vec::new()));
        let leave = |path: &Path| unread.lock().unwrap_or_else(|p| p.into_inner()).push(path.to_path_buf());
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
                if self.is_old(&info) {
                    continue;
                }
                if is_only_in_the_cloud(&info) {
                    leave(path);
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
                    leave(path);
                    continue;
                }
                let goes_on = |bytes: u64| {
                    progress.bytes.fetch_add(bytes, Ordering::Relaxed);
                    !progress.stop.load(Ordering::Relaxed)
                };
                let Ok(hits) = finder.in_file(path, &goes_on) else {
                    leave(path);
                    continue;
                };
                if hits.is_empty() {
                    continue;
                }
                let mut found = finder.summed(&hits, path, place.clone(), agent);
                note_servers(&mut found, finder, path);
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
        Looked { leaks, skipped, unread: unread.into_inner().unwrap_or_else(|p| p.into_inner()) }
    }

    fn is_old(&self, info: &fs::Metadata) -> bool {
        let changed = info.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(u64::MAX, |d| d.as_millis() as u64);
        changed.max(arrived(info)) < self.since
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
            } else if let Some(agent) = agents.iter().find(|a| a.has_said(&path)) {
                (Place::Conversation, agent.name.to_string())
            } else {
                (Place::File, String::new())
            };
            found.push(Candidate { path, place, agent });
        };
        let is_talk = |folder: &Path| agents.iter().any(|a| a.folder == folder);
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
            for agent in agents.iter().filter(|_| self.conversations) {
                walk(&agent.folder, &|_| false, &mut |path| add(path, &mut found));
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

/// An agent, or an editor that has one.
struct Agent {
    name: &'static str,
    folder: PathBuf,
    /// Where it keeps what was said. `*` is any folder. Next to it there are settings, scripts and plugins, which stop
    /// working if something in them is crossed out.
    talks: &'static [&'static str],
}

impl Agent {
    fn has_said(&self, path: &Path) -> bool {
        let Ok(inner) = path.strip_prefix(&self.folder) else { return false };
        let parts: Vec<_> = inner.iter().map(|part| part.to_string_lossy()).collect();
        let is_in = |talk: &&str| {
            let folders: Vec<_> = talk.split('/').collect();
            parts.len() > folders.len() && folders.iter().zip(&parts).all(|(folder, part)| ["*", &**part].contains(folder))
        };
        self.talks.iter().any(is_in) || is_database(path) || path.extension().is_some_and(|e| e == "jsonl")
    }
}

fn agents(home: &Path) -> Vec<Agent> {
    const EDITOR: &[&str] = &["workspaceStorage/*/chatSessions", "globalStorage/emptyWindowChatSessions", "globalStorage/*/tasks"];
    let mut found = vec![
        ("Claude Code", home.join(".claude"), &["projects", "sessions", "transcripts", "paste-cache", "todos", "debug"][..]),
        ("Codex", home.join(".codex"), &["sessions", "archived_sessions", "log"]),
        ("Cursor", home.join(".cursor"), &["projects/*/agent-transcripts", "projects/*/terminals", "projects/*/agent-tools", "chats"]),
        ("Gemini", home.join(".gemini"), &["tmp"]),
        ("Copilot", home.join(".copilot"), &["session-state", "history-session-state", "logs"]),
        ("T3 Code", home.join(".t3/userdata"), &["logs"]),
        ("OpenCode", home.join(".local/share/opencode"), &["storage", "log", "tool-output"]),
    ];
    let settings = if cfg!(target_os = "macos") {
        home.join("Library/Application Support")
    } else if cfg!(windows) {
        home.join("AppData/Roaming")
    } else {
        home.join(".config")
    };
    found.extend([
        ("Claude", settings.join("Claude/claude-code-sessions"), &["*"][..]),
        ("Claude", settings.join("Claude/local-agent-mode-sessions"), &[]),
        ("Cursor", settings.join("Cursor/User"), EDITOR),
        ("VS Code", settings.join("Code/User"), EDITOR),
        ("Windsurf", settings.join("Windsurf/User"), EDITOR),
        ("Zed", settings.join("Zed"), &["conversations", "threads"]),
    ]);
    found.into_iter().map(|(name, folder, talks)| Agent { name, folder, talks }).filter(|a| a.folder.is_dir()).collect()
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

pub fn is_media(path: &Path) -> bool {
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

/// In the settings of an agent, a link can only take the place of what's in the environment of a command.
fn note_servers(leaks: &mut [Leak], finder: &Finder, path: &Path) {
    if !mcp::is_settings(path) {
        return;
    }
    let values = fs::read_to_string(path).map(|text| mcp::values(path, &text)).unwrap_or_default();
    let is_there = |secret: &Secret| values.iter().any(|(_, value)| value.trim() == secret.value.trim());
    for leak in leaks {
        if finder.secrets.iter().any(|secret| leak.is_of(secret) && is_there(secret)) {
            leak.place = Place::Env;
        }
    }
}

/// Writes asterisks over every copy, so the file keeps its size and whatever uses it doesn't notice. Returns how many.
pub fn cross_out(path: &Path, finder: &Finder) -> std::io::Result<usize> {
    let mut file = fs::OpenOptions::new().read(true).write(true).open(path)?;
    let changed = file.metadata()?.modified();
    let hits = finder.in_reader(&file, &|_| true)?;
    if hits.is_empty() {
        return Ok(0);
    }
    write_over(&mut file, &hits, finder)?;
    file.sync_all()?;
    // Agents sort their conversations by date, and this isn't something that was said.
    if let Ok(changed) = changed {
        let _ = file.set_modified(changed);
    }
    Ok(hits.len())
}

fn write_over(file: &mut File, hits: &[Hit], finder: &Finder) -> std::io::Result<()> {
    for hit in hits {
        file.seek(SeekFrom::Start(hit.start))?;
        let mut old = Zeroizing::new(vec![0; (hit.end - hit.start) as usize]);
        file.read_exact(&mut old)?;
        // An agent may be writing in it right now, and what's there could be something else.
        if !matches!(finder.in_text(&old)[..], [Hit { start: 0, end, .. }] if end == old.len() as u64) {
            return Err(std::io::Error::other("it has just changed. Try again"));
        }
        // A key can have several lines, and they stay as many.
        old.iter_mut().filter(|b| !b"\r\n".contains(b)).for_each(|b| *b = b'*');
        file.seek(SeekFrom::Start(hit.start))?;
        file.write_all(&old)?;
    }
    Ok(())
}

/// When a file got here, in milliseconds since 1970. One that was unzipped or copied keeps the date it had before.
fn arrived(info: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    let time = std::os::unix::fs::MetadataExt::ctime(info).max(0) as u64 * 1000 + 999;
    #[cfg(not(unix))]
    let time = info.created().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map_or(0, |d| d.as_millis() as u64);
    time
}

/// Reading a file that iCloud or OneDrive has evicted would download it.
#[cfg(target_os = "macos")]
pub fn is_only_in_the_cloud(info: &fs::Metadata) -> bool {
    std::os::macos::fs::MetadataExt::st_flags(info) & 0x4000_0000 != 0
}

#[cfg(windows)]
pub fn is_only_in_the_cloud(info: &fs::Metadata) -> bool {
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x4_0000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;
    std::os::windows::fs::MetadataExt::file_attributes(info) & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn is_only_in_the_cloud(_: &fs::Metadata) -> bool {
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
    fn each_line_of_a_key_counts() {
        let line = |c: char| format!("{c}bcdefghijklmnopqrstuvwxyz0123456789{c}");
        let header = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW";
        let key = format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{header}\n{}\n{}\nshort==\n-----END OPENSSH PRIVATE KEY-----\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            line('A'),
            line('B'),
            line('C')
        );
        let finder = finder(&[&key]);
        let count = |text: &str| finder.summed(&finder.in_text(text.as_bytes()), Path::new("x"), Place::File, "").first().map_or(0, |l| l.count);
        let numbered: String = key.lines().enumerate().map(|(n, line)| format!("{n:>6}\t{line}\n")).collect();
        assert_eq!((finder.in_text(numbered.as_bytes()).len(), count(&numbered)), (2, 1), "both lines are crossed out, but it's one copy");
        assert_eq!(count(&key), 1);
        assert_eq!([count(header), count(&line('C')), count(&line('B'))], [0, 0, 1], "what other keys have too doesn't count");
    }

    #[test]
    fn knows_what_can_be_guessed() {
        for value in ["hunter2hunter", "CompanyName2026!", "correct horse battery staple 1", "postgres://app:s3cretpw@db.example.com:5432/shop"] {
            assert!(can_be_guessed(value), "{value}");
        }
        let link = "postgres://app:kX9vQ2mZ7pLr4TnB@db.example.com/shop";
        for value in ["sk-0123456789abcdef", "a9f8e7d6c5b4a3f2", "kX9vQ2mZ7pLr4TnB", "-----BEGIN PRIVATE KEY-----\nx", link] {
            assert!(!can_be_guessed(value), "{value}");
        }
    }

    #[test]
    fn never_writes_over_anything_else() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("one.jsonl");
        let key = "sk-0123456789abcdef";
        let finder = finder(&[key]);
        fs::write(&path, format!("12345 {key} end")).unwrap();
        let hits = finder.in_file(&path, &|_| true).unwrap();
        let now = format!("another text, and then {key}");
        fs::write(&path, &now).unwrap();
        let mut file = fs::OpenOptions::new().read(true).write(true).open(&path).unwrap();
        assert!(write_over(&mut file, &hits, &finder).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), now);
    }

    #[test]
    fn tells_conversations_from_settings() {
        let folder = tempfile::tempdir().unwrap();
        let home = folder.path();
        let settings = home.join(if cfg!(target_os = "macos") {
            "Library/Application Support"
        } else if cfg!(windows) {
            "AppData/Roaming"
        } else {
            ".config"
        });
        let key = "sk-0123456789abcdef";
        let write = |path: PathBuf| {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, key).unwrap();
            path
        };
        let talks = [
            home.join(".claude/projects/shop/one.jsonl"),
            home.join(".claude/projects/shop/one/tool-results/two.txt"),
            home.join(".claude/history.jsonl"),
            home.join(".codex/sessions/2026/12/30/one.jsonl"),
            home.join(".codex/logs_2.sqlite"),
            settings.join("Code/User/globalStorage/some.agent/tasks/1/api_conversation_history.json"),
            settings.join("Code/User/workspaceStorage/1a2b/chatSessions/one.json"),
        ]
        .map(write);
        // Crossing something out in these would break them.
        let working = [
            home.join(".claude/settings.json"),
            home.join(".claude/hooks/notify.sh"),
            home.join(".claude/plugins/some/projects/.mcp.json"),
            home.join(".codex/config.toml"),
            settings.join("Code/User/globalStorage/some.agent/settings/cline_mcp_settings.json"),
            settings.join("Code/User/settings.json"),
        ]
        .map(write);
        let search = Search { paths: &[], home, since: 0, conversations: true, gently: false, ours: &[] };
        let looked = search.run(&finder(&[key]), &Progress::default());
        let of = |place: Place| looked.leaks.iter().filter(|l| l.place == place).map(|l| l.path.clone()).collect::<BTreeSet<_>>();
        assert_eq!(of(Place::Conversation), talks.into());
        assert_eq!(of(Place::File), working.into());
    }

    #[test]
    fn says_what_it_didnt_read() {
        let folder = tempfile::tempdir().unwrap();
        let home = folder.path();
        let large = home.join(".codex/logs_2.sqlite");
        fs::create_dir_all(large.parent().unwrap()).unwrap();
        File::create(&large).unwrap().set_len(LARGEST_DATABASE + 1).unwrap();
        let search = Search { paths: &[], home, since: 0, conversations: true, gently: true, ours: &[] };
        let looked = search.run(&finder(&["sk-0123456789abcdef"]), &Progress::default());
        assert_eq!((looked.unread, looked.skipped), (vec![large], vec!["~/.codex/logs_2.sqlite".to_string()]));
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
        write("code/shop/.mcp.json", &format!(r#"{{"mcpServers":{{"x":{{"command":"x","env":{{"KEY":"{key}"}}}}}}}}"#));
        write("code/blog/.mcp.json", &format!(r#"{{"mcpServers":{{"x":{{"url":"https://x.dev","headers":{{"X-Key":"{key}"}}}}}}}}"#));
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
            "Env ~/code/shop/.mcp.json:1 x1",
            "History ~/.zsh_history:1 x1",
            "History ~/.zsh_sessions/1.history:1 x1",
            "Conversation ~/.claude/projects/shop/one.jsonl:2 x1 Claude Code",
            "File ~/.t3/projects/app/key.txt:1 x1",
            "File ~/code/blog/.mcp.json:1 x1",
            "File ~/code/shop/deploy.sh:1 x2",
        ];
        let (found, skipped) = search(&[], 0, true);
        if cfg!(target_os = "macos") {
            assert_eq!((found, skipped), (expected.iter().map(|s| s.to_string()).collect(), vec!["~/Downloads".to_string()]));
        } else {
            expected.insert(6, "File ~/Downloads/notes.txt:1 x1");
            assert_eq!(found, expected);
        }
        assert_eq!(search(&[], 0, false).0.len(), expected.len() - 1);
        assert!(search(&[], crate::now() + 60_000, true).0.is_empty(), "nothing has changed since");
        // What was copied or unzipped keeps its old date, but it has just got here.
        let day = std::time::Duration::from_secs(24 * 60 * 60);
        let script = File::options().write(true).open(home.join("code/shop/deploy.sh")).unwrap();
        script.set_modified(std::time::SystemTime::now() - 300 * day).unwrap();
        assert_eq!(search(&[], crate::now() - day.as_millis() as u64, true).0.len(), expected.len());
        assert_eq!(search(&[home.join("Downloads")], 0, true).0, ["File ~/Downloads/notes.txt:1 x1"]);

        let talk = home.join(".claude/projects/shop/one.jsonl");
        let before = fs::metadata(&talk).unwrap();
        assert_eq!(cross_out(&talk, &finder).unwrap(), 1);
        assert_eq!(fs::read_to_string(&talk).unwrap(), format!("{{\"a\":1}}\n{{\"text\":\"{}\"}}\n", "*".repeat(key.len())));
        assert_eq!(fs::metadata(&talk).unwrap().modified().unwrap(), before.modified().unwrap());
        assert_eq!(cross_out(&talk, &finder).unwrap(), 0);
    }
}
