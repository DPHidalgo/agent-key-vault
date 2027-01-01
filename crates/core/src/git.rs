//! What's about to be committed, and a hook that checks it in every repository of this computer. What Git has to know about
//! the person's accounts is in `accounts`.
//!
//! Git 2.54 and later can keep hooks in the person's settings, next to the ones each repository already has. With an
//! earlier one there's no way to do it without taking the place of those, so it isn't done.

mod accounts;

use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use serde::Serialize;

pub(crate) use accounts::stuck;
pub use accounts::{Account, changed, set_accounts, unstick};

use crate::{Error, Result, bail, leaks, paths, proto::Piece};

const EVENT: &str = "hook.agent-key-vault.event";
const COMMAND: &str = "hook.agent-key-vault.command";
const NEEDED: (u32, u32) = (2, 54);
/// The first one that can tell accounts apart by the address of the code.
pub(crate) const NEEDED_FOR_ACCOUNTS: (u32, u32) = (2, 36);
/// More than this in one commit is data, and checking it would take too long.
const MOST: usize = 24 * 1024 * 1024;
/// Each one takes a moment, and whoever commits is waiting.
const MOST_BINARY: usize = 100;

#[derive(Serialize, Clone, Copy, Debug, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Hook {
    On,
    Off,
    /// Git is too old for it.
    Old,
    /// There's no git.
    Missing,
}

/// `user` is the person's folder. Tests have one of their own, and don't touch the person's settings.
fn git(user: &Path) -> Option<Command> {
    let program = if cfg!(target_os = "macos") {
        // An app doesn't get the person's PATH. And without Apple's tools, /usr/bin/git only opens a window to install them.
        let known = ["/opt/homebrew/bin/git", "/usr/local/bin/git"].map(PathBuf::from).into_iter().find(|p| p.is_file());
        let has_tools = || quiet(Command::new("/usr/bin/xcode-select").arg("-p")).is_some();
        known.or_else(|| has_tools().then(|| "/usr/bin/git".into()))?
    } else {
        "git".into()
    };
    let mut git = Command::new(program);
    if user != paths::user_home() {
        git.env("GIT_CONFIG_GLOBAL", user.join(".gitconfig")).env("GIT_CONFIG_NOSYSTEM", "1");
    }
    Some(git)
}

/// What it printed, if it went well.
fn quiet(command: &mut Command) -> Option<String> {
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(command, 0x0800_0000); // Without a console window.
    let output = command.stdin(Stdio::null()).output().ok().filter(|o| o.status.success())?;
    Some(String::from_utf8_lossy(&output.stdout).trim_end().into())
}

/// `git version 2.54.0 (Apple Git-157)`
fn version(text: &str) -> Option<(u32, u32)> {
    let mut numbers = text.split_whitespace().nth(2)?.split('.').map(|n| n.parse().ok());
    Some((numbers.next()??, numbers.next()??))
}

/// What Git answers in this folder. For whoever is in a terminal.
pub fn here(arguments: &[&str]) -> Option<String> {
    git(&paths::user()).and_then(|mut git| quiet(git.args(arguments))).filter(|answer| !answer.is_empty())
}

/// The version of Git on this computer, if there's one.
pub(crate) fn installed(user: &Path) -> Option<(u32, u32)> {
    version(&git(user).and_then(|mut git| quiet(git.arg("version")))?)
}

/// The name and the email of the commits wherever nothing else says them. `home` is any folder of ours, without code.
pub(crate) fn author(user: &Path, home: &Path) -> [Option<String>; 2] {
    ["user.name", "user.email"].map(|setting| {
        let mut git = git(user)?;
        // Someone may have everything in one place, with a repository above this folder.
        git.current_dir(home).env("GIT_CEILING_DIRECTORIES", home.parent()?);
        quiet(git.args(["config", "--get", setting])).filter(|value| !value.is_empty())
    })
}

/// Says who the commits are from, for the code where nothing else does.
pub fn set_author(user: &Path, name: &str, email: &str) -> Result<()> {
    let (name, email) = (name.trim(), email.trim());
    if name.is_empty() || !email.contains('@') || email.contains(char::is_whitespace) {
        bail!("Write a name and an email.");
    }
    let save = |setting: &str, value: &str| git(user).and_then(|mut git| quiet(git.args(["config", "--global", setting, value])));
    let is_done = save("user.name", name).and_then(|_| save("user.email", email));
    is_done.map(|_| ()).ok_or_else(|| Error("Git couldn't save it in your settings.".into()))
}

/// Does nothing if the app is gone, so deleting it doesn't leave the person unable to commit.
fn command_for(tool: &Path) -> String {
    // Git runs it with a shell on every system.
    let tool = tool.to_string_lossy().replace('\\', "/");
    let tool = format!("'{}'", tool.trim_start_matches("//?/").replace('\'', r"'\''"));
    format!("test ! -x {tool} || {tool} leaks --staged --commit")
}

/// Whether every commit is checked with this `tool`.
pub fn hook(user: &Path, tool: &Path) -> Hook {
    match installed(user) {
        None => return Hook::Missing,
        Some(version) if version < NEEDED => return Hook::Old,
        Some(_) => {}
    }
    let is_on = git(user).and_then(|mut git| quiet(git.args(["config", "--global", "--get", COMMAND]))).is_some_and(|c| c == command_for(tool));
    if is_on { Hook::On } else { Hook::Off }
}

pub fn set_hook(user: &Path, tool: &Path, on: bool) -> Result<()> {
    match hook(user, tool) {
        Hook::Missing => bail!("There's no git on this computer."),
        Hook::Old => bail!("It needs git {}.{} or later. With an earlier one, run `akv leaks --staged` before you commit.", NEEDED.0, NEEDED.1),
        Hook::On | Hook::Off => {}
    }
    let config = |arguments: &[&str]| git(user).and_then(|mut git| quiet(git.args(["config", "--global"]).args(arguments)));
    if on {
        let is_done = config(&["--replace-all", EVENT, "pre-commit"]).and_then(|_| config(&["--replace-all", COMMAND, &command_for(tool)]));
        is_done.map(|_| ()).ok_or_else(|| Error("Git couldn't save it in your settings.".into()))
    } else {
        config(&["--remove-section", "hook.agent-key-vault"]);
        Ok(())
    }
}

/// The lines that the next commit in this folder adds. True if there were too many and some are missing.
pub fn staged() -> Result<(Vec<Piece>, bool)> {
    let ask = |arguments: &[&str]| -> Result<Vec<u8>> {
        let mut git = Command::new("git"); // Always from a terminal or from git itself.
        let output = git.args(arguments).stdin(Stdio::null()).output().map_err(|e| Error(format!("Couldn't run git: {e}")))?;
        if !output.status.success() {
            let text = String::from_utf8_lossy(&output.stderr);
            bail!("Git said: {}", text.lines().next().unwrap_or("nothing"));
        }
        Ok(output.stdout)
    };
    let lines = "-c core.quotePath=false diff --cached --unified=0 --no-color --no-ext-diff --no-textconv --src-prefix=a/ --dst-prefix=b/ --diff-filter=d";
    let diff = ask(&lines.split(' ').collect::<Vec<_>>())?;
    let (mut pieces, mut is_cut) = added(&String::from_utf8_lossy(&diff), MOST);

    // Git doesn't show lines of the files it takes for binary, such as the ones in UTF-16 or those that a repository says
    // aren't worth reading. They're checked whole.
    let list = ask(&["diff", "--cached", "--numstat", "-z", "--no-renames", "--no-ext-diff", "--no-textconv", "--diff-filter=d"])?;
    let list = String::from_utf8_lossy(&list);
    let files: Vec<_> = list.split('\0').filter_map(|line| line.strip_prefix("-\t-\t")).filter(|path| !leaks::is_media(Path::new(path))).collect();
    is_cut |= files.len() > MOST_BINARY;
    let mut left = MOST - pieces.iter().map(|p| p.text.len()).sum::<usize>().min(MOST);
    for path in files.into_iter().take(MOST_BINARY) {
        let blob = format!(":{path}");
        let size = ask(&["cat-file", "-s", &blob]).ok().and_then(|size| String::from_utf8_lossy(&size).trim().parse::<usize>().ok());
        if size.is_none_or(|size| size > left) {
            is_cut = true;
            continue;
        }
        let text = in_any_encoding(&ask(&["cat-file", "blob", &blob])?);
        left -= text.len().min(left);
        pieces.push(Piece { path: path.into(), line: 1, text });
    }
    Ok((pieces, is_cut))
}

/// Windows programs often write UTF-16.
fn in_any_encoding(bytes: &[u8]) -> String {
    let pairs = |read: fn([u8; 2]) -> u16| String::from_utf16_lossy(&bytes[2..].as_chunks().0.iter().map(|pair| read(*pair)).collect::<Vec<_>>());
    match bytes {
        [0xff, 0xfe, ..] => pairs(u16::from_le_bytes),
        [0xfe, 0xff, ..] => pairs(u16::from_be_bytes),
        _ => String::from_utf8_lossy(bytes).into(),
    }
}

fn added(diff: &str, most: usize) -> (Vec<Piece>, bool) {
    let mut pieces: Vec<Piece> = Vec::new();
    let (mut path, mut size) = (String::new(), 0);
    // How many added lines are left in this part. A line of a file can look like anything, even like a heading.
    let mut left = 0;
    for line in diff.split('\n') {
        if let (Some(text), Some(piece), 1..) = (line.strip_prefix('+'), pieces.last_mut(), left) {
            size += text.len() + 1;
            if size > most {
                return (pieces, true);
            }
            piece.text += text;
            piece.text.push('\n');
            left -= 1;
        } else if let Some(name) = line.strip_prefix("+++ ") {
            let name = name.trim_end_matches('\t').trim_matches('"');
            path = name.strip_prefix("b/").unwrap_or(name).into();
        } else if let Some(place) = line.strip_prefix("@@ ").and_then(|l| l.split_whitespace().find_map(|part| part.strip_prefix('+'))) {
            let (first, count) = place.split_once(',').unwrap_or((place, "1"));
            left = count.parse().unwrap_or(0);
            if left > 0 {
                pieces.push(Piece { path: path.clone(), line: first.parse().unwrap_or(0), text: String::new() });
            }
        }
    }
    (pieces, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_what_a_commit_adds() {
        let diff = "diff --git a/one.js b/one.js\nindex 1..2 100644\n--- a/one.js\n+++ b/one.js\n@@ -3 +3,2 @@ function x() {\n-old\n+new\n+++ b/fake\n@@ -9,2 +11,0 @@\n-a\n-b\n@@ -20,0 +21 @@\n+last\n\\ No newline at end of file\ndiff --git a/with space b/with space\nnew file mode 100644\n--- /dev/null\n+++ b/with space\t\n@@ -0,0 +1 @@\n+x\n";
        let piece = |path: &str, line, text: &str| Piece { path: path.into(), line, text: text.into() };
        assert_eq!(added(diff, 1000), (vec![piece("one.js", 3, "new\n++ b/fake\n"), piece("one.js", 21, "last\n"), piece("with space", 1, "x\n")], false));
        assert!(added(diff, 5).1);
    }

    #[test]
    fn reads_what_windows_writes() {
        let text = "KEY=ñ1\r\n";
        let wide = |write: fn(u16) -> [u8; 2]| [0xfeff].into_iter().chain(text.encode_utf16()).flat_map(write).collect::<Vec<_>>();
        assert_eq!([in_any_encoding(&wide(u16::to_le_bytes)), in_any_encoding(&wide(u16::to_be_bytes)), in_any_encoding(text.as_bytes())], [text; 3]);
    }

    #[test]
    fn knows_which_git_can_do_it() {
        assert_eq!(version("git version 2.54.0 (Apple Git-157)"), Some((2, 54)));
        assert_eq!(version("git version 2.39.5.windows.1"), Some((2, 39)));
        assert_eq!(version("nothing"), None);
        assert_eq!(command_for(Path::new("/a b/it's/akv")), r"test ! -x '/a b/it'\''s/akv' || '/a b/it'\''s/akv' leaks --staged --commit");
    }
}
