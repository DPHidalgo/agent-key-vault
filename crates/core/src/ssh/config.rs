//! The person's SSH settings: what they say, and the few lines the app adds so SSH asks it for the keys.

use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};

use super::servers;
use crate::{
    Error, Result, paths,
    vault::{rewrite, write_private},
};

const START: &str = "# Agent Key Vault: Git and SSH use the keys in the vault for these. Turn it off in the app's settings.";
const END: &str = "# End of Agent Key Vault";

pub(super) fn file(user: &Path) -> PathBuf {
    user.join(".ssh/config")
}

/// When the person, or anyone, last changed the settings.
pub fn changed(user: &Path) -> Option<SystemTime> {
    std::fs::metadata(file(user)).and_then(|about| about.modified()).ok()
}

/// Whether SSH would run a program just by reading the settings, as with `Match exec`. When in doubt, it would.
pub(crate) fn runs_something(user: &Path) -> bool {
    let mut lines = Vec::new();
    let is_all = read(&file(user), &user.join(".ssh"), user, 0, &mut lines);
    !is_all || lines.iter().any(|words| words[0].eq_ignore_ascii_case("match") && words[1..].iter().any(|word| word.to_lowercase().contains("exec")))
}

/// Finds the lines of a file as words, with the ones of the files it includes in their place. Stops at the first one that
/// could say something else, and returns whether there was none.
fn read(file: &Path, folder: &Path, user: &Path, depth: u8, lines: &mut Vec<Vec<String>>) -> bool {
    let Ok(text) = std::fs::read(file) else { return true };
    let mut scope = None;
    for line in String::from_utf8_lossy(&text).lines() {
        let words = setting_words(line);
        let Some(name) = words.first().map(|name| name.to_lowercase()) else { continue };
        if ["match", "include"].contains(&name.as_str()) && line.contains('\\') {
            return false;
        }
        if name != "include" {
            if ["host", "match"].contains(&name.as_str()) {
                scope = Some(words.clone());
            }
            lines.push(words);
            continue;
        }
        for name in &words[1..] {
            let (start, name) = name.strip_prefix("~/").map_or((folder, name.as_str()), |rest| (user, rest));
            let (parent, last) = name.rsplit_once('/').unwrap_or(("", name));
            let is_pattern = |text: &str| text.contains(['*', '?', '[', '~', '$', '%', '\\']);
            if depth > 8 || is_pattern(parent) {
                return false;
            }
            // Reading a few more does no harm.
            let near = || std::fs::read_dir(start.join(parent)).into_iter().flatten().flatten().map(|f| f.path()).collect();
            let files: Vec<_> = if is_pattern(last) { near() } else { vec![start.join(name)] };
            if !files.iter().all(|file| read(file, folder, user, depth + 1, lines)) {
                return false;
            }
        }
        // Whatever server they were about, this file goes on with its own.
        lines.extend(scope.clone());
    }
    true
}

/// The words of a line, without the quotes they may have around them or in the middle. A `=` doesn't count before the second.
fn setting_words(line: &str) -> Vec<String> {
    let (mut words, mut word, mut quote) = (Vec::new(), None::<String>, None);
    for c in line.chars() {
        match c {
            _ if quote == Some(c) => quote = None,
            '"' | '\'' if quote.is_none() => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            _ if quote.is_none() && (c.is_whitespace() || c == '=' && words.len() + usize::from(word.is_some()) < 2) => words.extend(word.take()),
            _ => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    words
}

/// The lines about each server, or about several.
fn blocks(lines: &[Vec<String>]) -> impl Iterator<Item = &[Vec<String>]> {
    lines.chunk_by(|_, next| !["host", "match"].iter().any(|name| next[0].eq_ignore_ascii_case(name)))
}

/// What a line says, if it's there. Only the first one counts.
fn get<'a>(block: &'a [Vec<String>], name: &str) -> Option<&'a [String]> {
    block.iter().find(|words| words[0].eq_ignore_ascii_case(name)).map(|words| &words[1..])
}

/// The names that stand for one server, and not for any that looks like it.
fn whole_names(names: &[String]) -> impl Iterator<Item = &String> {
    names.iter().filter(|name| !name.contains(['*', '?', '!', ',', '#', '\\', '"', '\'']) && !name.contains(char::is_whitespace))
}

/// A key that the settings name.
#[derive(Debug, PartialEq)]
pub(crate) struct Use {
    pub file: PathBuf,
    /// With its port if it isn't the usual one.
    pub host: String,
    pub user: String,
}

/// Where the settings say that each key is used.
pub(crate) fn uses(user: &Path) -> Vec<Use> {
    let mut lines = Vec::new();
    read(&file(user), &user.join(".ssh"), user, 0, &mut lines);
    let mut found = Vec::new();
    for block in blocks(&lines) {
        let files = block.iter().filter(|words| words.len() > 1 && words[0].eq_ignore_ascii_case("identityfile")).map(|words| &words[1]);
        let one = |name: &str| get(block, name).and_then(|values| values.first().cloned());
        for file in files.filter_map(|file| file.strip_prefix("~/").or(file.strip_prefix("%d/")).map(|rest| user.join(rest)).or(Some(PathBuf::from(file)))) {
            for name in whole_names(get(block, "host").unwrap_or_default()) {
                let host = one("hostname").map_or(name.clone(), |server| server.replace("%h", name)).to_lowercase();
                let port = one("port").filter(|port| port != "22").map(|port| format!(":{port}")).unwrap_or_default();
                let host = servers::main_name(&host, port.trim_start_matches(':')).map_or(format!("{host}{port}"), String::from);
                found.push(Use { file: file.clone(), host, user: one("user").unwrap_or_default() });
            }
        }
    }
    found
}

/// The other names of some servers, as `work` in `Host work` with `HostName github.com`, and the server of each one.
fn aliases(lines: &[Vec<String>], hosts: &[String]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for block in blocks(lines) {
        // With an agent of its own, the person already said who has the key.
        let (Some(names), Some([server, ..]), None) = (get(block, "host"), get(block, "hostname"), get(block, "identityagent")) else { continue };
        for name in whole_names(names) {
            let server = server.replace("%h", name).to_lowercase();
            let is_one = |host: &String| host.strip_prefix('*').map_or(*host == server, |end| server.ends_with(end));
            if hosts.iter().any(is_one) || servers::main_name(&server, "443").is_some_and(|main| hosts.iter().any(|host| host == main)) {
                found.push((name.clone(), server));
            }
        }
    }
    found
}

/// What the person calls some servers besides their own names, and the server of each one.
pub(crate) fn names(user: &Path, hosts: &[String]) -> Vec<(String, String)> {
    let mut lines = Vec::new();
    read(&file(user), &user.join(".ssh"), user, 0, &mut lines);
    let main = |server: String| servers::main_name(&server, "443").map_or(server, String::from);
    aliases(&lines, hosts).into_iter().filter(|(name, _)| !hosts.contains(name)).map(|(name, server)| (name, main(server))).collect()
}

/// Tells SSH to ask the app for the keys of `hosts`, or to stop asking if there are none. Everything else in the file stays.
pub fn set_config(user: &Path, home: &Path, hosts: &[String]) -> Result<()> {
    let file = file(user);
    let old = match std::fs::read_to_string(&file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(Error(format!("Couldn't read {}: {error}", file.display()))),
    };
    let mut names: Vec<_> = hosts.iter().map(|host| (host.clone(), host.clone())).collect();
    if !hosts.is_empty() {
        names.extend(self::names(user, hosts));
        let (list, known) = (known_hosts(home), servers::list());
        if std::fs::read_to_string(&list).ok().as_ref() != Some(&known) {
            write_private(&list, known.as_bytes()).map_err(|e| Error(format!("Couldn't write {}: {e}", list.display())))?;
        }
    }
    let new = with_block(&old, home, &names);
    if new == old {
        return Ok(());
    }
    let folder = user.join(".ssh");
    if !folder.exists() {
        std::fs::create_dir_all(&folder)?;
        #[cfg(unix)]
        std::fs::set_permissions(&folder, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    }
    let written = if file.exists() { rewrite(&file, new.as_bytes()) } else { write_private(&file, new.as_bytes()) };
    written.map_err(|e| Error(format!("Couldn't change {}: {e}", file.display())))
}

/// The keys of the servers everyone uses, next to the app's other files.
fn known_hosts(home: &Path) -> PathBuf {
    home.join("known_hosts")
}

/// A path the way SSH reads it: inside quotes a backslash has to be written twice.
fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.to_string_lossy().replace('\\', r"\\"))
}

/// The same for the settings where `%` stands for other things.
pub(super) fn escaped(path: &Path) -> String {
    quoted(path).replace('%', "%%")
}

/// `names` are what the person calls each server, and the server.
fn with_block(old: &str, home: &Path, names: &[(String, String)]) -> String {
    let agent = format!("  IdentityAgent {}\n", escaped(&paths::ssh_endpoint(home)));
    let lists = "  GlobalKnownHostsFile ";
    let mut rest = old.to_string();
    while let Some(start) = rest.find(START) {
        let after = &rest[start + START.len()..];
        let end = match after.find(END).filter(|end| !after[..*end].contains(START)) {
            Some(end) => start + START.len() + end + END.len(),
            // Someone took the last line away, so only what the app is known to write goes. Any other could be the person's.
            None => {
                let lines: Vec<_> = after.split_inclusive('\n').collect();
                let is = |index: usize, start: &str| lines.get(index).is_some_and(|line| line.starts_with(start));
                let mut count = 1;
                while is(count, "Host ") && is(count + 1, agent.trim_end()) {
                    count += 2 + usize::from(is(count + 2, lists));
                }
                count += usize::from(count > 1 && is(count, "Match all"));
                start + START.len() + lines.iter().take(count).map(|line| line.len()).sum::<usize>()
            }
        };
        let end = end + rest[end..].bytes().take_while(|b| *b == b'\n' || *b == b'\r').count();
        rest.replace_range(start..end, "");
    }
    if names.is_empty() {
        return rest;
    }
    // The ones of the system have to be said again.
    let system = match std::env::var_os("ProgramData").filter(|_| cfg!(windows)) {
        Some(folder) => quoted(&Path::new(&folder).join("ssh").join("ssh_known_hosts")),
        None => "/etc/ssh/ssh_known_hosts /etc/ssh/ssh_known_hosts2".into(),
    };
    let lists = format!("{lists}{system} {}\n", quoted(&known_hosts(home)));
    let (known, others): (Vec<_>, Vec<_>) = names.iter().partition(|(_, server)| servers::is_known(server));
    let host = |names: Vec<&(String, String)>, lists: &str| match names.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>().join(" ") {
        names if names.is_empty() => String::new(),
        names => format!("Host {names}\n{agent}{lists}"),
    };
    // The first one that matches counts, so it goes first. What came before any `Host` has to stay for all of them.
    format!("{START}\n{}{}Match all\n{END}\n\n{rest}", host(known, &lists), host(others, ""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_which_settings_run_something() {
        let folder = tempfile::tempdir().unwrap();
        let ssh = folder.path().join(".ssh");
        std::fs::create_dir_all(ssh.join("more")).unwrap();
        std::fs::write(ssh.join("more/work"), "Host work\nMATCH host=x !EXEC \"true\"\n").unwrap();
        std::fs::write(ssh.join("plain"), "Host a\n  HostName b\nMatch all\n").unwrap();
        for (text, expected) in [
            ("", false),
            ("Host a\n  ProxyCommand exec nc\nMatch host exe.com\n", false),
            ("Include plain\nInclude missing\n", false),
            ("  \"Match\" final exec \"/tmp/x\"\n", true),
            ("match=exec x\n", true),
            ("Match e''xec x\n", true),
            ("Include \"a b\"\n", false),
            ("M\"atch\" exec x\n", true),
            ("Match host a\\b\n", true),
            ("Match = \"ex\"ec x\n", true),
            ("=Match exec x\n", true),
            ("Match host \"*.corp\" user me\nInclude \"~/a b\"\n", false),
            ("Include \"~/.ssh/more/work\"\n", true),
            ("IdentityFile C:\\keys\\one\n", false),
            ("Include plain more/*\n", true),
            ("include = ~/.ssh/more/work\n", true),
            ("Include config\n", true),
        ] {
            std::fs::write(ssh.join("config"), text).unwrap();
            assert_eq!(runs_something(folder.path()), expected, "{text}");
        }
    }

    #[test]
    fn knows_where_each_key_is_used() {
        let folder = tempfile::tempdir().unwrap();
        let user = folder.path();
        std::fs::create_dir(user.join(".ssh")).unwrap();
        let text = "IdentityFile ~/.ssh/all\nHost work git.*\n  HostName github.com\n  User git\n  IdentityFile \"~/.ssh/a b\"\n  IdentityFile /keys/two\n\
                    Host github.com-me\n  HostName ssh.github.com\n  Port 443\n  IdentityFile %d/.ssh/me\nHost shop.example.com\n  User root\n  Port 22\n  IdentityFile ~/.ssh/shop\n\
                    Host *.example.com\n  IdentityFile ~/.ssh/shop\nHost none\n  User me\n";
        std::fs::write(file(user), text).unwrap();
        let found: Vec<_> = uses(user).into_iter().map(|used| (used.file, used.host, used.user)).collect();
        let one = |file: PathBuf, host: &str, name: &str| (file, host.to_string(), name.to_string());
        let expected = [
            one(user.join(".ssh/a b"), "github.com", "git"),
            one("/keys/two".into(), "github.com", "git"),
            one(user.join(".ssh/me"), "github.com", ""),
            one(user.join(".ssh/shop"), "shop.example.com", "root"),
        ];
        assert_eq!(found, expected);
    }

    #[test]
    fn leaves_the_rest_of_the_settings_alone() {
        let folder = tempfile::tempdir().unwrap();
        let (user, home) = (folder.path(), folder.path().join("a b"));
        std::fs::create_dir_all(&home).unwrap();
        let file = file(user);
        let set = |hosts: &[&str]| set_config(user, &home, &hosts.iter().map(|host| host.to_string()).collect::<Vec<_>>()).unwrap();
        let text = || std::fs::read_to_string(&file).unwrap();
        set(&[]);
        assert!(!file.exists() && !known_hosts(&home).exists());
        set(&["example.com", "github.com"]);
        let agent = format!("  IdentityAgent {}\n", escaped(&paths::ssh_endpoint(&home)));
        let block = text();
        assert!(block.starts_with(&format!("{START}\nHost github.com\n{agent}  GlobalKnownHostsFile ")), "{block}");
        assert!(block.ends_with(&format!(" {}\nHost example.com\n{agent}Match all\n{END}\n\n", escaped(&known_hosts(&home)))), "{block}");
        assert_eq!(std::fs::read_to_string(known_hosts(&home)).unwrap(), servers::list());
        set(&[]);
        assert_eq!(text(), "");

        let own = "ServerAliveInterval 60\n\nHost *\n  User me\n";
        std::fs::write(&file, own).unwrap();
        set(&["a.com"]);
        set(&["a.com", "*.b.com", "github.com"]);
        let ours = text().strip_suffix(own).unwrap().to_string();
        assert!(ours.matches(START).count() == 1 && ours.contains("Host a.com *.b.com\n"), "{ours}");
        set(&[]);
        assert_eq!(text(), own);

        // Whatever else someone took away from it.
        for (left, expected) in [
            (ours.replace(END, ""), own),
            (ours.split_inclusive('\n').take(4).collect(), own),
            (ours.split_inclusive('\n').take(6).collect(), own),
            // What earlier versions wrote.
            (format!("{START}\nHost a.com\n{agent}Match all\n{END}\n\n"), own),
            (format!("{START}\nHost a.com\n{agent}Match all\n"), own),
            (format!("{START}\nHost a.com\n{agent}"), own),
            (format!("{START}\nHost work\n  User x\n"), &format!("Host work\n  User x\n{own}")),
            (ours.split_inclusive('\n').take(1).collect(), own),
            (format!("{START}\n  User x\n"), &format!("  User x\n{own}")),
            (format!("{START}\nHost *\n  IdentityAgent \"/mine\"\n"), &format!("Host *\n  IdentityAgent \"/mine\"\n{own}")),
            (format!("{START}\n{ours}"), own),
        ] {
            std::fs::write(&file, format!("{left}{own}")).unwrap();
            set(&[]);
            assert_eq!(text(), *expected, "{left}");
        }
    }

    #[test]
    fn finds_other_names_of_a_server() {
        let folder = tempfile::tempdir().unwrap();
        let ssh = folder.path().join(".ssh");
        std::fs::create_dir_all(&ssh).unwrap();
        std::fs::write(ssh.join("more"), "Host other\n  HostName example.org\nHost included\n  HostName GitHub.com\n").unwrap();
        let hosts = ["github.com", "*.corp.example"].map(String::from);
        for (text, expected) in [
            ("", &[][..]),
            ("Host work\n  User git\n  HostName github.com\n", &["work github.com"]),
            ("host=github.com-me mine *.gh !no\nhostname = \"GitHub.com\"\n", &["github.com-me github.com", "mine github.com"]),
            // The door for networks that only let the web through.
            ("Host 443\n  HostName ssh.github.com\n  Port 443\n", &["443 ssh.github.com"]),
            ("Host a b\n  HostName %h.corp.example\nHost x.corp.example\n  User me\n", &["a a.corp.example", "b b.corp.example"]),
            ("Host work\n  HostName github.com.example.net\nHost *\n  HostName github.com\n", &[]),
            // It's for whoever matches the rest, not for a name.
            ("HostName github.com\nHost a\nMatch user me\n  HostName github.com\n", &[]),
            ("Host work\n  HostName github.com\n  IdentityAgent ~/mine\n", &[]),
            ("Host work\n  Include more\n  HostName github.com\n", &["included github.com", "work github.com"]),
        ] {
            std::fs::write(ssh.join("config"), text).unwrap();
            let mut lines = Vec::new();
            assert!(read(&ssh.join("config"), &ssh, folder.path(), 0, &mut lines));
            let found: Vec<_> = aliases(&lines, &hosts).into_iter().map(|(name, server)| format!("{name} {server}")).collect();
            assert_eq!(found, expected, "{text}");
        }
    }

    /// What the system's SSH makes of it.
    #[cfg(unix)]
    #[test]
    fn the_real_ssh_understands_the_settings() {
        let folder = tempfile::tempdir().unwrap();
        let (user, home) = (folder.path(), folder.path().join("50% a b"));
        std::fs::create_dir_all(user.join(".ssh")).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let own = "Host github.com\n  User git\n  IdentityFile /mine\nHost work\n  HostName github.com\n  IdentityFile /work\nHost prod\n  HostName 10.0.0.5\nHost 10.*\n  User x\n";
        std::fs::write(file(user), own).unwrap();
        let Some(program) = super::super::PROGRAMS.iter().find(|program| Path::new(program).exists()) else { return eprintln!("There's no SSH here.") };
        let ask = |host: &str| {
            let output = std::process::Command::new(program).arg("-F").arg(file(user)).args(["-G", host]).output().unwrap();
            assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
            String::from_utf8(output.stdout).unwrap()
        };
        let before = ["prod", "example.com"].map(ask);
        set_config(user, &home, &["github.com".into(), "own.example.com".into()]).unwrap();
        let agent = format!("identityagent {}\n", paths::ssh_endpoint(&home).display());
        let list = format!("/etc/ssh/ssh_known_hosts2 {}\n", known_hosts(&home).display());
        for (host, has_list) in [("github.com", true), ("work", true), ("own.example.com", false)] {
            let settings = ask(host);
            assert!(settings.contains(&agent) && settings.contains(&list) == has_list, "{host}: {settings}");
        }
        assert!(!ask("work").contains("/mine"));
        assert_eq!(["prod", "example.com"].map(ask), before);
    }
}
