//! What Git has to know about each account of the person: a web address of its code also goes through SSH, because that's
//! the key there is, and its commits have the right name and email.
//!
//! It's all in files of the app, next to the vaults. The person's own settings only get the line that brings them in.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};

use sha2::{Digest, Sha256};

use crate::{
    Error, Result,
    vault::{rewrite, write_private},
};

/// Git holds its settings for a moment. After this long, something stopped it halfway.
const MOMENT: Duration = Duration::from_secs(5 * 60);
const START: &str = "# Agent Key Vault: Git uses your accounts in the vault. Turn it off in the app's settings.";
const END: &str = "# End of Agent Key Vault";

/// Some code that a key of the vault opens.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct Account {
    /// `github.com/owner` or `github.com/owner/code`.
    pub address: String,
    /// What the server calls whoever has the key, if it has said so. Some put it in their links.
    pub login: String,
    /// Who its commits are from. Empty if nobody has said.
    pub name: String,
    pub email: String,
}

/// Where Git keeps the person's settings. It writes in the first one if it's there, and it's the last one it reads.
fn files(user: &Path) -> [PathBuf; 2] {
    [user.join(".gitconfig"), user.join(".config/git/config")]
}

/// When the person, or anyone, last changed their settings.
pub fn changed(user: &Path) -> [Option<SystemTime>; 2] {
    files(user).map(|file| fs::metadata(file).and_then(|about| about.modified()).ok())
}

/// What Git puts next to its settings while it changes them, so nobody else does.
fn lock_of(file: &Path) -> PathBuf {
    let real = fs::canonicalize(file).unwrap_or_else(|_| file.into());
    real.with_file_name(format!("{}.lock", real.file_name().unwrap_or_default().to_string_lossy()))
}

/// The ones that Git left behind. Until they're gone, nobody can change its settings.
pub(crate) fn stuck(user: &Path) -> Vec<PathBuf> {
    let is_old = |lock: &PathBuf| {
        let changed = fs::metadata(lock).and_then(|about| about.modified()).ok();
        changed.and_then(|time| time.elapsed().ok()).is_some_and(|age| age > MOMENT)
    };
    files(user).iter().map(|file| lock_of(file)).filter(is_old).collect()
}

/// Lets Git change its settings again.
pub fn unstick(user: &Path) -> Result<()> {
    stuck(user).iter().try_for_each(|lock| fs::remove_file(lock).map_err(|e| Error(format!("Couldn't delete {}: {e}", lock.display()))))
}

/// Tells Git about these accounts and no others. `names` are what the person calls each server in their SSH settings, and the
/// server. False if Git was changing its settings at the same time, and it has to be tried again.
pub fn set_accounts(user: &Path, home: &Path, accounts: &[Account], names: &[(String, String)]) -> Result<bool> {
    let folder = home.join("git");
    let main = folder.join("config");
    let (text, people) = settings_for(accounts, names);
    if !accounts.is_empty() {
        fs::create_dir_all(&folder)?;
        // Git can read them at any time, so the one that names the others goes last.
        for (name, person) in &people {
            write(&folder.join(name), person)?;
        }
        write(&main, &text)?;
    }
    let files = files(user);
    let chosen = files.iter().position(|file| file.exists()).unwrap_or(0);
    for (index, file) in files.iter().enumerate() {
        if !change(file, &main, index == chosen && !accounts.is_empty())? {
            return Ok(false);
        }
    }
    for old in fs::read_dir(&folder).into_iter().flatten().flatten() {
        let name = old.file_name().to_string_lossy().into_owned();
        if name.starts_with("person-") && !people.contains_key(&name) || name == "config" && accounts.is_empty() {
            let _ = fs::remove_file(old.path());
        }
    }
    Ok(true)
}

fn write(file: &Path, text: &str) -> Result<()> {
    if fs::read_to_string(file).is_ok_and(|old| old == text) {
        return Ok(());
    }
    write_private(file, text.as_bytes()).map_err(|e| Error(format!("Couldn't write {}: {e}", file.display())))
}

/// Puts the line that brings in our settings in a file of the person's, or takes it away.
fn change(file: &Path, main: &Path, is_wanted: bool) -> Result<bool> {
    let read = || match fs::read_to_string(file) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(Error(format!("Couldn't read {}: {error}", file.display()))),
    };
    let failed = |error: std::io::Error| Error(format!("Couldn't change {}: {error}", file.display()));
    let old = read()?;
    if with_block(&old, main, is_wanted) == old {
        return Ok(true);
    }
    // As Git does it, so neither loses what the other writes.
    let lock = lock_of(file);
    fs::create_dir_all(lock.parent().unwrap_or(&lock))?;
    match fs::OpenOptions::new().write(true).create_new(true).open(&lock) {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => return Ok(false),
        Err(error) => return Err(failed(error)),
    }
    let written = read().and_then(|old| {
        let new = with_block(&old, main, is_wanted);
        if file.exists() { rewrite(file, new.as_bytes()) } else { write_private(file, new.as_bytes()) }.map_err(failed)
    });
    let _ = fs::remove_file(&lock);
    written.map(|()| true)
}

/// What's said last counts, so it goes at the end: the name and email the person uses everywhere come before.
fn with_block(old: &str, main: &Path, is_wanted: bool) -> String {
    let path = format!("path = {}", quoted(&main.to_string_lossy()));
    let mut text = String::new();
    let mut lines = old.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        if line.trim() != START {
            text += line;
            continue;
        }
        // Git adds other files to the last list there is, and that can be this one.
        let mut others = String::new();
        let mut is_list = false;
        while let Some(line) = lines.next_if(|line| line.trim() == "[include]" || !line.trim().starts_with('[') && line.trim() != START) {
            match line.trim() {
                END => break,
                "[include]" if is_list => others += line,
                "[include]" => is_list = true,
                line if line == path => {}
                _ => others += line,
            }
        }
        if is_list && !others.trim().is_empty() {
            text += "[include]\n";
        }
        text += &others;
    }
    if is_wanted {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text += &format!("{START}\n[include]\n\t{path}\n{END}\n");
    }
    text
}

/// A value the way Git reads it. Nothing in it can start another setting.
fn quoted(value: &str) -> String {
    let value: String = value.chars().filter(|c| !c.is_control()).collect();
    format!("\"{}\"", value.replace('\\', r"\\").replace('"', "\\\""))
}

/// What Git reads, and the files that say who the commits are from.
fn settings_for(accounts: &[Account], names: &[(String, String)]) -> (String, BTreeMap<String, String>) {
    let (mut ways, mut people, mut places) = (BTreeMap::<_, BTreeSet<_>>::new(), BTreeMap::new(), Vec::new());
    // The last one that fits is the one that counts, so the most precise goes last.
    let mut accounts: Vec<_> = accounts.iter().collect();
    accounts.sort_by_key(|account| account.address.matches('/').count());
    for account in accounts {
        let Some((server, path)) = account.address.split_once('/').filter(|_| is_plain(&account.address)) else { continue };
        let host = server.rsplit_once(':').map_or(server, |(host, _)| host);
        // It can be the code itself or, in some servers, a group with more inside.
        let is_code = path.contains('/');
        for path in BTreeSet::from([path.to_string(), path.to_lowercase()]) {
            for end in if is_code { &["/", ".git"][..] } else { &["/"] } {
                let ssh = if server == host { format!("git@{host}:{path}{end}") } else { format!("ssh://git@{server}/{path}{end}") };
                let web = ways.entry(ssh).or_default();
                web.insert(format!("https://{host}/{path}{end}"));
                if !account.login.is_empty() && is_plain(&account.login) {
                    web.insert(format!("https://{}@{host}/{path}{end}", account.login));
                }
            }
        }
        let person: String = [("name", &account.name), ("email", &account.email)]
            .iter()
            .filter(|(_, value)| !value.is_empty())
            .map(|(key, value)| format!("\t{key} = {}\n", quoted(value)))
            .collect();
        if person.is_empty() {
            continue;
        }
        let person = format!("[user]\n{person}");
        // The same name always says the same, so there's never a moment when a commit is from someone else.
        let file = Sha256::digest(&person).iter().take(6).fold(String::from("person-"), |name, byte| name + &format!("{byte:02x}"));
        let path = in_any_case(path);
        let others = names.iter().filter(|(_, real)| real == host).map(|(name, _)| name.as_str()).filter(|name| is_plain(name));
        for host in BTreeSet::from([server, host]).into_iter().chain(others) {
            for start in [format!("https://{host}/"), format!("*://*@{host}/"), format!("*@{host}:"), format!("{host}:")] {
                places.extend(["/**", "", ".git"].iter().take(if is_code { 3 } else { 1 }).map(|end| (format!("{start}{path}{end}"), file.clone())));
            }
        }
        people.insert(file, person);
    }
    let mut text = String::from("# Agent Key Vault writes this file with what its entries say, so what you change here doesn't last.\n");
    for (ssh, web) in ways {
        text += &format!("[url \"{ssh}\"]\n");
        text.extend(web.iter().map(|web| format!("\tinsteadOf = {web}\n")));
    }
    let mut known = BTreeSet::new();
    for (place, file) in places.into_iter().filter(|place| known.insert(place.clone())) {
        text += &format!("[includeIf \"hasconfig:remote.*.url:{place}\"]\n\tpath = {file}\n");
    }
    (text, people)
}

/// Nothing that Git or a pattern would read as something else.
fn is_plain(text: &str) -> bool {
    text.chars().all(|c| c.is_ascii_alphanumeric() || "._-~+/:".contains(c))
}

/// Servers don't care about capital letters, and Git does.
fn in_any_case(text: &str) -> String {
    text.chars().map(|c| if c.is_ascii_alphabetic() { format!("[{}{}]", c.to_ascii_lowercase(), c.to_ascii_uppercase()) } else { c.into() }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git::{git, quiet, version};

    fn account(address: &str, login: &str, name: &str, email: &str) -> Account {
        let [address, login, name, email] = [address, login, name, email].map(String::from);
        Account { address, login, name, email }
    }

    /// What the real Git makes of it.
    #[test]
    fn git_uses_the_right_account() {
        let folder = tempfile::tempdir().unwrap();
        // Windows doesn't let a folder have quotes in its name.
        let (user, home) = (folder.path().join("me"), folder.path().join(if cfg!(windows) { "50% a b" } else { "50% \"a\" b" }));
        let run = |arguments: &[&str]| {
            let mut git = git(&user)?;
            git.env("GIT_CEILING_DIRECTORIES", folder.path());
            quiet(git.current_dir(folder.path()).args(arguments))
        };
        if run(&["version"]).and_then(|text| version(&text)).is_none_or(|version| version < (2, 36)) {
            return eprintln!("Git isn't here, or it's too old.");
        }
        fs::create_dir(&user).unwrap();
        fs::write(user.join(".gitconfig"), "[user]\n\tname = Me\n\temail = me@example.com\n").unwrap();
        let accounts = [
            account("code.example.com:2222/team", "", "", "me@team.example"),
            account("github.com/Acme", "me", "Me \"at\" work\n[core]\n\tsshCommand = evil", "me@acme.example"),
            account("github.com/one/Code", "", "One", ""),
            account("github.com/ACME/secret", "", "", "secret@acme.example"),
            account("github.com/me", "Me", "", ""),
            account("github.com/o\"dd", "", "Odd", ""),
        ];
        assert!(set_accounts(&user, &home, &accounts, &[("work".into(), "github.com".into())]).unwrap());
        for (index, (address, reached, email)) in [
            ("https://github.com/Acme/app.git", "git@github.com:Acme/app.git", "me@acme.example"),
            ("https://github.com/acme/app", "git@github.com:acme/app", "me@acme.example"),
            ("https://me@github.com/acme/app", "git@github.com:acme/app", "me@acme.example"),
            ("git@github.com:ACME/app.git", "git@github.com:ACME/app.git", "me@acme.example"),
            ("work:acme/app.git", "work:acme/app.git", "me@acme.example"),
            ("ssh://git@github.com/acme/app", "ssh://git@github.com/acme/app", "me@acme.example"),
            ("https://code.example.com/team/more/app.git", "ssh://git@code.example.com:2222/team/more/app.git", "me@team.example"),
            ("ssh://git@code.example.com:2222/team/app", "ssh://git@code.example.com:2222/team/app", "me@team.example"),
            ("https://github.com/me/app.git", "git@github.com:me/app.git", "me@example.com"),
            ("https://github.com/acme/secret.git", "git@github.com:acme/secret.git", "secret@acme.example"),
            // Whoever has a similar name is someone else.
            ("https://github.com/acme-2/app.git", "https://github.com/acme-2/app.git", "me@example.com"),
            ("https://github.com/you/acme/app", "https://github.com/you/acme/app", "me@example.com"),
            ("https://github.com/one/code-2", "https://github.com/one/code-2", "me@example.com"),
        ]
        .into_iter()
        .enumerate()
        {
            let place = format!("code-{index}");
            run(&["init", "-q", &place]).unwrap();
            run(&["-C", &place, "remote", "add", "origin", address]).unwrap();
            assert_eq!(run(&["-C", &place, "remote", "get-url", "origin"]).unwrap(), reached, "{address}");
            assert_eq!(run(&["-C", &place, "config", "user.email"]).unwrap(), email, "{address}");
            // Before there's any code here, too.
            assert_eq!(run(&["ls-remote", "--get-url", address]).unwrap(), reached);
        }
        assert_eq!(run(&["-C", "code-0", "config", "user.name"]).unwrap(), "Me \"at\" work[core]sshCommand = evil");
        assert_eq!(run(&["-C", "code-0", "config", "core.sshCommand"]), None);
        run(&["-C", "code-8", "remote", "add", "other", "https://github.com/One/code.git"]).unwrap();
        assert_eq!(run(&["-C", "code-8", "config", "user.name"]).unwrap(), "One");

        // It goes last again if something came after, and Git's own changes stay.
        run(&["config", "--global", "alias.st", "status"]).unwrap();
        run(&["config", "--global", "--add", "include.path", "more"]).unwrap();
        assert!(set_accounts(&user, &home, &accounts[..2], &[]).unwrap());
        let text = fs::read_to_string(user.join(".gitconfig")).unwrap();
        assert!(text.ends_with(&format!("{END}\n")) && text.matches(START).count() == 1, "{text}");
        assert_eq!(fs::read_dir(home.join("git")).unwrap().count(), 3, "the settings and two people");
        assert!(set_accounts(&user, &home, &[], &[]).unwrap());
        assert_eq!(run(&["ls-remote", "--get-url", "https://github.com/acme/app"]).unwrap(), "https://github.com/acme/app");
        assert_eq!([run(&["config", "alias.st"]).unwrap(), run(&["config", "--global", "include.path"]).unwrap()], ["status", "more"]);
        assert_eq!(fs::read_dir(home.join("git")).unwrap().count(), 0);
    }

    #[test]
    fn leaves_the_rest_of_the_settings_alone() {
        let main = Path::new("/a b/git/config");
        let block = format!("{START}\n[include]\n\tpath = \"/a b/git/config\"\n{END}\n");
        for (old, expected) in [
            (String::new(), String::new()),
            ("[user]\n\tname = Me".into(), "[user]\n\tname = Me\n".into()),
            (format!("[a]\n\tb = 1\n{block}[c]\n\td = 2\n"), "[a]\n\tb = 1\n[c]\n\td = 2\n".into()),
            (format!("{block}{block}"), String::new()),
            // What Git or someone wrote in the middle.
            (format!("{START}\n[include]\n\tpath = \"/a b/git/config\"\n\tpath = more\n{END}\n[c]\n"), "[include]\n\tpath = more\n[c]\n".into()),
            (format!("{START}\n[include]\n\tpath = \"/a b/git/config\"\n[c]\n\td = 2\n"), "[c]\n\td = 2\n".into()),
            (format!("{START}\n[c]\n\td = 2\n{END}\n"), format!("[c]\n\td = 2\n{END}\n")),
            (format!("{START}\n[include]\n\tpath = mine\n"), "[include]\n\tpath = mine\n".into()),
        ] {
            let with = with_block(&old, main, true);
            assert_eq!(with, format!("{expected}{block}"), "{old}");
            assert_eq!(with_block(&with, main, true), with, "{old}");
            assert_eq!(with_block(&with, main, false), expected, "{old}");
        }
    }

    #[test]
    fn goes_where_git_looks() {
        let folder = tempfile::tempdir().unwrap();
        let (user, home) = (folder.path().join("me"), folder.path().join("app"));
        let [usual, other] = files(&user);
        let accounts = [account("github.com/me", "", "", "")];
        let has_it = || [&usual, &other].map(|file| fs::read_to_string(file).is_ok_and(|text| text.contains(START)));
        fs::create_dir_all(other.parent().unwrap()).unwrap();
        fs::write(&other, "[a]\n").unwrap();
        assert!(set_accounts(&user, &home, &accounts, &[]).unwrap());
        assert_eq!(has_it(), [false, true]);
        // Git reads the usual one later, so that's where it has to be from then on.
        fs::write(&usual, "[b]\n").unwrap();
        // Someone is changing it right now.
        let lock = user.join(".gitconfig.lock");
        fs::write(&lock, "").unwrap();
        assert!(!set_accounts(&user, &home, &accounts, &[]).unwrap() && lock.exists());
        fs::remove_file(&lock).unwrap();
        assert!(set_accounts(&user, &home, &accounts, &[]).unwrap() && !lock.exists());
        assert_eq!(has_it(), [true, false]);
        assert!(set_accounts(&user, &home, &[], &[]).unwrap());
        assert_eq!([&usual, &other].map(|file| fs::read_to_string(file).unwrap()), ["[b]\n", "[a]\n"]);
    }
}
