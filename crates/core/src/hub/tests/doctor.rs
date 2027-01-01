//! What the app says this computer lacks, and what agents hear of it.

use super::*;
use crate::{
    git,
    proto::{
        Check,
        Health::{self, *},
    },
    sign,
};

const HOST: &str = "code.example.com";

fn key(entry: &mut Entry) {
    entry.fields = vec![Field::new("SSH_KEY", &sign::new_ssh_key("me"), FieldKind::Secret)];
    entry.hosts = vec![HOST.into()];
}

impl App {
    fn use_ssh(&self) {
        self.hub.set_settings(Settings { ssh: true, ..self.hub.settings() }).unwrap();
    }

    /// The ones about something.
    fn checks(&self, id: &str) -> Vec<Check> {
        self.hub.doctor().into_iter().filter(|check| check.id == id).collect()
    }

    fn titles(&self, id: &str) -> Vec<(Health, String)> {
        self.checks(id).into_iter().map(|check| (check.health, check.title)).collect()
    }

    /// What Codex hears.
    fn told(&self, code: &str) -> Vec<Check> {
        self.call(Op::Doctor { code: code.into() }, 0).checks.unwrap()
    }

    fn told_about_code(&self, code: &str) -> Option<(Health, String, String)> {
        self.told(code).into_iter().find(|check| check.id == "code").map(|check| (check.health, check.title, check.fix))
    }
}

#[test]
fn knows_which_agents_can_use_the_vault() {
    let app = app();
    assert_eq!(app.titles("agent"), []);
    app.write(".claude.json", "{}");
    app.write(".claude-work/.claude.json", r#"{"mcpServers": {"other": {"command": "npx", "args": ["mcp"]}}}"#);
    // One that can't be told to add a server isn't told about it either.
    app.write(".cursor/mcp.json", r#"{"mcpServers": {"other": {"command": "npx"}}}"#);
    let gone = if cfg!(windows) { "C:/gone/akv" } else { "/gone/akv" };
    let lost = "[mcp_servers.vault] # mine\ncommand = \"AKV\"\nargs = [\"mcp\"]\n\n[mcp_servers.shop]\ncommand = \"AKV\"\nargs = [\"run\", \"--\", \"shop\"]\n"
        .replace("AKV", gone);
    let codex = app.write(".codex/config.toml", &lost);
    let checks = app.checks("agent");
    assert_eq!(
        checks.iter().map(|check| (check.health, &*check.title)).collect::<Vec<_>>(),
        [(Better, "Claude Code isn't connected"), (Better, "Claude Code in ~/.claude-work isn't connected")]
    );
    assert!(checks[0].target == "claude" && checks[0].fix.starts_with("claude mcp add "), "{checks:?}");
    let checks = app.checks("servers");
    assert_eq!((checks.len(), checks[0].health, &*checks[0].title), (1, Broken, "Codex can't start akv"));
    assert_eq!(checks[0].detail, format!("~/.codex/config.toml starts shop and vault with {gone}, which isn't there any more."));
    assert_eq!(Path::new(&checks[0].target), codex);

    // The app puts its own there, and only in files it knows.
    app.hub.repair_servers(&codex).unwrap();
    let now = fs::read_to_string(&codex).unwrap();
    assert!(
        !now.contains("/gone/") && now.starts_with("[mcp_servers.vault] # mine\ncommand = ") && now.ends_with("args = [\"run\", \"--\", \"shop\"]\n"),
        "{now}"
    );
    let other = app.write("code/config.toml", &lost);
    assert!(app.hub.repair_servers(&other).is_err() && fs::read_to_string(&other).unwrap() == lost);
}

#[test]
fn knows_why_ssh_would_not_use_a_key() {
    let app = app();
    assert_eq!(app.titles("ssh"), []);
    app.add("Mine", key);
    assert_eq!(app.titles("ssh"), [(Better, "Git and SSH don't use the keys in the vault".into())]);
    app.use_ssh();
    let checks = app.checks("ssh");
    assert_eq!((checks.len(), checks[0].health, &*checks[0].detail), (1, Fine, "For code.example.com."));
    assert_eq!(app.titles("ssh_only"), []);

    // What the person's own settings say can get in the way. The app only adds its lines, and leaves the rest alone.
    let own = format!("Host {HOST}\n  IdentityFile ~/.ssh/mine\n  IdentitiesOnly yes\n");
    let config = app.write(".ssh/config", &own);
    let checks = app.checks("ssh_only");
    assert_eq!((checks.len(), checks[0].health, &*checks[0].title), (1, Broken, "The vault's keys can't open code.example.com"));
    assert!(checks[0].detail.contains("only let it use ~/.ssh/mine") && Path::new(&checks[0].target) == config, "{checks:?}");
    let checks = app.checks("ssh_gone");
    assert!(checks.len() == 1 && checks[0].health == Better && checks[0].detail.contains("It has ~/.ssh/mine."), "{checks:?}");
    // They name the one in the vault, so it works. With two, it's always the same one.
    app.write(".ssh/mine.pub", &sign::public_line(&app.entry("Mine").fields[0].value, None, "me").unwrap());
    assert_eq!((app.titles("ssh_only"), app.titles("ssh_gone")), (vec![], vec![]));
    app.add("Work", key);
    assert_eq!(app.titles("ssh_only"), [(Better, "Everything at code.example.com uses the same key".into())]);

    app.write(".ssh/config", "Match exec \"true\"\n  User me\n");
    assert_eq!(app.titles("ssh_unknown"), [(Better, "The app can't tell what SSH is for".into())]);
    assert_eq!(app.titles("ssh_only"), []);
    // Someone took the rights to change the file.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let limit = |mode| fs::set_permissions(app.user().join(".ssh/config"), fs::Permissions::from_mode(mode)).unwrap();
        limit(0o000);
        // Root can read anything.
        if fs::read(app.user().join(".ssh/config")).is_err() {
            let checks = app.checks("settings");
            assert!(checks.len() == 1 && checks[0].health == Broken && checks[0].detail.contains(".ssh/config"), "{checks:?}");
        }
        limit(0o600);
        assert_eq!(app.titles("settings"), []);
    }
}

#[test]
fn knows_the_servers_nobody_has_visited() {
    let app = app();
    app.add("Shop", |e| {
        key(e);
        e.hosts = vec!["shop.example.com:2222".into()];
        e.set("USER", "root", FieldKind::Text, 0);
    });
    // The app knows the key of this one.
    app.add("GitHub", |e| {
        key(e);
        e.hosts = vec!["api.github.com".into()];
    });
    app.use_ssh();
    let checks = app.checks("stranger");
    assert_eq!(
        (checks.len(), &*checks[0].title, &*checks[0].fix),
        (1, "This computer has never been to shop.example.com:2222", "ssh -p 2222 shop.example.com")
    );
    app.write(".ssh/known_hosts", "shop.example.com ssh-ed25519 AAAA\n");
    assert_eq!(app.checks("stranger").len(), 1, "that's another server, at another port");
    app.write(".ssh/known_hosts", "other.example.com,[shop.example.com]:2222 ssh-ed25519 AAAA\n");
    assert_eq!(app.checks("stranger"), []);
}

#[test]
fn knows_which_key_is_for_the_code_there() {
    let app = app();
    let code = "git@code.example.com:acme/app.git";
    app.add("Mine", key);
    assert_eq!(app.told_about_code(code), None, "it's off");
    app.use_ssh();
    let is = |health, title: &str, fix: &str| Some((health, title.to_string(), fix.to_string()));
    assert_eq!(app.told_about_code(code), is(Fine, "The key for code.example.com/acme/app is Main/Mine", ""));
    app.write(".ssh/config", &format!("Host work\n  HostName {HOST}\n"));
    for (address, expected) in [
        ("work:acme/app.git", is(Fine, "The key for code.example.com/acme/app is Main/Mine", "")),
        (
            "https://me@code.example.com/acme/app.git",
            is(Better, "Git doesn't use the vault for code.example.com/acme/app", "git remote set-url origin git@code.example.com:acme/app.git"),
        ),
        (
            "ssh://git@other.example.com/acme/app",
            is(Better, "The vault has no key for other.example.com/acme/app", "If one of them is, say so: akv edit ENTRY --host other.example.com"),
        ),
        ("/srv/code/app.git", None),
        ("../app", None),
        (r"C:\code\app", None),
        ("file:///srv/code/app.git", None),
        ("", None),
    ] {
        assert_eq!(app.told_about_code(address), expected, "{address}");
    }

    app.add("Work", key);
    let unsure = "Nobody has said which key is for code.example.com/acme/app";
    assert_eq!(app.told_about_code(code), is(Better, unsure, "akv edit ENTRY --repo code.example.com/acme"));
    let mut work = app.entry("Work");
    work.repos = vec!["code.example.com/acme".into()];
    app.hub.save_entry(&app.vault, work).unwrap();
    assert_eq!(app.told_about_code(code), is(Fine, "The key for code.example.com/acme/app is Main/Work", ""));
    app.add("Old", |e| {
        key(e);
        e.repos = vec!["code.example.com/old".into()];
        e.tested = Some(Tested::new(Verdict::Fails, "The server doesn't know this key"));
    });
    let checks = app.told("git@code.example.com:old/app.git");
    let refused = checks.iter().find(|check| check.id == "code").unwrap();
    assert_eq!((refused.health, &*refused.title), (Broken, "code.example.com refused the key for code.example.com/old/app"));
    assert!(refused.detail.starts_with("Main/Old: The server doesn't know this key, on "), "{refused:?}");
    // The settings of SSH choose one, so the app doesn't.
    app.write(".ssh/mine.pub", &sign::public_line(&app.entry("Mine").fields[0].value, None, "me").unwrap());
    app.write(".ssh/config", &format!("Host {HOST}\n  IdentityFile ~/.ssh/mine\n"));
    assert_eq!(app.told_about_code(code), is(Fine, "The key for code.example.com/acme/app is Main/Mine", ""));
}

#[test]
fn agents_only_hear_about_what_they_can_see() {
    let app = app();
    app.use_ssh();
    app.add("Hidden", |e| {
        key(e);
        e.hosts = vec!["secret.example.com".into()];
        e.access = Capability::ALL.map(|c| (c, Decision::Never)).into();
    });
    let told = |code: &str| serde_json::to_string(&app.told(code)).unwrap();
    assert!(!told("git@secret.example.com:me/app").contains("ecret"), "{}", told(""));
    assert_eq!(app.checks("ssh")[0].detail, "For secret.example.com.", "the person can know it");
    app.add("Mine", key);
    let told = told("git@secret.example.com:me/app");
    assert!(
        told.contains("For code.example.com.") && told.contains("The vault has no key for secret.example.com/me/app") && !told.contains("Hidden"),
        "{told}"
    );
}

#[test]
fn says_what_keeps_everyone_out() {
    let app = app();
    app.add("Mine", key);
    app.use_ssh();
    assert!(app.titles("paused").is_empty() && app.titles("locked").is_empty() && app.titles("vault").is_empty());
    app.hub.set_paused(true);
    assert_eq!(app.titles("paused"), [(Broken, "Access for agents is paused".into())]);
    assert!(app.told("").iter().any(|check| check.id == "paused"), "and an agent can still ask");
    app.hub.set_paused(false);
    let other = app.hub.create_vault("Other", Icon::default(), OTHER, &app.folder.path().join("vaults"), false).unwrap();
    app.hub.lock();
    app.hub.unlock(MAIN).unwrap();
    let checks = app.checks("vault");
    assert_eq!((checks.len(), checks[0].health, &*checks[0].title, &checks[0].target), (1, Better, "The vault Other is locked", &other));
    app.hub.lock();
    // It answers at once, without waiting for anyone to unlock it.
    let checks = app.told("git@code.example.com:acme/app.git");
    assert_eq!((checks[0].health, &*checks[0].title), (Broken, "Agent Key Vault is locked"));
    assert!(!checks.iter().any(|check| ["vault", "ssh", "code"].contains(&check.id.as_str())), "{checks:?}");
}

#[test]
fn helps_with_the_settings_of_git() {
    let app = app();
    let user = app.user();
    if git::installed(&user).is_none_or(|version| version < git::NEEDED_FOR_ACCOUNTS) {
        return eprintln!("Git isn't here, or it's too old.");
    }
    fs::create_dir_all(&user).unwrap();
    assert_eq!(app.titles("author"), [(Better, "Git doesn't know who your commits are from".into())]);
    for (name, email) in [("", "me@example.com"), ("Me", ""), ("Me", "me"), ("Me", "me@example.com\nyou")] {
        assert!(git::set_author(&user, name, email).is_err(), "{name} {email}");
    }
    git::set_author(&user, " Me \"at\" home ", "me@example.com ").unwrap();
    assert_eq!(app.titles("author"), [(Fine, "Commits are from Me \"at\" home <me@example.com>".into())]);

    // Git left something behind, and it can't change its settings until it's gone.
    let lock = app.write(".gitconfig.lock", "");
    assert_eq!(app.titles("git_lock"), [], "it could be doing it right now");
    git::unstick(&user).unwrap();
    assert!(lock.exists() && git::set_author(&user, "Other", "me@example.com").is_err());
    fs::File::options().write(true).open(&lock).unwrap().set_modified(std::time::SystemTime::now() - Duration::from_secs(600)).unwrap();
    assert_eq!(app.titles("git_lock"), [(Broken, "Nobody can change the settings of Git".into())]);
    git::unstick(&user).unwrap();
    assert!(!lock.exists() && app.titles("git_lock").is_empty());
    git::set_author(&user, "Other", "me@example.com").unwrap();
    assert_eq!(app.titles("author"), [(Fine, "Commits are from Other <me@example.com>".into())]);
}
