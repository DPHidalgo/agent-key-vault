//! `akv` within reach of a terminal, for scripts and for agents that only have a shell.

use std::path::{Path, PathBuf};

use crate::{Error, Result, bail};

/// How far a terminal gets when someone writes `akv`.
#[derive(Clone, Debug, PartialEq)]
// There are no links in Windows.
#[cfg_attr(windows, expect(dead_code))]
pub(crate) enum Reach {
    Yes,
    No,
    /// There's a link, but not to the `akv` of this app. It may be to nothing.
    Elsewhere(PathBuf),
    /// The link is right, in a folder where terminals don't look.
    Unseen,
}

/// Whether programs that start now look in a folder.
fn is_in_path(folder: &Path) -> bool {
    std::env::var_os("PATH").is_some_and(|all| std::env::split_paths(&all).any(|one| one == folder))
}

#[cfg(unix)]
mod system {
    use std::{fs, io::Write};

    use super::*;

    const FOLDER: &str = ".local/bin";
    /// What shells read when they start.
    const PROFILES: [&str; 10] = [
        ".zshenv",
        ".zprofile",
        ".zshrc",
        ".zlogin",
        ".bash_profile",
        ".bash_login",
        ".profile",
        ".bashrc",
        ".config/fish/config.fish",
        ".config/fish/fish_variables",
    ];

    fn link(user: &Path) -> PathBuf {
        user.join(FOLDER).join("akv")
    }

    pub(crate) fn reach(user: &Path, tool: &Path) -> Reach {
        let link = link(user);
        let real = |path: &Path| fs::canonicalize(path).ok();
        // Some installers put it with the other programs of the system.
        if tool.parent().is_some_and(is_in_path) {
            return Reach::Yes;
        }
        match fs::read_link(&link) {
            Err(_) if link.exists() => Reach::Elsewhere(link),
            Err(_) => Reach::No,
            Ok(target) if real(&link).is_none() || real(&link) != real(tool) => Reach::Elsewhere(target),
            Ok(_) if is_seen(user) => Reach::Yes,
            Ok(_) => Reach::Unseen,
        }
    }

    /// Whether terminals look in the folder of the link. An app that opens by itself doesn't have the `PATH` of a terminal,
    /// so it goes by what the shells read.
    fn is_seen(user: &Path) -> bool {
        let says_so = |text: String| text.lines().any(|line| !line.trim_start().starts_with('#') && line.contains(FOLDER));
        is_in_path(&user.join(FOLDER)) || PROFILES.iter().any(|name| fs::read(user.join(name)).is_ok_and(|text| says_so(String::from_utf8_lossy(&text).into())))
    }

    /// The file where the person's shell learns about more folders, and what to write there.
    fn profile(user: &Path, shell: &str) -> (PathBuf, &'static str) {
        let first = |names: &[&str]| user.join(names.iter().find(|name| user.join(name).exists()).unwrap_or(&names[0]));
        let usual = "export PATH=\"$HOME/.local/bin:$PATH\"";
        match Path::new(shell).file_name().unwrap_or_default().to_str().unwrap_or_default() {
            "fish" => (user.join(".config/fish/config.fish"), "fish_add_path ~/.local/bin"),
            "zsh" => (first(&[".zshrc", ".zshenv"]), usual),
            // On a Mac every terminal starts it as if someone logged in, and then it only reads the first of these.
            "bash" if cfg!(target_os = "macos") => (first(&[".bash_profile", ".bash_login", ".profile"]), usual),
            "bash" => (user.join(".bashrc"), usual),
            _ => (user.join(".profile"), usual),
        }
    }

    pub(super) fn install(user: &Path, tool: &Path, shell: &str) -> Result<String> {
        let link = link(user);
        match fs::read_link(&link) {
            Ok(target) if target.file_name() == Some("akv".as_ref()) => fs::remove_file(&link)?,
            Err(_) if !link.exists() => fs::create_dir_all(user.join(FOLDER))?,
            _ => bail!("There's already something else at {}.", link.display()),
        }
        std::os::unix::fs::symlink(tool, &link)?;
        if is_seen(user) {
            return Ok(format!("Added {}.", link.display()));
        }
        let (profile, line) = profile(user, shell);
        let failed = |error: std::io::Error| Error(format!("Added {}, but couldn't change {}: {error}", link.display(), profile.display()));
        let old = fs::read(&profile).unwrap_or_default();
        let gap = if old.is_empty() || old.ends_with(b"\n") { "" } else { "\n" };
        fs::create_dir_all(profile.parent().unwrap_or(user)).map_err(failed)?;
        // Only adds to it, so nothing that's there can get lost.
        let mut file = fs::OpenOptions::new().create(true).append(true).open(&profile).map_err(failed)?;
        file.write_all(format!("{gap}\n# So that terminals find akv, from Agent Key Vault.\n{line}\n").as_bytes()).map_err(failed)?;
        Ok(format!("Added {}, and its folder to {}. Open a new terminal to use it.", link.display(), profile.display()))
    }
}

#[cfg(windows)]
mod system {
    use std::process::{Command, Stdio};

    use super::*;
    use crate::paths;

    /// The folder of the app, as PowerShell writes it.
    fn folder(tool: &Path) -> String {
        tool.parent().map(|p| p.to_string_lossy().replace('\'', "''")).unwrap_or_default()
    }

    fn powershell(script: &str) -> bool {
        let mut command = Command::new("powershell");
        std::os::windows::process::CommandExt::creation_flags(&mut command, 0x0800_0000); // Without a console window.
        command.args(["-NoProfile", "-NonInteractive", "-Command", script]).stdin(Stdio::null()).status().is_ok_and(|status| status.success())
    }

    pub(crate) fn reach(user: &Path, tool: &Path) -> Reach {
        // There's only one PATH, and it's the one of the real person. Tests have someone else.
        if user != paths::user_home() {
            return Reach::No;
        }
        // The app may have started before its folder was there.
        let is_there = format!("if ((([Environment]::GetEnvironmentVariable('Path', 'User')) -split ';') -contains '{}') {{ exit 0 }} exit 1", folder(tool));
        if tool.parent().is_some_and(is_in_path) || powershell(&is_there) { Reach::Yes } else { Reach::No }
    }

    /// Adds the app's folder to the person's PATH, once.
    pub(super) fn install(user: &Path, tool: &Path, _: &str) -> Result<String> {
        if user != paths::user_home() {
            bail!("This isn't the PATH of whoever is using the computer.");
        }
        let folder = folder(tool);
        let script = format!(
            "$p = [Environment]::GetEnvironmentVariable('Path', 'User'); if (($p -split ';') -notcontains '{folder}') {{ [Environment]::SetEnvironmentVariable('Path', ($p.TrimEnd(';') + ';{folder}').TrimStart(';'), 'User') }}"
        );
        if powershell(&script) { Ok("Added to your PATH. Open a new terminal to use it.".into()) } else { Err(Error("Couldn't change your PATH.".into())) }
    }
}

pub(crate) use system::reach;

/// Makes `akv` work in a terminal, and says what it did.
pub fn install(user: &Path, tool: &Path) -> Result<String> {
    if !tool.is_file() {
        bail!("The akv tool isn't where it should be. Install the app again.");
    }
    system::install(user, tool, &std::env::var("SHELL").unwrap_or_default())
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn puts_it_where_terminals_look() {
        let folder = tempfile::tempdir().unwrap();
        let (user, tool) = (folder.path().join("me"), folder.path().join("My app/akv"));
        fs::create_dir_all(user.join(".local")).unwrap();
        fs::create_dir_all(tool.parent().unwrap()).unwrap();
        fs::write(&tool, "").unwrap();
        let link = user.join(".local/bin/akv");
        let read = |name: &str| fs::read_to_string(user.join(name)).unwrap_or_default();
        assert_eq!(reach(&user, &tool), Reach::No);
        fs::write(user.join(".zshrc"), "alias x=y\n# PATH=~/.local/bin").unwrap();
        let said = system::install(&user, &tool, "/bin/zsh").unwrap();
        assert!(said.contains(".local/bin/akv") && said.contains(".zshrc"), "{said}");
        assert_eq!(
            read(".zshrc"),
            "alias x=y\n# PATH=~/.local/bin\n\n# So that terminals find akv, from Agent Key Vault.\nexport PATH=\"$HOME/.local/bin:$PATH\"\n"
        );
        assert_eq!(reach(&user, &tool), Reach::Yes);
        // The second time there's nothing to add.
        let before = read(".zshrc");
        assert!(!system::install(&user, &tool, "/bin/zsh").unwrap().contains("terminal"));
        assert_eq!(read(".zshrc"), before);
        fs::remove_file(user.join(".zshrc")).unwrap();
        assert_eq!(reach(&user, &tool), Reach::Unseen);

        // The app was somewhere else before, or it's gone.
        let old = folder.path().join("Old app/akv");
        for is_there in [false, true] {
            if is_there {
                fs::create_dir_all(old.parent().unwrap()).unwrap();
                fs::write(&old, "").unwrap();
            }
            fs::remove_file(&link).unwrap();
            std::os::unix::fs::symlink(&old, &link).unwrap();
            assert_eq!(reach(&user, &tool), Reach::Elsewhere(old.clone()));
        }
        system::install(&user, &tool, "/usr/bin/fish").unwrap();
        assert!(read(".config/fish/config.fish").ends_with("fish_add_path ~/.local/bin\n"));
        assert_eq!(reach(&user, &tool), Reach::Yes);

        // Something else with that name isn't ours to change.
        fs::remove_file(&link).unwrap();
        fs::write(&link, "mine").unwrap();
        assert!(system::install(&user, &tool, "/bin/zsh").unwrap_err().0.contains("something else"));
        assert_eq!(fs::read_to_string(&link).unwrap(), "mine");
        assert_eq!(reach(&user, &tool), Reach::Elsewhere(link.clone()));
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("/not/there", &link).unwrap();
        assert!(system::install(&user, &tool, "/bin/zsh").is_err());
    }
}
