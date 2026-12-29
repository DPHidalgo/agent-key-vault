//! Connects coding agents and puts `akv` within reach of a terminal.

use std::process::{Command, Stdio};

use akv_core::{Error, Result, bail};
use serde::Serialize;

#[derive(Serialize)]
pub struct Agent {
    pub id: &'static str,
    pub name: &'static str,
    pub command: String,
}

pub fn agents() -> Vec<Agent> {
    let tool = quoted(&crate::tool().to_string_lossy());
    vec![
        Agent { id: "claude", name: "Claude Code", command: format!("claude mcp add --scope user agent-key-vault -- {tool} mcp") },
        Agent { id: "codex", name: "Codex", command: format!("codex mcp add agent-key-vault -- {tool} mcp") },
        Agent { id: "other", name: "Any other MCP client", command: format!("{tool} mcp") },
    ]
}

/// Runs the agent's own setup command. Uses the person's shell, because apps don't get their PATH.
pub fn connect(id: &str) -> Result<String> {
    stays_put()?;
    let agent = agents().into_iter().find(|a| a.id == id && id != "other").ok_or_else(|| Error("Copy the command instead.".into()))?;
    let mut shell = if cfg!(windows) {
        let mut shell = Command::new("cmd");
        shell.args(["/C", &agent.command]);
        shell
    } else {
        let mut shell = Command::new(std::env::var_os("SHELL").unwrap_or_else(|| "/bin/sh".into()));
        shell.args(["-l", "-i", "-c", &agent.command]);
        shell
    };
    let output = shell.stdin(Stdio::null()).output()?;
    if output.status.success() {
        return Ok(format!("{} is connected. Start a new session to use it.", agent.name));
    }
    let text = String::from_utf8_lossy(&output.stderr);
    let reason = text.lines().rfind(|l| !l.trim().is_empty()).unwrap_or("The command failed.");
    if text.contains("already exists") {
        return Ok(format!("{} was already connected.", agent.name));
    }
    bail!("{reason}")
}

/// macOS runs an app from a temporary copy until it's moved out of the disk image or Downloads.
fn stays_put() -> Result<()> {
    let path = crate::tool().to_string_lossy().into_owned();
    if cfg!(target_os = "macos") && (path.contains("/AppTranslocation/") || path.starts_with("/Volumes/")) {
        bail!("Move Agent Key Vault to Applications and open it from there first.")
    }
    Ok(())
}

fn quoted(path: &str) -> String {
    if cfg!(windows) { format!("\"{path}\"") } else { format!("'{}'", path.replace('\'', r"'\''")) }
}

#[cfg(unix)]
pub fn install_tool() -> Result<String> {
    stays_put()?;
    let folder = akv_core::paths::user_home().join(".local/bin");
    let link = folder.join("akv");
    std::fs::create_dir_all(&folder)?;
    match std::fs::read_link(&link) {
        Ok(target) if target.file_name() == Some("akv".as_ref()) => std::fs::remove_file(&link)?,
        _ if link.exists() => bail!("There's already something else at {}.", link.display()),
        _ => {}
    }
    std::os::unix::fs::symlink(crate::tool(), &link)?;
    Ok(format!("Added {}.", link.display()))
}

#[cfg(windows)]
pub fn install_tool() -> Result<String> {
    // Adds the app's folder to the person's PATH, once.
    let folder = crate::tool().parent().map(|p| p.to_string_lossy().replace('\'', "''")).unwrap_or_default();
    let script = format!(
        "$p = [Environment]::GetEnvironmentVariable('Path', 'User'); if (($p -split ';') -notcontains '{folder}') {{ [Environment]::SetEnvironmentVariable('Path', ($p.TrimEnd(';') + ';{folder}').TrimStart(';'), 'User') }}"
    );
    let status = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &script]).status()?;
    if status.success() { Ok("Added to your PATH. Open a new terminal to use it.".into()) } else { bail!("Couldn't change your PATH.") }
}
