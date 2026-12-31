//! Connects coding agents, with the command each one has for that.

use std::process::{Command, Stdio};

use akv_core::{Error, Result, bail, mcp, paths};
use serde::Serialize;

#[derive(Serialize)]
pub struct Agent {
    pub id: String,
    pub name: String,
    pub command: String,
}

pub fn agents() -> Vec<Agent> {
    let tool = paths::tool();
    let known = mcp::clients(&paths::user(), &tool).into_iter().map(|client| Agent { id: client.id, name: client.name, command: client.command });
    known.chain([Agent { id: "other".into(), name: "Any other MCP client".into(), command: mcp::command(&tool) }]).collect()
}

/// Runs the agent's own setup command. Uses the person's shell, because apps don't get their PATH.
pub fn connect(id: &str) -> Result<String> {
    paths::lasting_tool()?;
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
    if paths::overridden().is_some() {
        shell.env("HOME", paths::user()); // Tests don't connect the person's own agents.
    }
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
