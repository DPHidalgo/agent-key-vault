//! A small MCP server: one JSON-RPC message per line.
//!
//! It has no tool for running commands or reading values on purpose. An MCP server runs outside the
//! agent's sandbox, so those go through `akv run` and `akv get` in the agent's own shell.

use std::{
    io::{BufRead, Write},
    sync::{Arc, Mutex},
};

use akv_core::{
    Error, Result,
    model::FieldKind,
    proto::{CredentialRequest, HttpRequest, Op, WantedField},
};
use serde_json::{Value, json};

use crate::{call, describe};

/// Agents usually give up on a tool after a minute.
const WAIT: u64 = 50;
const LONGEST_TEXT: usize = 200_000;

pub fn serve() {
    let output = Arc::new(Mutex::new(std::io::stdout()));
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { return };
        let Ok(message) = serde_json::from_str::<Value>(&line) else { continue };
        let (Some(id), Some(method)) = (message.get("id").cloned(), message["method"].as_str()) else { continue };
        let output = output.clone();
        let send = move |result: std::result::Result<Value, Value>| {
            let reply = match result {
                Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
                Err(error) => json!({ "jsonrpc": "2.0", "id": id, "error": error }),
            };
            let mut output = output.lock().unwrap_or_else(|p| p.into_inner());
            let _ = writeln!(output, "{reply}").and_then(|_| output.flush());
        };
        match method {
            "initialize" => send(Ok(json!({
                "protocolVersion": message["params"]["protocolVersion"].as_str().unwrap_or("2025-06-18"),
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "agent-key-vault", "version": env!("CARGO_PKG_VERSION") },
                "instructions": instructions(),
            }))),
            "ping" => send(Ok(json!({}))),
            "tools/list" => send(Ok(json!({ "tools": tools() }))),
            "tools/call" => {
                // Waiting for the person must not hold up other messages.
                std::thread::spawn(move || {
                    let (text, is_error) = match use_tool(message["params"]["name"].as_str().unwrap_or_default(), &message["params"]["arguments"]) {
                        Ok(text) => (text, false),
                        Err(error) => (error.0, true),
                    };
                    send(Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })));
                });
            }
            _ => send(Err(json!({ "code": -32601, "message": "Method not found" }))),
        }
    }
}

fn instructions() -> String {
    let tool = std::env::current_exe().map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| "akv".into());
    format!(
        "Agent Key Vault holds the user's API keys and logins. You use them without seeing them.\n\
         - Before asking the user for a key, check list_entries. If it's missing, use request_credentials, never the chat.\n\
         - For web APIs use http_request with {{{{FIELD}}}} placeholders.\n\
         - For command line tools that need a key, run in your shell: '{tool}' run -e ENTRY -- COMMAND\n\
         - In .env files, write links instead of values: API_KEY=akv://Entry/FIELD, and run with '{tool}' run --env-file .env -- COMMAND\n\
         - If a tool says the user hasn't answered yet, call wait_for_user with the ID, or run '{tool}' wait ID in the background and go on with other work.\n\
         - Never try to print, copy or work around a value."
    )
}

fn tools() -> Value {
    let text = |description: &str| json!({ "type": "string", "description": description });
    let entry = text("Entry or Vault/Entry");
    json!([
        {
            "name": "list_entries",
            "description": "List the user's API keys and logins you can use: names, fields, hosts, notes, expiry and what you may do. Never returns values.",
            "inputSchema": { "type": "object", "properties": {} },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        },
        {
            "name": "http_request",
            "description": "Make a web request with a stored key you never see. Write {{FIELD}} where a value goes, in the URL or a header, for example Authorization: Bearer {{API_KEY}}. For basic auth use Basic {{basic USER_FIELD:PASSWORD_FIELD}}. Redirects aren't followed. The user may be asked for permission.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entry": entry,
                    "method": { "type": "string", "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"] },
                    "url": { "type": "string" },
                    "headers": { "type": "object", "additionalProperties": { "type": "string" } },
                    "body": { "type": "string" },
                    "save": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Save parts of a JSON answer as fields without seeing them, such as a renewed token: {\"ACCESS_TOKEN\": \"data.access_token\"}" }
                },
                "required": ["entry", "method", "url"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": true }
        },
        {
            "name": "request_credentials",
            "description": "Ask the user to fill in credentials you need, in the app instead of the chat. Waits for them and tells you when it's done, without the values.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entry": entry,
                    "fields": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "name": text("Like an environment variable: API_KEY"),
                                "kind": { "type": "string", "enum": ["secret", "text", "totp"], "description": "text for plain IDs, totp for a one-time code setup key" },
                                "hint": text("Where to find it")
                            },
                            "required": ["name"]
                        }
                    },
                    "hosts": { "type": "array", "items": { "type": "string" }, "description": "API hosts it will be sent to, like api.example.com" },
                    "reason": text("Why you need it, in one sentence"),
                    "url": text("The https page where the user can get it")
                },
                "required": ["entry", "fields", "reason"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        },
        {
            "name": "wait_for_user",
            "description": "Wait for the user to answer an earlier request. After a yes, repeat the original call.",
            "inputSchema": { "type": "object", "properties": { "id": { "type": "string" } }, "required": ["id"] },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        },
        {
            "name": "generate_secret",
            "description": "Create a random password or key and save it in an entry. Nobody sees it. Earlier values are kept.",
            "inputSchema": {
                "type": "object",
                "properties": { "entry": entry, "field": { "type": "string" }, "length": { "type": "integer", "minimum": 8, "maximum": 1024 } },
                "required": ["entry", "field"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        }
    ])
}

fn use_tool(name: &str, arguments: &Value) -> Result<String> {
    let text = |key: &str| arguments[key].as_str().unwrap_or_default().to_string();
    let texts = |key: &str| -> Vec<(String, String)> {
        arguments[key].as_object().into_iter().flatten().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.into()))).collect()
    };
    let op = match name {
        "list_entries" => Op::List,
        "http_request" => Op::Http {
            entry: text("entry"),
            request: HttpRequest { method: text("method"), url: text("url"), headers: texts("headers").into_iter().collect(), body: text("body").into_bytes() },
            save: texts("save").into_iter().collect(),
        },
        "request_credentials" => Op::Request(CredentialRequest {
            entry: text("entry"),
            fields: serde_json::from_value::<Vec<WantedField>>(arguments["fields"].clone()).map_err(|e| Error(format!("fields isn't valid: {e}")))?,
            hosts: arguments["hosts"].as_array().into_iter().flatten().filter_map(|h| h.as_str().map(String::from)).collect(),
            reason: text("reason"),
            url: text("url"),
        }),
        "wait_for_user" => Op::Wait { id: text("id") },
        "generate_secret" => Op::Set {
            entry: text("entry"),
            field: text("field"),
            value: None,
            length: arguments["length"].as_u64().map(|n| n as usize),
            kind: FieldKind::Secret,
        },
        _ => return Err(Error("There's no such tool.".into())),
    };
    let reply = call(op, WAIT)?;
    if let Some(id) = reply.pending {
        let message = reply.message.unwrap_or_default();
        return Ok(format!("Not answered yet. {message} Call wait_for_user with id \"{id}\", or go on with something else and check later."));
    }
    if reply.entries.is_some() {
        return Ok(describe(&reply));
    }
    let Some(answer) = reply.http else { return Ok(reply.message.unwrap_or_else(|| "Done.".into())) };
    let header = |name: &str| answer.headers.get(name).cloned();
    let mut output = format!("HTTP {} ({})", answer.status, header("content-type").unwrap_or_else(|| "unknown type".into()));
    if let Some(location) = header("location") {
        output += &format!("\nLocation: {location}");
    }
    if let Some(message) = reply.message {
        output += &format!("\n{message}");
    }
    match String::from_utf8(answer.body) {
        Ok(body) if body.len() > LONGEST_TEXT => {
            let cut = body.char_indices().map(|(i, _)| i).take_while(|i| *i <= LONGEST_TEXT).last().unwrap_or(0);
            output += &format!("\n\n{}\n… ({} bytes in total)", &body[..cut], body.len());
        }
        Ok(body) => output += &format!("\n\n{body}"),
        Err(error) => output += &format!("\n\n({} bytes that aren't text)", error.as_bytes().len()),
    }
    Ok(output)
}
