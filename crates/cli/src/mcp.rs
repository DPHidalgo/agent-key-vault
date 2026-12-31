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
    model::{Capability, FieldKind, Scopes},
    proto::{Changes, CredentialRequest, HttpRequest, Op, Reply, Save, Task, TaskItem, WantedField},
    when,
};
use serde_json::{Value, json};

use crate::{call, clean_op, code_op, find, leaks_op, look, project, show};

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
        "Agent Key Vault holds the user's credentials: API keys, logins, tokens and one-time codes. You use them without seeing them.\n\
         In your shell, `akv` is '{tool}'.\n\
         - Before asking the user for a credential, look for it with list_entries. If it's missing, use request_credentials, never the chat.\n\
         - If this project has an akv.json, list_entries only has what it needs. check_project says what's missing, and can add what the project needs from now on.\n\
         - describe_entry has the user's instructions, the documentation links and what each key can access. Read it before you use an entry for the first time.\n\
         - If a task takes several steps, call plan_task first with everything it needs. The user answers once, instead of at each step.\n\
         - For web APIs use http_request. The app adds the key where the service wants it, or you write {{{{FIELD}}}} there: describe_entry says which.\n\
         - To send or save files, or for answers that take more than a minute, run in your shell `akv http ENTRY METHOD URL -F file=@PATH -o FILE`\n\
         - For command line tools that need a key, run in your shell `akv run -e ENTRY -- COMMAND`\n\
         - Git and SSH can take their keys from the app by themselves. Run them as always, without options or settings about keys. If one fails, `akv why` says what happened and what to do, and `akv doctor` what this computer lacks.\n\
         - To log in to a website in your browser, open its login page and call log_in, or run `akv login ENTRY`. Don't type passwords yourself.\n\
         - If you don't trust what a command does with a key, add --fake after run: it gets a made-up one, and the app puts the real one in its https requests.\n\
         - If a command in a server needs a key, run `akv share SERVER` here in the background, and then `akv http` or `akv run` there, through ssh. The user decides about each use, as always.\n\
         - In .env files, write links instead of values: API_KEY=akv://Entry/FIELD, and run `akv run --env-file .env -- COMMAND`\n\
         - An MCP server that needs a key gets it like that, too: links in its env, and `akv run -- COMMAND` to start it.\n\
         - If the user asks you to save the keys on this computer, call scan_credentials with save \"working\". It finds them, checks which still work and saves those, without showing them to you. Don't read the files yourself. Don't change or delete the originals unless the user asks.\n\
         - Never commit or publish a file with a key in it. check_leaks says if a folder has any of the vault's.\n\
         - If the user wants the keys out of a .env file, or out of the settings of their MCP servers, clean_file moves them to the vault and leaves links.\n\
         - If you learn something about an entry that would help next time, save it with update_entry.\n\
         - If the user wants their entries tidied up, start with review_entries and list_entries, and then send every new name, move and deletion in one call to organize_entries. They decide about the whole plan at once.\n\
         - If a tool gives you a number, tell it to the user at once, in your reply, and then call wait_for_user. It's how they know it's you who is asking.\n\
         - If a tool says the user hasn't answered yet, call wait_for_user with the ID, or run `akv wait ID` in the background and go on with other work.\n\
         - Never try to print, copy or work around a value."
    )
}

fn tools() -> Value {
    let text = |description: &str| json!({ "type": "string", "description": description });
    let entry = text("Entry or Vault/Entry");
    let texts = |description: &str| json!({ "type": "array", "items": { "type": "string" }, "description": description });
    let all = json!({ "type": "boolean", "description": "Also the ones that this project doesn't need" });
    let expires = text("When it stops working: 90m, 12h, 30d, 2027-01-31 or never");
    let request = json!({
        "type": "object",
        "properties": { "method": { "type": "string" }, "url": { "type": "string" }, "headers": { "type": "object", "additionalProperties": { "type": "string" } }, "body": { "type": "string" } },
        "required": ["url"]
    });
    json!([
        {
            "name": "list_entries",
            "description": "List the user's credentials you can use, one line each: what they're for, where they go and their fields. If only one has the words you look for, it says everything about it. Never returns values.",
            "inputSchema": { "type": "object", "properties": { "search": text("Words to look for, like: stripe test"), "all": all } },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        },
        {
            "name": "check_project",
            "description": "What the project in this folder needs from the vault, as its akv.json says, and how to ask for what's missing. With add, it writes entries in that file, or starts one. Then agents here only see those, and using any other always asks the user.",
            "inputSchema": { "type": "object", "properties": { "add": texts("Entry or Vault/Entry") } },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        },
        {
            "name": "describe_entry",
            "description": "Everything about one entry except its values: the user's instructions, what you may do, documentation links, scopes and examples.",
            "inputSchema": { "type": "object", "properties": { "entry": entry }, "required": ["entry"] },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        },
        {
            "name": "plan_task",
            "description": "Ask for everything a task needs before you start, so the user answers once instead of at each step. They can take things out, and it ends by itself after a while or after so many uses. Deleting things, new places and reading values always ask on their own.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "reason": text("What the task is, in one sentence for the user"),
                    "needs": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "entry": entry,
                                "for": {
                                    "type": "array",
                                    "items": { "type": "string", "enum": Capability::WORDS.map(|(word, _)| word) },
                                    "description": "read and write are for web requests, run for `akv run`, code for one-time codes, edit to save and describe, and the rest for Git and SSH"
                                }
                            },
                            "required": ["entry", "for"]
                        }
                    },
                    "minutes": { "type": "integer", "minimum": 1, "maximum": 720, "description": "60 if you leave it out" },
                    "uses": { "type": "integer", "minimum": 1, "maximum": 1000, "description": "How many times you'll use something, in total. 100 if you leave it out" }
                },
                "required": ["reason", "needs"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        },
        {
            "name": "http_request",
            "description": "Make a web request with a stored key you never see. If describe_entry says the app adds the key, leave it out. If not, write {{FIELD}} where it goes, in the URL or a header, for example Authorization: Bearer {{API_KEY}}. For basic auth use Basic {{basic USER_FIELD:PASSWORD_FIELD}}. If describe_entry says it signs tokens, {{jwt}} is a new one, and {{jwt NAME=VALUE}} adds a claim. Redirects aren't followed. The user may be asked for permission.",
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
            "description": "Ask the user to fill in credentials you need, or to sign in to a service with the browser, in the app instead of the chat. Waits for them and tells you when it's done, without the values.",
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
                                "kind": { "type": "string", "enum": ["secret", "text", "otp", "file"], "description": "text for plain IDs, otp for the setup of a one-time code, file for a certificate" },
                                "hint": text("Where to find it")
                            },
                            "required": ["name"]
                        }
                    },
                    "hosts": { "type": "array", "items": { "type": "string" }, "description": "API hosts it will be sent to, like api.example.com" },
                    "reason": text("Why you need it, in one sentence"),
                    "url": text("The https page where the user can get it"),
                    "sign_in": {
                        "type": "object",
                        "description": "Instead of fields, if the service has OAuth: the user signs in with the browser, and the app keeps the tokens and renews them. Leave it empty to sign in again where the entry says.",
                        "properties": {
                            "place": text("A service the app knows, such as google, microsoft, github or spotify, or an address that says how to sign in, such as an MCP server"),
                            "token_url": text("Only if the app doesn't know the service: the address that gives the tokens. Then place is the page where people say yes"),
                            "scopes": { "type": "array", "items": { "type": "string" } }
                        }
                    }
                },
                "required": ["entry", "reason"]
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
        },
        {
            "name": "get_code",
            "description": "Get the current one-time code (2FA) of an entry, to type it in a login.",
            "inputSchema": { "type": "object", "properties": { "entry": entry, "field": text("Only needed if the entry has several codes") }, "required": ["entry"] },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        },
        {
            "name": "log_in",
            "description": "Log in to a website in your browser with an entry: it fills in the user name, the password and the one-time code, and presses the button at each step. You don't see the values, so never ask the user to type them for you. Open the login page first. It has to be at one of the hosts of the entry, in Chrome or a relative with its DevTools port open.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entry": entry,
                    "browser": text("The DevTools port of your browser, such as 9222, or its address. Only needed if the app doesn't find it by itself"),
                    "fill": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": { "field": text("A field of the entry"), "selector": text("The CSS selector of its text box") },
                            "required": ["field", "selector"]
                        },
                        "description": "Only for pages that the app doesn't understand, and to sign up: puts each field where you say, and then you press the button"
                    },
                    "no_submit": { "type": "boolean", "description": "true to press the button yourself. Until the page moves on, don't take a snapshot of it: it could show the password" }
                },
                "required": ["entry"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
        },
        {
            "name": "test_credentials",
            "description": "Check that entries still work, with a harmless request to their own service. If you name none, checks all of them, or the ones this project needs.",
            "inputSchema": { "type": "object", "properties": { "entries": texts("Entry or Vault/Entry"), "all": all } },
            "annotations": { "readOnlyHint": true, "openWorldHint": true }
        },
        {
            "name": "scan_credentials",
            "description": "Find credentials in plain text on this computer (.env files, shell profiles, ~/.config, ~/.ssh, settings of common tools), check them with their own services and save them. You get names and places, never values.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "save": { "type": "string", "enum": ["nothing", "working", "all"], "description": "working saves the ones that still work. all also saves the ones that can't be checked, but never the refused ones." },
                    "paths": texts("Absolute paths of folders or files to look in, instead of the usual places"),
                    "only": texts("Names from an earlier scan, to save just those"),
                    "vault": text("The vault to save them in")
                }
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
        },
        {
            "name": "check_leaks",
            "description": "Look for copies of the vault's own keys in plain text in some folders or files. It knows the exact values, so it doesn't guess. You get the places, never the values.",
            "inputSchema": { "type": "object", "properties": { "paths": texts("Absolute paths of folders or files") }, "required": ["paths"] },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        },
        {
            "name": "clean_file",
            "description": "Move the keys of a .env file to the vault and leave akv:// links in their place. Also the ones an agent has in its settings for its MCP servers (.mcp.json, .cursor/mcp.json, ~/.claude.json, ~/.codex/config.toml), which akv starts from then on. Only if the user wants it, because programs then need akv run --env-file. The user can undo it in the app.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": text("Absolute path of the file"), "vault": text("The vault to save new keys in") },
                "required": ["path"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        },
        {
            "name": "update_entry",
            "description": "Describe an entry so it's easier to find and use, or create one without values. Anything you leave out stays the same.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entry": entry,
                    "description": text("What it's for"),
                    "instructions": text("How agents should use it"),
                    "docs": texts("Links to its documentation"),
                    "hosts": texts("API hosts to add, like api.example.com"),
                    "repos": texts("Code its SSH key is for, to add: github.com/owner or github.com/owner/code. Commits there use the entry's text fields GIT_NAME and GIT_EMAIL, if it has them"),
                    "scopes": { "type": "object", "additionalProperties": { "type": "array", "items": { "type": "string" } }, "description": "What the key can access: {\"Customers\": [\"Read\"], \"Refunds\": [\"Read\", \"Write\"]}" },
                    "expires": expires,
                    "careful": { "type": "boolean", "description": "true for keys that move money or can do real damage, so anything but reading asks the user. Only they can undo it" },
                    "test": { "description": "A harmless request that shows it still works. The app also learns from it where the key goes in other requests to that host", "allOf": [request] },
                    "renew": {
                        "type": "object",
                        "description": "How to get a new temporary token, such as an OAuth refresh",
                        "properties": {
                            "request": request,
                            "save": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Field to path in the JSON answer: {\"ACCESS_TOKEN\": \"access_token\"}" },
                            "lasts": text("Path to how many seconds it lasts, such as expires_in")
                        },
                        "required": ["request", "save"]
                    },
                    "sign": {
                        "type": "object",
                        "description": "How to sign a token (JWT) with a private key of the entry, for {{jwt}}. App Store Connect, Google service accounts and GitHub Apps need nothing here",
                        "properties": {
                            "key": text("The field with the private key"),
                            "algorithm": text("Only HS256, for a shared secret. Private keys say it themselves"),
                            "header": { "type": "object", "description": "{\"kid\": \"{{KEY_ID}}\"}" },
                            "claims": { "type": "object", "description": "{\"iss\": \"{{TEAM_ID}}\"}" },
                            "lasts": { "type": "integer", "description": "Seconds each one works. 600 if you leave it out" }
                        },
                        "required": ["key"]
                    }
                },
                "required": ["entry"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": false }
        },
        {
            "name": "review_entries",
            "description": "Say what could be better in the user's entries: the ones that were refused, have expired, are repeated or unused, don't say what they're for or where they go, or let you do more than you need. It only covers the ones you can use, and changes nothing. Then organize_entries and update_entry can fix them.",
            "inputSchema": { "type": "object", "properties": { "all": all } },
            "annotations": { "readOnlyHint": true, "openWorldHint": false }
        },
        {
            "name": "organize_entries",
            "description": "Give entries other names, move them to another vault or delete them. The user sees the whole plan and decides about it once, so put everything in one call. Links and names from before go on working, and the user can put back what was deleted for 30 days.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "action": { "type": "string", "enum": ["rename", "move", "delete"] },
                                "entry": text("Entry or Vault/Entry, with the name it has now"),
                                "to": text("Its new name, or the vault it goes to")
                            },
                            "required": ["action", "entry"]
                        }
                    }
                },
                "required": ["steps"]
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "openWorldHint": false }
        },
        {
            "name": "renew_token",
            "description": "Get a new temporary token now. It also happens by itself when the old one is about to expire.",
            "inputSchema": { "type": "object", "properties": { "entry": entry }, "required": ["entry"] },
            "annotations": { "readOnlyHint": false, "destructiveHint": false, "openWorldHint": true }
        }
    ])
}

fn use_tool(name: &str, arguments: &Value) -> Result<String> {
    let text = |key: &str| arguments[key].as_str().unwrap_or_default().to_string();
    let texts = |key: &str| -> Vec<(String, String)> {
        arguments[key].as_object().into_iter().flatten().filter_map(|(k, v)| Some((k.clone(), v.as_str()?.into()))).collect()
    };
    let list = |key: &str| -> Vec<String> { arguments[key].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(String::from)).collect() };
    if name == "scan_credentials" {
        let save = match text("save").as_str() {
            "working" => Save::Working,
            "all" => Save::Unrefused,
            _ => Save::Nothing,
        };
        let paths: Vec<_> = list("paths").into_iter().map(Into::into).collect();
        let (reply, said) = look(&paths, &list("only"), Some(text("vault")).filter(|v| !v.is_empty()), save, WAIT)?;
        return Ok(answer(reply, &said));
    }
    if name == "describe_entry" {
        return Ok(show::entry(&find(&text("entry"), WAIT)?));
    }
    if name == "check_project" {
        let names = list("add");
        return if names.is_empty() { project::state(WAIT).map(|(text, _)| text) } else { project::add(&names, WAIT) };
    }
    let all = arguments["all"] == true;
    let op = match name {
        "list_entries" => Op::List { search: text("search"), all },
        "http_request" => Op::Http {
            entry: text("entry"),
            request: HttpRequest {
                method: text("method"),
                url: text("url"),
                headers: texts("headers").into_iter().collect(),
                body: text("body").into_bytes(),
                ..Default::default()
            },
            save: texts("save").into_iter().collect(),
            stream: false,
        },
        "plan_task" => {
            let item = |need: &Value| {
                let words = need["for"].as_array().into_iter().flatten().filter_map(Value::as_str);
                Ok(TaskItem {
                    entry: need["entry"].as_str().unwrap_or_default().into(),
                    capabilities: words.map(Capability::from_word).collect::<Result<_>>()?,
                })
            };
            Op::Plan(Task {
                reason: text("reason"),
                items: arguments["needs"].as_array().into_iter().flatten().map(item).collect::<Result<_>>()?,
                minutes: arguments["minutes"].as_u64().unwrap_or(0),
                uses: arguments["uses"].as_u64().unwrap_or(0).try_into().unwrap_or(u32::MAX),
            })
        }
        "request_credentials" => Op::Request(CredentialRequest {
            entry: text("entry"),
            fields: serde_json::from_value::<Option<Vec<WantedField>>>(arguments["fields"].clone())
                .map_err(|e| Error(format!("fields isn't valid: {e}")))?
                .unwrap_or_default(),
            hosts: list("hosts"),
            reason: text("reason"),
            url: text("url"),
            oauth: Some(&arguments["sign_in"])
                .filter(|sign_in| sign_in.is_object())
                .map(|sign_in| {
                    let text = |name: &str| sign_in[name].as_str().unwrap_or_default();
                    let scopes = sign_in["scopes"].as_array().into_iter().flatten().filter_map(|scope| scope.as_str().map(String::from)).collect();
                    crate::sign_in(text("place"), text("token_url"), scopes)
                })
                .transpose()?,
        }),
        "wait_for_user" => Op::Wait { id: text("id") },
        "generate_secret" => Op::Set {
            entry: text("entry"),
            field: text("field"),
            value: None,
            length: arguments["length"].as_u64().map(|n| n as usize),
            kind: FieldKind::Secret,
            expires: 0,
            file: String::new(),
        },
        "get_code" => code_op(text("entry"), text("field"), WAIT)?,
        "log_in" => Op::Login {
            entry: text("entry"),
            browser: arguments["browser"].as_u64().map_or(text("browser"), |port| port.to_string()),
            spots: serde_json::from_value::<Option<_>>(arguments["fill"].clone()).map_err(|e| Error(format!("fill isn't valid: {e}")))?.unwrap_or_default(),
            stay: arguments["no_submit"] == true,
        },
        "test_credentials" => Op::Test { entries: list("entries"), all },
        "check_leaks" => leaks_op(list("paths"))?,
        "clean_file" => clean_op(&text("path"), Some(text("vault")).filter(|v| !v.is_empty()))?,
        "review_entries" => Op::Review { all },
        "renew_token" => Op::Renew { entry: text("entry") },
        "update_entry" => Op::Edit { entry: text("entry"), changes: Box::new(changes(arguments)?) },
        "organize_entries" => Op::Organize { steps: serde_json::from_value(arguments["steps"].clone()).map_err(|e| Error(format!("steps isn't valid: {e}")))? },
        _ => return Err(Error("There's no such tool.".into())),
    };
    let note = match name {
        "list_entries" => text("search"),
        "request_credentials" => project::reminder(&text("entry")),
        _ => String::new(),
    };
    Ok(answer(call(op, WAIT)?, &note))
}

fn changes(arguments: &Value) -> Result<Changes> {
    let mut arguments = arguments.as_object().cloned().unwrap_or_default();
    arguments.remove("entry");
    let expires = arguments.remove("expires").and_then(|v| v.as_str().map(when::parse)).transpose()?;
    let scopes = arguments.remove("scopes").map(serde_json::from_value::<std::collections::BTreeMap<String, Vec<String>>>);
    let invalid = |e: serde_json::Error| Error(format!("That isn't valid: {e}"));
    let mut changes: Changes = serde_json::from_value(arguments.into()).map_err(invalid)?;
    changes.expires = expires;
    changes.scopes = scopes.transpose().map_err(invalid)?.map(|s| Scopes::new(s.into_iter().collect()));
    Ok(changes)
}

/// `note` is what was searched for, or what else there is to say.
fn answer(reply: Reply, note: &str) -> String {
    if let Some(id) = reply.pending {
        let message = reply.message.unwrap_or_default();
        if reply.number.is_some() {
            return format!("{message} Then call wait_for_user with id \"{id}\", and repeat this call once they've chosen it.");
        }
        return format!("Not answered yet. {message} Call wait_for_user with id \"{id}\", or go on with something else and check later.");
    }
    if reply.entries.is_some() {
        return show::entries(&reply, note, "call describe_entry", "list_entries with all");
    }
    if reply.findings.is_some() {
        return show::findings(&reply) + &show::left_out(&reply, "review_entries with all");
    }
    if let Some(outcomes) = &reply.outcomes {
        return show::outcomes(outcomes) + note + &show::left_out(&reply, "test_credentials with all");
    }
    if let Some(leaks) = &reply.leaks {
        return show::leaks(leaks) + reply.message.as_deref().unwrap_or_default();
    }
    if let Some(values) = &reply.values {
        return format!("{}\n{}", values[0].value, reply.message.unwrap_or_default());
    }
    let Some(answer) = reply.http else { return reply.message.unwrap_or_else(|| "Done.".into()) + note };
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
    output
}
