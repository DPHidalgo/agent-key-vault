<img src="assets/icon.svg" width="96" height="96" alt="">

# Agent Key Vault

A small Mac app that keeps your API keys and logins encrypted and lets coding agents use them, on your terms.

- **Unlock once.** Type your master password and the vault stays open for every agent until you lock it, quit or restart.
- **As many lines as you need.** One entry can hold an app ID, a secret, a token and a whole private key. You can paste a `.env`.
- **You choose per entry.** Ask each time, always allow, or never.
- **Agents don't need to see the key.** They write `{{API_KEY}}` and the app makes the request.
- **Encrypted copy in iCloud Drive.** After every change. You can turn it off.

## Install

Needs macOS 14 or later and Xcode.

```sh
scripts/install.sh
```

Then open **Settings › Agents** in the app to connect Claude Code, Codex or any other MCP client, and to install the `akv` command.

## How agents use it

**Web requests** are the safe way. The app fills in the value, sends the request only to hosts you listed, and hides the value if it comes back in the answer. Agents get this as an MCP tool, or from the shell:

```sh
akv list
akv http Instagram GET 'https://graph.instagram.com/me' -H 'Authorization: Bearer {{ACCESS_TOKEN}}'
akv http DataService GET 'https://api.example.com/v1' -H 'Authorization: Basic {{basic LOGIN:PASSWORD}}'
```

**Commands** are for tools that need the key themselves. This is off for each entry until you turn it on.

```sh
akv run -e Stripe -- node charge.js              # each field is an environment variable
akv run -e AppStore --file PRIVATE_KEY -- ./up   # the variable is a path to a temporary file
```

## Unattended work

Set the entries your scheduled jobs need to **Always allow**. To survive a restart, turn on **Open at login** and **Unlock by itself on this Mac** in Settings.

## What it protects, and what it doesn't

| | |
|---|---|
| The vault file, or its iCloud copy, is stolen | Encrypted with AES-256-GCM. The key comes from your master password (PBKDF2-SHA256, 1,000,000 rounds), so use a long one. |
| An agent uses a key through a web request | It never receives the value. The app refuses other hosts, plain HTTP, redirects and a changed `Host` header. |
| Another program talks to the app directly | Refused. The app only answers the exact `akv` program it shipped with, checked by its code signature. |
| An agent edits its own permissions | They're inside the encrypted vault. |
| An agent uses a key in a command | **It can get the value if it tries.** Hiding values in the output only stops accidents. |
| An allowed host repeats a key somewhere public or in a disguised form | **Not protected.** List only the service the key is for. |
| A program that can control your screen and mouse | It could press the buttons. Turn on **Confirm with Touch ID**. |
| Malware running as you, or an administrator | **Not protected.** It could replace the app or watch you type. |

The agent's name in a request is a guess and can be faked. Decide by what it wants to do. An entry set to **Always allow** can be used by any program on your account that runs `akv`.

If you forget the master password, nobody can recover the vault. Changing it doesn't change older copies of the file.

This is a young project and nobody has audited it. Give keys spending limits and the fewest permissions that work, and keep another copy of the ones you can't replace.

## Restore

On a new Mac, open the app and choose **Restore a backup…**. Copies are in iCloud Drive, in the `Agent Key Vault` folder. It's a backup, not a sync: two Macs don't merge their changes.

## Develop

```sh
swift test             # core library
scripts/test-app.sh    # the real app on a throwaway vault, about a minute, needs a network connection
```

- `Sources/VaultCore`: encryption, permissions, web requests, hiding values, the local socket
- `Sources/AgentKeyVault`: the app
- `Sources/akv`: the command line tool and MCP server

No dependencies.

## License

[MIT](LICENSE)
