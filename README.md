# Agent Key Vault

I was sick of keeping API keys in plain text files and of having no way to share them between my devices. So this is an encrypted vault that coding agents can use without seeing what's inside.

You type one password. After that, Claude Code, Codex, Cursor and anything else that runs commands can call APIs and run deploys with your keys, as freely or as strictly as you decide for each one.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/entry-dark.png">
  <img src="assets/entry-light.png" width="645" alt="An entry with four lines, the places its values can be sent to, and what agents can do with it">
</picture>

It runs on macOS, Windows and Linux. It's young and nobody has audited it.

## Install

There are no downloads yet. You need [Rust](https://rustup.rs) and [Node.js](https://nodejs.org), and on Linux [Tauri's packages](https://tauri.app/start/prerequisites/).

```sh
git clone https://github.com/DPHidalgo/agent-key-vault
cd agent-key-vault
cargo xtask install     # macOS: builds it and puts it in /Applications
cargo xtask build       # Windows and Linux: makes an installer in target/release/bundle
```

Open it, choose a password, and click **Connect** next to your agent in Settings. Any other agent can use the `akv` command or its MCP server, `akv mcp`.

## What agents can do

| | |
| --- | --- |
| **Call an API** | `akv http Stripe GET https://api.stripe.com/v1/balance -H 'Authorization: Bearer {{API_KEY}}'`<br>The app makes the request. The key never reaches the agent, even if the server repeats it. |
| **Run a command** | `akv run -e Cloudflare -- npx wrangler deploy`<br>Each line of the entry becomes an environment variable, hidden in the output. |
| **Ask you for credentials** | `akv request RevenueCat --field SECRET_KEY --reason 'For the weekly report'`<br>You get a form. The agent waits and hears when you've filled it in. |
| **Save a new key** | `akv set Webhook SECRET --generate`<br>A random value nobody sees. Earlier values are kept. |
| **Renew a token** | `akv http … --save ACCESS_TOKEN=access_token`<br>Keeps part of the answer without showing it. |
| **Log in with two factors** | A line can be a one-time code. Agents get the current code, never the setup key. |

`akv help` has the rest. The MCP server offers the same things as tools, except running commands.

### Things worth automating

- **Leave it working overnight.** Set an entry to *Use without asking* and list where it can be sent. The agent gets on with it, and anywhere new still waits for you.
- **Commit your `.env`.** Write `STRIPE_KEY=akv://Stripe/API_KEY` instead of the key, and start with `akv run --env-file .env -- npm start`. It works on every computer that has the vault.
- **Answer when you can.** If you take too long, the agent gets an ID. It can leave `akv wait ID` running in the background and carry on with something else.
- **Rotate a key end to end.** Create it through the API with `--save`, deploy it with `akv run`, delete the old one.
- **Never be surprised.** Give an entry an expiry date and you'll be told a week before.

## When it needs you

You get a notification with a sound, and a number on the menu bar or tray icon. Nothing takes the keyboard or opens under your pointer, and buttons ignore clicks for a moment after they appear, so you can't approve something by accident. You can also ask for a small window in the corner, or for silence.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/ask-dark.png">
  <img src="assets/ask-light.png" width="315" alt="Codex asks for RevenueCat credentials, with a line for each value and a reason">
</picture>

Allow it once, for an hour, until you lock the vault, or always. For that entry, or for the whole vault. You can send the agent a message with your answer.

## Who can do what

Each use can be *Ask*, *Always* or *Never*:

| | Who gets the value | At first |
| --- | --- | --- |
| Read from the web | Only the service | Ask |
| Send to the web | Only the service | Ask |
| Run commands | The command | Ask |
| Save new values | Nobody | Ask |
| See the values | The agent | Never |

Set it for a vault, for one entry, or for one agent in either. The most exact choice wins. One click covers the usual cases: *Ask me first*, *Use without asking* and *No access*.

Whatever you choose, web requests only go to the places listed in the entry. Anywhere else asks you first.

## Vaults

A vault is one encrypted `.akv` file, in any folder you like: iCloud Drive, Dropbox, OneDrive, Syncthing or a USB stick. Have as many as you want, each with its own name, icon and password.

The main password opens the app and every vault linked to it. A vault that isn't linked asks for its own.

On another computer, install the app, choose **Open…**, pick the folder, and type that vault's password once. If two computers change a vault at the same time, the changes are merged entry by entry and the older values are kept as earlier versions. There are ten days of encrypted backups as well.

**There's no way to recover a password.** Write it down somewhere safe.

## How safe is it?

- Files use XChaCha20-Poly1305, with the key wrapped by your password through Argon2id (128 MiB). Names and values are encrypted. A vault's own name and icon aren't, so you can tell which one is locked.
- There's no server, no account and no telemetry. The app only connects to what your agents ask for.
- Only the `akv` that came with the app can talk to it, and only as your user. On macOS that's checked by its code signature. On Linux and Windows it's checked by its file, which is weaker.
- Activity records who used what, never the values. It's encrypted too, and you decide how many records or days to keep.
- You can ask for Touch ID, or the main password on Windows and Linux, before approving something or seeing a value.

What it can't do:

- **A command you run has the values.** `akv run` hides them in what it prints, but a script could write them to a file or send them somewhere. Prefer `akv http` where you can.
- **The agent's name is a guess**, from the program that started `akv`. Another program could pretend to be it. *Always* really means “anything running as me”.
- **It doesn't protect a computer that's already compromised.** Someone who controls your user account can wait for you to unlock it.

Found a hole? Please [report it privately](https://github.com/DPHidalgo/agent-key-vault/security/advisories/new).

## Development

```sh
cargo test              # The core and akv
cargo xtask test        # Those, and the real app on a throwaway vault
```

`crates/core` has the vaults, the rules and everything that touches a key. `crates/cli` is `akv`. `app` is the window, built with [Tauri](https://tauri.app), and its interface is plain JavaScript with no dependencies.

[MIT](LICENSE)
