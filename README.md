# Agent Key Vault

**Your API keys are in a file called `.env.old.GOOD`. We both know it.**

Mine were too. I'm so lazy that I didn't even look for them myself, I made my agent do it. It found 16 that still worked, all in plain text, lying around like dirty socks.

So I built them somewhere to live: an encrypted vault that coding agents can use without seeing what's inside.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/notice-dark.png">
  <img src="assets/notice-light.png" width="460" alt="A notice under the menu bar icon with four requests. Each one can be refused or allowed, and so can all of them">
</picture>

## How it works

1. **Your agent finds your keys, because you won't.** The app goes through your files, checks which keys still work and encrypts them. The agent only gets their names.
2. **It asks when it needs one.** A notice drops from the menu bar and you say yes, no or always. On Windows and Linux it's a notification.
3. **The app does the part with the key.** It calls the API itself and gives the agent only the answer. If a command needs the key, the command gets it and the app hides it from the output.
4. **It's all in one encrypted file.** Put it in iCloud, Dropbox or any other folder and your other computers have it too. One password, no account, no server.

It works with Claude Code, Codex, Cursor and anything else that runs commands, on macOS, Windows and Linux.

## Install

Get it from [Releases](https://github.com/DPHidalgo/agent-key-vault/releases/latest):

| | |
| --- | --- |
| **macOS 14 or later** | `aarch64.dmg`, for Macs with an Apple chip. Drag it to Applications. |
| **Windows** | `x64-setup.exe` |
| **Linux** | `.deb`, `.rpm` or `.AppImage`, for 64-bit Intel and AMD |

Apple and Microsoft don't know this app yet, so your computer stops it the first time. On macOS, open it, then go to System Settings › Privacy & Security and click **Open Anyway**. On Windows, click **More info** and **Run anyway**.

Choose a password, and click **Connect** next to your agent in Settings. Any other agent can use the `akv` command or its MCP server, `akv mcp`.

Then tell your agent, from the sofa:

> Save every key you find on this computer that still works in Agent Key Vault.

It looks in `.env` files, shell profiles, `~/.config` and the settings of common tools, checks each key with its own service, and saves the ones that work. It only gets names and places, never values. Your files stay as they are. You can do the same yourself with **Find credentials**.

## Things to tell your agent

You don't have to learn any commands. That's what the agent is for.

- *"Move this project's `.env` into the vault, and leave links in its place."*
- *"Deploy this with my Cloudflare key."*
- *"Which of my keys are dead?"*
- *"I need a RevenueCat key in the vault. Send me the form."*
- *"Make a new webhook secret, and don't show it to anyone. Not even me."*
- *"Write down what each key is for, because I won't remember."*

## What an entry can hold

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/entry-dark.png">
  <img src="assets/entry-light.png" width="860" alt="The list of entries, and one of them open with its values, instructions for agents, scopes and permissions">
</picture>

- **As many lines as you need**: keys, passwords, user names, whole files, one-time codes.
- **Where it can be sent**: one or more hosts, such as `api.stripe.com` or `*.example.com`.
- **Help for agents**: a description to find the right one, instructions, and links to documentation.
- **What it has access to**: an optional table of scopes, such as *Customers: read* and *Refunds: no access*.
- **When it expires**: you're told in advance, and it can delete itself.
- **How to check it**: a harmless request that says if it still works. It's filled in for more than 40 known services, and you can write your own.
- **How to renew it**: for temporary tokens. The app gets a new one with the refresh token when the old one is about to expire.

One-time codes can be based on time or on a counter, and Steam's work too. Paste the setup key or the `otpauth://` link, or drop a picture of the QR code. Exports from Google Authenticator are read as well.

## What agents can do

| | |
| --- | --- |
| **Find the right one** | `akv list stripe refunds`, then `akv show Stripe`<br>Everything about it, except the values. |
| **Call an API** | `akv http Stripe GET https://api.stripe.com/v1/balance -H 'Authorization: Bearer {{API_KEY}}'`<br>The app makes the request. The key never reaches the agent, even if the server repeats it. |
| **Run a command** | `akv run -e Cloudflare -- npx wrangler deploy`<br>Each line of the entry becomes an environment variable, hidden in the output. |
| **Log in with two factors** | `akv code GitHub`<br>The current code, never the setup key. |
| **Ask you for credentials** | `akv request RevenueCat --field SECRET_KEY --reason 'For the weekly report'`<br>You get a form. The agent waits and hears when you've filled it in. |
| **Save a new one** | `akv set Webhook SECRET --generate`<br>A random value nobody sees. Earlier values are kept. |
| **Describe it** | `akv edit Stripe --description 'Live account' --scope 'Customers=read' --expires 90d` |
| **Check them all** | `akv test`<br>Which ones work, which were refused and which couldn't be checked. |
| **Renew a token** | `akv renew Google`<br>It also happens by itself. |
| **Move in from plain text** | `akv scan --save`<br>Finds, checks and saves what's lying around. |

The MCP server offers the same things as tools, except running commands and reading values.

<details>
<summary><b>Every command, for people who read manuals</b></summary>

```text
FIND
  akv list [WORDS]... [--json]
      Entries you can use, with what they're for, their fields and what you may do. Never shows values.

  akv show ENTRY
      Everything about one entry: instructions, documentation, scopes and examples.

USE
  akv http ENTRY METHOD URL [-H 'Name: value']... [-d DATA|@FILE|@-] [-i] [--save FIELD=path.in.json]...
      Makes a web request from the app. Write {{FIELD}} where a value goes, in the URL or a header.
      Basic auth: -H 'Authorization: Basic {{basic USER_FIELD:PASSWORD_FIELD}}'
      --save keeps part of a JSON answer as a field, such as a new token, without showing it.
      -i also prints the status and headers. Exits with 22 for a 4xx or 5xx answer.

  akv run [-e ENTRY]... [--env-file FILE]... [--file FIELD]... -- COMMAND [ARGS]...
      Runs a command with each field as an environment variable. Values are hidden in its output.
      --env-file reads a .env where values can be links: STRIPE_KEY=akv://Stripe/API_KEY
      --file writes a field to a temporary file and sets the variable to its path.

  akv code ENTRY [FIELD]
      Prints the current one-time code.

  akv get ENTRY FIELD
      Prints a value. Off unless the user allowed it for this entry.

SAVE
  akv request ENTRY --field NAME[:text|:otp][=HINT]... [--host HOST]... [--reason TEXT] [--url LINK]
      Asks the user to fill in credentials, and waits. Use it instead of asking for keys in the chat.

  akv set ENTRY FIELD [--generate [LENGTH]] [--text|--otp] [--otp-image FILE] [--expires WHEN]
      Saves standard input, or a random value nobody sees:  gh auth token | akv set GitHub TOKEN
      --otp-image reads the QR code of a one-time code from a picture.

  akv edit ENTRY [--description TEXT] [--instructions TEXT] [--docs LINK]... [--host HOST]...
           [--scope 'NAME=read,write']... [--expires WHEN] [--delete-expired] [--json TEXT|@FILE|@-]
      Describes an entry, or creates one. --json also takes how to check it and how to renew it:
      {"test": {"url": "https://api.example.com/me", "headers": {"Authorization": "Bearer {{TOKEN}}"}},
       "renew": {"request": {"method": "POST", "url": ..., "body": "refresh_token={{REFRESH_TOKEN}}"},
                 "save": {"ACCESS_TOKEN": "access_token"}, "lasts": "expires_in"}}

  akv scan [PATH]... [--save|--save-all] [--only NAME]... [--vault VAULT] [--json]
      Looks for credentials in plain text on this computer (.env files, shell profiles, ~/.config, tools)
      and checks them with their own services. Shows names and places, never values.
      --save keeps the ones that still work. --save-all also keeps the ones that can't be checked.

CHECK
  akv test [ENTRY]... [--json]
      Checks that entries still work. All of them, if you name none.

  akv renew ENTRY
      Gets a new temporary token now. It also happens by itself when the old one is about to expire.

  akv wait ID
      Waits for an earlier request. Run it in the background to be told when it's answered.

  akv mcp
      Runs an MCP server on standard input and output.

ENTRY can be Entry or Vault/Entry. WHEN is 90m, 12h, 30d, 2027-01-31 or never.
--wait SECONDS changes how long to wait for the user (90).
Exit code 3 means the user hasn't answered yet: run `akv wait ID`, then repeat the command.
Prefer `akv http`: the value never leaves the app. Don't print or copy values.
```

</details>

### Go to sleep, it's got this

- **Leave it working overnight.** The vault doesn't lock itself at 3am and leave your agent staring at a password prompt until breakfast, unless you ask it to. Set an entry to *Don't ask* and list where it can be sent. The agent gets on with it, and anywhere new still waits for you.
- **Commit your `.env`.** Write `STRIPE_KEY=akv://Stripe/API_KEY` instead of the key, and start with `akv run --env-file .env -- npm start`. It works on every computer that has the vault.
- **Answer when you can.** If you take too long, the agent gets an ID. It can leave `akv wait ID` running in the background and carry on with something else.
- **Rotate a key end to end.** Create it through the API with `--save`, deploy it with `akv run`, delete the old one.
- **Hear about a dead key before you need it.** Have everything checked every day, week or month.

## It asks. Politely.

On a Mac, a notice drops from the menu bar icon and stays until you answer. You can approve, fill in a key or unlock right there, without leaving what you're doing. On Windows and Linux you get a notification, and a small window in the corner if you want it.

Nothing takes the keyboard or opens under your pointer, and buttons ignore clicks for a moment after they appear, so you can't approve something by accident. If you'd rather have silence, only the number on the icon changes.

Allow it once, for an hour, until you lock the vault, or always. For that entry, or for the whole vault. You can send the agent a message with your answer. If several requests are waiting, answer them one by one or all together.

## From "whatever" to paranoid

Settings has three levels, and everything in them can be changed one by one:

| | |
| --- | --- |
| **No safeguards** | Agents do anything without asking, even read the values. |
| **Balanced** | You approve what agents use, once or for good. They never see the values. This is how it starts. |
| **Maximum** | It also locks itself when nobody uses it, new places are refused, and only you can approve, with Touch ID or the main password. |

Below that, each use can be *Ask*, *Allow* or *Never*:

| | Who gets the value | At first |
| --- | --- | --- |
| Read from the web | Only the service | Ask |
| Change things on the web | Only the service | Ask |
| Use new places | A site that isn't on the entry's list | Ask |
| Run commands | The command | Ask |
| Read one-time codes | The agent gets the current code | Ask |
| Save and describe | Nobody | Ask |
| See the values | The agent | Never |

Set it for everything, for a vault, for one entry, or for one agent in any of them. The most exact choice wins.

## Vaults

A vault is one encrypted `.akv` file, in any folder you like: iCloud Drive, Dropbox, OneDrive, Syncthing or a USB stick. Have as many as you want, each with its own name, icon and password.

The main password opens the app and every vault linked to it. A vault that isn't linked asks for its own.

On another computer, install the app, choose **Open…**, pick the folder, and type that vault's password once. If two computers change a vault at the same time, the changes are merged entry by entry and the older values are kept as earlier versions. There are ten days of encrypted backups as well.

**There's no way to recover a password.** Write it down somewhere safe.

## How safe is it?

A stranger on the internet wants you to put your keys in their app. Be suspicious. It's young, nobody has audited it, and all the code is here. No jokes in this part.

- Files use XChaCha20-Poly1305, with the key wrapped by your password through Argon2id (128 MiB). Names and values are encrypted. A vault's own name and icon aren't, so you can tell which one is locked.
- There's no server, no account and no telemetry. The app connects to what your agents ask for, and to a credential's own service to check or renew it.
- Only the `akv` that came with the app can talk to it, and only as your user. On macOS that's checked by its code signature. On Linux and Windows it's checked by its file, which is weaker.
- Activity records who used what, never the values. It's encrypted too, and you decide how many records or days to keep.
- You can ask for Touch ID, or the main password on Windows and Linux, before approving something or seeing a value.

What it can't do:

- **A command you run has the values.** `akv run` hides them in what it prints, but a script could write them to a file or send them somewhere. Prefer `akv http` where you can.
- **The agent's name is a guess**, from the program that started `akv`. Another program could pretend to be it. *Always* really means “anything running as me”.
- **Scopes are notes.** They tell agents what a credential should be able to do. Only the service can limit it.
- **Keys that were in plain text were in plain text.** Saving them here doesn't delete the originals, or the copies in your backups. If one may have leaked, get a new one.
- **It doesn't protect a computer that's already compromised.** Someone who controls your user account can wait for you to unlock it.

Found a hole? Open a PR or something and I'll take a look (or not). OK, one joke.

## Development

Windows and Linux are tested by machines, but no human has spent a day with them yet. If you're the first, [tell me how it went](https://github.com/DPHidalgo/agent-key-vault/issues).

You need [Rust](https://rustup.rs) and [Node.js](https://nodejs.org), and on Linux [Tauri's packages](https://tauri.app/start/prerequisites/).

```sh
cargo xtask install     # macOS: builds it and puts it in /Applications
cargo xtask build       # Makes the installers, in target/release/bundle
cargo test              # The core and akv
cargo xtask test        # Those, and the real app on a throwaway vault
```

`crates/core` has the vaults, the rules and everything that touches a key. `crates/cli` is `akv`. `app` is the window, built with [Tauri](https://tauri.app), and its interface is plain JavaScript with no dependencies. The known services are in `crates/core/src/services.rs`, one line each, if you want to add yours.

To release, push a tag such as `v1.2.3`. GitHub makes a draft with the installers for Windows and Linux. On a Mac with an Apple chip, add the other one with `cargo xtask build --bundles dmg` and `gh release upload`. The programs don't have the folders of your computer in them, and they're only signed with your name if you have a Developer ID certificate.

[MIT](LICENSE)
