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
3. **The app does the part with the key.** It calls the API itself and gives the agent only the answer. It signs too, for Git, SSH and the services that want a signed token. If a command needs the key, it can have a fake one, and the app puts the real one in on the way out.
4. **It's all in one encrypted file.** Put it in iCloud, Dropbox or any other folder and your other computers have it too. One password, no account, no server.
5. **It finds the ones that got away.** It knows your exact keys, so it can look for copies in your projects, in the terminal's history and in what your agents wrote down. Then it cleans up after you.

It works with Claude Code, Codex, Cursor and anything else that runs commands, on macOS, Windows and Linux.

## Install

Get it from [Releases](https://github.com/DPHidalgo/agent-key-vault/releases/latest):

| | |
| --- | --- |
| **macOS 14 or later** | `aarch64.dmg`, for Macs with an Apple chip. Drag it to Applications. |
| **Windows** | `x64-setup.exe` |
| **Linux** | `.deb`, `.rpm` or `.AppImage`, for 64-bit Intel and AMD |

Apple and Microsoft don't know this app yet, so your computer stops it the first time. On macOS, open it, then go to System Settings › Privacy & Security and click **Open Anyway**. On Windows, click **More info** and **Run anyway**.

Choose a password, open **Review** and click **Set it all up**. That's your agents, the terminal and Git, in one go. Any other agent can use the `akv` command or its MCP server, `akv mcp`.

Then tell your agent, from the sofa:

> Save every key you find on this computer that still works in Agent Key Vault.

It looks in `.env` files, shell profiles, `~/.config`, `~/.ssh` and the settings of common tools, checks each key with its own service, and saves the ones that work. It only gets names and places, never values. Your files don't change until you say so. You can do the same yourself with **Find credentials**.

## Things to tell your agent

You don't have to learn any commands. That's what the agent is for.

- *"Move this project's `.env` into the vault, and leave links in its place."*
- *"Deploy this with my Cloudflare key."*
- *"Did I leave any keys lying around in this project? Be honest."*
- *"Which of my keys are dead?"*
- *"Git won't let me push. It worked yesterday, and I swear I didn't touch anything."*
- *"Go over my vault and tell me what I'd be ashamed of."*
- *"I need a RevenueCat key in the vault. Send me the form."*
- *"Sort out my Drive. Ask me to sign in, and I'll click yes like I always do."*
- *"Make a new webhook secret, and don't show it to anyone. Not even me."*
- *"Log in to the shop's admin and get me November's invoices. No, you're not getting the password."*
- *"What did last week's downloads look like? Sign in to App Store Connect with my key."*
- *"Run that script, but give it fake keys. I don't like its face."*
- *"Share my vault with the staging server while you deploy. And this time, don't leave any keys there."*
- *"Write down what each key is for, because I won't remember."*
- *"My vault is a mess. Come up with better names, move work to its own vault, and show me the plan."*

## What an entry can hold

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/entry-dark.png">
  <img src="assets/entry-light.png" width="860" alt="The list of entries, and one of them open with its values, instructions for agents, scopes and permissions">
</picture>

- **As many lines as you need**: keys, passwords, user names, one-time codes.
- **Certificates and other files**, up to 512 KB each: `.p12`, `.cer`, `.pem`, `.mobileprovision`, that `.p8` Apple lets you download once in your life. It reads who a certificate is for, and warns you before it expires. Commands get a temporary file.
- **SSH keys**, for Git and for your servers. Bring yours or make a new one here.
- **Where it can be sent**: one or more hosts, such as `api.stripe.com` or `*.example.com`.
- **Rules by address**: `GET /v1/customers/*` without asking, `/v1/refunds` never, and the rest as always.
- **A limit per day**: after 100 uses it asks you, even if it was allowed.
- **Handle with care**: for keys that move money. Agents can read on their own if you let them, but anything else goes on asking you, no matter what you've allowed. The keys of Stripe, PayPal, AWS and others like them start this way.
- **Help for agents**: a description to find the right one, instructions, and links to documentation.
- **What it has access to**: an optional table of scopes, such as *Customers: read* and *Refunds: no access*.
- **When it expires**: you're told in advance, and it can delete itself.
- **How to check it**: a harmless request that says if it still works. It's filled in for more than 40 known services, and you can write your own. The app learns from it where the key goes, so agents don't have to guess. An SSH key is checked by logging in, and you hear whose it is.
- **How to sign in**: for services that work with your account instead of a key, such as Google, Microsoft, Spotify or GitHub. You say yes in your browser, and the app keeps the token and gets a new one when it expires. You register an app of your own there once, and it tells you where and what to write.
- **How to renew it**: for the temporary tokens you got some other way. The app gets a new one with the refresh token when the old one is about to expire.
- **How to sign with it**: for services that want a token signed with a private key. App Store Connect, in-app purchases, Apple Ads, Google service accounts and GitHub Apps are filled in, and you can write others.

One-time codes can be based on time or on a counter, and Steam's work too. Paste the setup key or the `otpauth://` link, or drop a picture of the QR code. Exports from Google Authenticator are read as well.

## It cleans up after you

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/guard-dark.png">
  <img src="assets/guard-light.png" width="860" alt="The leak guard, with keys found in .env files, in the settings of an agent, in conversations and in the terminal's history, and a button to fix each one">
</picture>

Other tools look for things that *look like* a key, and then scream at your test data. This one knows which keys are yours, so when it says you've left one somewhere, you have.

- **In a `.env`**: you're told when one appears. One click moves it to the vault and leaves a link in its place. Another click undoes it.
- **In your agents' settings**: their MCP servers need keys, so there they are, naked, in `~/.claude.json`, `.mcp.json`, `~/.codex/config.toml` and the ones of Cursor, VS Code, Gemini and friends. The same click moves them, and from then on `akv` starts those servers and gives them their keys.
- **In your agents' conversations**: yes, they write down everything they read, your keys included. One click covers them with asterisks, and the conversation stays.
- **In the terminal's history**: the same, for that time you pasted it "just to try something".
- **In a commit**: git stops, in any project on your computer, before you make the whole world a co-owner. It needs Git 2.54. With an older one, run `akv leaks --staged`.
- **Anywhere else**: it shows you the file, and the rest is between you and your conscience.

It looks once a day without getting in the way, and nothing it reads leaves your computer.

## What agents can do

| | |
| --- | --- |
| **Find the right one** | `akv list stripe refunds`, then `akv show Stripe`<br>Everything about it, except the values. |
| **Ask for it all at once** | `akv plan --reason 'Weekly report' Stripe=read Supabase=read,run`<br>You cross out what you don't like and say yes once. It ends by itself. |
| **Call an API** | `akv http Stripe GET https://api.stripe.com/v1/balance`<br>The app makes the request, and puts the key where Stripe wants it. It never reaches the agent, even if the server repeats it. |
| **Run a command** | `akv run -e Cloudflare -- npx wrangler deploy`<br>Each line of the entry becomes an environment variable, hidden in the output. |
| **Start an MCP server** | `claude mcp add seo --env PASSWORD=akv://DataForSEO/PASSWORD -- akv run -- npx -y seo-mcp`<br>The settings only have a link, and `akv` fills it in when the server starts. Works in any agent. |
| **Run it with fake keys** | `akv run --fake -e Stripe -- node report.js`<br>The app puts the real ones in its requests to Stripe. The command can print the fake ones, leak them or frame them. |
| **Sign a token** | `akv http 'App Store' GET https://api.appstoreconnect.apple.com/v1/apps`<br>A new one for each request. The private key stays home. |
| **Use Git and SSH** | `git pull`, `git push`, `ssh my-server`<br>As always. Only the app has the key. |
| **Work in a server** | `akv share my-server`<br>While it's open, agents there can use the `akv` of that server, and ask you as if they were here. The keys stay home, except the ones you give to a command. |
| **Move big files** | `akv http Storage PUT https://files.example.com/video.mp4 -d @video.mp4`<br>Any size, and up to an hour. `-o` saves the answer in a file. |
| **Log in with two factors** | `akv code GitHub`<br>The current code, never the setup key. |
| **Log in to a website** | `akv login 'Shop admin'`<br>In its own browser, at the site of the entry and nowhere else. The app types the user name, the password and the code. |
| **Ask you for credentials** | `akv request RevenueCat --field SECRET_KEY --reason 'For the weekly report'`<br>You get a form. The agent waits and hears when you've filled it in. |
| **Ask you to sign in** | `akv request Drive --sign-in google --scope https://www.googleapis.com/auth/drive.readonly`<br>Your browser opens and you say yes. The app keeps the token and renews it, so the agent never sees it. |
| **Save a new one** | `akv set Webhook SECRET --generate`<br>A random value nobody sees. Earlier values are kept. |
| **Describe it** | `akv edit Stripe --description 'Live account' --scope 'Customers=read' --expires 90d` |
| **Set up a project** | `akv project`<br>What it needs from the vault, and what's missing on this computer. |
| **Review the vault** | `akv review`<br>What's repeated, expired, unused, refused or too free, and what to do about it. It only says so. |
| **Tidy up the vault** | `akv organize --rename key1 'Stripe test' --move Supabase Work --delete 'Old token'`<br>You get the whole plan and say yes or no once. Agents can do the same as before with what moves, and links go on working. |
| **Check them all** | `akv test`<br>Which ones work, which were refused and which couldn't be checked. |
| **Renew a token** | `akv renew Google`<br>It also happens by itself. |
| **Move in from plain text** | `akv scan --save`<br>Finds, checks and saves what's lying around. |
| **Tidy up a project** | `akv clean .env`<br>The keys go to the vault and the file gets links. Also for `.mcp.json` and the settings of your agents. |
| **Look for leaks** | `akv leaks`<br>Where there are copies of your keys, without showing them. |
| **Find out why it fails** | `akv doctor`<br>What's wrong with this computer: agents that aren't connected, SSH settings that get in the way, a key that isn't the one for that code. The app has a button for most of it. |

The MCP server offers the same things as tools, except running commands, reading values, and sending or saving files.

`akv login` works in Chrome, Edge, Brave and their relatives, if they're started with `--remote-debugging-port`. Some agents already open theirs like that. For the MCP servers of Playwright and Chrome DevTools, start it yourself with `--remote-debugging-port=9222 --user-data-dir=SOME_FOLDER`, and give them `--cdp-endpoint` or `--browser-url` with `http://127.0.0.1:9222`.

<details>
<summary><b>Every command, for people who read manuals</b></summary>

```text
FIND
  akv list [WORDS]... [--all] [--json]
      Entries you can use, one line each: what they're for, where they go and their fields. If only one
      has those words, it shows everything about it. Never shows values. In a project with an akv.json,
      only the ones it needs. --all shows the rest too.

  akv show ENTRY
      Everything about one entry: instructions, what you may do, documentation, scopes and examples.

  akv project [add ENTRY...]
      What the project in this folder needs from the vault, and how to ask for what's missing. It's in
      its akv.json, which has names and no values, so it can go with the code. Agents there only see
      those entries, and using any other always asks. add writes entries in it, or starts one.

USE
  akv plan --reason TEXT [--for 1h] [--uses 100] ENTRY=WHAT[,WHAT]...
      Asks for everything a task needs before it starts, so the user answers once. They can take things
      out, and it ends by itself. WHAT is read or write (web requests), run, code, edit, pull, push, ssh
      or sign. Deleting, new places and reading values always ask on their own.
      akv plan --reason 'Weekly report' Stripe=read Supabase=read,run

  akv http ENTRY METHOD URL [-H 'Name: value']... [-d DATA|@FILE|@-] [-F NAME=VALUE|NAME=@FILE]...
           [-o FILE] [-i] [--timeout SECONDS] [--save FIELD=path.in.json]...
      Makes a web request from the app, which adds the key if it knows how the service takes it:
      `akv show` says so. If it doesn't, write {{FIELD}} where a value goes, in the URL or a header.
      Basic auth: -H 'Authorization: Basic {{basic USER_FIELD:PASSWORD_FIELD}}'
      Signed token: -H 'Authorization: Bearer {{jwt}}', if `akv show` says the entry signs them.
      -F sends a form, with files of any size. -o saves the answer in a file.
      --save keeps part of a JSON answer as a field, such as a new token, without showing it.
      -i also prints the status and headers. Exits with 22 for a 4xx or 5xx answer.

  akv run [--fake] [-e ENTRY]... [--env-file FILE]... [--file FIELD]... -- COMMAND [ARGS]...
      Runs a command with each field as an environment variable. Values are hidden in its output.
      --fake gives it made-up values, and the app puts the real ones in its https requests. Each
      request needs the same permission as with `akv http`.
      --env-file reads a .env where values can be links: STRIPE_KEY=akv://Stripe/API_KEY
      Links in the environment it starts with work too. That's how an MCP server gets its keys:
      "command": "akv", "args": ["run", "--", "npx", "stripe-mcp"], "env": {"STRIPE_KEY": "akv://Stripe/API_KEY"}
      --file writes a field to a temporary file and sets the variable to its path. Certificates and
      other files always go like that.

  akv code ENTRY [FIELD]
      Prints the current one-time code.

  akv login ENTRY [--browser PORT] [--fill FIELD=SELECTOR]... [--no-submit]
      Logs in to a website in your browser: fills in the user name, the password and the one-time code,
      and presses the button at each step. Open the login page first. It has to be at one of the hosts of
      the entry, in Chrome or a relative started with --remote-debugging-port. If the app doesn't find
      it by itself, say its port. --fill puts a field where a CSS selector says, for odd pages and new
      accounts, and then you press the button. With --no-submit, too.

  akv get ENTRY FIELD
      Prints a value. Off unless the user allowed it for this entry.

  akv share SERVER [--install]
      Lets the agents of a server ask for what's in the vault, with the akv that's there, for as long as this
      runs: leave it in the background. SERVER is what you'd say to `ssh`. The user says yes to the server
      first, and then to each thing, except what they always allow to it. The values stay in this computer
      with `akv http` and `akv run --fake`. --install puts akv there, if it's Linux.

SAVE
  akv request ENTRY --field NAME[:text|:otp|:file][=HINT]... [--host HOST]... [--reason TEXT] [--url LINK]
      Asks the user to fill in credentials, and waits. Use it instead of asking for keys in the chat.

  akv request ENTRY --sign-in [SERVICE|ADDRESS] [--scope SCOPE]... [--host HOST]... [--reason TEXT]
      Asks the user to sign in with the browser (OAuth). The app keeps the tokens and renews them, and requests
      carry the one that works. SERVICE is google, microsoft, github, spotify and others. ADDRESS is for the ones
      that say how to sign in, such as MCP servers. For any other: --sign-in PAGE_WHERE_THEY_SAY_YES --token TOKEN_URL.
      With nothing after --sign-in, the user signs in again where the entry says, also to allow more scopes.

  akv set ENTRY FIELD [--generate [LENGTH]] [--text|--otp] [--file PATH] [--otp-image FILE]
           [--expires WHEN]
      Saves standard input, or a random value nobody sees:  gh auth token | akv set GitHub TOKEN
      --file saves a certificate or any other file under 512 KB.
      --otp-image reads the QR code of a one-time code from a picture.

  akv edit ENTRY [--description TEXT] [--instructions TEXT] [--docs LINK]... [--host HOST]...
           [--repo REPO]... [--scope 'NAME=read,write']... [--expires WHEN] [--delete-expired]
           [--careful] [--json TEXT|@FILE|@-]
      Describes an entry, or creates one. --repo says which code its SSH key is for: github.com/OWNER,
      or github.com/OWNER/CODE. Commits there use the text fields GIT_NAME and GIT_EMAIL, if it has them.
      --careful is for keys that move money: anything but reading asks. Only the user can undo it.
      --json also takes how to check it, renew it and sign with it. From the test, the app also learns
      how to put the key in other requests to that host:
      {"test": {"url": "https://api.example.com/me", "headers": {"Authorization": "Bearer {{TOKEN}}"}},
       "renew": {"request": {"method": "POST", "url": ..., "body": "refresh_token={{REFRESH_TOKEN}}"},
                 "save": {"ACCESS_TOKEN": "access_token"}, "lasts": "expires_in"},
       "sign": {"key": "PRIVATE_KEY", "header": {"kid": "{{KEY_ID}}"}, "claims": {"iss": "{{TEAM_ID}}"}}}

  akv organize [--rename ENTRY NAME]... [--move ENTRY VAULT]... [--delete ENTRY]... [--json TEXT|@FILE|@-]
      Gives entries other names, moves them to another vault or deletes them. The user decides about the
      whole plan at once, so put everything in it, with the names they have now. Links and names from
      before go on working. --json takes the plan as a list:
      [{"action": "rename", "entry": "key1", "to": "Stripe test"}, {"action": "move", "entry": "Supabase", "to": "Work"}]

  akv scan [PATH]... [--save|--save-all] [--only NAME]... [--vault VAULT] [--json]
      Looks for credentials in plain text on this computer (.env files, shell profiles, ~/.config, ~/.ssh, tools)
      and checks them with their own services. Shows names and places, never values.
      --save keeps the ones that still work. --save-all also keeps the ones that can't be checked.

  akv clean FILE [--vault VAULT]
      Moves the keys of a .env file to the vault and leaves links in their place. Also the ones that an agent
      has in its settings for its MCP servers (.mcp.json, ~/.claude.json, ~/.codex/config.toml and others), and
      akv starts those servers from then on. The user can undo it.

CHECK
  akv review [--all] [--json]
      What could be better in the entries you can use: refused by their service, expired, repeated, unused, without
      a host or a description, or with more permissions than you need. Changes nothing.

  akv test [ENTRY]... [--all] [--json]
      Checks that entries still work. If you name none, all of them, or the ones this project needs.

  akv renew ENTRY
      Gets a new temporary token now. It also happens by itself when the old one is about to expire.

  akv leaks [PATH]... [--staged] [--json]
      Looks for copies of the vault's own keys in plain text, here if you name no path. Shows places, never
      values. --staged looks at what the next commit adds. Exits with 1 if there are any.

  akv hook on|off
      Checks every commit on this computer, and stops the ones with a key in them. Needs git 2.54.

  akv why
      What happened the last times that Git or SSH asked the app for a key, and what to do if it failed.

  akv doctor [--json]
      What this computer lacks so that agents, Git and SSH get along with the vault: which agents are connected, if
      the terminal finds akv, which key and which author the code in this folder has, and settings that get in the
      way. Changes nothing. Exits with 1 if something is broken.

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

### Your SSH key can move out of `~/.ssh`

Turn on *Git and SSH use the keys in the vault* in Settings. From then on they ask the app, which signs without letting go of the key. It knows what each signature is for, so you can let your agent pull all day, and still be asked before it pushes, logs in to your server or signs something as you.

It adds a few lines to `~/.ssh/config`, only for the servers of those entries and the other names you've given them there, and takes them away if you turn it off. The other keys you use keep working.

The app brings the keys that GitHub, GitLab, Bitbucket and Codeberg publish for their servers. Nobody has to trust one of them the first time, and no other can pass as it.

When something fails, Git only says “permission denied” or “repository not found”. `akv why` tells your agent the rest: which key it used and whose it is, that you said no, or that nobody has registered that key there.

Having several keys for the same place is fine. Git gets the one for that repository: the one of its owner, or the one you said. If the app can't tell, it asks you once and remembers.

Each account gets its own Git settings, too. The `https://` links of your accounts go through SSH, so you can clone with the one you've just copied. And if you add the lines `GIT_NAME` and `GIT_EMAIL` to the entry, commits in that account's code are from them, whichever folder it's in. No more commits for work from your personal email. It's one line in your Git settings, with a switch of its own. Getting code that anyone can get never asks you.

To move the keys you have, search this computer for credentials: the ones in `~/.ssh` come with the server they're for and whose they are. To change one, **Change the key…** makes the new one in the app and gives you its public half, with a link to the page where it goes. The old one is only replaced once the server accepts the new one, and the app reminds you until you remove it there.

To sign your commits too, open the entry and copy the commands in **Sign your commits with it**. Your agent can write the commit, but it only gets your name on it if you say so.

### Go to sleep, it's got this

- **Night mode.** Until 8:00, these keys, 200 uses at most, and don't wake me. The agent gets on with it, deleting things, anywhere new and the keys you handle with care still wait for you, and in the morning there's a list of everything it got up to.
- **Each project with its own.** `akv project add Stripe Supabase` writes those names in an `akv.json`, next to the code. Agents there only see those, and using any other asks you, whatever you've allowed. So the key of one client doesn't end up in the project of another. On a new computer, `akv project` says what's missing and your agent asks you for it. It stops accidents, not villains: an agent that wants to look from another folder can.
- **It has a brake.** If an agent uses the vault 120 times in a minute, or suddenly goes through keys it has never touched, it's stopped until you decide. It's probably just a loop. Probably.
- **Commit your `.env`.** Write `STRIPE_KEY=akv://Stripe/API_KEY` instead of the key, and start with `akv run --env-file .env -- npm start`. It works on every computer that has the vault, even after you change the key or rename the entry.
- **Answer when you can.** If you take too long, the agent gets an ID. It can leave `akv wait ID` running in the background and carry on with something else.
- **Change a key without breaking everything.** Paste the new one. The app checks that it works, saves it, tells you which projects still have the old one, and nags you until you revoke it. An agent can do it too: create it through the API with `--save`, deploy it with `akv run`, delete the old one.
- **Hear about a dead key before you need it.** Have everything checked every day, week or month.

## It asks. Politely.

On a Mac, a notice drops from the menu bar icon and stays until you answer. You can approve, fill in a key or unlock right there, without leaving what you're doing. On Windows and Linux you get a notification, and a small window in the corner if you want it.

Nothing takes the keyboard or opens under your pointer, and buttons ignore clicks for a moment after they appear, so you can't approve something by accident. If you'd rather have silence, only the number on the icon changes.

Allow it once, for an hour, until you lock the vault, or always. For that entry, for the whole vault, or only for exactly this: the same address, command or repository, and nothing else. You can send the agent a message with your answer. If several requests are waiting, answer them one by one or all together.

Not at your desk? Connect your phone in *Settings › Notifications*. If nobody answers here, a Telegram bot of your own asks you there, and one tap gets the agent going again. Anywhere new, deleting things and whatever else deserves a proper look wait until you're back.

An agent that knows what it's doing can ask for the whole task before it starts. You cross out what you don't like, choose for how long and how many uses, and go and make some coffee. Deleting things and new places still ask you, and whatever you handle with care is out unless you put it in.

It also takes hints. Say yes to the same thing five times and it offers to stop asking. Forget about a key for 90 days and it asks if you still need it. You don't, but it asks.

### Papers, please

Anything can call itself Gemini. A script, a virus, your cousin. So the app checks who's asking:

- **Claude Code, Codex and Zed have papers.** Their companies sign them, the app recognizes the signature, and you get a check next to the name. Nothing to do, not even after an update.
- **The rest don't, so they show you a number.** Cursor, Gemini, that agent you wrote on a Sunday. The first time one asks for something, it tells you a number in its chat and you press it in the app. Once each time you open it. If the app asks for a number and nobody has told you one, somebody's lying, and it isn't the app.

Zed is also an editor, so what runs in its terminal shows a number too. *Settings › Agents* says which is which, and lets you add your own.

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
| Delete things on the web | Only the service | Ask |
| Use new places | A site that isn't on the entry's list | Ask |
| Get code with Git | Nobody | Ask |
| Push code | Nobody | Ask |
| Log in to other computers | Nobody | Ask |
| Sign as you | Nobody | Ask |
| Run commands | The command | Ask |
| Read one-time codes | The agent gets the current code | Ask |
| Save and describe | Nobody | Ask |
| See the values | The agent | Never |

Set it for everything, for a vault, for one entry, or for one agent in any of them. The most exact choice wins.

Deleting is on its own because "clean up the test data" has ended careers. Allowing an agent to change things doesn't let it delete them, whether it uses `DELETE` or hides it in a `POST`.

## Vaults

A vault is one encrypted `.akv` file, in any folder you like: iCloud Drive, Dropbox, OneDrive, Syncthing or a USB stick. Have as many as you want, each with its own name, icon and password.

The main password opens the app and every vault linked to it. A vault that isn't linked asks for its own.

Lost track of what's in there? **Review** goes over everything: the same key twice, the ones that expired or were refused, the ones nobody uses, and the ones that let agents do more than you'd like. There's a button next to each one.

You can move entries from one to another, one by one or several at once. What agents may do with them stays the same. What you delete waits for 30 days on the page of its vault, for when you find out what it was for.

On another computer, install the app, choose **Open…**, pick the folder, and type that vault's password once. If two computers change a vault at the same time, the changes are merged entry by entry and the older values are kept as earlier versions. Keep the app up to date on all of them: an old one can't open a vault with something it doesn't know. There are ten days of encrypted backups as well.

**Nobody can reset your password.** Not even me, and I made it. Print the rescue sheet: one page with a code that opens everything and lets you choose a new password. Without the sheet or the password, your keys are gone.

## How safe is it?

A stranger on the internet wants you to put your keys in their app. Be suspicious. It's young, nobody has audited it, and all the code is here. No jokes in this part.

- Files use XChaCha20-Poly1305, with the key wrapped by your password through Argon2id (128 MiB). Names and values are encrypted. A vault's own name and icon aren't, so you can tell which one is locked.
- There's no server, no account and no telemetry. The app connects to what your agents ask for, and to a credential's own service to check it, renew it or sign in. If you connect your phone, also to Telegram. Once a day it asks GitHub if there's a new version. It only tells you, never installs anything, and you can turn it off. On Linux it also asks Anthropic and OpenAI which programs they've published, to check that an agent is the real one.
- Only the `akv` that came with the app can talk to it, and only as your user. On macOS that's checked by its code signature. On Linux and Windows it's checked by its file, which is weaker.
- If you turn on Git and SSH, there's a second door that any program of yours can knock on, as with `ssh-agent`. It gives out public keys and signatures, never a private key, and each signature needs its permission. What it's for is read from the `ssh` program that asks. If that isn't the one that came with your system, or it does more than get or push code, it counts as logging in. If the app can't tell where it goes, it says so and asks.
- With `--fake`, the requests of the command go through the app, on your computer. It opens the ones to the services of its entries, with a certificate made for that command and forgotten when it ends, and checks the permission of each one. The rest pass through closed. Lines that aren't secret, such as a user name, go as they are.
- When you share the vault with a server, its agents reach the app through the SSH of your system, and only while `akv share` is open. The app can't tell which program is asking in another computer, so they're all one agent with the name of the server. What you allow to everyone, to your own agents or in night mode isn't for it: it asks, until you allow something to that server. It sees the names of your entries, and it can't reach anything else in your network. With `--fake`, only the requests to the services of the entries come through your computer.
- When you sign in with the browser, the page is the service's own, in your own browser, and the app never sees your password. It listens for the answer on port 25858 of your computer, only while you're at it. What comes back is a code that works once, and only for whoever started it (PKCE), so it's no use to another program.
- If you connect your phone, Telegram can read the messages: who asks, for which entry and what for. They never have a value of your vault, not even if an agent writes one in its command. The app calls Telegram and nobody can call the app, so nothing in your computer is open to the internet, and nothing is sent unless something waits for you. Only the account that sent the code on your screen can answer. Each answer is for one request, and a yes needs the message to have shown all of it.
- Claude Code, Codex and Zed have to prove who they are. On macOS and Windows, their program has to be signed by the company that makes it. On Linux, where Zed can't do it, it has to be one that only the administrator could install, or one its company says it published. Anything else using their name appears as “unverified” and is treated like the rest.
- The other agents can't prove it. Some aren't signed, and others are but let other programs get inside, which makes the signature worth little. They show you a number, and until you choose it they get none of the permissions you gave to that name. It counts for the one that's open, until it closes, you lock the app or 12 hours go by. Even then, you can't let one of them see the values for good.
- A program the app doesn't know appears as “unknown”, with its file. *Always* is then for anything with that name, so add it in *Settings › Agents* if it's an agent of yours.
- The code on the rescue sheet has 125 random bits, and it goes through Argon2id too. Whoever has the sheet and your files can open everything, so keep it like a passport. The app keeps the code encrypted with your settings, to print it again. You can discard it at any time.
- The leak guard reads your files on your computer and sends nothing. It remembers names and places, encrypted, and never values.
- Activity records who used what, never the values. It's encrypted too, and you decide how many records or days to keep.
- You can ask for Touch ID, or the main password on Windows and Linux, before approving something or seeing a value.

What it can't do:

- **A command you run has the values.** `akv run` hides them in what it prints, but a script could write them to a file or send them somewhere. If you always allow one command, it goes by its words and its folder, and an agent could change the script it runs. Prefer `akv http` or `akv run --fake` where you can.
- **A page where an agent logs in has the password.** `akv login` types it there without telling the agent, only at the entry's own sites, and doesn't leave it on the page if the login fails. But whoever controls a browser can read what's in it, so it needs the same permission as running a command. Passkeys and captchas are still yours.
- **Fake values don't work everywhere.** They're for `https` requests that carry the key as it is. A program that signs with the key, such as the one for AWS, needs the real one. So does one with its own list of certificates: on a Mac, the ones written in Go, such as `gh`, and the Ruby that comes with it. Those requests fail, and nothing gets out. Files, private keys and one-time codes have no fake version.
- **An MCP server on the web keeps its key in the file.** The agent itself sends it, so there's no command for `akv` to start. The leak guard shows you where it is, and nothing else.
- **Uploads from Xcode need the real key file.** `akv run` gives it a temporary one.
- **A key that's still in `~/.ssh` can be used without asking.** The app only looks after the ones it has. Once it works from the vault, it's up to you to delete the file.
- **An SSH signature doesn't say what it's for.** The app trusts what the `ssh` of your system says, so a program written to fool it could ask to get code and then push some, or make a server look like another by touching your SSH settings. The second doesn't work with GitHub, GitLab, Bitbucket and Codeberg if your `ssh` is from 2022 or later, because the app knows their keys. For what you can't afford to lose, use a key that can only read. Agents that can't prove who they are need a yes every single time, because there's no way to show a number there.
- **What you give to a server is in the server.** `akv run` there hands the real values to a computer that isn't yours alone, so use `akv http` or `akv run --fake`. Whoever can use your account there can ask while you share, and so can its administrator. If two people share with the same account, the last one wins. Git, SSH keys and logging in to websites stay in your computer, sharing doesn't work from Windows yet, and a cloud machine you can't reach with `ssh` can't join.
- **Whoever can use your Telegram can say yes.** That's whoever has your phone unlocked, whoever gets into your account, and an agent that controls the screen of a computer where Telegram is open. They can only allow what's simple, for an hour at most. The bot's token could change what the messages say, so paste it in the app and nowhere else. If you want Touch ID or the main password before anything is approved, the phone can only refuse. And while the app is locked it stays silent, because what it needs to write to you is locked too.
- **It recognizes the usual ways of deleting**, not all the ones a service could invent. If something can't be undone, use a key that can't do it.
- **It checks who the agent is, not who gives it orders.** A script can start the real Claude Code and make it ask, unless you turn on the number for all of them in *Settings › Agents*. Whatever an agent runs counts as the agent, and that includes the terminal of an editor once you've chosen its number. The number says you're looking at the right one, not that nothing else has got inside it. On Windows and Linux, a program written to fool the check can do it. *Always* still means “anything running as me” to someone determined.
- **Scopes are notes.** They tell agents what a credential should be able to do. Only the service can limit it.
- **Keys that were in plain text were in plain text.** Cleaning up doesn't reach your backups, the history of a repository or whatever a service has already received. If one may have leaked, change it.
- **`akv leaks` and the commit check keep quiet about passwords that could be guessed**, such as `CompanyName2026!`. An agent could write a list of guesses in a file and ask which line is yours. The leak guard in the app does look for those.
- **The leak guard can miss copies**: in compressed files, in very big ones, in pictures, or in folders it doesn't look in. Its page says which those are.
- **Nobody is watching in night mode.** What it covers happens without you, so choose the entries and the limit with that in mind.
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

To release, push a tag such as `v1.2.3` with the notes as its message: `git tag --annotate --cleanup=verbatim --file notes.md v1.2.3`. GitHub builds the installers and the `akv` that `akv share --install` puts in servers, tries them all and publishes them if they work. What you build yourself doesn't have the folders of your computer in it, and it's only signed with your name if you have a Developer ID certificate.

[MIT](LICENSE)
