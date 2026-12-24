# Changelog

The top section of this file becomes the release notes when a `v*` tag is pushed.

## 0.2.0 — not released yet

- **Stay ready for AI tools** (`usk ready on`, Windows). The vault opens by itself when a tool needs a key: after a restart, and after the idle, sleep and screen locks, which now only clear the keys from memory until the next use. No password is asked. Seeing a key, approving a request and changing a rule or a setting still ask for your password or Windows Hello, as before. `usk lock`, a canary and an incident lock keep the vault locked until you unlock it yourself. It is off unless you turn it on, and `usk ready off` undoes it. **What it costs:** the key that opens the vault is kept on your computer, protected by your Windows account, so a program running as you could use it to open the vault at any time; without this mode such a program has to catch the vault unlocked. macOS and Linux do not have it yet.
- **The app can be locked for you while your AI tools keep working.** With keys kept ready (Settings, "Keys ready for your AI tools"), the app shows "Locked for you" until you unlock it, also when the service has opened the vault for a tool. Its Lock button closes the app only. "Stop everything now" in Settings, "Stop the tools too" on the locked screen, the tray's "Lock vault" and `usk lock` stop the tools as well, until you unlock.
- **VS Code and Codex connect too.** `usk mcp install` now finds them next to Claude Code, Claude Desktop, Cursor and Windsurf, or name one: `usk mcp install vscode`, `usk mcp install codex`. The app's list of tools has both. VS Code gets an entry in the `mcp.json` of its user folder; Codex gets one table in `~/.codex/config.toml`, and the rest of that file, comments included, stays as you wrote it. A VS Code `mcp.json` with comments in it is left alone, and you are shown the entry to add yourself.
- **First-run setup in the app.** A new vault opens a short guide: add a key, connect your AI tool (the ones found on this computer are listed first), choose whether keys stay ready for your tools, and copy a first prompt to try. Every step can be skipped, and Settings opens the guide again. The recovery phrase screen now asks for three of the words instead of a tick box.
- **Backup.** `usk backup <file>` and "Save a backup copy" in the app's Settings write an encrypted copy of the vault, also while the service is running. `usk restore <file>` puts one back and keeps the vault it replaces beside it. The copy opens with the password the vault had when it was made, or with the recovery phrase.
- **A way to tell us what is broken.** Settings has a link to the project's discussions. Unseenkey has no telemetry, so this is how it hears from you.
- The app's pages are named more plainly: "Access" and "AI tools".
- `serde_json` 1.0.157 and `serde` 1.0.230, for three advisories published on `serde_json` (RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659) and a withdrawn `serde` release. This is the update the advisories ask for, not a fix for a known way to misuse Unseenkey.

## 0.1.11 — 2026-11-23

Maintenance. Nothing changes in what the vault stores or in how a key is used.

- A name containing `#` now reaches the service whole. Before, `usk handle show` and the other commands that put a name in a request cut it at the `#`.
- Dependencies brought up to date: `ureq` 3, `jiff` 1.0, `hmac` 0.13 with `sha2` 0.11 and `hkdf` 0.13, `rusqlite` 0.43, `base64` 0.23, Vite 8 and TypeScript 7. Tests now pin the keys a vault derives, so an update that changed them would fail before it shipped.
- `url` 2.5.9 and `cookie` 0.18.3, for two advisories published on those libraries (RUSTSEC-2026-0592 and RUSTSEC-2026-0594). Both come in through other libraries; this is the update the advisories ask for, not a fix for a known way to misuse Unseenkey.
- The release is built with newer versions of the signing and packaging actions (`cosign-installer` 4, `tauri-action` 1). The app's updater now downloads through `api.github.com`.
- **A signature is now one file.** `SHA256SUMS.sigstore.json` takes the place of `SHA256SUMS.sig` and `SHA256SUMS.pem`, and each CLI archive has a `.sigstore.json` beside it. The README's "Verify a download" has the new command.

## 0.1.10 — 2026-11-19

Security fixes, for every earlier version. They come from a review of the whole project; nothing here was reported from outside. Please update. **After updating, run `usk daemon restart`:** the background service keeps running the old code until it restarts.

- **A provider's key could be read back through the generic route.** On `/p/generic` the caller decides where `{{usk:name}}` is filled in: a prompt, a path, a query. With a provider's key (OpenAI, Stripe and the rest), a program holding only a handle could have the provider repeat the key in a form the scrubber does not match, spelled out or reversed. A key whose provider has its own route is now refused on the generic one (400 `route_mismatch`, with a line in the log) and goes through `/p/<provider>/…`, where Unseenkey chooses where the key goes. Keys with no provider, OAuth clients and service accounts are unchanged.
- **The session token was enough to replace, rename or delete a key.** `daemon.token` can be read by any program running as you. It was enough to put another value or username under an existing name, so that your tools' calls went out with a key of that program's choosing, and to rename or delete a key or remove a device unlock method. These now need the owner: your password or Windows Hello.
- **Settings could be loosened by editing a file.** The care level, the idle lock, lock on sleep, lock on screen lock and whether AI tools may add keys were read from `config.toml` at every start, and any program running as you can write that file and restart the service. The five now live in the vault and change only with the owner's confirmation. The first unlock after updating takes over the values you have now, once, and writes `settings_adopted` in the log. If the stored settings are later missing or damaged, Unseenkey falls back to the cautious values (strict, 15 minutes, both locks on, storing off), writes `settings_tampered`, and `usk` and the app say so.
- **Limits could be passed by sending requests together.** A request was checked against its handle's limits at one moment and counted at a later one, so 40 requests arriving at once against a limit of 4 let 6 through, and a project's daily limit of 5 let 10 through. A request now takes its place at the moment it is checked, and gives it back if it is never sent.
- **A log that could not be written lost events without a word.** With a full disk or a locked vault file, refusals, changes, reveals and `usk run` injections went unrecorded. Reveal and injection now write their line first: no record, no value. Any other lost event is counted and shown as `audit_lost` in `usk status` and in a banner in the app, the broker stops sending keys while the log is broken, and when the log works again the first line written is an `audit_gap` saying how many events are missing.
- **One request could stop the service.** An AWS request with a chunk size near the top of the number range crashed the daemon. A program holding any AWS handle could do it. It is now an ordinary error.
- **Unlocking could hang for good.** With a row missing from the audit log, which is what editing the vault file leaves behind, the unlock never finished and the service answered nothing more until it was killed. It now unlocks and reports the damaged log.
- **The app could show one key's value under another's name.** A value revealed for one key stayed on screen when you selected another key, and a new value typed in an open Replace box could be saved over the wrong key.

What behaves differently:

- `usk rm`, `usk secret replace` and `usk secret set --username` ask for the vault password. A script that pipes a value into `usk secret replace <name> --stdin` must send the password on the first line and the value after it. The app asks through Windows Hello or the password box.
- A provider's key on `/p/generic` is refused; the error names the route to use instead. `call_api` and the provider routes are not affected.
- `config.toml`, `--idle-lock-minutes` and `USK_IDLE_LOCK_MINUTES` no longer change the five settings once the vault has been unlocked for the first time on this version. Use `usk care`, the new `usk settings` (`--idle-lock <minutes>`, `--lock-on-sleep on|off`, `--lock-on-screen-lock on|off`, `--agents-may-store on|off`) or the app's Settings page. The service no longer writes `config.toml`; the address it listens on is still read from it.
- A request counts toward its handle's limits from the moment it is checked, not from when the reply arrives. One that is refused further on gives its place back.

Releases and downloads:

- **`SHA256SUMS` covers every file on a release**, installers included, and is signed by the release workflow through Sigstore. The README has the two commands under "Verify a download". Up to 0.1.9 it listed only the CLI archives and the MCP bundle.
- The release is built from a commit on `main` only, with nothing restored from a cache and a read-only token outside the jobs that publish. Dependencies are checked against the advisory database every day, not only when code changes.
- The website sends a content security policy and has a `/.well-known/security.txt`.
- The docs no longer claim what does not exist yet: fuzzing, reproducible builds, SLSA provenance and code-signed installers. [docs/12](docs/12-testing-and-assurance.md) lists what is tested and what a release has today.

Known and not fixed: someone who can write the vault file itself, and knows its layout, can cut the audit log back to before `settings_adopted` and remove the stored settings, after which the values in `config.toml` are taken over again; putting back an older copy of the settings is not noticed either. Both need the vault file to carry a signed header, which is planned. It is listed in SECURITY.md.

## 0.1.9 — 2026-11-11

- **Google service account keys.** `usk add gsc --file key.json --scope webmasters.readonly`: the broker signs in with the key file and sends Google a short-lived access token, so the file itself never leaves the vault. Search Console, Tag Manager, Analytics and the other Google APIs work through handles and through AI tools. Scopes can be changed with `usk secret set <name> --scope …`; the key test signs in and reports what Google said.
- **Keys that come in two parts work.** Twilio was listed but could not be used: `usk add` and the app took one value, and the broker sent it with an empty username. `usk add` now asks for both parts in the provider's words, the app shows a second box, and both can be pasted at once as `first:second` or on two lines. A key stored with one part (`usk import` meets them one at a time) is not sent; the test and any call say what is missing, and `usk secret set <name> --username …` adds it. Replacing the password keeps the username. An SDK's own `Basic` header with a handle in it now works, and if a provider echoes the header it is hidden like any other secret.
- **Seven new providers:** Razorpay, Mailgun (US and EU), Plivo, Vonage, Cloudinary, Jira and Confluence, DataForSEO. That makes 73. Twilio, Razorpay, Mailgun, Plivo, Vonage and DataForSEO keys are tested when added, and Jira and Supabase keys once you have named your site or project; Cloudinary keys are not, because its addresses are specific to your account.
- **`usk passwd` changes the vault password** with the current one, instead of needing the recovery phrase. The vault locks when it is done. The recovery phrase keeps working, and a copy of the vault file made earlier still opens with the old password.
- **`usk mcp install` does the whole setup.** With no name it finds Claude Code, Claude Desktop, Cursor and Windsurf and connects them. On a terminal it makes the vault if there is none and offers to add your first key, and it checks that the connection answers. Running it again changes nothing that works and asks for no password, even with the vault locked; it used to ask, and replace the token. A tool you disconnected stays disconnected unless you name it, and a tool connected to another vault stays there. A config it cannot edit safely, such as JSON with a comment in it or a file it cannot read or write, is left alone, the token too, and it prints what to add by hand. It keeps a config's permissions and links. `claude` installed by npm on Windows is found, an existing entry in Claude Code is updated instead of ending in an error, a config no longer names a folder that `brew upgrade` deletes, and a vault in a custom place is named in the config.
- **Claude Desktop bundle and MCP registry.** Each release now builds an `.mcpb` bundle for Claude Desktop, and the server can be listed in the MCP registry.

**Security fixes, for every earlier version.** Found by testing this release; please update. **After updating, run `usk daemon restart`:** the background service keeps running the old code, and these fixes do nothing until it restarts. `usk` now warns when the running service is another version, and `usk daemon restart` is new.

- **A handle could send the real key to another host.** Where a key is allowed on a wildcard (`*.supabase.co`, `*.googleapis.com`, `*.atlassian.net`, or any you set yourself), a host written `evil.example\.supabase.co` passed the host lock, and the URL parser then connected to `evil.example`. A program holding only a handle could use this to collect the key. Hosts now hold only what a host name can hold, and the request goes only to the host the lock judged. Keys locked to exact host names were not affected.
- **A Supabase or Jira key could go to a stranger's project.** Anyone can have a host under `*.supabase.co` or `*.atlassian.net`, and those wildcards were all the host lock knew, so a program holding only a handle could send your key to a project of its own and read it there. These keys now go only to the host you name: `usk add` and the app ask for it, `usk import` and `usk guard fix` take it from the `SUPABASE_URL` beside the key, and calls no longer need to name it. **A key stored before this version is refused (403 `host_not_pinned`) until you run `usk secret set <name> --upstream <project-ref>.supabase.co`, with your own project in place of `<project-ref>`.**
- **A preset file could send a key to another host.** A program running as you could put a file in the vault's `presets` folder whose key-test path started with `@`, so the test went to a host of its choosing, with the key, and a key test needs no password. A test path must now start with `/`, and a preset that breaks this is not loaded.
- **A cleartext connection could be allowed by mistake.** Any host name starting with `127.` counted as this machine, so `http://127.x.googleapis.com` was allowed, and a key on a wildcard could go out unencrypted. Only a real loopback address counts now.
- **A failed key test could show the key.** The error text from a key test that could not reach the provider held the whole URL. For providers whose key travels in the URL (Google AI, YouTube, Mapbox, Alpha Vantage, OpenWeatherMap), that gave the key to a program holding only the session token, if the network failed at the time.
- **A request could go unrecorded.** A caller that disconnected before the provider answered, or a vault that locked meanwhile, left no line in the audit log for a request that may have reached the provider. Each now leaves a `use_unfinished` event, written while the key is still there, and it counts toward a handle's limits.
- **`..` got past policies.** A policy judged the path as written, and the path was tidied afterwards, so `POST /search/../issue` under a read-only policy reached `/issue`, and `/x/../v1/keys` got past a deny rule. Policies now judge the path as it will be sent. `%6Beys` counts as `keys`, a deny rule holds in any letter case, a `..` beside an encoded slash is refused, and `X-HTTP-Method-Override` and its relatives are no longer passed on.
- **More ways round a policy are closed.** Deny rules also hold for a path as a server may read it (`%2F`, `%5C` and `;x=1`), `..;` is refused, and paths that ask for approval now match in any letter case, so `POST /V1/Refunds` asks first. In template mode only `Authorization`, `Proxy-Authorization` and `Cookie` are kept for a placeholder, so `X-Original-URL` and `Host` no longer get through that way, and those headers are checked for other stored values.
- **`*` inside a path segment now works.** In a rule, `Accounts/*.json` was taken literally and never matched, so some of Twilio's deny rules did nothing. A star may now stand for nothing and may appear twice, so deny rules such as `user*` and `*keys*` cover what they say. Twilio's read-only and messaging policies now keep account tokens and API keys out of reach in every form, `.xml` included.

Also fixed: the bundled SQLite is updated for CVE-2026-119375 (RUSTSEC-2026-0459), where a database file someone else can write could return uninitialised memory. A Google key file stored by an older version or through an AI tool's `store_secret` had its private key unguarded. A burst of requests no longer spends a refresh token another request has just replaced. A sign-in that finishes after a lock leaves nothing in memory, a request can no longer go out after a lock with no line in the log, and a request cut off now counts toward a total cap after a crash. A multi-line value over 256 bytes is guarded whole in requests as well as line by line, its short lines no longer block ordinary traffic unless they read like codes, the value after `token: ` or `API_KEY=` is guarded alone, and a very long line no longer holds back kilobytes of every streamed reply. A wildcard host must end in a real domain: `*.co`, `api.example.*`, `*.co.uk` and `*.github.io` are refused, and any wildcard covering a Supabase or Jira host, at any depth, needs the owner's own host. A canary or anomaly lock no longer waits for a sign-in, and a sign-in that finishes after the key was replaced no longer overwrites it. In `.env`, `PROD_SUPABASE_KEY` takes `PROD_SUPABASE_URL` wherever it stands, and a bare Twilio SID stays in the file. `--scope` no longer turns another provider's scope into a Google URL. `usk log` showed the oldest 50 events, the app's Activity page stopped at the first 1,000, and an AI tool's `usk://audit/recent` looked only at the first 5,000, so a long log hid what had just happened; all three now show the newest. The key test called a good Cloudflare account token refused, because the one address it tried takes user tokens only; it now tries a second address before saying so. Naming a provider with `usk secret set <name> --provider <id>` no longer undoes a Supabase or Jira key's own host. A long multi-line key (a Google key file, an SSH key) held back the first 2.5 KB of every streamed reply, for every secret; they are now guarded line by line, so streams flow, and re-wrapped copies of the key are hidden too. A refused `PATCH` no longer stores part of the change. Changing a key's provider refreshes what is hidden. A key file starting with a byte order mark is recognised. `usk import` and `usk guard fix` join `TWILIO_ACCOUNT_SID` and `TWILIO_AUTH_TOKEN` (and the like) into one secret. A pair entered the wrong way round is put right, when the provider's ids have a known shape. A key you replace or remove stays hidden in replies until the vault locks, because a call already out may still bring it back. `usk passwd` and `usk recover` are logged as `password_changed`. A refused Google or OAuth sign-in is not repeated by every caller: the answer is kept for 5 seconds, doubling up to a minute; a new value tries again at once, and so does `usk secret test` for a service account. A long request no longer holds up `usk daemon stop`: it gets 3 seconds, and is logged if it does not finish. A refused `PATCH` stores nothing, and changing a key's other `fields` needs the owner. A value too large to store says so instead of an empty error. **Replace value** in the app, on an AWS or OAuth key, threw away its other parts and broke the key: AWS keys now refuse it and say what to do, and a new refresh token keeps its client id. The same held for any other fields stored with a key.

Three things behave differently: the Supabase and Jira hosts above. The username of a two-part key (an account SID, an email) counts as an account name, not a secret: when it looks like one it is not hidden in replies and `list_secrets` shows it as `account`, because providers put it in their URLs (a preset of your own says what its usernames look like with `username_like`; without it, `account` stays empty). And a preset of your own with `kind = "basic"` used to send an empty username when none was stored; add `username = ""` to keep that.

## 0.1.8 — 2026-11-01

Desktop app updates; nothing else changes.

- **Installing an update shows what it is doing.** The banner's "Install and restart" gave no sign of life while it downloaded, and if it failed the error vanished within ten seconds, so a click seemed to do nothing. The banner, the Projects page and Settings now share one updater: they show "Downloading 42%…" and then "Installing", and a failure stays on screen with **Try again** and **Download it yourself** (opens the releases page). Install always fetches a fresh manifest, and a background check can no longer swallow the click.
- **The app keeps checking for updates.** It checked once, four seconds after starting; closing the window only hides it in the tray, so an app left running for days never heard of a new version. It now checks again every six hours.
- **Update failures are logged.** Failed checks and installs are written to `logs/desktop.log` in the vault folder (beside `uskd.log`).

## 0.1.7 — 2026-10-31

- **Claude Code plugin.** `claude plugin marketplace add Bhagyesh97/unseenkey`, then `claude plugin install unseenkey@unseenkey`: Claude Code gets the Unseenkey tools and a skill that tells it to use them for any API key and never to ask you to paste one. Needs `usk` on your PATH and a vault (`usk init`). Use the plugin or `usk mcp install claude-code`, not both.
- **An AI tool connects itself.** `usk mcp --client <name>` with no token registers the tool on first use and keeps its token, so an MCP config or plugin needs no `usk mcp install` first. It only ever registers a new name: one that is already registered, or that you disconnected, is left alone, and the tool says to run `usk mcp install <name>` (which asks for your password). While the vault is locked or not set up, the tool stays connected and says what to do instead of failing to start.
- **A disconnected AI tool stays disconnected.** After `usk mcp remove <name>`, nothing can register that name again without your password (409 `caller_removed`); `usk mcp install <name>` reconnects it.
- **A request whose body the daemon did not need no longer loses its reply.** Routes that take no body (testing a key, resuming a handle) and refusals sent before the body was read left it unread; the connection was then closed with a reset, which on Windows could throw away the reply already received and on macOS failed with "Invalid argument". The daemon now reads every body first. The CLI also sets its socket timeouts once per request instead of before every read.
- **AI tools connected from the desktop app work.** The configs the app writes run the app itself as `mcp --client <name>`, which opened the app instead of answering; the app now runs the bridge when started that way.

## 0.1.6 — 2026-10-31

A security fix; no new features.

- **An AI tool's identity can no longer be taken over with the session token.** Registering an MCP client under a name that already existed silently replaced its token, and the new token kept everything approved for that name; any program that could read `daemon.token` could become "claude-code" that way. An existing name now answers 409 `caller_exists`; replacing it needs the owner (`usk mcp install` asks for the password, the app uses the confirmation it already holds). Registering needs an unlocked vault, and registrations, replacements and removals are audited (`caller_registered`, `caller_replaced`, `caller_removed`). The app says "New AI tool connected" when one appears, and the activity page shows all three in plain words.

## 0.1.5 — 2026-10-30

Security fixes from a full review of the code; no new features.

- **The session token is no longer enough to reveal, approve or widen access.** `daemon.token` is readable by every program running as you, an AI tool with a shell included, and it used to open every management route. Revealing a value, `usk run` injection, approving or denying a request, enrolling a device unlock, changing the care level or idle lock, naming a policy for a new handle, replacing a policy and resuming a handle now need an **owner token** as well: `POST /v1/unlock` returns one, `POST /v1/confirm` (password or Windows Hello) issues one on an unlocked vault, it travels in `X-Usk-Owner`, lives only in memory and dies with every lock. The CLI asks for the password once per such command ("Vault password (to confirm it is you)"); the app confirms through Windows Hello when it is set up and otherwise asks for the password in a dialog. Adding keys, listing, and care-level handles (`usk guard fix`, AI tools' first use) still need only the session token. Error: 403 `owner_required`.
- **`usk approve` with several requests waiting asks for the id.** `latest` could approve a request a tool slipped in just before you answered; it now refuses (409 `ambiguous`) unless exactly one request is pending.
- **Compressed replies are unpacked before scrubbing.** The caller's `Accept-Encoding` was forwarded and the provider's compressed reply passed through unread, so a key echoed inside it reached the caller. The broker now strips that header, negotiates gzip, brotli and deflate itself and unpacks before scrubbing; a reply in an encoding it cannot unpack is refused (502 `undecodable_response`) and audited.
- **A deleted audit head is tampering, not an old log.** The vault header records that the log has had a keyed head; from then on a missing one is reported as `audit_tampered` (state `removed`) instead of being tolerated as a pre-0.1.1 log. Logs that truly predate heads are still accepted.
- **Replaced and deleted values are erased.** Superseded versions of a secret's value, its metadata, a handle (its policy, its pre-revocation state) and a project are deleted on every write (`secure_delete` is on), and deleting a secret purges every version of the value. Old keys can no longer be decrypted out of the file with the password, and removing the newest row cannot revive a revoked handle or an older, wider policy.
- **A handle never reaches the provider.** When an SDK put the handle in a header the preset does not use (`x-api-key` on a bearer provider) or in `?key=`, it travelled on to the provider; the broker now empties the place it found the handle in.
- **The CLI and app refuse a `daemon.addr` that is not loopback.** A tampered file naming another machine would have received the session token, the password and the values a command sends.
- **A value that starts with `hex:` is stored as typed.** It was decoded as hex on the way back.
- **Desktop updater: zip 9.1.3.** `tauri-plugin-updater` 2.14.1 drops zip 4.6.1 (RUSTSEC-2026-0367/0368/0369). CI now audits the desktop lockfile too.
- **Release and CI workflows pin every action to a commit.** A moved tag can no longer change what runs in the job that holds the signing keys.
- Threat model and API reference updated to say exactly what the session token, the owner token and a handle each allow.

## 0.1.4 — 2026-10-30

- **How careful: relaxed, balanced (new default) or strict.** On your own machine the risk is not you but what touches your keys: an AI tool talked into misusing them, a package you never read, a loop that runs up a bill. The access Unseenkey hands out by itself (an AI tool's first use of a key, a handle created without a policy) now follows one setting in Settings or `usk care`:
  - *Relaxed*: anything goes; deleting things and moving money out (refunds, payouts, transfers) ask you first.
  - *Balanced*: anything goes except deletes, money out, and key, billing or account changes, which ask you first with "Always allow this". Taking a payment or calling a model just works.
  - *Strict*: each provider's cautious default, as before (Stripe read only); best for keys you share.

  Allowed websites, response scrubbing and the activity log apply at every level. Changing the level updates the access Unseenkey handed out (and AI-tool access from before that still has its untouched default), never access you set up or edited yourself. The level is kept in `config.toml` (`care`), set with `PATCH /v1/settings {care}`, shown in `/v1/status`, and audited. Presets may name what asks first (`ask_first`); otherwise it is deletes plus the deny rules of their non-full policies.

- **The vault locks itself again while the app is open.** The app checks status and approvals every few seconds and keeps the event stream open, and every one of those requests counted as "the owner is here", so the idle lock never fired as long as the app ran. Those background reads no longer reset the timer; anything you actually do still does.
- **Choose when it locks.** Settings has "Lock when not used for" (5, 15, 30 minutes, 1 or 4 hours, never); it takes effect at once and is kept in `config.toml` (`PATCH /v1/settings {idle_lock_minutes}`, audited as `settings_changed`). Locking Windows or sleep still lock it either way.
- **Activity in plain words.** Each entry is a sentence ("Claude Code used openai: sent api.openai.com/v1/chat/completions · OK", "“contractor” was stopped from using stripe-live: the rules for this access do not allow it"), grouped by day, with today's counts on top, simple filters (keys used, blocked, alerts, requests to you, changes, lock and unlock) and search. Click an entry for the technical record and the matching `usk log` command. "Verify log" became "Check nothing was changed" with a plain answer.
- **Approvals, Agent access and Settings in plain words.** "Claude Code wants to use your Stripe key to send a request to …", "Allow this once / Always allow this / Don't allow"; access entries named after the tool, "working / removed / expired", what each may do folded under one line; technical details (labels, ids, raw rules, the vault file, the service version) one click away.

Paste and done:

- **65 providers instead of 18.** New presets for AI (xAI, Together, Fireworks, Deepgram, ElevenLabs, AssemblyAI, Cohere, DeepSeek, Replicate, Perplexity, Cerebras), payments (Paddle, Polar, Paystack, Mollie, Mercado Pago, Lemon Squeezy, Square), hosting and databases (DigitalOcean, Linode, Vultr, Hetzner, Netlify, Render, Heroku, Neon, Supabase management), email and messaging (Postmark, Brevo, Loops, beehiiv, Vapi, Telnyx, Discord bots), and everyday tools (Figma, Airtable, ClickUp, Coda, Calendly, Tally, HubSpot, Clerk, CircleCI, Mapbox, YouTube, OpenWeatherMap, Alpha Vantage). Each has a safe default ("everything except deletes and account, key and billing changes"), read-only and full. They come from [the provider research](docs/research/provider-catalogue.md).
- **Paste a key, the rest fills in.** A key's shape decides first, then a prefix only one provider uses (Cloudflare's new `cfut_`/`cfat_`, Brevo `xkeysib-`, Paddle, Neon, Heroku …), then the name you gave it (`cloudflare`, `OPENAI_API_KEY`). Allowed websites come from the provider. In the app, an unrecognised key opens a searchable list of providers; "It is not in the list" asks only for the website. `POST /v1/detect` does this without storing or sending anything.
- **Every key can be tested.** `usk add` and the app send one read-only request to the key's own provider right after saving ("It works." or "This key was refused", with what to do); `usk secret test <name>`, "Test key" in the app and `POST /v1/secrets/{ref}/test` do it on demand. The key goes only to its provider, on a host it is locked to, and each test is audited (`key_tested`). Test suites set `USK_NO_KEY_TEST=1`.
- **Providers that do not say `Bearer`.** A new auth style sends `Authorization: <scheme> <key>` (Deepgram `Token`, Discord `Bot`), in both directions through the broker.
- `usk presets --json` lists each provider's category, whether it can be tested, and its rules; the website's provider list is generated from it.

## 0.1.3 — 2026-10-30

From a second Claude Code session stuck asking its owner to "check" a Hostinger and a Cloudflare key:

- **`usk secret replace <name>` and "Replace value" in the app.** There was no way to put a new key under an existing name: `usk secret set` only changes settings, so following the advice to "store it again" changed nothing. The handles keep working with the new value.
- **Pasted keys lose stray spaces and line breaks.** The app sent a pasted key exactly as typed, and the daemon stored it that way; providers answer such a key with a bare 401. Single-line values are now trimmed by the app, the CLI and the daemon; multi-line ones (PEM keys) are kept as given.
- **A refused key says what to do.** When the provider itself answers 401 or 403, `call_api` adds a `hint`: retrying will not help, here is how the owner replaces the key; for a secret without a provider, that no credentials were sent and how to set one.
- **The app notices an outdated service.** If the running daemon is another version than the app (an older install, or a developer build an MCP client started first), a banner says so and offers "Restart the service".

- **The first unlock after the daemon starts no longer fails with "missing or invalid session token".** A new daemon opens its port a moment before it writes its token, and the app and CLI checked only that the port answered, so the first request could carry the previous daemon's token; the second try worked. They now check with the token and wait until it is the current one.

## 0.1.2 — 2026-10-24

Projects:

- **Keep each app's keys together.** A project is a code folder (or several) and the keys it uses; one key can belong to several projects. The app opens on a new Projects page; the CLI has `usk project add | ls | show | attach | detach | set | rm`.
- **Protect a project in one step.** "Protect a project" in the app (or `usk project protect` in a folder) picks the folder, finds the real keys in its `.env` files, moves them into the vault, leaves handles behind and files everything under the project. `usk guard fix --project` and `usk handle create --project` do the parts by hand.
- **AI tools see only the project they work in.** The MCP bridge tells the daemon which folder its client runs in (`USK_PROJECT_DIR`, then `CLAUDE_PROJECT_DIR`, then its working folder). Inside a project's folder, `list_secrets`, `call_api`, `explain_policy` and `request_access` see only that project's keys and say so plainly when asked for another; outside every project nothing changes. This narrows what an honest agent sees; it is not a wall against a hostile program on your machine.
- **A daily limit per project.** `cap_per_day` counts requests across every handle made for the project and answers `429 project_cap_reached` at the limit, so one runaway script cannot run up a bill on all of an app's keys.
- **A status panel.** The Projects page shows whether the vault is unlocked, which AI tools have connected and when, and whether an update is waiting, each with its fix one click away.
- **Plainer words in the app.** Secrets are "Keys", handles are "Agent access", hosts are "Allowed websites". Each key shows the projects that use it. The two-pane pages stack on narrow windows instead of cutting off.

- **Revealing a value in the app shows it.** The daemon announces every reveal, and the app remounted the Secrets page on any daemon event, so the value (and the open secret) vanished the moment it arrived. Pages now reload in place on events; a revealed value, a selection or a half-filled form survives. The same remount could wipe the Handles create form and the Activity filter.

Found by an agent using the broker from a second Claude Code session:

- **Deleting a secret revokes its handles.** `usk rm` (and the app's delete) left the secret's handles active; `usk handle ls` showed them against "(deleted)". Delete now revokes every active handle of the secret first, each with its own `handle_revoked` audit event (`reason: secret_deleted`), and the CLI says how many went.
- **One daemon per vault.** Nothing stopped a second `daemon run` on the same vault when the listen address allowed it; each daemon holds its own copy of the index, so changes made through one were invisible to the other. A daemon now refuses to start while the vault's runtime files point at a live daemon, naming its address and pid.
- **MCP `call_api` no longer reads a missing secret as "no provider preset".** The handle lookup now carries the secret's metadata with it, and an unknown name answers with "no secret named …; call list_secrets, or ask the owner to run `usk add <name>`".

## 0.1.1 — 2026-10-23

Integrity and limits:

- **The audit log now notices when it has been cut short.** The hash chain is unkeyed, so anyone who could write the vault file could delete the newest events (or rewrite the log from some point on) and `usk log verify` would still pass. Every append now also records a *keyed head*, the newest event's position and hash under a key derived from the vault key, in the same transaction. An unlocked `usk log verify` (and the app's Verify log) checks the chain **and** the head and says which it checked; a locked verify says the head could not be checked. Existing vaults get a head with their next event. The README's audit wording now matches what the code does: the event is committed before the response reaches the caller.
- **Caps hold across a restart.** Per-minute and per-day counters lived only in memory, and the lifetime counter was persisted every 100 uses, so a daemon restart or crash handed a capped handle a fresh allowance. On unlock the daemon now rebuilds the sliding windows from the last day of `use` events, and the vault adds back any uses the log holds past the point a handle's record was last written. Nothing changes on disk per request.
- **Using a handle counts as activity for the idle lock.** Only management calls did before, so an agent calling through the broker for fifteen minutes straight found the vault locked under it.

Desktop app:

- **A real look.** One visual system with unseenkey.com: icons in the sidebar, provider avatars, chips coloured by meaning, approval cards with a countdown, sectioned settings, empty states that say what to do next, a light theme when the OS asks for one.
- **Edit a secret's settings in the app:** name, provider, allowed hosts, tags and notes (what `usk secret set` does); provider and hosts can also be given when adding a secret.
- User presets (`<vault dir>/presets/<id>.toml`) show up in the app's provider lists.
- The Handles page no longer goes blank against a daemon older than the app.

Fixes from the first real use of a provider without a preset (calling Hostinger's API through the generic route):

- **Template mode kept no `Authorization` header.** `Authorization: Bearer {{usk:name}}` on the generic route was stripped before the placeholder was filled in, so a generic secret could never call a plain bearer API. Headers that carry a `{{usk:…}}` placeholder now survive the strip.
- **A value that does not fit in a header is an error, not a silent drop.** A stored value ending in a newline made the substituted header vanish, which looked like a bad token; the broker now answers `malformed_request` naming the header. `usk add` trims trailing spaces off single-line values.
- **`--upstream` accepts what people type.** `https://api.example.com/v1/` and `API.EXAMPLE.COM` are normalised to `api.example.com` on `usk add` and `usk secret set`; wildcards are kept.
- **`usk secret set --provider`** changes a secret's provider (and brings the preset's hosts unless `--upstream` is given) instead of `rm` and re-paste.
- **User presets without a rebuild:** drop `<id>.toml` into `<vault dir>/presets/` and the daemon and CLI load it beside the built-in ones (a built-in id is overridden). `usk presets` marks them "(yours)".
- **MCP `request_access` can ask for a host:** pass `upstream` and an approval also adds the host to the secret's allowed hosts, so "approved, retry" is no longer followed by `host_not_allowed`.
- **Clearer refusals:** `host_not_allowed` says the `usk secret set … --upstream` line that fixes it; the generic route's `unknown_handle` says to send `X-Usk-Handle` and put `{{usk:<secret>}}` where the secret goes.
- **New preset:** Hostinger (`read-only`, `deploy`, `full`).

## 0.1.0 — 2026-10-22

First public release. Alpha: the local parts work and are tested on Windows, macOS and Linux, but no external security audit has happened yet. Use it with keys you can rotate, and read the [threat model](docs/04-threat-model.md) before trusting it with anything.

### What you get

- **`usk` CLI and `uskd` daemon.** A password-protected vault (Argon2id, XChaCha20-Poly1305, 24-word recovery phrase, keys locked in memory) and a loopback broker that swaps handles for real keys at the last moment, enforces a per-handle policy, scrubs the key out of responses and writes every call to a hash-chained audit log.
- **18 provider presets** with ready-made policies and plain-English explanations: Anthropic, OpenAI, Google AI, Groq, Mistral, OpenRouter, GitHub, Stripe, Slack, Notion, Cloudflare, Vercel, Supabase, Twilio, SendGrid, Resend, AWS, and `generic` for any other host.
- **AWS SigV4:** boto3, the AWS CLI and the JS SDK sign with a placeholder; the broker re-signs with the real key. **OAuth2 refresh-token clients** (Google and any RFC 6749 token endpoint): the broker keeps the access token fresh.
- **Camouflage handles** that pass an SDK's own key-format checks (`sk-proj-usk-…`, `sk_live_usk…`); every format carries the `usk` marker.
- **Caps, canaries and incident responses:** `--cap 1000/day` hard stops, `--canary` tripwire handles that never work and lock the vault when used, and a per-handle response to a burst of refused requests (alert, throttle, approve, pause or lock).
- **MCP server** for Claude Code, Claude Desktop, Cursor and Windsurf (`usk mcp install <client>`): the agent gets tools, never values. Live approvals with "allow once / always / deny".
- **`.env` guard:** `usk guard fix .env` moves the real keys into the vault and rewrites the file with handles.
- **Desktop app** (Windows, macOS, Linux): unlock, secrets, handles, approvals, activity with chain verification, one-click MCP setup, Windows Hello unlock, lock on sleep and screen lock, signed auto-updates.
- **Fail closed everywhere:** host lock per secret, browser-origin requests refused, unmatched requests refused.

### Not in this release

- Delegation to other people through a hosted broker (designed, not built).
- Importers (1Password, Bitwarden, OS keychains), agent-framework plugins, a transparent proxy for CLIs such as `gh` and `git`.
- macOS Touch ID and Linux session-lock hooks (password unlock works everywhere).
- Spend metering in currency, baseline anomaly detection, caller binding.

### Installing

Pick the archive for your platform below; each has a Sigstore signature (`.sig` + `.pem`) and is listed in `SHA256SUMS`. Desktop installers carry minisign signatures for the updater. The installers are not yet code-signed, so Windows SmartScreen and macOS Gatekeeper will warn on first launch.

From source: `cargo install --locked --git https://github.com/Bhagyesh97/unseenkey usk` (Rust 1.85 or newer).
