# 15 — CLI logins (plan, not scheduled)

**Status (2026-11-04): planned, nothing built.** On 2026-12-24 it was moved out of 0.2.0 ([11](11-implementation-plan.md)) and has no release assigned. The decision is [D-29](02-brainstorm-and-decisions.md#d-29-cli-logins-live-in-the-vault). Facts about each CLI were read from its source or docs unless marked as tested, and CLIs change quickly, so step 0 checks them again.

## The problem

CLIs such as Vercel, Wrangler, Supabase and `gh` log in through a browser and keep the login in a file or the OS keychain. Any program the user runs can read that file, including an AI tool (T2 and T4 in [04](04-threat-model.md)). Unseenkey protects API keys today, so these logins sit outside it.

The answer is an Unseenkey environment for CLIs: you log in through it, the vault keeps the login, and later uses go through it.

## What the user sees

```
usk cli scan            # which CLI logins are on this machine; never prints a value
usk login vercel        # the CLI's normal login, saved in the vault
usk cli vercel deploy   # one command through Unseenkey
usk shell               # a session where plain `vercel deploy` works
usk shell -- claude     # the same session, for an AI tool
```

`usk login <cli> --token` asks for a dashboard token at a hidden prompt instead of running the browser login. `usk login <cli> --use <secret>` links a key already in the vault. Deleting the secret removes the login from the vault.

## Saving a login: `usk login`

1. Find the real program on `PATH` and show its full path. The path is stored with the login, and a later run asks before using a different one.
2. Ask for the vault password. Only the owner saves a login.
3. Make a private folder with a random name: `$XDG_RUNTIME_DIR` on Linux (held in memory), `$TMPDIR` on macOS, `%LOCALAPPDATA%` on Windows. Only this user can open it, and it is never in a synced folder.
4. Run the CLI's own login with its settings pointed at that folder and the terminal attached. Browser logins and prompts need a real terminal, so this step cannot filter the output the way `usk run` does.
5. If the login succeeds, save the files the recipe names and wipe the folder. If it fails, wipe the folder and save nothing.
6. If an older login exists for this CLI, say where it is and offer to run the CLI's own logout. Logout is preferred because it can cancel the login at the vendor as well. Nothing is removed without asking.

**How it is stored:**
- If the recipe knows where the token is, the login becomes an ordinary `bearer_token` secret with its provider set. Policies, handles, MCP, scrubbing and the audit log then work as they do today. The saved files go in a new field, `login_files`.
- Otherwise it becomes a new kind, `cli_login`, holding only the files. These are not callable through the broker and don't appear in MCP's `list_secrets`.
- A login is capped at 256 KiB, and only files the recipe names are kept, so caches stay out of the vault.

## Using a login: two modes

| | **Handle** | **Restore** |
|---|---|---|
| What the CLI gets | A handle; the real token stays in the vault | The real login, in a private folder, for this run |
| Which CLIs | Those with a settable API address | Those that keep their login in a file |
| Policy and log | Every request | Only "this command ran" |
| AI tools | Can use it and never see the token | Cannot use it alone; each run needs the password |
| Cost | A recipe and a policy per CLI | A recipe, and the token is exposed during the run |

Handle mode is the default wherever a recipe supports it. `usk cli --restore vercel <args>` asks for the password and runs in restore mode, for the things a handle can't do (see limits below).

### Handle mode

1. `usk cli` asks the daemon for a run handle through a new route, `POST /v1/cli/{name}/run`. The route uses the policy the owner picked at `usk login`, stored with the secret. A new route is needed because `POST /v1/handles` wants the owner when a policy is named, and asking for a password on every run would shut out AI tools. Any same-user program can call this route, but it gets only what the owner already approved. It is audited as `cli_run`.
2. Make a throw-away folder holding only the handle and the broker's address, and point the CLI's settings at it, so an old login on disk can't be picked up by accident.
3. Run the CLI, then revoke the handle and delete the folder. If `usk` is killed, the handle expires within a day, and the next `usk` start revokes it and clears the folder.

**A call to another host fails safely.** If a CLI sends the handle somewhere other than the broker, the vendor rejects it and no real token has left the vault.

**Limits to expect:**
- **Large uploads:** the broker refuses bodies over 32 MiB (`MAX_BODY`), so a big `vercel deploy` file would fail.
- **WebSockets:** `proxy.rs` has no WebSocket or upgrade handling. Commands that use them may fail; step 0 finds out which (`wrangler tail` is the first to check).
- **What the token can fetch:** a handle hides the token, not the data. `vercel env pull` returns real secrets, and Supabase's `db` and `migration` commands get a temporary database login from the API and then go directly to Postgres. The `cli` policies refuse these by default and say why. The owner can widen the policy or use `--restore`.
- **Policies:** today's presets don't fit CLIs. Vercel `write` has no rule for file uploads, so `vercel deploy` looks blocked, and Supabase `standard` denies every POST under a project. Each CLI gets a new `cli` policy, written from the requests step 0 records.

### Restore mode

1. Ask for the vault password on every run. Asking only once per shell would give anything running in that shell the same access.
2. Write the audit row first: `cli_restore`, with the secret, the program's path and its first argument. Full command lines can contain secrets, so they aren't logged here.
3. Copy the login into a new private folder and run the CLI there.
4. Save back any file that changed, because the CLI may have refreshed its login. Then wipe the folder.

**Terminal output:** output is filtered only when it isn't going to a terminal. `usk run` pipes output so it can filter it, but interactive CLIs change behaviour when piped. Filtering a live terminal needs a pseudo-terminal layer, which is left for later.

**Edge cases:**

| Case | What happens |
|---|---|
| The vault locks during a run | The program is stopped and the folder wiped, so locking still means nothing is out. A login refreshed in that run is lost and needs `usk login` again. |
| `usk` is killed | The next `usk` command or daemon start wipes folders whose process is gone and writes `cli_restore_interrupted`. A refreshed login is lost the same way. |
| Two runs at once | Each gets its own copy. A recipe marked `rotates` runs one at a time, because the older copy's refresh token may already be dead. |

**Wiping is best effort.** Files are overwritten, then deleted, and an SSD can keep old blocks. Restore mode therefore puts a real token on disk for the length of the run, except on Linux where the folder is held in memory.

### `usk shell`

Starts a shell (or the program after `--`) with a folder of small launchers first on `PATH`, so plain `vercel` runs `usk cli vercel`. On exit it revokes its handles and removes the launchers. It refuses to nest.

With `-- <program>` (an AI tool), the launchers for restore-only CLIs are left out, so the tool gets a clear "not available here" from Unseenkey instead of a password prompt it can't answer.

## Recipes

Each CLI has a TOML file, stored like the presets. Only built-in recipes ship in 0.2.0. A recipe chooses which program receives a login, and a same-user program can write to the vault folder, so loading recipes from there the way user presets load would be unsafe.

```toml
# The shape only; step 0 settles the details.
id = "vercel"
program = "vercel"
preset = "vercel"
policy = "cli"
login = ["login"]
logout = ["logout"]
login_args = ["--global-config", "{dir}"]
keep = ["auth.json"]
token = { file = "auth.json", key = "token" }
run_args = ["--global-config", "{dir}", "--api", "{broker}/p/vercel"]
run_env = { VERCEL_TOKEN = "{handle}" }
```

| CLI | Private folder | Handle route | Known problems | Evidence |
|---|---|---|---|---|
| **Vercel** | `--global-config` | `--token` or `VERCEL_TOKEN`; `--api` or `api` in its config | Refresh behaviour unknown; `env pull`; uploads over 32 MiB | Source |
| **Wrangler** | `XDG_CONFIG_HOME`, no flag | `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_API_BASE_URL` | An existing `~/.wrangler` takes priority (try moving `HOME` for the child); login lifetime unmeasured | Source |
| **Supabase** | `SUPABASE_HOME`, but the OS keychain comes first | `SUPABASE_PROFILE` YAML sets `api_url` | Token shape (below); `db` and `migration` go directly to Postgres | Source |
| **gh** | `GH_CONFIG_DIR` with `gh auth login --insecure-storage` | None: no API address setting | Restore only | **Tested:** an empty private folder reads as logged out and the real login stays. A plain-http host never reached a local listener. The full login is untested. |

**Supabase in 0.2.0 takes a dashboard token.** `usk login supabase` opens the tokens page and asks for the token at a hidden prompt. Capturing a browser login from the keychain is left out.

**Supabase's token shape.** The CLI refuses any token not matching `^sbp_(oauth_|v0_)?[a-f0-9]{40}$` before sending it. Camouflage handles (D-26) can't fit: they need the letters `usk` and base62 random text, and neither is hex. The plan is to let a format ask for hex random text with a fixed hex marker: 6 marker characters and 34 random ones, about 136 bits, above D-26's minimum of about 131. It stays recognisable as a handle.

**Windows.** CLIs installed by npm are `.cmd` files. `Command::new("vercel")` won't find them by bare name, so the search must resolve the extension, and Rust refuses some arguments to batch files. `usk run` has the same gap today.

## Logins that expire

0.2.0 keeps this simple. When the vendor answers 401, `usk cli` says the login has expired and to run `usk login <cli>`. Step 0 measures how long each login lasts. If one lasts too short a time for handle mode, its recipe recommends `--token` with a dashboard token.

Refreshing automatically is left for later. The idea is to let the real CLI refresh inside a private folder for a few seconds, so Unseenkey never has to act as the vendor's own login app. That is untested, and it briefly exposes the login. The broker's `oauth2_client` kind could refresh directly, but it would mean using the vendor's client id outside its CLI, so it isn't planned.

## What this does not protect

- **It is not a sandbox (D-24).** The environment changes settings and `PATH`. Programs still run as the user, and a program can call a CLI by its full path, so old logins on disk must be removed.
- **Restore mode exposes the token.** The CLI and anything it starts can read it during the run, and the password only limits who starts that run.
- **Handle mode allows anything the policy allows.** An AI tool can still deploy if the policy says it can. Policy, caps and the log are the control, as with every other key (D-22).
- **The CLI is trusted.** The real CLI sees the token during login and in restore mode, so a compromised CLI (T9) gets it.
- **A keychain login may not show in `usk cli scan`.** The scan says it can't tell rather than reporting nothing.

## Build order

**Step 0: prove it on real CLIs.** This comes first because nothing has run end to end. Install the three missing CLIs and use test accounts. For each CLI, record: the login files, how long the login lasts, what happens against a stand-in server with a fake token, and every method and path used by `deploy`, `whoami` and the common commands.
*Done:* the recipe table above shows tested versions, and each CLI is confirmed in or out of 0.2.0.

**Step 1: `usk cli scan`.** Read-only: is each CLI on `PATH`, is a login file there, is it in the vault, which mode applies. It doesn't run the CLIs, because that could refresh a login or use the network.
*Done:* a test with a fake token in the file finds it nowhere in the output, including `--json`.

**Step 2: recipes, `usk login` and restore mode.** Start with `gh`, because it is installed and is restore-only.
*Done:* `gh` logs in and works through restore; no plaintext remains after a normal exit, a kill or a lock; a refreshed login is saved back; a run without the password is refused.

**Step 3: handle mode.** The run route, the `cli` policies, then Vercel, Wrangler and Supabase in that order, including the hex handle format.
*Done:* `deploy` works for Vercel and Wrangler, and a normal command for Supabase; the fake token is never in the CLI's environment, arguments, folder or output; `vercel env pull` is refused with a reason.

**Step 4: `usk shell`.**
*Done:* plain `vercel deploy` works inside it on Windows, macOS and Linux; handles are revoked on exit; an AI tool started with `--` can't reach restore-only logins.

**Step 5: docs and app.** New rows in [04](04-threat-model.md), a section in [07](07-broker-and-policy.md), commands in [09](09-api-cli-mcp.md), the README and the site. The app lists logins and can delete them; logging in stays in the terminal.

**Done for 0.2.0:** on a clean machine, `usk login vercel`, then `usk shell -- claude`, and Claude runs `vercel deploy`. The deployment succeeds, the token never reaches Claude's environment, and the log shows every request. `gh` works through restore and asks for the password.

## Testing

Following [12](12-testing-and-assurance.md):

- **A fake CLI** in the test crate that logs in, refreshes and prints what it was given. Runs in CI on all three systems.
- **Real CLIs against a stand-in server**, with fake tokens and pinned versions, as a CI job like `aws-interop`. This catches vendors changing flags or file locations.
- **Sentinel search:** a known fake token is searched for in the child's environment, arguments, folder and output, and in the logs and audit rows.
- **Kill test:** kill `usk` at random points in a restore run, then check no plaintext survives the next start.
- **Parallel runs:** 20 at once; every handle is revoked afterwards, and `rotates` recipes really take turns.
- **Real browser logins** can't run in CI, so the owner runs them from a written checklist before release.

## Not in 0.2.0

- Transparent mode (D-23). Restore mode covers `gh`-style CLIs for now, and D-23 stays open. It also depends on each CLI honouring `SSL_CERT_FILE`, which needs checking per CLI.
- Recipes written by users, and logging in from the desktop app.
- Other CLIs, such as Docker, AWS, gcloud and Azure. Each needs its own check, for example where its login really lands.
- Delegation mode: this is for the owner's own machine.
- The browser extension, which is parked separately.
