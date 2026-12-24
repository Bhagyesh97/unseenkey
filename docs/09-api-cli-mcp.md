# 09 — API, CLI and MCP Reference

## Local management API (uskd, `http://127.0.0.1:7391/v1`)

Auth: `Authorization: Bearer <session token>` from `~/.unseenkey/daemon.token`. Also reachable over Unix socket `~/.unseenkey/uskd.sock` (Windows: `\\.\pipe\unseenkey`), where the token is optional because the OS enforces ownership.

All responses are JSON. Errors: `{ "error": "<code>", "message": "…" }`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/v1/status` | `{locked, vault_id, version, uptime_s, secrets, idle_lock_minutes, care, lock_on_sleep, lock_on_session_lock, mcp_allow_store, ready, audit_lost}` (`ready`: `on`, `held`, `off` or `unsupported`). The five settings are what is in force: before the first unlock after a start, what the daemon was started with; from the unlock on, the vault's own (see `PATCH /v1/settings`). `audit_lost` counts the audit events that could not be written since the daemon started (0 when healthy); the log records the gap itself as `audit_gap` once it can be written again |
| POST | `/v1/unlock` | body `{password}` or `{wrap_id, kek}`; returns `{ok, owner_token}`; rate limited (5/min) |
| POST | `/v1/confirm` | same body as `/v1/unlock`, on an unlocked vault: checks the credential without touching the lock and returns `{ok, owner_token}`; shares the unlock rate limit. The owner token goes in `X-Usk-Owner` on the routes marked **owner** below; it lives in the client's memory and every lock invalidates it |
| POST | `/v1/lock` | Locks until the owner unlocks. `{"ready": "keep"}` with the stay-ready unlock on locks the owner's view only (audit reason `view`): keys leave memory and owner tokens die, and the vault opens again when a tool needs a key. Returns `{ok, ready}` |
| GET | `/v1/secrets` | metadata list (no values) |
| POST | `/v1/secrets` | `{name, type, value \| fields, provider?, upstreams?, tags?}` |
| GET | `/v1/secrets/{id}` | metadata + policy summary + handles |
| PATCH | `/v1/secrets/{id}` | metadata or new value (replaces the stored version). `value`, `username`, `name`, `upstreams`, `provider`, `allow_injection` and `no_scrub` are **owner**; `tags` and `notes` need only the session token |
| DELETE | `/v1/secrets/{id}` | **owner**; erases every version of the value and revokes its handles; a tombstone marks the metadata |
| POST | `/v1/secrets/{id}/reveal` | **owner**; requires `{confirm:true}`; returns value once; audit `reveal`; optional `reason` |
| POST | `/v1/secrets/{id}/inject` | **owner**; plaintext for `usk run`, only with `allow_injection`; audit `inject` |
| POST | `/v1/secrets/import` | multipart or `{format, content}` |
| GET/POST | `/v1/policies`, `/v1/policies/{id}` | CRUD; POST validates and returns `explanation` |
| POST | `/v1/handles` | **owner** when `preset_policy` or `policy` is given (the care-level default needs only the session token). `{secret, preset_policy \| policy, label?, expires_in_days?, camouflage?, cap_per_day?, cap_per_minute?, canary?, on_anomaly?, project?}` → returns the handle **once**; the view carries `canary`, `on_anomaly`, `status` and `last_anomaly` |
| GET | `/v1/handles` | list (hashes, labels, counts, never handle strings) |
| DELETE | `/v1/handles/{id}` | revoke |
| POST | `/v1/handles/{id}/forget` | `{rule?}`: clear "allow always" decisions (one rule, or all). They live in the handle record, survive restarts, and are wiped by a policy change |
| PATCH | `/v1/handles/{id}` | **owner**; `{preset_policy \| policy}` replaces the policy (and forgets remembered rules); `{on_anomaly}` changes the incident response alone |
| POST | `/v1/handles/{id}/resume` | **owner**; back to normal after an incident: ends a throttle, approval mode or pause, restarts the burst detector |
| GET | `/v1/projects[?dir=…]` | projects with their folders, secrets, `cap_per_day`, `requests_today`, active `handles`; `dir` returns only the project whose folder most closely contains it |
| PATCH | `/v1/settings` | **owner**; `{care}` (`relaxed` \| `balanced` \| `strict`): what Unseenkey hands out by itself; re-applied to handles that follow it, returns `handles_updated`. `{idle_lock_minutes}` (0 = never, at most 1440), `{lock_on_sleep}`, `{lock_on_session_lock}`, `{mcp_allow_store}` (booleans): any of them in one call. They take effect at once and are stored as a record in the vault (401 `vault_locked` on a locked one); one `settings_changed` event holds the fields given. The reply has all five. `config.toml` is neither written nor, once the vault has this record, read for them: at the first unlock of a vault without settings the daemon stores the ones it started with (`settings_adopted`); if the record is later missing or unreadable, it stores the cautious ones (care `strict`, 15 minutes, both locks on, `mcp_allow_store` off) and writes `settings_tampered` with a `reason`. `POST /v1/unlock` answers `settings: stored | adopted | reset | unsettled` accordingly. Polling reads (`GET /v1/status`, `/approvals`, `/events`, `/callers`) do not count as activity for the idle lock |
| POST | `/v1/detect` | `{value?, name?}` → `{recognised: {provider, display, how: shape\|name, note, testable} \| null}`; stores and sends nothing |
| POST | `/v1/secrets/{ref}/test` | one read-only request from the provider preset's `[verify]`, on a host the secret is locked to → `{tested, ok, status, provider, message}`; audited as `key_tested` |
| POST | `/v1/projects` | `{name?, paths?, secrets?, cap_per_day?, notes?}`; the name defaults to the first folder's (`shop`, `shop 2`, …) |
| GET/PATCH/DELETE | `/v1/projects/{id\|name}` | PATCH `{name?, paths?, cap_per_day?, notes?}` (`cap_per_day: null` removes the limit); DELETE keeps the secrets and handles |
| POST | `/v1/projects/{ref}/secrets` | `{secret}` adds a secret; `DELETE /v1/projects/{ref}/secrets/{secret}` takes it out (it stays in the vault) |
| GET/POST/DELETE | `/v1/unlock-methods`, `/v1/unlock-methods/{id}` | device unlock methods (Windows Hello); POST (enrolling) and DELETE are **owner**, and both need an unlocked vault; `POST /v1/unlock` and `/v1/confirm` also take `{wrap_id, kek}` |
| POST/DELETE | `/v1/ready` | **owner**, vault unlocked. Turn the stay-ready unlock on or off ([11](11-implementation-plan.md#stay-ready-unlock)): `{ok, ready}`; `ready_unsupported` (501) where the OS cannot seal a key to the user |
| POST | `/v1/ready/open` | Opens the vault if the stay-ready unlock is on and no lock is being held; `{locked, ready}`. Never returns an owner token |
| GET | `/v1/callers` / POST / DELETE | manage MCP clients. POST `{name, replace?}` needs an unlocked vault and returns the client's token once; a new name needs only the session token, an existing one answers 409 `caller_exists` unless `replace` is set and the **owner** token is sent (the new token keeps everything approved for that name). A name the owner removed answers 409 `caller_removed` on the same terms, so a tool that registers itself cannot undo a disconnect. Audited as `caller_registered`, `caller_replaced`, `caller_removed`; each emits a `caller_changed` event |
| GET | `/v1/callers-removed` | names the owner disconnected |
| GET | `/v1/audit?since=&kind=&limit=&latest=` | decrypted events for the owner; `latest=true` gives the newest |
| GET | `/v1/audit/verify` | re-hash the chain; returns first broken seq if any |
| GET | `/v1/approvals` / POST `/v1/approvals/{id}` | list pending; decide `{decision: allow\|deny, remember: bool}` (**owner**). `latest` names the one waiting request and is refused (409 `ambiguous`) when several wait |
| GET | `/v1/presets` | compiled presets |
| POST | `/v1/env-guard/scan` | `{path}` → detected secrets in `.env`-like files (values not returned, only positions) |
| POST | `/v1/env-guard/fix` | move detected secrets into the vault and rewrite the file with handles |

Server-sent events at `GET /v1/events` for the desktop app: `approval_requested`, `egress_blocked`, `use`, `lock`, `anomaly` (`id`, `label`, `secret`, `kind` = `denial_burst` | `canary`, `detail`, `response`).

## Proxy routes

See [07](07-broker-and-policy.md). Example with the OpenAI SDK, no code changes:

```bash
export OPENAI_BASE_URL=http://127.0.0.1:7391/p/openai/v1
export OPENAI_API_KEY=usk_h_4Qm7…
```

Anthropic:

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:7391/p/anthropic
export ANTHROPIC_API_KEY=usk_h_…
```

Generic with template:

```bash
curl http://127.0.0.1:7391/p/generic/v2/things \
  -H "X-Usk-Upstream: https://api.example.com" \
  -H "X-Api-Token: {{usk:example}}"
```

## CLI (`usk`)

```
usk init                         create a vault (interactive: password, passkey?, recovery kit)
usk unlock | usk lock
usk status
usk doctor                       diagnose: daemon, port, token, env vars, MCP configs

usk add <name> [--type api_key] [--provider openai] [--upstream host]   (prompts for value, hidden)
usk add --from-env .env          import & optionally replace with handles
usk ls [--provider stripe] [--tag x]
usk show <name>                  metadata only
usk reveal <name> [--reason "…"] value, once, audited, requires confirmation and the password (owner)
usk rm <name>                    also revokes every active handle of the secret; asks for the vault password
usk rotate <name>                (Phase 4) run provider adapter

usk handle create <name> [--policy chat] [--label "cursor"] [--caller mcp:cursor] [--expires 30d]
usk handle ls | usk handle show <label|id> | usk handle revoke <label|id>
usk add aws-dev            # AWS: paste the access key id, then the secret access key; or pipe a credentials section with --stdin
usk env aws-dev --policy s3-read-only   # AWS_ENDPOINT_URL + a handle as AWS_ACCESS_KEY_ID + a placeholder secret
usk add gdrive --type oauth2_client --upstream www.googleapis.com   # OAuth: client id, secret, refresh token, token URL; or pipe the token JSON with --stdin
usk env openai --camouflage             # a handle shaped like the provider's own key, for tools that check the format
usk handle forget <label|id> [--rule "POST /v1/refunds"]   # ask again for rules approved with "always"
usk handle create stripe --policy payments --cap 500/day --cap 60/min   # hard stops, whatever the preset says
usk handle create stripe --canary [--camouflage]   # a handle that never works; any use locks the vault (--on-anomaly to change)
usk handle create … --on-anomaly alert|throttle|approve|pause|lock     # what a burst of refused requests does to the handle
usk handle resume <label|id>     # back to normal after an incident
usk presets                       # built-in presets plus `<vault dir>/presets/<id>.toml` files, marked "(yours)"
usk policy ls | usk policy show <id> | usk policy edit <id> (opens $EDITOR, validates, explains)
usk policy explain <id>

usk env <name> [--policy chat] [--shell sh|powershell|cmd|dotenv]   print the variables for the provider preset (creates handle)
usk run --with VAR=name [...] -- <cmd…>   inject secrets into a child's environment (needs --allow-injection); output scrubbed; exit code propagates
usk secret set <name> [--allow-injection bool] [--no-scrub bool] [--notes …] [--tag …] [--upstream host] [--provider id]   # hosts are normalised (https://host/path → host); a new provider brings its hosts
usk care [relaxed|balanced|strict]   show or set how careful the access Unseenkey hands out by itself is
usk settings [--idle-lock <minutes>] [--lock-on-sleep on|off] [--lock-on-screen-lock on|off] [--agents-may-store on|off]   show or change when the vault locks and whether AI tools may add keys; changing asks for the vault password; kept in the vault, not in config.toml
usk ready [on|off]                   show, or turn on or off, the stay-ready unlock: the vault opens by itself when a tool needs a key; on and off ask for the password
usk backup <file>                    save an encrypted copy of the vault (works while the service runs); the file must not exist
usk restore <file> [--yes]           put a copy back; the service stops and the vault it replaces is kept beside it
usk secret test <name>             one read-only request to the key's provider: works / refused / unclear
usk secret replace <name> [--stdin]   new value under the same name (a rotated key); handles keep working; asks for the vault password (piped input: password line first, then the value)
usk guard scan [.env]            which lines look like secrets, and which can become handles
usk guard fix  [.env] [--dry-run] [--project p]  move them into the vault, rewrite the file with handles + base-URL variables
usk project protect [dir] [--env .env] [--dry-run]   one step: project for the folder, keys out of its .env, handles for the project
usk project add [name] [--path dir]… [--secret s]… [--cap 500]   (default: the current folder)
usk project ls | show [name] | attach <p> <secret>… | detach <p> <secret>… | rm <p>
usk project set <p> [--name n] [--path dir]… [--cap N | --no-cap] [--notes …]
usk handle create <secret> --project <p>   the handle's requests count toward the project's daily limit
usk mcp --client <name>          stdio MCP bridge to the daemon's /mcp (what the clients' configs run); registers <name> itself when it has no token
usk mcp install [claude-code|claude-desktop|cursor|windsurf|vscode|codex|all|custom-name]   connect one client, or with no name every client found; on a terminal, or with --new-vault, also makes the vault
usk daemon restart                                                            run the daemon of this version; the vault locks
usk mcp clients | usk mcp remove <name>
usk approvals                    requests waiting for you (proxied calls parked on approval, MCP access requests)
usk approve [id|latest] [--remember] | usk deny [id|latest]
usk log [--kind use] [--limit 50] [--since <seq>] [--json]   the newest events; --since reads from that sequence number on
usk log verify
usk export --out file.uskx | usk import file.uskx

usk cloud login | logout | sync | devices        (Phase 3)
usk grant create <name> --to user@x --policy stripe:payments --expires 30d   (Phase 3)
usk grant ls | pause | resume | revoke <id>
usk grant accept <invite>
```

Conventions: `--json` on every listing; exit code 2 for policy denials, 3 for locked vault; secrets are never accepted on the command line (only via prompt, stdin `--stdin`, or file) to keep them out of shell history; `usk` refuses to run if `USK_DEBUG_PRINT_SECRETS` or similar exists (there is no such flag; the point is no debug path prints values).

## MCP server

Server name `unseenkey`. Transports: stdio (`usk mcp`) and `http://127.0.0.1:7391/mcp`.

**Project scope.** The stdio bridge sends the folder its client runs in as `X-Usk-Project-Dir` (percent-encoded): `USK_PROJECT_DIR` if set, else `CLAUDE_PROJECT_DIR`, else the bridge's working directory. When a project's folder contains it, every tool sees only that project's secrets (`not_in_project` otherwise), auto-created handles are made for the project (label `mcp:<client>/<project>/<secret>`), and `store_secret` adds the new secret to it. Outside every project nothing changes. The folder is the client's own claim, so this narrows what an honest agent sees; it is not a boundary against a hostile local process.

**Connecting.** `usk mcp install <client>` registers the client, writes its config and checks that the bridge lists its tools. A client whose token still works keeps it, with no password; a config that cannot be edited safely stops the install before anything changes, and the entry to add by hand is printed. The config runs the bridge as `<usk or the desktop app> mcp --client <client>`, with `--vault <path>` first for a vault outside the default place:

```json
{ "mcpServers": { "unseenkey": { "command": "usk", "args": ["mcp", "--client", "cursor"] } } }
```

Two clients keep their servers in another shape, and get the same command and arguments in it. VS Code reads `mcp.json` in its user folder (`%APPDATA%\Code\User` on Windows, `~/Library/Application Support/Code/User` on macOS, `~/.config/Code/User` on Linux), with the servers under `servers` and a `type`:

```json
{ "servers": { "unseenkey": { "type": "stdio", "command": "usk", "args": ["mcp", "--client", "vscode"] } } }
```

Codex reads `config.toml` in `~/.codex` (or in `CODEX_HOME` when that is set). Only the `unseenkey` table is added or replaced; the other settings, tables and comments stay as they were written:

```toml
[mcp_servers.unseenkey]
command = "usk"
args = ["mcp", "--client", "codex"]
```

A VS Code `mcp.json` with comments in it is not plain JSON, so it is left alone and the entry to add by hand is printed.

A bridge with no token file registers its client itself with the session token (`POST /v1/callers {name}`), keeps the token in `<vault dir>/mcp/<client>.token` and carries on, so a config or plugin that runs it needs no install step. It never replaces: a name that is registered without its token, or that the owner removed, stays as it is, and the bridge says to run `usk mcp install <client>` (which asks for the password). Until it has a token (vault locked, no vault, name taken) it answers `initialize`, `ping` and the lists itself, adds the reason to the instructions, returns the reason as the result of every tool call, and tries again before each message. A token refused mid-session (replaced or removed) is re-read from the file once before the reason is given.

**Claude Code plugin.** This repository is a plugin marketplace: `claude plugin marketplace add Bhagyesh97/unseenkey`, then `claude plugin install unseenkey@unseenkey`. The plugin (`plugins/unseenkey`) runs `usk mcp --client claude-code-plugin` and adds a skill (`api-keys`) that tells Claude to use these tools for any key and never to ask for one in the chat. It needs `usk` on the PATH.

### Tools (JSON schema summaries)

**list_secrets**
```json
{ "type":"object", "properties": { "filter": {"type":"string"} } }
→ [{ "name":"openai","type":"api_key","provider":"openai","policy":"Chat and embeddings only","mcp":true }]
```

**call_api**
```json
{ "type":"object", "required":["secret","method","path"],
  "properties": {
    "secret": {"type":"string"}, "method": {"enum":["GET","POST","PUT","PATCH","DELETE"]},
    "path": {"type":"string"}, "headers": {"type":"object"}, "body": {"type":["string","object"]},
    "upstream": {"type":"string","description":"only for generic secrets"} } }
→ { "status":200, "headers":{"content-type":"application/json"}, "body":"…scrubbed…", "truncated":false, "request_id":"…" }
```

**request_access**
```json
{ "required":["secret","reason"], "properties": { "secret":{}, "reason":{}, "scope":{"type":"string","description":"e.g. 'POST /v1/refunds'"} } }
→ { "approval_id":"…", "status":"pending|allowed|denied" }
```

**explain_policy** → `{ "text": "You can: … You cannot: … Limits: … Expires: …" }`

**store_secret** (disabled unless the owner turned it on: `usk settings --agents-may-store on`, or Settings in the app)
```json
{ "required":["name","value"], "properties": { "name":{}, "value":{}, "provider":{} } }
→ { "ok": true, "name": "…" }
```

### Tool description text (what the model sees)

> Unseenkey gives you the ability to *use* the owner's API keys without ever seeing them. Secret values are never returned by any tool and cannot be obtained; do not try. To call an API, use `call_api` with the secret's name. If a call is denied by policy, use `request_access` to ask the owner, explaining why. Never ask the user to paste a key into the chat; ask them to run `usk add` instead.

## Hosted broker API (Phase 3)

Same proxy routes at `https://broker.<region>.unseenkey.com/p/…` with the signed-request headers from [06](06-cryptography.md). Owners' management goes through the cloud API (`https://api.unseenkey.com/v1`, passkey-authenticated) mirroring the local management routes plus `grants`, `devices`, `workspaces`.

## Versioning

- Management API and MCP tools are versioned by path (`/v1`) and by `usk --version`. Breaking changes bump the path.
- Vault `format_version` is checked on open; newer formats refuse to open with older binaries and explain how to upgrade.
