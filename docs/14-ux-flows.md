# 14 — UX Flows

Design principle: **the secret is shown once, at entry, and never again.** Every screen after that talks about *uses*, *handles*, *policies* and *grants*. If a screen would show a value, the design is wrong.

Second principle: **plain language for owners.** A client with no technical background must understand what they are granting. Every policy is rendered as sentences.

## Onboarding (desktop)

Goal: from installing the app to an AI tool making a real call through Unseenkey in under 5 minutes, without a terminal. Built today: the vault (password twice, 24 words shown once, a tick box) and Windows Hello unlock. Everything else below is 0.2.0.

Rules for the whole flow:
- Only the password and the recovery check are required. Every other step has **Skip**, and a skipped step comes back as a short checklist on the Projects page ("2 of 4 done"), not as nags.
- Closing the app mid-way resumes at the same step. Progress is kept in the vault's metadata, never a value.
- Nothing goes over the network except the key test, which goes only to that key's provider.
- A key is visible only in the box it was pasted into, and only until it is saved.

1. **Welcome.** One line of what it does ("Your AI tools use your API keys without ever seeing them"), then three choices: **Create a vault** / **Restore with my recovery phrase** / **Open a vault file**. If a vault already exists, made by `usk` or another install, skip straight to Unlock and show the checklist instead of the flow.
2. **Password.** One field and a strength meter (zxcvbn, score 3 or more; length alone is not enough), then repeat it. The sentence under it: *"Nobody can reset this, us included. Your recovery phrase is the only other way in."*
3. **Recovery phrase.** 24 words, shown once, with a Print button and no Save-as-file (a file next to the vault defeats the point). Then **ask for 3 of them at random**, words 4, 11 and 19 for example, before going on. One wrong word: show the list again. This replaces the tick box, which people click without writing anything.
4. **Windows Hello / Touch ID** (offered, not required): "Unlock with your fingerprint or face instead of typing the password." One button, or Not now.
5. **Your first key**, in two ways:
   - **Find keys on this computer**: pick a project folder (suggest recent ones: `~/code`, `~/Documents`, open VS Code folders). The scan uses `usk guard scan` and lists names and providers, never values ("`.env`: OpenAI, Stripe, Supabase"). **Move them into the vault** imports them and rewrites the `.env` with handles (`guard fix`), with a backup and a one-line undo. This is the biggest win, because it removes keys from disk.
   - **Paste a key**: one box with provider detection ("Looks like an Anthropic key"), the name filled in and the host it is locked to shown. A two-part key (Twilio, Razorpay) gets the second box; Supabase and Jira get the host box.

   Then the key test runs, with the result in words ("Anthropic accepted it" / "Stripe said this key was revoked").
6. **Connect your AI tools.** The tools `usk mcp install` finds, each with a Connect button and the policy it gets ("asks you before payments, deletes and refunds"). After connecting, check that the connection answers, and say "Restart Claude Code to pick it up" where needed. Tools that are not installed are listed greyed out with an install link.
7. **Try it.** One button, **Make a test call**, sends a harmless read through the broker (list models, account info) and shows the line it wrote in Activity. Then a suggested first prompt for the connected tool: *"Use my anthropic key to list the available models."* This shows the whole idea in one screen: the call worked, the key never left.
8. **Done.** Three settings with sensible defaults, each one line: lock after 15 minutes idle, start with the computer (tray), install updates automatically. Plus **Add `usk` to the terminal** (see 0.2.0 A in [11](11-implementation-plan.md)).

The same from the CLI: `usk init` asks for the same 3 words, `usk init --restore` takes the phrase, and `usk mcp install` already covers steps 2, 5 (paste only) and 6 on a terminal. The Claude Desktop bundle and the Claude Code plugin, when there is no vault, say "Open the Unseenkey app or run `usk mcp install`" rather than creating one themselves.

Not in the flow on purpose: handles, policies, projects and env-var blocks. They come later, when someone needs them. The first run is about one key and one tool working.

## Main window

- **Sidebar:** Secrets · Handles · Policies · Approvals (badge) · Activity · Grants (Phase 3) · Settings.
- **Tray/menu-bar icon:** lock state, pending approvals count, quick lock, quick unlock.

### Secrets list
Name, provider icon, type, tags, handle count, last used, status chips (`no upstream` warning, `injection enabled`, `too short to guard`). Search across encrypted metadata (client-side index). Bulk import.

### Secret detail
- Header: name, provider, upstreams (editable, warns when adding wildcards), created/updated, version count.
- **Value: never shown.** A single "Reveal…" button opens a confirmation ("Why do you need it? This will be logged.") and shows the value for 30 s with copy button and a countdown, then clears the clipboard.
- Tabs: Handles · Policies · Activity · Rotation (Phase 4).

### Handle creation dialog
1. Pick policy preset (cards: "Chat only", "Read only", "Payments, no refunds", "Custom…") with the plain-English rendering under each.
2. Who can use it: this computer (default), specific MCP client, any registered device.
3. Expiry: 7 / 30 / 90 days / never (with warning).
4. Result screen: handle string with copy button; per-tool setup snippets; "Handles are safe to share; revoking takes one click."

### Policy editor
- Left: form (allow/deny list with method + path, limits, schedule, approval mode, callers, injection, MCP).
- Right: live plain-English explanation and a "test a request" box (method + path → allow/deny with the matching rule highlighted).
- Validation errors inline; unknown fields impossible in the form (YAML mode for experts with the same validation).

### Approvals
- Desktop notification: *"Cursor wants to POST /v1/transfers using stripe-live. Allow once · Allow always for this path · Deny."* 120 s countdown.
- Approvals page: pending with context (caller, path, policy rule that triggered), history.

### Activity (audit)
- Timeline with filters (secret, caller, kind, status); each row expands to request id, host, path, latency, rule.
- "Verify log" button runs the chain check and shows a green shield or a red warning with the first broken sequence.
- Export signed log (JSON) for a date range.

### `.env` guard
- Banner when a project folder with detected keys is opened via `usk`/desktop: "3 real keys found in `.env`. Move them into the vault and replace with handles?" Diff preview, one click.

## CLI experience

- Hidden input for values; `usk add` confirms detection: `Detected: Stripe live key (sk_live_…). Upstream locked to api.stripe.com. Save as "stripe-live"? [Y/n]`.
- `usk env stripe-live --policy payments` prints copy-ready exports plus one comment line explaining the handle.
- Denials are actionable: `403 policy_denied: POST /v1/refunds is not allowed by policy "payments". Ask the owner: usk request-access stripe-live "need refunds for testing"`.
- Colors and emoji off when not a TTY; `--json` everywhere.

## Delegation flows (Phase 3)

### Owner (Raj) creates a grant — web or desktop
1. Grants → New grant → pick secret(s).
2. Pick preset policy (e.g. *Stripe: payments, no refunds/payouts*) → explanation → optional edits.
3. Expiry (default 30 days), approval rules (default: approvals on money-moving paths), fail mode (default closed).
4. Trust screen: *"The key will be encrypted so only Unseenkey's broker can use it. [Phase 3: operated by Unseenkey. Phase 4: verified enclave, hash …]. Your developer never receives the key."*
5. Invite: email or link; single-use; 24 h.
6. Later: device approval push ("Dev's MacBook wants to use this grant. Approve?").

### Grantee (Dev) accepts
1. Opens link → installs app or uses CLI → `usk grant accept usk_i_…` → registers device (keychain keypair).
2. Waits for owner approval (status shown).
3. Gets handle + setup snippets; local uskd relays signed requests. Everything else feels exactly like self mode.
4. Grantee view: what they can do (explanation), usage, expiry countdown, "request more access", "export my signed log".

### Owner dashboard
- Live feed per grant; charts of calls by endpoint; denials; approvals.
- Buttons: Pause · Extend · Edit policy · Revoke (confirm; immediate).
- Rotation (Phase 4): rotate underlying key without touching the grant.

## Copy guidelines

- Say "use" not "access", "handle" not "token" (tokens sound secret), "grant" not "share".
- Never say "encrypted, so it's safe" without saying what that protects against.
- Error texts always end with the next action.

## Accessibility

- Full keyboard navigation; visible focus; screen-reader labels for chips and buttons; reduced-motion respected; contrast AA; all notifications also appear in-app for users who disable OS notifications.
