# 16 — Team server (proposal)

**Status (2026-12-18): proposed, nothing built.** The decision record is [D-30](02-brainstorm-and-decisions.md#d-30-team-server-before-the-hosted-cloud). Work does not start before the delegation interviews in [D-25](02-brainstorm-and-decisions.md#d-25-positioning-and-roadmap-shifts) say there is a buyer. Statements about today's code were read from the source on that date; the open items taken from earlier reviews are marked and need checking again before anyone fixes them.

## The problem

Unseenkey today is self mode only. The broker listens on `127.0.0.1`, knows one owner, and that owner unlocks it. This covers one person and the AI tools on their machine.

It does not cover the case the product is named for:

- **A hired developer.** Their machine cannot reach the owner's broker. Putting a vault on the developer's machine fails, because whoever can unlock a vault can reveal what is in it.
- **A team.** Five people who share a Stripe key each need their own handle, their own limits and their own line in the log.
- **Agents that do not run on a laptop.** A cloud agent or a CI job has no loopback broker to talk to.

All three need the same thing: a broker that the user of the key does not control ([D-03](02-brainstorm-and-decisions.md#d-03-two-trust-modes)).

## The proposal

One product, two ways to run the same broker.

| | Personal | Team server |
|---|---|---|
| Trust mode (see [00](00-README.md)) | Self | Delegation |
| Who it serves | One person and their agents | A company, an agency, or an owner and the people they hire |
| Where the broker runs | The user's machine, loopback only | A server the owner or the team runs, reached over TLS |
| Who unlocks | The user | An admin, or the server itself at start |
| What a user of a key holds | A handle | A handle and a device key; no vault, no password |
| State | Built (0.1.x) | This document |

The team server is the "bring-your-own-broker" mode in [05](05-architecture.md#deployment-modes), moved to the front of Phase 3. A cloud that Unseenkey runs comes after it, as the same server operated for the customer.

**Why the owner's server comes before our cloud:**

1. **Trust.** Unseenkey has one maintainer and no external audit. It should not hold other people's live keys on its own machines yet. On the owner's server, no key reaches the project.
2. **Less to build.** The hosted design in [11](11-implementation-plan.md) (M3.2) needs accounts and sync (M3.1), grant envelopes, a key service and a multi-region broker first. A single server needs none of them.
3. **It is the same code.** The request pipeline is already shared between local and hosted ([07](07-broker-and-policy.md)). Running the server for customers later adds operations, not a second product.

## How it works

```
Owner / admin                    Team server                       Member (developer, agent)
  usk server init                  vault (same file format)
  usk add stripe  ── TLS ───────▶  key encrypted into the vault
  usk grant create stripe
      --to dev@x --policy payments --expires 30d
                                   grant + invite  ─────────────▶  usk grant accept <invite>
                                                                    device key made, stays in
  approve the device  ◀──────────  device waits for approval        the OS keychain
                                                                   SDK ─▶ local uskd (relay)
                                   verify signature, grant,  ◀────  signed request, handle
                                   policy; add the real key
                                   ─▶ provider ─▶ scrub ─▶ log ──▶  response without the key
```

1. **The key lives in the server's vault.** The owner adds it from their own machine over TLS, at the same hidden prompt as today. The vault file, the record encryption and the audit log are the ones in [06](06-cryptography.md) and [08](08-data-model.md).
2. **A grant names a member, a key, a policy and an expiry.** It is the `grant` record already in the data model.
3. **A member joins with an invite.** `usk grant accept` makes an Ed25519 key pair on their device and registers the public half. An admin approves the device after comparing a short fingerprint.
4. **Every request is signed by the device**, with the headers in [06](06-cryptography.md#callers-and-request-signing-delegation-mode): handle, device, time, nonce, signature. A handle copied into a chat or a commit does nothing without the device key.
5. **The member's SDK does not change.** Their local `uskd` runs in relay mode: the SDK points at `127.0.0.1` with a handle, and the relay signs the request and sends it to the team server. A relay holds no vault.
6. **A cloud agent or CI job is a service caller.** It has a device key in a file or a secret store and signs requests itself, with no relay.
7. **The server runs the existing pipeline**: host lock, policy, limits, approvals, key injection, response scrubbing, audit entry before the response.

## What a member can and cannot do

| A member can | A member cannot |
|---|---|
| Call the provider within the grant's policy, limits and expiry | Read the key: the server has no reveal route for a grant |
| See which keys they were granted, and the policy in plain English | Get the key into their own process: `usk run --with` is refused for a grant |
| Export the signed log of their own grant | Send the key to another host: each key is locked to its provider's hosts |
| Ask for more access (`request_access`), which an admin decides | Approve their own request, or see other members' grants |

Roles are the three in [03](03-product-spec.md): **owner** (everything, including removing admins and reading recovery material), **admin** (keys, grants, members, approvals), **member** (use only).

## Unlocking a server

A laptop locks after 15 minutes and a person unlocks it. A server has to answer at 3 a.m. after a restart. The vault header already carries *device wraps* ([D-28](02-brainstorm-and-decisions.md#d-28-device-unlock-through-native-credentials-not-webauthn-prf)): the vault key wrapped under a key that some credential produces. The server adds new kinds of wrap.

| Method | How | Who can read the keys | Use it when |
|---|---|---|---|
| **Admin unlock** (default) | After each start an admin runs `usk server unlock` and types the password; it travels over TLS | Whoever is root on the running server | The server restarts rarely and an admin is reachable |
| **Key file** | The wrap key is in a file the service manager hands over (systemd credential, Docker secret) | Root on the server, and anyone with the disk and that file | Small teams on one machine |
| **Cloud KMS** | The wrap key is decrypted by AWS, Google or Azure KMS under the server's role | Root on the server, and whoever controls that role | The server runs in a cloud account |

Idle locking is off on a server by default. An admin can lock it at any time, and a canary or an incident response can still lock it.

In every row, whoever is root on the running server can read keys from its memory. This is the owner's own server, so it is the owner's own risk, and the documentation and the admin screen must say so.

## Approvals and the admin's view

- The desktop app gains "Connect to a team server". Connected as an admin, it shows members, devices, grants, live use, and approval prompts.
- `usk` gains a server context (`usk --server acme grant ls`), so everything the app does can be scripted.
- Approvals reach whichever admins are connected. Approvals on a phone are later work (Open-5).
- Revoking or pausing a grant takes effect on the next request, because one process holds the state.

## What changes in the code

| Area | Today | Team server |
|---|---|---|
| Listener | Refuses any address but loopback (`crates/daemon/src/server.rs`) | A separate server mode that listens with TLS; personal mode keeps its refusal |
| Who is calling | One session token in a file, plus an owner token after a password check | Accounts, roles and registered devices; every request signed |
| Handles | Bound to the vault | Bound to a grant and a device |
| Unlock | Password, recovery phrase, Windows Hello | Adds admin unlock over TLS, key file, KMS |
| Injection (`usk run --with`) | Allowed for the owner, audited | Refused for a grant |
| Client | `usk` and the app talk to the local daemon | Add relay mode, `usk grant accept`, and a server context |
| Log | One chain, read by its owner | Signed by the server; each member can export their grant's entries |
| Packaging | Installers for desktops | A Linux server binary, a container image and a systemd unit |

The policy engine, the presets, the adapters (AWS re-signing, OAuth2 refresh, Google service accounts), scrubbing and the log format are reused as they are.

## Threats that are new

The full treatment belongs in [04](04-threat-model.md) when this is built. These are the ones that shape the design.

| Threat | Answer | What remains |
|---|---|---|
| A member wants the plaintext | No reveal or injection for grants; host lock; responses scrubbed, compressed ones too | A provider endpoint that echoes credentials in a form the scrubber does not know |
| A member misuses the key within the policy | Presets that separate safe from dangerous calls, limits, approvals on risky calls, expiry | Damage inside what the policy allows. A policy is the limit, so the owner must choose it with care |
| A handle leaks | Useless without the device key; revoke the grant | None |
| A member's device is stolen or infected | The device key is in the OS keychain; an admin removes the device | Use within policy until someone notices. Limits bound it |
| Someone on the network | TLS, signed requests, time window and nonce against replay | None |
| Anyone can now send bytes to the broker | Size and rate limits before authentication; a small parser surface; fuzzing | A network service is a larger target than a loopback one |
| The server is asked to call an internal address | Keys are host-locked by an admin; the server refuses private, loopback and link-local addresses after DNS resolution unless an admin allows one | A provider host an admin allowed by mistake |
| An admin account is taken over | Destructive and loosening actions need a fresh check, as the owner token does today; every admin action is logged | An attacker with an admin's device and password |
| The server host is compromised | Nothing in software stops root on the host | Stated plainly to the owner. Attested enclaves (Phase 4) are the only answer |

## What it does not do

- It does not stop a member misusing the key **inside** the policy, and it does not hide what the provider returns. A developer with `stripe:read-only` can read the customer list.
- It does not proxy what is not HTTP: database connection strings, SSH keys, SMTP passwords.
- It is one server with one SQLite file. There is no clustering or failover in this proposal; if the server is down, calls fail closed.
- It does not sync a personal vault between devices. That stays in M3.1.

## Before any of it: what a network listener requires

These open items were acceptable for a loopback daemon and are not for a server. They come from the reviews of 2026-10-30 and 2026-11-17 and must be checked against the code again first.

- Requests are buffered (up to 32 MiB) before authentication.
- The audit log is unbounded and loaded whole at unlock.
- No handling of SIGTERM, so a stop can cut a request and its log entry.
- No backup or export command, and no rekey or recovery-phrase rotation.
- No authenticated vault header, so a rolled-back vault file is not detected.
- No fuzz targets for the request parsers.

## Build order

Each step ends in something that can be shown.

| Step | What | Done when |
|---|---|---|
| 0 | **Gate.** Ten delegation interviews, the gate set in [D-25](02-brainstorm-and-decisions.md#d-25-positioning-and-roadmap-shifts) | The interviews name a first buyer and what they would use it for |
| 1 | **Hardening** from the list above | Each item has a failing test first, then a fix |
| 2 | **Server skeleton.** Server mode with TLS, first-admin setup, admin unlock, add a key over TLS, register a device, signed requests through the existing pipeline | From a second machine, a signed request reaches a provider's test API; no route returns the key |
| 3 | **Relay and join.** `usk grant accept`, relay mode in `uskd`, `usk env` and MCP tools for granted keys | An unchanged SDK on the member's machine works through the server |
| 4 | **Grants and members.** Invites, roles, create, pause, revoke, expire; per-grant log export | The Raj and Dev scenario in [03](03-product-spec.md) passes; a revoke stops the next request |
| 5 | **Admin experience.** The app connects to a server; approvals; live use | An admin approves a risky call from the app while a member waits |
| 6 | **Operations.** Key-file and KMS unlock, backup and restore, container image, upgrade steps, a health endpoint | A server restarts unattended and is restored from a backup on a clean machine |
| 7 | **External test.** A penetration test of the server | The report is published with the fixes |

Steps 1 to 6 are roughly three to four months for one person. That is an estimate, not a measurement. Until step 7 is done, the server carries the same notice as the rest of the project: use it with keys you can rotate.

## Open questions

1. **Licence.** The README says the daemon is Apache-2.0 and that cloud services will be AGPL-3.0. Proposed: the server mode is a separate crate and binary under AGPL-3.0 on top of the Apache-2.0 core, free to run for yourself. The owner decides.
2. **TLS.** Terminate in the server with certificate files, or require a reverse proxy in front. Proposed: in the server, with a documented reverse-proxy setup as the alternative.
3. **Web dashboard.** Admin work is in the desktop app and the CLI in this proposal. A browser dashboard for owners who install nothing is in the original Phase 3 plan and may be what a non-technical owner needs; the interviews should answer it.
4. **Our cloud later.** One server per customer with a KMS wrap is the short path, and the owner then trusts the operator ([D-14](02-brainstorm-and-decisions.md#d-14-zero-knowledge-vs-the-broker)). The alternative is a hosted service that holds grants, policies and logs but never a key, with the key staying on a broker the owner runs. Decide when the team server has users.
5. **Importers.** A team that already keeps keys in another vault will ask the server to read from it instead of holding a copy ([D-24](02-brainstorm-and-decisions.md#d-24-interoperability-sources-importers-sandboxes)).
6. **What comes after 0.2.0.** CLI logins ([15](15-cli-logins.md)) were moved out of 0.2.0 on 2026-12-24. If the interviews pass, the team server is the next large piece of work in their place.
