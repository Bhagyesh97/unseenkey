//! Shared daemon state.

use std::collections::{HashMap, VecDeque};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, oneshot, watch, Mutex};
use unseenkey_core::broker::adapters;
use unseenkey_core::broker::scrub::{Guarded, Scrubber};
use unseenkey_core::crypto::hash::Digest;
use unseenkey_core::ids::Id;
use unseenkey_core::policy::Usage;
use unseenkey_core::presets::{self, Auth};
use unseenkey_core::storage::sqlite::SqliteStorage;
use unseenkey_core::time::SystemClock;
use unseenkey_core::vault::{OwnerSettings, SecretKind, Vault, VaultError};

use crate::api::ApiError;

/// The vault type the daemon holds.
pub type DaemonVault = Vault<SqliteStorage, SystemClock>;

/// Process-wide copy of the scrubber for the log writer, which exists before
/// any [`AppState`] does.
static REDACTOR: OnceLock<RwLock<Scrubber>> = OnceLock::new();

fn redactor_cell() -> &'static RwLock<Scrubber> {
    REDACTOR.get_or_init(|| RwLock::new(Scrubber::empty()))
}

/// Replace the process-wide redactor.
pub fn set_redactor(s: Scrubber) {
    *redactor_cell().write().unwrap_or_else(|e| e.into_inner()) = s;
}

/// Scrub `data` with the process-wide redactor.
pub fn redact(data: &[u8]) -> Vec<u8> {
    redactor_cell()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .scrub(data)
        .0
}

/// Events pushed to `/v1/events` subscribers. Never carry secret material.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Event {
    /// The vault was unlocked.
    Unlocked,
    /// The vault was locked (`reason`: `request`, `idle`, `shutdown`).
    Locked {
        /// Why.
        reason: &'static str,
    },
    /// A project was created, updated or deleted.
    ProjectChanged {
        /// Project id (hex).
        id: String,
        /// `created`, `updated`, `deleted`.
        change: &'static str,
    },
    /// A secret was created, updated or deleted.
    SecretChanged {
        /// Secret id (hex).
        id: String,
        /// `created`, `updated`, `deleted`.
        change: &'static str,
    },
    /// An AI tool (MCP client) was registered, replaced or removed.
    CallerChanged {
        /// Client name, e.g. `cursor`.
        name: String,
        /// `registered`, `replaced`, `removed`.
        change: &'static str,
    },
    /// A value was revealed.
    Revealed {
        /// Secret id (hex).
        id: String,
    },
    /// A handle was used through the broker.
    Use {
        /// Secret name.
        secret: String,
        /// Handle label.
        label: String,
        /// Upstream status.
        status: u16,
    },
    /// The egress guard blocked a request.
    EgressBlocked {
        /// Secret whose handle was used.
        secret: String,
        /// Names of the secrets found in the request.
        leaked: Vec<String>,
    },
    /// A request or access request is waiting for the owner.
    ApprovalRequested {
        /// Approval id (hex).
        id: String,
        /// Handle label.
        label: String,
        /// Secret name.
        secret: String,
        /// Caller identity.
        caller: String,
        /// Method (empty for access requests).
        method: String,
        /// Path or scope.
        path: String,
        /// What is being asked.
        scope: String,
    },
    /// An approval was decided.
    ApprovalDecided {
        /// Approval id (hex).
        id: String,
        /// Allowed?
        allowed: bool,
    },
    /// A handle behaved unusually, or a canary was used.
    Anomaly {
        /// Handle id (hex).
        id: String,
        /// Handle label.
        label: String,
        /// Secret name.
        secret: String,
        /// `denial_burst` or `canary`.
        kind: String,
        /// One sentence for the owner.
        detail: String,
        /// What was done: `alert`, `throttle`, `approve`, `pause`, `lock`.
        response: &'static str,
    },
}

/// Policy refusals on one handle this many times within
/// [`DENIAL_BURST_WINDOW`] are an incident: a tool probing for what it may do.
pub const DENIAL_BURST_THRESHOLD: usize = 10;
/// The window for [`DENIAL_BURST_THRESHOLD`].
pub const DENIAL_BURST_WINDOW: Duration = Duration::from_secs(60);
/// After an incident on a handle, no second one is raised for this long
/// (the owner's resume clears it).
pub const ANOMALY_COOLDOWN: Duration = Duration::from_secs(60 * 60);
/// Requests a minute a throttled handle still gets.
pub const THROTTLE_PER_MINUTE: u32 = 6;

/// Policy refusals for one handle, for the burst detector.
#[derive(Debug, Default)]
pub struct DenialWindow {
    times: VecDeque<Instant>,
    last_incident: Option<Instant>,
}

/// A request parked until the owner decides.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PendingApproval {
    /// Id (hex in JSON).
    pub id: Id,
    /// `request` (a proxied call is waiting) or `access` (MCP `request_access`).
    pub kind: String,
    /// Handle.
    pub handle_id: Id,
    /// Handle label.
    pub label: String,
    /// Secret name.
    pub secret: String,
    /// Caller identity.
    pub caller: String,
    /// Method (empty for access requests).
    pub method: String,
    /// Host (empty for access requests).
    pub host: String,
    /// Path (empty for access requests).
    pub path: String,
    /// Human description of what approval covers.
    pub scope: String,
    /// Rule text remembered when the owner answers "always".
    pub remember_key: Option<String>,
    /// Unix ms.
    pub created_at: i64,
    /// Unix ms after which the request gives up.
    pub expires_at: i64,
}

/// Pending approvals, parked until the owner decides or they time out.
#[derive(Default)]
pub struct Approvals {
    pending: std::collections::HashMap<Id, (PendingApproval, oneshot::Sender<(bool, bool)>)>,
}

/// Sliding request counters for one handle.
#[derive(Debug, Default)]
pub struct UsageWindow {
    minute: VecDeque<Instant>,
    day: VecDeque<Instant>,
    /// Requests let through the limits whose use the vault has not counted
    /// yet (see [`UseReservation`]). They are in `minute` and `day` already.
    in_flight: u32,
}

/// How the audit log has fared since the daemon started.
#[derive(Debug, Default)]
pub struct AuditHealth {
    /// Events that could not be written.
    lost: std::sync::atomic::AtomicU64,
    /// Of those, the ones the log does not mention yet.
    gap: std::sync::atomic::AtomicU64,
}

/// Every handle's counters, and how often they were rebuilt from the log.
#[derive(Debug, Default)]
pub struct UsageMap {
    windows: HashMap<Id, UsageWindow>,
    /// Goes up with each [`AppState::seed_usage`]: a reservation made before
    /// a rebuild is no longer in the windows.
    epoch: u64,
}

/// One request's place under its handle's limits, taken in the same critical
/// section that judged them (phase 1 of the broker, under the vault lock), so
/// requests arriving together are counted one by one. Dropped without
/// [`UseReservation::keep`] (refused later, approval denied, caller gone), the
/// place is given back: a request that was never sent uses up no limit.
pub struct UseReservation {
    state: std::sync::Arc<AppState>,
    handle: Id,
    at: Instant,
    epoch: u64,
    kept: bool,
}

impl UseReservation {
    /// The request is going out and the vault has counted it
    /// (`Vault::touch_handle`). Hold the vault lock when calling this, so the
    /// vault's count and this one change hands in one step.
    pub fn keep(mut self) {
        self.kept = true;
        let mut map = self.state.usage_map();
        let rebuilt = map.epoch != self.epoch;
        let w = map.windows.entry(self.handle).or_default();
        if rebuilt {
            // The windows were rebuilt from the log while this request waited
            // (a lock and an unlock); the log did not hold it yet.
            let now = Instant::now();
            w.minute.push_back(now);
            w.day.push_back(now);
        } else {
            w.in_flight = w.in_flight.saturating_sub(1);
        }
    }
}

impl Drop for UseReservation {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        let mut map = self.state.usage_map();
        if map.epoch != self.epoch {
            return;
        }
        if let Some(w) = map.windows.get_mut(&self.handle) {
            w.in_flight = w.in_flight.saturating_sub(1);
            for q in [&mut w.minute, &mut w.day] {
                if let Some(i) = q.iter().rposition(|t| *t == self.at) {
                    q.remove(i);
                }
            }
        }
    }
}

impl UsageWindow {
    /// A window rebuilt from audit timestamps (Unix ms, oldest first), as it
    /// would look had the daemon counted those requests itself at `now`.
    fn seeded(uses: &[i64], now_ms: i64, now: Instant) -> Self {
        let mut w = Self::default();
        for &ts in uses {
            let age = Duration::from_millis((now_ms - ts).max(0) as u64);
            let at = now.checked_sub(age).unwrap_or(now);
            if age < Duration::from_secs(60) {
                w.minute.push_back(at);
            }
            if age < Duration::from_secs(86_400) {
                w.day.push_back(at);
            }
        }
        w
    }

    fn prune(&mut self, now: Instant) {
        while self
            .minute
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            self.minute.pop_front();
        }
        while self
            .day
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(86_400))
        {
            self.day.pop_front();
        }
    }
}

/// Everything handlers share.
pub struct AppState {
    /// The vault, locked or unlocked.
    pub vault: Mutex<DaemonVault>,
    /// The stay-ready unlock (see [`crate::ready`]).
    pub ready: crate::ready::Ready,
    /// Hash of the session token.
    pub token_hash: Digest,
    /// Hashes of the owner tokens issued since the last lock. An owner token
    /// is handed out only against the password or a device unlock, lives in
    /// the client's memory (never on disk) and is what the routes that
    /// reveal a value, approve a request or widen access ask for. The
    /// session token in `daemon.token` is readable by any program running as
    /// the user, and must not be enough for those.
    pub owner_tokens: RwLock<Vec<Digest>>,
    /// `Host` header values we accept (`127.0.0.1:port`, `localhost:port`, `[::1]:port`).
    pub allowed_hosts: std::collections::HashSet<String>,
    /// Last authenticated or brokered request, for idle locking.
    pub last_activity: Mutex<Instant>,
    /// Recent unlock attempts, for rate limiting.
    pub unlock_attempts: Mutex<Vec<Instant>>,
    /// Event broadcaster.
    pub events: broadcast::Sender<Event>,
    /// Daemon start time.
    pub started: Instant,
    /// What the daemon was started with (flags, environment, `config.toml`).
    /// In force until the first unlock, and taken over by a vault that has no
    /// settings of its own yet. After that the vault's record decides; see
    /// [`AppState::apply_settings`].
    pub seed_settings: OwnerSettings,
    /// Idle lock timeout; zero disables.
    pub idle_lock_secs: std::sync::atomic::AtomicU64,
    /// The care level as `Care as u8` (see [`AppState::care`]).
    pub care: std::sync::atomic::AtomicU8,
    /// Lock when the machine goes to sleep.
    pub lock_on_sleep: std::sync::atomic::AtomicBool,
    /// Lock when the screen is locked.
    pub lock_on_session_lock: std::sync::atomic::AtomicBool,
    /// Whether the sleep and screen-lock watchers are running.
    pub lock_watch_started: std::sync::atomic::AtomicBool,
    /// Becomes `true` once a shutdown was requested (API or signal).
    pub shutdown: watch::Sender<bool>,
    /// Secret values to guard, rebuilt on unlock and on secret changes.
    pub scrubber: RwLock<Scrubber>,
    /// Per-handle sliding windows. Never held across an await.
    pub usage: std::sync::Mutex<UsageMap>,
    /// Audit events that could not be written (see [`AppState::audit_note`]).
    pub audit_health: AuditHealth,
    /// Per-handle policy refusals, for the burst detector.
    pub denials: Mutex<HashMap<Id, DenialWindow>>,
    /// Outbound HTTP client (rustls, no redirects).
    pub http: reqwest::Client,
    /// Logical host → origin to actually connect to (tests, staging).
    pub upstream_overrides: HashMap<String, String>,
    /// `http://127.0.0.1:<port>`, for setup snippets.
    pub base_url: String,
    /// Parked requests and remembered decisions.
    pub approvals: Mutex<Approvals>,
    /// Registered MCP clients.
    pub callers: crate::callers::Callers,
    /// Whether the MCP `store_secret` tool is enabled (see
    /// [`AppState::mcp_allow_store`]).
    pub mcp_allow_store: std::sync::atomic::AtomicBool,
    /// OAuth access tokens held for `oauth2_client` secrets. Memory only.
    pub oauth: Mutex<crate::oauth::TokenCache>,
    /// The same tokens for the scrubber: (`<secret>.access_token`, value).
    pub live_tokens: RwLock<Vec<(String, unseenkey_core::crypto::SecretBytes)>>,
    /// Values replaced or removed since the last unlock: a call already out may
    /// still bring them back. Guarded until the vault locks.
    pub retired: RwLock<Vec<(String, unseenkey_core::crypto::SecretBytes)>>,
    /// Requests on their way out: the log's record of each, should no answer
    /// ever come back to write the usual one.
    pub requests_out: std::sync::Mutex<HashMap<u64, serde_json::Value>>,
    /// The key for the next entry in `requests_out`.
    pub next_request: std::sync::atomic::AtomicU64,
}

/// At most this many values are kept guarded after being replaced.
const MAX_RETIRED: usize = 64;
/// A request on its way out. Dropped with its answer unrecorded (the caller left,
/// so the handler was cancelled), it says so in the log.
pub struct RequestOut {
    state: std::sync::Arc<AppState>,
    id: u64,
}

impl RequestOut {
    /// The answer is about to be recorded. Hold the vault lock when calling this:
    /// a lock either happens after, or has already logged the request.
    pub fn answered(self) {
        self.state.take_request(self.id);
        // Nothing left for `drop` to find.
    }
}

impl Drop for RequestOut {
    fn drop(&mut self) {
        let Some(mut event) = self.state.take_request(self.id) else {
            return;
        };
        event["why"] = serde_json::json!("caller_left");
        let state = self.state.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let mut vault = state.vault.lock().await;
                if !vault.is_locked() {
                    state.audit_note(
                        &mut vault,
                        unseenkey_core::audit::kinds::USE_UNFINISHED,
                        event,
                    );
                }
            });
        }
    }
}

/// What the scrubber guards for one secret: (name, value) pairs.
fn guarded_values(
    meta: &unseenkey_core::vault::SecretMeta,
    r: unseenkey_core::vault::Revealed,
    out: &mut Vec<(String, unseenkey_core::crypto::SecretBytes)>,
) {
    // The pair as it goes in a Basic header, should a provider echo it.
    let preset = meta.provider.as_deref().and_then(presets::get);
    if let Some(Auth::Basic { username, .. }) = preset.map(|p| &p.auth) {
        if let Ok(pair) = adapters::basic_credentials(username.as_deref(), &r) {
            out.push((format!("{}.basic", meta.name), pair));
        }
    }
    // A key file is guarded through its private key; what else it holds (an
    // email, a project id) is no secret. Not every stored one has the field: an
    // older version and MCP's store_secret did not write it.
    if meta.kind != SecretKind::GcpServiceAccount {
        out.push((meta.name.clone(), r.value));
    } else if !r.fields.contains_key("private_key") {
        out.push(key_file_guard(&meta.name, &r));
    }
    for (k, v) in r.fields {
        let open = match k.as_str() {
            // An account id or an email: providers put it in their answers and
            // paths, and it opens nothing by itself. Unless it does not look like
            // one: then the parts were pasted the wrong way round.
            "username" => !preset.is_some_and(|p| {
                std::str::from_utf8(v.expose()).map_or(true, |u| p.username_suspect(u))
            }),
            // Requests legitimately hold scopes and token URLs.
            "scope" | "token_url" => true,
            _ => false,
        };
        if !open {
            out.push((format!("{}.{k}", meta.name), v));
        }
    }
}

/// What to guard for a key file with no `private_key` field: the key inside it,
/// or the whole file when it cannot be read as one.
fn key_file_guard(
    name: &str,
    r: &unseenkey_core::vault::Revealed,
) -> (String, unseenkey_core::crypto::SecretBytes) {
    match adapters::service_account(r) {
        Ok(account) => (
            format!("{name}.private_key"),
            unseenkey_core::crypto::SecretBytes::from_slice(account.private_key.as_bytes()),
        ),
        Err(_) => (name.to_string(), r.value.clone()),
    }
}

impl AppState {
    /// Lock the vault if it is unlocked: audit with `reason`, drop keys, clear
    /// the scrubber, notify subscribers. Shared by the API, the idle timer and
    /// the OS hooks. Returns whether anything changed.
    pub async fn lock_vault(&self, reason: &'static str) -> bool {
        // The owner said lock, or an incident did: with the stay-ready mode on
        // the vault must not open itself again. The idle, sleep and screen
        // locks only clear the keys from memory until the next use.
        if matches!(reason, "request" | "canary" | "anomaly") {
            self.ready.hold();
        }
        // A sign-in under way gets a moment to finish, so a refresh token the
        // provider just rotated is saved rather than lost. Not longer: locking
        // must not wait on someone else's server. A later one finds the vault
        // locked and keeps nothing. A lock for an incident does not wait at all:
        // every moment unlocked is another request with real keys.
        let sign_in = if matches!(reason, "canary" | "anomaly") {
            self.oauth.try_lock().ok()
        } else {
            tokio::time::timeout(std::time::Duration::from_secs(3), self.oauth.lock())
                .await
                .ok()
        };
        {
            let mut v = self.vault.lock().await;
            if v.is_locked() {
                return false;
            }
            self.log_requests_out(&mut v, "locked");
            self.audit_note(
                &mut v,
                unseenkey_core::audit::kinds::LOCK,
                serde_json::json!({ "reason": reason }),
            );
            v.lock();
        }
        self.clear_scrubber();
        self.live_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.retired
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.owner_tokens
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        match sign_in {
            Some(mut cache) => cache.clear(),
            None => self.oauth.lock().await.clear(),
        }
        self.emit(Event::Locked { reason });
        tracing::info!(reason, "vault locked");
        true
    }

    /// Issue an owner token. The caller has just proved it knows the password
    /// or holds the device credential. Only the hash is kept.
    pub fn issue_owner_token(&self) -> String {
        let plain = crate::token::owner_token();
        let mut held = self.owner_tokens.write().unwrap_or_else(|e| e.into_inner());
        // Bounded: a client that keeps confirming does not grow this without end.
        if held.len() >= 32 {
            held.remove(0);
        }
        held.push(unseenkey_core::crypto::hash::handle_hash(plain.as_bytes()));
        plain
    }

    /// Is `presented` an owner token issued since the last lock?
    pub fn owner_token_valid(&self, presented: &str) -> bool {
        if !crate::token::is_owner_token_shaped(presented) {
            return false;
        }
        let hash = unseenkey_core::crypto::hash::handle_hash(presented.as_bytes());
        let held = self.owner_tokens.read().unwrap_or_else(|e| e.into_inner());
        let mut found = false;
        for h in held.iter() {
            found |= unseenkey_core::crypto::hash::digest_eq(h, &hash);
        }
        found
    }

    /// How careful the access Unseenkey hands out by itself is.
    pub fn care(&self) -> unseenkey_core::presets::Care {
        use unseenkey_core::presets::Care;
        match self.care.load(std::sync::atomic::Ordering::Relaxed) {
            0 => Care::Relaxed,
            2 => Care::Strict,
            _ => Care::Balanced,
        }
    }

    /// Set the care level.
    pub fn set_care(&self, care: unseenkey_core::presets::Care) {
        use unseenkey_core::presets::Care;
        let n = match care {
            Care::Relaxed => 0,
            Care::Balanced => 1,
            Care::Strict => 2,
        };
        self.care.store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// Whether AI tools may add keys (the MCP `store_secret` tool).
    pub fn mcp_allow_store(&self) -> bool {
        self.mcp_allow_store
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The owner settings in force now.
    pub fn settings(&self) -> OwnerSettings {
        use std::sync::atomic::Ordering::Relaxed;
        OwnerSettings {
            care: self.care(),
            idle_lock_minutes: self.idle_lock().as_secs() / 60,
            lock_on_sleep: self.lock_on_sleep.load(Relaxed),
            lock_on_session_lock: self.lock_on_session_lock.load(Relaxed),
            mcp_allow_store: self.mcp_allow_store(),
        }
    }

    /// Put settings in force. Called with what the daemon was started with,
    /// then on every unlock with the vault's record, and when the owner
    /// changes one. Needs a Tokio runtime (the watchers hand it the lock).
    pub fn apply_settings(self: &std::sync::Arc<Self>, settings: &OwnerSettings) {
        use std::sync::atomic::Ordering::Relaxed;
        self.set_care(settings.care);
        self.idle_lock_secs
            .store(settings.idle_lock_minutes * 60, Relaxed);
        self.lock_on_sleep.store(settings.lock_on_sleep, Relaxed);
        self.lock_on_session_lock
            .store(settings.lock_on_session_lock, Relaxed);
        self.mcp_allow_store
            .store(settings.mcp_allow_store, Relaxed);
        self.ensure_lock_watch();
    }

    /// Start the OS hooks for suspend and screen lock the first time either
    /// is wanted. They stay for the life of the process and ask the settings
    /// each time they fire, so turning one off later needs no teardown. Each
    /// fires on its own thread and hands the lock to the runtime;
    /// `lock_vault` is a no-op when already locked.
    fn ensure_lock_watch(self: &std::sync::Arc<Self>) {
        use std::sync::atomic::Ordering::Relaxed;
        if !(self.lock_on_sleep.load(Relaxed) || self.lock_on_session_lock.load(Relaxed)) {
            return;
        }
        if self.lock_watch_started.swap(true, Relaxed) {
            return;
        }
        let rt = tokio::runtime::Handle::current();
        let state = std::sync::Arc::downgrade(self);
        let handle = rt.clone();
        if let Err(e) = crate::platform::watch_system(move |reason| {
            let Some(s) = state.upgrade() else { return };
            let wanted = (reason == crate::platform::REASON_SLEEP && s.lock_on_sleep.load(Relaxed))
                || (reason == crate::platform::REASON_SESSION_LOCK
                    && s.lock_on_session_lock.load(Relaxed));
            if wanted {
                handle.spawn(async move {
                    s.lock_vault(reason).await;
                });
            }
        }) {
            tracing::warn!(error = %e, "system lock notifications unavailable");
        }
        // The portable fallback: a wall-clock jump means the machine slept.
        let state = std::sync::Arc::downgrade(self);
        crate::platform::watch_resume(move || {
            let Some(s) = state.upgrade() else { return };
            if s.lock_on_sleep.load(Relaxed) {
                rt.spawn(async move {
                    s.lock_vault(crate::platform::REASON_SLEEP).await;
                });
            }
        });
    }

    /// Idle time after which the vault locks; zero means never.
    pub fn idle_lock(&self) -> Duration {
        Duration::from_secs(
            self.idle_lock_secs
                .load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Record activity for the idle timer.
    pub async fn touch(&self) {
        *self.last_activity.lock().await = Instant::now();
    }

    /// Ask the server to stop. Idempotent.
    pub fn request_shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    /// Broadcast an event; dropped if nobody listens.
    pub fn emit(&self, e: Event) {
        let _ = self.events.send(e);
    }

    /// Sliding-window rate limit on *failed* credential checks (unlock and
    /// owner confirmation): once `max` have failed within `window`, both are
    /// refused until the window moves on. Successes do not count, so an owner
    /// confirming several actions in a row is not locked out, while guessing
    /// is capped all the same.
    pub async fn unlock_allowed(&self, max: usize, window: Duration) -> bool {
        let now = Instant::now();
        let mut attempts = self.unlock_attempts.lock().await;
        attempts.retain(|t| now.duration_since(*t) < window);
        attempts.len() < max
    }

    /// Count a failed credential check toward [`AppState::unlock_allowed`].
    pub async fn record_credential_failure(&self) {
        self.unlock_attempts.lock().await.push(Instant::now());
    }

    fn usage_map(&self) -> std::sync::MutexGuard<'_, UsageMap> {
        self.usage.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Current usage snapshot for a handle (before counting this request).
    /// `total` is the vault's count of uses; requests let through and not yet
    /// counted there are added to it.
    pub fn usage_for(&self, handle: &Id, total: u64) -> Usage {
        let now = Instant::now();
        let mut map = self.usage_map();
        let w = map.windows.entry(*handle).or_default();
        w.prune(now);
        Usage {
            last_minute: w.minute.len() as u32,
            last_day: w.day.len() as u32,
            total: total + u64::from(w.in_flight),
        }
    }

    /// Replace every handle's sliding windows with what the audit log says
    /// happened in the last day (`uses` from `Vault::recent_uses`, oldest
    /// first). Called on unlock, so per-minute and per-day caps hold across a
    /// daemon restart instead of starting from zero.
    pub fn seed_usage(&self, uses: &[(Id, i64)], now_ms: i64) {
        let now = Instant::now();
        let mut by_handle: HashMap<Id, Vec<i64>> = HashMap::new();
        for (id, ts) in uses {
            by_handle.entry(*id).or_default().push(*ts);
        }
        let mut map = self.usage_map();
        map.windows.clear();
        map.epoch += 1;
        for (id, times) in by_handle {
            map.windows
                .insert(id, UsageWindow::seeded(&times, now_ms, now));
        }
    }

    /// Requests in the last 24 hours across these handles.
    pub fn day_count(&self, handles: &[Id]) -> u64 {
        let now = Instant::now();
        let mut map = self.usage_map();
        let mut n = 0u64;
        for h in handles {
            if let Some(w) = map.windows.get_mut(h) {
                w.prune(now);
                n += w.day.len() as u64;
            }
        }
        n
    }

    /// Count a request for a handle now, before it is sent. Call it under the
    /// vault lock, right after the limits were judged with [`Self::usage_for`]
    /// and [`Self::day_count`]: the next request then sees this one.
    pub fn reserve_use(self: &std::sync::Arc<Self>, handle: &Id) -> UseReservation {
        let at = Instant::now();
        let mut map = self.usage_map();
        let epoch = map.epoch;
        let w = map.windows.entry(*handle).or_default();
        w.minute.push_back(at);
        w.day.push_back(at);
        w.in_flight += 1;
        UseReservation {
            state: self.clone(),
            handle: *handle,
            at,
            epoch,
            kept: false,
        }
    }

    /// Count a policy refusal for a handle. Returns how many refusals the
    /// last minute holds when that count just reached the threshold and no
    /// incident was raised on the handle in the last hour; `None` otherwise.
    pub async fn record_denial(&self, handle: &Id) -> Option<usize> {
        let now = Instant::now();
        let mut map = self.denials.lock().await;
        let w = map.entry(*handle).or_default();
        while w
            .times
            .front()
            .is_some_and(|t| now.duration_since(*t) >= DENIAL_BURST_WINDOW)
        {
            w.times.pop_front();
        }
        w.times.push_back(now);
        if w.times.len() < DENIAL_BURST_THRESHOLD {
            return None;
        }
        if w.last_incident
            .is_some_and(|t| now.duration_since(t) < ANOMALY_COOLDOWN)
        {
            return None;
        }
        w.last_incident = Some(now);
        let n = w.times.len();
        w.times.clear();
        Some(n)
    }

    /// Forget a handle's refusals and cool-down (when the owner resumes it).
    pub async fn reset_denials(&self, handle: &Id) {
        self.denials.lock().await.remove(handle);
    }

    /// Rebuild the scrubber from every secret in the (unlocked) vault.
    /// Called with the vault lock already held. Synchronous on purpose: no
    /// await may happen while a reference to the vault guard is alive.
    pub fn rebuild_scrubber(&self, vault: &DaemonVault) {
        let mut values = Vec::new();
        if let Ok(list) = vault.list() {
            for meta in list {
                if meta.no_scrub {
                    continue;
                }
                if let Ok(r) = vault.reveal(&meta.secret_id) {
                    guarded_values(meta, r, &mut values);
                }
            }
        }
        // Access tokens obtained for OAuth secrets are guarded like stored values.
        values.extend(
            self.live_tokens
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned(),
        );
        values.extend(
            self.retired
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .iter()
                .cloned(),
        );
        let guarded: Vec<Guarded<'_>> = values
            .iter()
            .map(|(n, v)| Guarded { name: n, value: v })
            .collect();
        let scrubber = Scrubber::new(&guarded);
        set_redactor(scrubber.clone());
        *self.scrubber.write().unwrap_or_else(|e| e.into_inner()) = scrubber;
    }

    /// Keep guarding a secret's present value after it is replaced or removed.
    /// Call before the change; [`Self::rebuild_scrubber`] after it picks them up.
    pub fn retire(&self, vault: &DaemonVault, secret: &Id) {
        let Ok(meta) = vault.get(secret) else { return };
        if meta.no_scrub {
            return;
        }
        let Ok(revealed) = vault.reveal(secret) else {
            return;
        };
        let mut values = Vec::new();
        guarded_values(meta, revealed, &mut values);
        // An account id stored as the value by mistake is no secret now that it
        // is being put right: guarding it would block every call that names it.
        if let Some(p) = meta.provider.as_deref().and_then(presets::get) {
            values.retain(|(_, v)| {
                !std::str::from_utf8(v.expose()).is_ok_and(|text| p.username_fits(text))
            });
        }
        let mut held = self.retired.write().unwrap_or_else(|e| e.into_inner());
        held.extend(values);
        let extra = held.len().saturating_sub(MAX_RETIRED);
        held.drain(..extra);
    }

    /// Stop guarding what a secret held before: the owner asked for no scrubbing.
    pub fn forget_retired(&self, name: &str) {
        let prefix = format!("{name}.");
        self.retired
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|(n, _)| n != name && !n.starts_with(&prefix));
    }

    /// Note a request about to leave. `event` is what the log says if no answer is
    /// recorded: the key is gone once the vault locks, so the log is told before.
    pub fn request_going_out(self: &std::sync::Arc<Self>, event: serde_json::Value) -> RequestOut {
        let id = self
            .next_request
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.requests_out
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, event);
        RequestOut {
            state: self.clone(),
            id,
        }
    }

    fn take_request(&self, id: u64) -> Option<serde_json::Value> {
        self.requests_out
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&id)
    }

    /// Log the requests still out, while the key is here to do it.
    pub fn log_requests_out(&self, vault: &mut DaemonVault, why: &str) {
        let out = std::mem::take(&mut *self.requests_out.lock().unwrap_or_else(|e| e.into_inner()));
        for (_, mut event) in out {
            event["why"] = serde_json::json!(why);
            self.audit_note(vault, unseenkey_core::audit::kinds::USE_UNFINISHED, event);
        }
    }

    /// Audit events that could not be written since the daemon started.
    pub fn audit_lost(&self) -> u64 {
        self.audit_health
            .lost
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The log says how many events are missing before anything else is
    /// written after them. Every caller holds the vault lock, so the count
    /// and the log change together.
    fn close_audit_gap(&self, vault: &mut DaemonVault) -> Result<(), VaultError> {
        use std::sync::atomic::Ordering::SeqCst;
        let lost = self.audit_health.gap.load(SeqCst);
        if lost == 0 {
            return Ok(());
        }
        vault.audit(
            unseenkey_core::audit::kinds::AUDIT_GAP,
            serde_json::json!({ "lost": lost }),
        )?;
        self.audit_health.gap.fetch_sub(lost, SeqCst);
        tracing::warn!(
            lost,
            "the audit log can be written again; it now says what is missing"
        );
        Ok(())
    }

    /// Write an event for something that has happened. When the log cannot
    /// take it, the loss is counted (`audit_lost` on the status), logged, and
    /// written into the log itself as `audit_gap` once it works again. A
    /// locked vault is not a broken log: the lock has said what it had to.
    pub fn audit_write(
        &self,
        vault: &mut DaemonVault,
        kind: &str,
        body: serde_json::Value,
    ) -> Result<(), VaultError> {
        use std::sync::atomic::Ordering::SeqCst;
        let written = self
            .close_audit_gap(vault)
            .and_then(|()| vault.audit(kind, body).map(|_| ()));
        if let Err(e) = &written {
            if !matches!(e, VaultError::Locked) {
                self.audit_health.lost.fetch_add(1, SeqCst);
                self.audit_health.gap.fetch_add(1, SeqCst);
                tracing::error!(kind, error = %e, "an audit event could not be written");
            }
        }
        written
    }

    /// [`Self::audit_write`] for a refusal or a change that stands either way.
    pub fn audit_note(&self, vault: &mut DaemonVault, kind: &str, body: serde_json::Value) {
        let _ = self.audit_write(vault, kind, body);
    }

    /// Write the event first, for what must not happen unrecorded: a value
    /// leaving the vault. On failure nothing has happened, so nothing is lost.
    pub fn audit_must(
        &self,
        vault: &mut DaemonVault,
        kind: &str,
        body: serde_json::Value,
    ) -> Result<(), ApiError> {
        match self
            .close_audit_gap(vault)
            .and_then(|()| vault.audit(kind, body))
        {
            Ok(_) => Ok(()),
            Err(VaultError::Locked) => Err(VaultError::Locked.into()),
            Err(e) => {
                tracing::error!(kind, error = %e, "refused: the audit log could not be written");
                Err(ApiError::audit_failure(
                    "the audit log could not be written, so this was not done",
                ))
            }
        }
    }

    /// Before a key is read for a request: if events are missing from the
    /// log, it has to take the note of that first. A broker that cannot keep
    /// its record sends nothing.
    pub fn audit_ready(&self, vault: &mut DaemonVault) -> Result<(), ApiError> {
        match self.close_audit_gap(vault) {
            Ok(()) => Ok(()),
            Err(VaultError::Locked) => Err(VaultError::Locked.into()),
            Err(e) => {
                tracing::error!(error = %e, "request refused: the audit log cannot be written");
                Err(ApiError::audit_failure(
                    "the audit log cannot be written, so nothing was sent",
                ))
            }
        }
    }
    /// Park a request; the receiver resolves with (allowed, remember).
    pub async fn approval_create(&self, p: PendingApproval) -> oneshot::Receiver<(bool, bool)> {
        let (tx, rx) = oneshot::channel();
        self.approvals.lock().await.pending.insert(p.id, (p, tx));
        rx
    }

    /// Forget a pending approval (after a decision or timeout).
    pub async fn approval_remove(&self, id: &Id) {
        self.approvals.lock().await.pending.remove(id);
    }

    /// Pending approvals, oldest first.
    pub async fn approvals_pending(&self) -> Vec<PendingApproval> {
        let mut v: Vec<PendingApproval> = self
            .approvals
            .lock()
            .await
            .pending
            .values()
            .map(|(p, _)| p.clone())
            .collect();
        v.sort_by_key(|p| p.created_at);
        v
    }

    /// Decide a pending approval. `None` if unknown (already decided or expired).
    pub async fn approval_decide(
        &self,
        id: &Id,
        allow: bool,
        remember: bool,
    ) -> Option<PendingApproval> {
        let (p, tx) = self.approvals.lock().await.pending.remove(id)?;
        let _ = tx.send((allow, remember));
        self.emit(Event::ApprovalDecided {
            id: id.to_hex(),
            allowed: allow,
        });
        Some(p)
    }

    /// Guard an access token just obtained for an OAuth secret (replacing the
    /// previous one). The caller rebuilds the scrubber.
    pub fn set_live_token(&self, secret_name: &str, token: unseenkey_core::crypto::SecretBytes) {
        let name = format!("{secret_name}.access_token");
        let mut live = self.live_tokens.write().unwrap_or_else(|e| e.into_inner());
        live.retain(|(n, _)| *n != name);
        live.push((name, token));
    }

    /// Drop all guarded values (on lock).
    pub fn clear_scrubber(&self) {
        set_redactor(Scrubber::empty());
        *self.scrubber.write().unwrap_or_else(|e| e.into_inner()) = Scrubber::empty();
    }

    /// A snapshot of the current scrubber.
    pub fn scrubber_snapshot(&self) -> Scrubber {
        self.scrubber
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_window_matches_what_counting_would_have_given() {
        let now_ms = 1_000_000_000_000;
        let now = Instant::now();
        // Three requests in the last minute, two more earlier today, one
        // yesterday (out of the day window), one with a clock skewed into
        // the future (counted as "now").
        let uses = [
            now_ms - 90_000_000,
            now_ms - 3_600_000,
            now_ms - 120_000,
            now_ms - 59_000,
            now_ms - 30_000,
            now_ms - 1,
            now_ms + 5_000,
        ];
        let mut w = UsageWindow::seeded(&uses, now_ms, now);
        assert_eq!(w.minute.len(), 4);
        assert_eq!(w.day.len(), 6);
        // The entries age like real ones.
        w.prune(now + Duration::from_secs(2));
        assert_eq!(w.minute.len(), 3);
        assert_eq!(w.day.len(), 6);
        assert!(UsageWindow::seeded(&[], now_ms, now).day.is_empty());
    }
}

#[cfg(test)]
mod key_file_tests {
    use super::key_file_guard;
    use std::collections::BTreeMap;
    use unseenkey_core::crypto::SecretBytes;
    use unseenkey_core::vault::Revealed;

    #[test]
    fn a_key_file_without_its_field_still_has_its_key_guarded() {
        let file = r#"{"type":"service_account","client_email":"bot@p.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\nabcdefghijklmnopqrstuvwxyz\n-----END PRIVATE KEY-----\n","token_uri":"https://oauth2.googleapis.com/token"}"#;
        let r = Revealed {
            value: SecretBytes::from(file),
            fields: BTreeMap::new(),
        };
        let (name, value) = key_file_guard("gsc", &r);
        assert_eq!(name, "gsc.private_key");
        let text = std::str::from_utf8(value.expose()).unwrap();
        assert!(text.contains("abcdefghijklmnopqrstuvwxyz"), "{text}");
        assert!(!text.contains("client_email"), "{text}");
        // Not readable as a key file: all of it, rather than nothing.
        let r = Revealed {
            value: SecretBytes::from("not a key file, but a value all the same"),
            fields: BTreeMap::new(),
        };
        assert_eq!(key_file_guard("gsc", &r).0, "gsc");
    }
}
