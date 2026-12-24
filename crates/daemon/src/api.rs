//! `/v1` management API handlers.

use crate::state::{AppState, Event};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::{Stream, StreamExt};
use unseenkey_core::audit::kinds;
use unseenkey_core::crypto::SecretBytes;
use unseenkey_core::handles::{Anomaly, AnomalyResponse, HandleRecord, HandleStatus};
use unseenkey_core::ids::Id;
use unseenkey_core::policy::{explain, Policy};
use unseenkey_core::presets;
use unseenkey_core::providers;
use unseenkey_core::vault::HandleOptions;
use unseenkey_core::vault::{
    NewSecret, OwnerSettings, SecretKind, SecretMeta, SettingsOrigin, VaultError,
    MAX_IDLE_LOCK_MINUTES,
};
use zeroize::Zeroizing;

/// JSON error body: `{ "error": code, "message": text }`.
#[derive(Debug)]
pub struct ApiError {
    /// HTTP status.
    pub status: StatusCode,
    /// Stable machine-readable code.
    pub code: &'static str,
    /// Human text. Never contains secret material.
    pub message: String,
}

impl ApiError {
    /// Build an error.
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
        }
    }

    /// 500 `audit_failure`: the audit log could not be written, and what was
    /// asked for must not happen without a record.
    pub fn audit_failure(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "audit_failure", message)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({ "error": self.code, "message": self.message });
        (self.status, Json(body)).into_response()
    }
}

impl From<VaultError> for ApiError {
    fn from(e: VaultError) -> Self {
        use StatusCode as S;
        let (status, code) = match &e {
            VaultError::Locked => (S::UNAUTHORIZED, "vault_locked"),
            VaultError::WrongCredential => (S::UNAUTHORIZED, "wrong_password"),
            VaultError::NotFound => (S::NOT_FOUND, "not_found"),
            VaultError::UnlockMethodNotFound => (S::NOT_FOUND, "unlock_method_not_found"),
            VaultError::NameExists(_) => (S::CONFLICT, "name_exists"),
            VaultError::InvalidName => (S::BAD_REQUEST, "invalid_name"),
            VaultError::Recovery => (S::BAD_REQUEST, "invalid_recovery_phrase"),
            VaultError::WeakKdf => (S::BAD_REQUEST, "weak_kdf"),
            VaultError::NoVault => (S::NOT_FOUND, "no_vault"),
            VaultError::AlreadyExists => (S::CONFLICT, "vault_exists"),
            VaultError::UnsupportedFormat(_) => (S::INTERNAL_SERVER_ERROR, "unsupported_format"),
            VaultError::Corrupt(_) => (S::INTERNAL_SERVER_ERROR, "corrupt_record"),
            VaultError::Storage(_) => (S::INTERNAL_SERVER_ERROR, "storage_error"),
            VaultError::Crypto(_) => (S::INTERNAL_SERVER_ERROR, "crypto_error"),
            VaultError::HandleNotFound => (S::NOT_FOUND, "handle_not_found"),
            VaultError::LabelExists(_) => (S::CONFLICT, "label_exists"),
            VaultError::PolicyWidensHosts => (S::BAD_REQUEST, "policy_widens_hosts"),
            VaultError::InvalidPolicy(_) => (S::BAD_REQUEST, "invalid_policy"),
            VaultError::ProjectNotFound => (S::NOT_FOUND, "project_not_found"),
            VaultError::ProjectExists(_) => (S::CONFLICT, "project_exists"),
            VaultError::SecretNotInProject => (S::BAD_REQUEST, "secret_not_in_project"),
        };
        ApiError::new(status, code, e.to_string())
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

/// The routes that reveal a value, hand out or widen access, enroll an unlock
/// method or answer an approval need more than the session token, which any
/// program running as the user can read from `daemon.token`. They need an
/// owner token: issued by `POST /v1/unlock` and `POST /v1/confirm` against
/// the password or a device unlock, kept in the client's memory and sent as
/// `X-Usk-Owner`. An AI tool with a shell holds the session token; it does
/// not hold this.
pub fn require_owner(s: &AppState, headers: &HeaderMap) -> Result<(), ApiError> {
    let presented = headers
        .get(crate::token::OWNER_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim);
    match presented {
        Some(t) if s.owner_token_valid(t) => Ok(()),
        _ => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "owner_required",
            "this needs the owner: confirm with the vault password or device unlock (POST /v1/confirm) and send the owner token in X-Usk-Owner",
        )),
    }
}

/// `GET /healthz`
pub async fn healthz() -> &'static str {
    "ok"
}

/// `GET /v1/status`
#[derive(Serialize)]
pub struct Status {
    /// Locked?
    pub locked: bool,
    /// Vault id (hex).
    pub vault_id: String,
    /// Daemon version.
    pub version: &'static str,
    /// Seconds since start.
    pub uptime_s: u64,
    /// Number of secrets, when unlocked.
    pub secrets: Option<usize>,
    /// Idle lock timeout in minutes (0 = off).
    pub idle_lock_minutes: u64,
    /// Care level: `relaxed`, `balanced` or `strict`.
    pub care: &'static str,
    /// Lock when the machine goes to sleep.
    pub lock_on_sleep: bool,
    /// Lock when the screen is locked.
    pub lock_on_session_lock: bool,
    /// Whether AI tools may add keys (MCP `store_secret`).
    pub mcp_allow_store: bool,
    /// The stay-ready unlock: `on` (a locked vault opens when a tool needs a
    /// key), `held` (on, but locked by the owner or an incident until the
    /// owner unlocks), `off`, or `unsupported` on this platform.
    pub ready: &'static str,
    /// Audit events that could not be written since the daemon started
    /// (disk full, file locked or damaged). 0 is the healthy value.
    pub audit_lost: u64,
}

/// `GET /v1/status`
pub async fn status(State(s): State<Arc<AppState>>) -> ApiResult<Status> {
    let v = s.vault.lock().await;
    let settings = s.settings();
    Ok(Json(Status {
        locked: v.is_locked(),
        vault_id: v.vault_id().to_hex(),
        version: env!("CARGO_PKG_VERSION"),
        uptime_s: s.started.elapsed().as_secs(),
        secrets: if v.is_locked() { None } else { Some(v.len()) },
        idle_lock_minutes: settings.idle_lock_minutes,
        care: settings.care.as_str(),
        lock_on_sleep: settings.lock_on_sleep,
        lock_on_session_lock: settings.lock_on_session_lock,
        mcp_allow_store: settings.mcp_allow_store,
        ready: s.ready.state(&v),
        audit_lost: s.audit_lost(),
    }))
}

/// `PATCH /v1/settings` body.
#[derive(Deserialize)]
pub struct PatchSettings {
    /// Lock after this many idle minutes; 0 = never. At most a day.
    pub idle_lock_minutes: Option<u64>,
    /// `relaxed`, `balanced` or `strict`; applied to every active handle whose
    /// policy Unseenkey handed out and nobody edited.
    pub care: Option<String>,
    /// Lock when the machine goes to sleep.
    pub lock_on_sleep: Option<bool>,
    /// Lock when the screen is locked.
    pub lock_on_session_lock: Option<bool>,
    /// Let AI tools add keys they come across (MCP `store_secret`).
    pub mcp_allow_store: Option<bool>,
}

/// Re-apply the care level to the handles that follow it. Handles made by AI
/// tools before the care level existed are included when their policy is
/// still exactly the strict default they were given.
fn apply_care(v: &mut crate::state::DaemonVault, care: presets::Care) -> Result<usize, ApiError> {
    let now = now_ms();
    let targets: Vec<(Id, Option<String>)> = v
        .handles()?
        .into_iter()
        .filter(|h| h.is_active(now) && !h.canary)
        .filter(|h| {
            if h.follows_care {
                return true;
            }
            if !h.label.starts_with("mcp:") {
                return false;
            }
            // Untouched first-use default from before: same rules as strict gave.
            let provider = v.get(&h.secret_id).ok().and_then(|m| m.provider.clone());
            let old = presets::policy_for(
                provider.as_deref().and_then(presets::get),
                presets::Care::Strict,
            );
            h.policy.allow == old.allow
                && h.policy.deny == old.deny
                && h.policy.approval == old.approval
        })
        .map(|h| {
            (
                h.handle_id,
                v.get(&h.secret_id).ok().and_then(|m| m.provider.clone()),
            )
        })
        .collect();
    for (id, provider) in &targets {
        let p = presets::policy_for(provider.as_deref().and_then(presets::get), care);
        v.apply_care_policy(id, p)?;
    }
    Ok(targets.len())
}

/// `PATCH /v1/settings`: change the owner's settings. They are written to
/// the vault's own record and take effect at once. Owner only: a longer idle
/// lock, a looser care level or a switch turned off widens what every tool
/// may do. `config.toml` is not written and, once the vault has this record,
/// no longer read for any of them.
pub async fn patch_settings(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(p): Json<PatchSettings>,
) -> ApiResult<serde_json::Value> {
    require_owner(&s, &headers)?;
    if p.idle_lock_minutes
        .is_some_and(|m| m > MAX_IDLE_LOCK_MINUTES)
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "the idle lock is at most 1440 minutes (a day); 0 turns it off",
        ));
    }
    let care = match p.care.as_deref() {
        None => None,
        Some(c) => Some(presets::Care::parse(c).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "care is relaxed, balanced or strict",
            )
        })?),
    };
    let mut v = s.vault.lock().await;
    if v.is_locked() {
        return Err(VaultError::Locked.into());
    }
    // Since the unlock, what is in force is what the vault holds.
    let mut settings = s.settings();
    let mut changed = serde_json::Map::new();
    if let Some(m) = p.idle_lock_minutes {
        settings.idle_lock_minutes = m;
        changed.insert("idle_lock_minutes".into(), m.into());
    }
    if let Some(c) = care {
        settings.care = c;
        changed.insert("care".into(), c.as_str().into());
    }
    if let Some(on) = p.lock_on_sleep {
        settings.lock_on_sleep = on;
        changed.insert("lock_on_sleep".into(), on.into());
    }
    if let Some(on) = p.lock_on_session_lock {
        settings.lock_on_session_lock = on;
        changed.insert("lock_on_session_lock".into(), on.into());
    }
    if let Some(on) = p.mcp_allow_store {
        settings.mcp_allow_store = on;
        changed.insert("mcp_allow_store".into(), on.into());
    }
    let mut handles_updated = None;
    if !changed.is_empty() {
        // The record first: a setting that could not be kept is not applied.
        v.set_owner_settings(&settings)?;
        s.apply_settings(&settings);
        if let Some(c) = care {
            let n = apply_care(&mut v, c)?;
            changed.insert("handles_updated".into(), n.into());
            handles_updated = Some(n);
        }
        tracing::info!(changed = %serde_json::Value::Object(changed.clone()), "settings changed");
        s.audit_note(
            &mut v,
            kinds::SETTINGS_CHANGED,
            serde_json::Value::Object(changed),
        );
    }
    drop(v);
    if p.idle_lock_minutes.is_some() {
        s.touch().await;
    }
    Ok(Json(serde_json::json!({
        "ok": true,
        "idle_lock_minutes": settings.idle_lock_minutes,
        "care": settings.care.as_str(),
        "lock_on_sleep": settings.lock_on_sleep,
        "lock_on_session_lock": settings.lock_on_session_lock,
        "mcp_allow_store": settings.mcp_allow_store,
        "handles_updated": handles_updated,
    })))
}

/// After an unlock: put the vault's own settings in force, whatever the
/// daemon was started with (see [`unseenkey_core::vault::Vault::settle_owner_settings`]).
fn settle_settings(s: &Arc<AppState>, v: &mut crate::state::DaemonVault) -> &'static str {
    match v.settle_owner_settings(&s.seed_settings) {
        Ok((settings, origin)) => {
            s.apply_settings(&settings);
            match origin {
                SettingsOrigin::Stored => "stored",
                SettingsOrigin::Adopted => {
                    tracing::info!(
                        ?settings,
                        "this vault had no settings of its own; it now keeps the ones in force"
                    );
                    "adopted"
                }
                SettingsOrigin::Reset(reason) => {
                    tracing::error!(
                        reason,
                        ?settings,
                        "the vault's settings were missing or unreadable; the cautious values are in force (see the settings_tampered event)"
                    );
                    if let Err(e) = apply_care(v, settings.care) {
                        tracing::warn!(error = %e.message, "could not re-apply the care level");
                    }
                    "reset"
                }
            }
        }
        Err(e) => {
            // Nothing was read and nothing could be written (the log, most
            // likely): not a reason to fall back on a file anyone can edit.
            tracing::error!(error = %e, "the vault's settings could not be settled; the cautious values are in force until the next unlock");
            s.apply_settings(&OwnerSettings::cautious());
            "unsettled"
        }
    }
}

/// `POST /v1/unlock` body: either the password, or a device unlock method's
/// `wrap_id` with the 32-byte KEK (base64) the device derived for it.
#[derive(Deserialize)]
pub struct UnlockRequest {
    /// The vault password. Zeroized after use (JSON parser buffers excepted).
    #[serde(default)]
    pub password: Option<Zeroizing<String>>,
    /// Device unlock method id (hex), from `GET /v1/unlock-methods`.
    #[serde(default)]
    pub wrap_id: Option<String>,
    /// The method's KEK, base64, 32 bytes. Zeroized after use.
    #[serde(default)]
    pub kek: Option<Zeroizing<String>>,
}

fn decode_b64_32(s: &str, what: &str) -> Result<Zeroizing<[u8; 32]>, ApiError> {
    use base64::Engine as _;
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(s.trim())
            .map_err(|_| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid",
                    format!("{what}: not base64"),
                )
            })?,
    );
    let arr: [u8; 32] = bytes.as_slice().try_into().map_err(|_| {
        ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            format!("{what}: expected 32 bytes"),
        )
    })?;
    Ok(Zeroizing::new(arr))
}

/// `POST /v1/unlock`
pub async fn unlock(
    State(s): State<Arc<AppState>>,
    Json(req): Json<UnlockRequest>,
) -> ApiResult<serde_json::Value> {
    let shape_ok = matches!(
        (&req.password, &req.wrap_id, &req.kek),
        (Some(_), None, None) | (None, Some(_), Some(_))
    );
    if !shape_ok {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "send either password, or wrap_id and kek",
        ));
    }
    if !s.unlock_allowed(5, Duration::from_secs(60)).await {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many unlock attempts; wait a minute",
        ));
    }
    let mut v = s.vault.lock().await;
    let attempt: Result<&'static str, VaultError> = match (&req.password, &req.wrap_id, &req.kek) {
        (Some(password), None, None) => {
            let pw = SecretBytes::from_slice(password.as_bytes());
            // Argon2id takes up to a second: keep it off the async threads.
            tokio::task::block_in_place(|| {
                v.reload_header()?;
                v.unlock_with_password(&pw)
            })
            .map(|()| "password")
        }
        (None, Some(wrap_id), Some(kek)) => {
            let id = Id::from_hex(wrap_id.trim()).ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "unlock_method_not_found",
                    "no such unlock method",
                )
            })?;
            let kek = decode_b64_32(kek, "kek")?;
            let kek = SecretBytes::from_slice(kek.as_slice());
            v.reload_header()?;
            v.unlock_with_kek(&id, &kek).map(|()| "device")
        }
        _ => unreachable!("shape checked above"),
    };
    let method = match attempt {
        Ok(m) => m,
        Err(e) => {
            if matches!(e, VaultError::WrongCredential) {
                s.record_credential_failure().await;
            }
            return Err(e.into());
        }
    };
    // The owner is here: a lock that was being held for them is over.
    s.ready.release();
    let settings = after_unlock(&s, v, method);
    // Unlocking proved the owner is here: the same call hands out the owner
    // token, so the client that unlocked needs no second prompt.
    let owner_token = s.issue_owner_token();
    Ok(Json(serde_json::json!({
        "ok": true,
        "owner_token": owner_token,
        // `stored`, `adopted`, `reset` or `unsettled`: where the settings now
        // in force came from.
        "settings": settings,
    })))
}

/// What every unlock does once the vault key is in memory, whoever opened
/// it: the audit entry, the vault's own settings, the scrubber, the usage
/// windows, the event. Returns where the settings now in force came from.
/// Hands out no owner token; that is for the caller that proved the owner.
pub(crate) fn after_unlock(
    s: &Arc<AppState>,
    mut v: tokio::sync::MutexGuard<'_, crate::state::DaemonVault>,
    method: &str,
) -> &'static str {
    if let Some(problem) = v.audit_head_problem() {
        tracing::warn!(
            ?problem,
            "the audit log was cut short or rewritten while the vault was locked; see the audit_tampered event"
        );
    }
    s.audit_note(
        &mut v,
        kinds::UNLOCK,
        serde_json::json!({ "method": method }),
    );
    let settings = settle_settings(s, &mut v);
    s.rebuild_scrubber(&v);
    // Per-minute and per-day windows live in memory; refill them from the log
    // so a restart does not hand a capped handle a fresh allowance.
    let now_ms = unseenkey_core::time::Clock::now_unix_ms(&unseenkey_core::time::SystemClock);
    let recent = v.recent_uses(now_ms - 86_400_000);
    drop(v);
    match recent {
        Ok(uses) => s.seed_usage(&uses, now_ms),
        Err(e) => tracing::warn!(error = %e, "could not rebuild usage windows from the audit log"),
    }
    s.emit(Event::Unlocked);
    tracing::info!(method, "vault unlocked");
    settings
}

/// `POST /v1/ready`: turn the stay-ready unlock on (see [`crate::ready`]).
/// Owner only, on an unlocked vault: from here on the vault opens without
/// the password, which is the owner's to decide.
pub async fn ready_on(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    _body: axum::body::Bytes,
) -> ApiResult<serde_json::Value> {
    if !s.ready.available() {
        return Err(ApiError::new(
            StatusCode::NOT_IMPLEMENTED,
            "ready_unsupported",
            "the stay-ready unlock is not available on this platform yet",
        ));
    }
    if s.vault.lock().await.is_locked() {
        return Err(VaultError::Locked.into());
    }
    require_owner(&s, &headers)?;
    let mut v = s.vault.lock().await;
    // One at a time: an earlier one is replaced, with its key.
    let old: Vec<Id> = v
        .key_wraps()
        .iter()
        .filter(|w| w.kind == crate::ready::KIND)
        .map(|w| w.id)
        .collect();
    for id in old {
        v.remove_key_wrap(&id)?;
    }
    let kek = SecretBytes::random(32);
    let salt = unseenkey_core::crypto::random_array::<32>();
    let label = "this computer, without asking";
    let id = v.add_key_wrap(crate::ready::KIND, label, salt, &kek)?;
    if let Err(e) = s.ready.store(&v.vault_id(), &id, kek.expose()) {
        let _ = v.remove_key_wrap(&id);
        tracing::warn!(error = %e, "stay-ready: the key could not be sealed or saved");
        return Err(ApiError::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "ready_failed",
            format!("the key could not be sealed to this user or saved: {e}"),
        ));
    }
    s.ready.release();
    s.audit_note(
        &mut v,
        kinds::UNLOCK_METHOD_ADDED,
        serde_json::json!({ "id": id.to_hex(), "kind": crate::ready::KIND, "label": label }),
    );
    tracing::info!("stay-ready unlock turned on");
    Ok(Json(
        serde_json::json!({ "ok": true, "ready": s.ready.state(&v) }),
    ))
}

/// `DELETE /v1/ready`: turn the stay-ready unlock off. Owner only, like any
/// change to how the vault opens.
pub async fn ready_off(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
) -> ApiResult<serde_json::Value> {
    if s.vault.lock().await.is_locked() {
        return Err(VaultError::Locked.into());
    }
    require_owner(&s, &headers)?;
    let mut v = s.vault.lock().await;
    let old: Vec<Id> = v
        .key_wraps()
        .iter()
        .filter(|w| w.kind == crate::ready::KIND)
        .map(|w| w.id)
        .collect();
    for id in &old {
        v.remove_key_wrap(id)?;
        s.audit_note(
            &mut v,
            kinds::UNLOCK_METHOD_REMOVED,
            serde_json::json!({ "id": id.to_hex(), "kind": crate::ready::KIND }),
        );
    }
    s.ready.clear();
    if !old.is_empty() {
        tracing::info!("stay-ready unlock turned off");
    }
    Ok(Json(
        serde_json::json!({ "ok": true, "ready": s.ready.state(&v) }),
    ))
}

/// `POST /v1/ready/open`: for a client that found the vault locked and wants
/// it open if the stay-ready mode allows, before it asks for a password. The
/// opening itself happens on the way in (`guard::ready_gate`); this reports
/// the result.
pub async fn ready_open(
    State(s): State<Arc<AppState>>,
    _body: axum::body::Bytes,
) -> ApiResult<serde_json::Value> {
    let v = s.vault.lock().await;
    Ok(Json(
        serde_json::json!({ "locked": v.is_locked(), "ready": s.ready.state(&v) }),
    ))
}

/// `POST /v1/confirm`: prove the owner is present without touching the lock
/// state. Same body as `/v1/unlock`; returns an owner token (see
/// [`require_owner`]). Rate limited together with unlock attempts.
pub async fn confirm_owner(
    State(s): State<Arc<AppState>>,
    Json(req): Json<UnlockRequest>,
) -> ApiResult<serde_json::Value> {
    let shape_ok = matches!(
        (&req.password, &req.wrap_id, &req.kek),
        (Some(_), None, None) | (None, Some(_), Some(_))
    );
    if !shape_ok {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "send either password, or wrap_id and kek",
        ));
    }
    if !s.unlock_allowed(5, Duration::from_secs(60)).await {
        return Err(ApiError::new(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "too many attempts; wait a minute",
        ));
    }
    let mut v = s.vault.lock().await;
    if v.is_locked() {
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "vault_locked",
            "the vault is locked; unlock it instead, which confirms the owner too",
        ));
    }
    let attempt: Result<&'static str, VaultError> = match (&req.password, &req.wrap_id, &req.kek) {
        (Some(password), None, None) => {
            let pw = SecretBytes::from_slice(password.as_bytes());
            tokio::task::block_in_place(|| {
                // A password changed by `usk recover` while we ran applies.
                v.reload_header()?;
                v.verify_password(&pw)
            })
            .map(|()| "password")
        }
        (None, Some(wrap_id), Some(kek)) => {
            let id = Id::from_hex(wrap_id.trim()).ok_or_else(|| {
                ApiError::new(
                    StatusCode::NOT_FOUND,
                    "unlock_method_not_found",
                    "no such unlock method",
                )
            })?;
            let kek = decode_b64_32(kek, "kek")?;
            let kek = SecretBytes::from_slice(kek.as_slice());
            v.reload_header()?;
            v.verify_kek(&id, &kek).map(|()| "device")
        }
        _ => unreachable!("shape checked above"),
    };
    drop(v);
    let method = match attempt {
        Ok(m) => m,
        Err(e) => {
            if matches!(e, VaultError::WrongCredential) {
                s.record_credential_failure().await;
            }
            return Err(e.into());
        }
    };
    let owner_token = s.issue_owner_token();
    tracing::info!(method, "owner confirmed");
    Ok(Json(
        serde_json::json!({ "ok": true, "owner_token": owner_token }),
    ))
}

/// `POST /v1/lock`
///
/// The body is always read: a handler that answers while
/// request bytes are still unread makes hyper close the connection with data
/// pending, and Windows then discards the response already sent to the
/// client ("connection aborted"). Seen intermittently on CI.
///
/// `{"ready": "keep"}` is the owner closing their own view and leaving the
/// stay-ready unlock as it is: the keys leave memory and every owner token
/// dies, as with any lock, but the vault opens again when a tool needs a key.
/// Without it, or with the mode off, the lock holds until the owner unlocks.
pub async fn lock(
    State(s): State<Arc<AppState>>,
    body: axum::body::Bytes,
) -> ApiResult<serde_json::Value> {
    let keep =
        serde_json::from_slice::<serde_json::Value>(&body).is_ok_and(|b| b["ready"] == "keep");
    let reason = if keep && s.ready.armed() && !s.ready.is_held() {
        crate::ready::REASON_VIEW
    } else {
        "request"
    };
    s.lock_vault(reason).await;
    let v = s.vault.lock().await;
    Ok(Json(
        serde_json::json!({ "ok": true, "ready": s.ready.state(&v) }),
    ))
}

/// `GET /v1/unlock-methods` — device unlock methods. Readable while locked:
/// the desktop app needs the salt before it can unlock.
pub async fn unlock_methods_list(
    State(s): State<Arc<AppState>>,
) -> ApiResult<Vec<serde_json::Value>> {
    use base64::Engine as _;
    let mut v = s.vault.lock().await;
    // Another process may have enrolled or removed a method.
    let _ = v.reload_header();
    Ok(Json(
        v.key_wraps()
            .iter()
            .map(|w| {
                serde_json::json!({
                    "id": w.id.to_hex(), "kind": w.kind, "label": w.label,
                    "salt": base64::engine::general_purpose::STANDARD.encode(w.salt),
                    "created_at": w.created_at,
                })
            })
            .collect(),
    ))
}

/// `POST /v1/unlock-methods` body.
#[derive(Deserialize)]
pub struct AddUnlockMethod {
    /// `hello`, `touchid`, `passkey`.
    pub kind: String,
    /// Human label (machine, account).
    pub label: String,
    /// The public challenge the device signs, base64, 32 bytes.
    pub salt: String,
    /// The KEK derived from the device's answer, base64, 32 bytes. Zeroized after use.
    pub kek: Zeroizing<String>,
}

/// `POST /v1/unlock-methods` — enroll a device unlock method (vault must be
/// unlocked). Owner only: an enrolled KEK opens the vault without the
/// password from then on, so a program holding just the session token must
/// not be able to add one.
pub async fn unlock_methods_add(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AddUnlockMethod>,
) -> ApiResult<serde_json::Value> {
    if s.vault.lock().await.is_locked() {
        return Err(VaultError::Locked.into());
    }
    require_owner(&s, &headers)?;
    let kind = req.kind.trim();
    if kind.is_empty()
        || kind.len() > 32
        || !kind
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
    {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "kind: use a-z, 0-9, _",
        ));
    }
    if kind == crate::ready::KIND {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "the stay-ready unlock is turned on with POST /v1/ready",
        ));
    }
    let label = req.label.trim();
    if label.len() > 120 {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "invalid",
            "label too long",
        ));
    }
    let salt = decode_b64_32(&req.salt, "salt")?;
    let kek = decode_b64_32(&req.kek, "kek")?;
    let kek = SecretBytes::from_slice(kek.as_slice());
    let mut v = s.vault.lock().await;
    let id = v.add_key_wrap(kind, label, *salt, &kek)?;
    s.audit_note(
        &mut v,
        kinds::UNLOCK_METHOD_ADDED,
        serde_json::json!({ "id": id.to_hex(), "kind": kind, "label": label }),
    );
    tracing::info!(kind, "device unlock method enrolled");
    Ok(Json(serde_json::json!({ "id": id.to_hex() })))
}

/// `DELETE /v1/unlock-methods/{id}` — remove a device unlock method (vault must
/// be unlocked). Owner only, like enrolling one: how the vault opens is the
/// owner's to change.
pub async fn unlock_methods_remove(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<serde_json::Value> {
    if s.vault.lock().await.is_locked() {
        return Err(VaultError::Locked.into());
    }
    require_owner(&s, &headers)?;
    let id = Id::from_hex(id.trim()).ok_or_else(|| {
        ApiError::new(
            StatusCode::NOT_FOUND,
            "unlock_method_not_found",
            "no such unlock method",
        )
    })?;
    let mut v = s.vault.lock().await;
    let was_ready = v
        .key_wraps()
        .iter()
        .any(|w| w.id == id && w.kind == crate::ready::KIND);
    v.remove_key_wrap(&id)?;
    if was_ready {
        s.ready.clear();
    }
    s.audit_note(
        &mut v,
        kinds::UNLOCK_METHOD_REMOVED,
        serde_json::json!({ "id": id.to_hex() }),
    );
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// `GET /v1/secrets`
pub async fn list_secrets(State(s): State<Arc<AppState>>) -> ApiResult<Vec<SecretMeta>> {
    let v = s.vault.lock().await;
    Ok(Json(v.list()?.into_iter().cloned().collect()))
}

/// `POST /v1/secrets` body.
#[derive(Deserialize)]
pub struct CreateSecret {
    /// Unique name.
    pub name: String,
    /// Secret type; auto-detected when omitted.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// The value.
    pub value: Zeroizing<String>,
    /// Extra fields.
    #[serde(default)]
    pub fields: BTreeMap<String, Zeroizing<String>>,
    /// Provider id; auto-detected when omitted.
    pub provider: Option<String>,
    /// Allowed hosts; defaults from the provider.
    #[serde(default)]
    pub upstreams: Vec<String>,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Notes.
    pub notes: Option<String>,
}

/// `POST /v1/secrets` response.
#[derive(Serialize)]
pub struct Created {
    /// Secret id (hex).
    pub id: String,
    /// Name.
    pub name: String,
    /// Kind.
    #[serde(rename = "type")]
    pub kind: String,
    /// Provider id.
    pub provider: Option<String>,
    /// Locked upstreams.
    pub upstreams: Vec<String>,
    /// What the value looked like.
    pub detected: Option<Detected>,
    /// Set when the key goes nowhere until the owner names their own host: a
    /// made-up example of one.
    pub needs_host: Option<String>,
}

/// Detection summary.
#[derive(Serialize)]
pub struct Detected {
    /// Provider id.
    pub provider: String,
    /// Human name.
    pub display: String,
    /// Extra note.
    pub note: String,
    /// `shape` (the key itself says so) or `name` (only its name suggests it).
    pub how: String,
    /// Whether `POST /v1/secrets/{ref}/test` can test it.
    pub testable: bool,
}

/// `POST /v1/secrets`
pub async fn create_secret(
    State(s): State<Arc<AppState>>,
    Json(mut req): Json<CreateSecret>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    tidy_value(&mut req.value);
    if req.value.is_empty() {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "empty_value",
            "value is empty",
        ));
    }
    // AWS credentials arrive as several values at once (key id, secret access
    // key, perhaps a session token), pasted in one of a handful of shapes.
    let aws_text = providers::parse_aws_credentials(&req.value);
    // An OAuth client (refresh token + client id) pasted as JSON or key=value lines.
    let oauth_text = if aws_text.is_none() {
        providers::parse_oauth2_client(&req.value)
    } else {
        None
    };
    let detected = if aws_text.is_some() {
        providers::provider("aws").copied()
    } else {
        providers::detect(req.value.as_bytes())
    };
    let kind = match &req.kind {
        Some(k) => SecretKind::parse(k).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_type",
                format!("unknown type {k:?}"),
            )
        })?,
        None if oauth_text.is_some() => SecretKind::Oauth2Client,
        None => detected.map(|d| d.kind).unwrap_or(SecretKind::ApiKey),
    };
    // No shape the hand-written detector knows: a prefix only one preset
    // claims, then the name the owner typed (`cloudflare`, `OPENAI_API_KEY`).
    let recognised = if detected.is_none()
        && req.provider.is_none()
        && aws_text.is_none()
        && oauth_text.is_none()
    {
        crate::keytest::recognise(Some(req.value.as_str()), Some(req.name.as_str()))
    } else {
        detected.map(|d| crate::keytest::Recognised {
            provider: d.provider.to_string(),
            display: d.display.to_string(),
            how: "shape",
            note: d.note.to_string(),
            testable: presets::get(d.provider).is_some_and(|p| p.verify.is_some()),
        })
    };
    let provider = req
        .provider
        .clone()
        .or_else(|| recognised.as_ref().map(|r| r.provider.clone()))
        .or_else(|| (kind == SecretKind::AwsCredentials).then(|| "aws".to_string()));
    let is_aws = kind == SecretKind::AwsCredentials || provider.as_deref() == Some("aws");
    let kind = if is_aws && req.kind.is_none() {
        SecretKind::AwsCredentials
    } else {
        kind
    };
    let is_pair = provider
        .as_deref()
        .and_then(presets::get)
        .is_some_and(|p| p.pair_labels().is_some());
    let kind = if is_pair && req.kind.is_none() {
        SecretKind::BasicAuth
    } else {
        kind
    };
    let mut upstreams: Vec<String> = if req.upstreams.is_empty() {
        provider_hosts(provider.as_deref())
    } else {
        req.upstreams.clone()
    };
    upstreams = normalize_upstreams(&upstreams)?;
    let mut fields: BTreeMap<String, SecretBytes> = req
        .fields
        .iter()
        .map(|(k, v)| (k.clone(), SecretBytes::from_slice(v.as_bytes())))
        .collect();
    let mut value = SecretBytes::from_slice(req.value.as_bytes());
    // Stored shape for AWS: the secret access key is the value, the key id and
    // any session token are fields.
    if is_aws && !fields.contains_key("access_key_id") {
        let Some(c) = &aws_text else {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "aws_credentials_incomplete",
                "AWS needs an access key id and a secret access key. Paste both (two lines, a ~/.aws/credentials section, the console's CSV, or the JSON printed by `aws sts`), or send the secret access key as the value with a field access_key_id.",
            ));
        };
        value = SecretBytes::from_slice(c.secret_access_key.as_bytes());
        fields.insert(
            "access_key_id".into(),
            SecretBytes::from_slice(c.access_key_id.as_bytes()),
        );
        if let Some(token) = &c.session_token {
            fields.insert(
                "session_token".into(),
                SecretBytes::from_slice(token.as_bytes()),
            );
        }
    }
    // Stored shape for a key in two parts: the password is the value, the
    // username a field. With only one part given the key is still stored
    // (`usk import` meets them one at a time); the test and any call say what
    // is missing.
    if is_pair && !fields.contains_key("username") {
        if let Some((user, pass)) = providers::split_pair(&req.value) {
            value = SecretBytes::from_slice(pass.as_bytes());
            fields.insert("username".into(), SecretBytes::from_slice(user.as_bytes()));
        }
    }
    if is_pair {
        put_pair_right(provider.as_deref(), &mut value, &mut fields);
    }
    // Stored shape for an OAuth client: the refresh token is the value; client
    // id, client secret, token URL and scope are fields.
    if kind == SecretKind::Oauth2Client {
        if !fields.contains_key("client_id") {
            let Some(c) = &oauth_text else {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "oauth_client_incomplete",
                    "an OAuth client needs a client id, a refresh token and a token URL. Paste the JSON your OAuth tooling wrote (client_id, client_secret, refresh_token, token_uri), or send the refresh token as the value with fields client_id and token_url.",
                ));
            };
            value = SecretBytes::from_slice(c.refresh_token.as_bytes());
            let mut put = |name: &str, v: &str| {
                fields.insert(name.to_string(), SecretBytes::from_slice(v.as_bytes()));
            };
            put("client_id", &c.client_id);
            if let Some(v) = &c.client_secret {
                put("client_secret", v);
            }
            if let Some(v) = &c.token_url {
                put("token_url", v);
            }
            if let Some(v) = &c.scope {
                put("scope", v);
            }
        }
        let token_url = fields
            .get("token_url")
            .and_then(|v| core::str::from_utf8(v.expose()).ok())
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "oauth_client_incomplete",
                    "an OAuth client needs its token URL (field token_url): where the refresh token is exchanged",
                )
            })?;
        // https only (plain http for loopback), and a real URL.
        let token_host = unseenkey_core::broker::Upstream::parse(&token_url)
            .ok()
            .filter(|_| token_url.contains("://") && reqwest::Url::parse(&token_url).is_ok())
            .map(|u| u.host)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_token_url",
                    "token_url must be an https URL",
                )
            })?;
        if upstreams.is_empty() && token_url == providers::GOOGLE_TOKEN_URL {
            upstreams = vec!["*.googleapis.com".to_string()];
        }
        if upstreams.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "upstream_required",
                "an OAuth client needs the API host(s) it is used with: pass upstreams",
            ));
        }
        // The token endpoint is somewhere the secret is sent: put it on the list.
        if !unseenkey_core::policy::eval::host_allowed(&upstreams, &token_host) {
            upstreams.push(token_host);
        }
    }
    // A Google key file stays whole, so `usk run` can hand it to a tool that
    // wants the file. Its signing key is also a field, so the scrubber guards
    // the key on its own. Scopes may come later: without them the key can still
    // be stored and injected, and the broker says what is missing when used.
    if kind == SecretKind::GcpServiceAccount {
        let account = providers::parse_service_account(&req.value).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "service_account_incomplete",
                "a Google service account needs its whole JSON key file, with client_email and private_key",
            )
        })?;
        if !crate::oauth::is_signing_key(&account.private_key) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_private_key",
                "the key file's private_key is not a PKCS#8 RSA key; download a new JSON key from Google Cloud",
            ));
        }
        fields.insert(
            "private_key".into(),
            SecretBytes::from_slice(account.private_key.as_bytes()),
        );
        let token_host = unseenkey_core::broker::Upstream::parse(&account.token_url)
            .ok()
            .filter(|_| {
                account.token_url.contains("://") && reqwest::Url::parse(&account.token_url).is_ok()
            })
            .map(|u| u.host)
            .ok_or_else(|| {
                ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_token_url",
                    "the key file's token_uri must be an https URL",
                )
            })?;
        // The token endpoint is somewhere the signed request is sent.
        if !unseenkey_core::policy::eval::host_allowed(&upstreams, &token_host) {
            upstreams.push(token_host);
        }
    }
    let new = NewSecret {
        name: req.name.clone(),
        kind,
        value,
        fields,
        provider: provider.clone(),
        upstreams: upstreams.clone(),
        tags: req.tags.clone(),
        notes: req.notes.clone(),
    };
    let id = {
        let mut v = s.vault.lock().await;
        let id = v.add(new)?;
        s.audit_note(
            &mut v,
            kinds::SECRET_CREATED,
            serde_json::json!({ "id": id.to_hex(), "name": req.name.trim(), "provider": provider }),
        );
        s.rebuild_scrubber(&v);
        id
    };
    s.emit(Event::SecretChanged {
        id: id.to_hex(),
        change: "created",
    });
    tracing::info!(secret = %id, "secret created");
    Ok((
        StatusCode::CREATED,
        Json(Created {
            id: id.to_hex(),
            name: req.name.trim().to_string(),
            kind: kind.as_str().to_string(),
            needs_host: provider
                .as_deref()
                .and_then(presets::get)
                .filter(|p| p.pin_needed(&upstreams))
                .and_then(|p| p.tenant.as_ref())
                .map(|t| t.example.clone()),
            provider,
            upstreams,
            detected: recognised.map(|r| Detected {
                provider: r.provider,
                display: r.display,
                note: r.note,
                how: r.how.to_string(),
                testable: r.testable,
            }),
        }),
    ))
}

/// A key's two parts pasted the wrong way round are put right, when the provider's
/// usernames have a known shape. Left alone, the secret part would be treated as
/// an account id: shown to AI tools and not guarded.
fn put_pair_right(
    provider: Option<&str>,
    value: &mut SecretBytes,
    fields: &mut BTreeMap<String, SecretBytes>,
) {
    let (Some(preset), Some(user)) = (provider.and_then(presets::get), fields.get("username"))
    else {
        return;
    };
    let reversed = match (
        std::str::from_utf8(user.expose()),
        std::str::from_utf8(value.expose()),
    ) {
        (Ok(u), Ok(v)) => preset.pair_reversed(u, v),
        _ => false,
    };
    if reversed {
        let new_user = value.clone();
        *value = user.clone();
        fields.insert("username".into(), new_user);
    }
}

/// Resolve `{ref}`: a 32-hex id or a name.
fn resolve(v: &crate::state::DaemonVault, r: &str) -> Result<Id, ApiError> {
    if let Some(id) = Id::from_hex(r) {
        if v.get(&id).is_ok() {
            return Ok(id);
        }
    }
    Ok(v.get_by_name(r)?.secret_id)
}

/// A pasted key often carries a space, tab or line break at either end (a
/// copy button, a textarea). Providers refuse such a key with a plain 401, so
/// single-line values are trimmed; multi-line ones (PEM keys, credential
/// files) are kept exactly as given.
fn tidy_value(v: &mut Zeroizing<String>) {
    // A file saved by Windows tools may start with a byte order mark.
    if let Some(rest) = v.strip_prefix('\u{feff}') {
        *v = Zeroizing::new(rest.to_string());
    }
    let t = v.trim_matches(|c: char| c.is_whitespace());
    if !t.contains('\n') && t.len() != v.len() {
        *v = Zeroizing::new(t.to_string());
    }
}

/// The hosts a provider's keys may go to: the built-in table, else the
/// provider's preset (built-in or the owner's own).
pub fn provider_hosts(provider: Option<&str>) -> Vec<String> {
    let Some(id) = provider else {
        return Vec::new();
    };
    if let Some(d) = providers::provider(id) {
        return d.upstreams.iter().map(|u| u.to_string()).collect();
    }
    presets::get(id)
        .filter(|p| p.id != "generic")
        .map(|p| p.upstreams.clone())
        .unwrap_or_default()
}

/// A secret by id (hex) or name.
pub fn resolve_secret(v: &crate::state::DaemonVault, r: &str) -> Result<Id, ApiError> {
    resolve(v, r)
}

/// `GET /v1/secrets/{ref}`
pub async fn get_secret(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
) -> ApiResult<SecretMeta> {
    let v = s.vault.lock().await;
    let id = resolve(&v, &r)?;
    Ok(Json(v.get(&id)?.clone()))
}

/// Hosts as the owner typed them (`https://api.example.com/v1/`, `API.EXAMPLE.COM`,
/// `*.example.com`) become what the host lock compares: a lower-case host, or
/// a wildcard pattern left as is.
fn normalize_upstreams(list: &[String]) -> Result<Vec<String>, ApiError> {
    let mut out: Vec<String> = Vec::new();
    for raw in list {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        let host = if s.contains('*') {
            let host = s
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .trim_end_matches('/')
                .trim_end_matches('.')
                .to_ascii_lowercase();
            let labels: Vec<&str> = host.split('.').collect();
            let well_formed = labels.iter().all(|l| {
                !l.is_empty()
                    && (*l == "*"
                        || l.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
            });
            // What follows the last `*` is where the key may go: `*.co`,
            // `api.example.*`, `*.co.uk` and `*.github.io` would each let it go
            // to sites anyone can register.
            let suffix = &labels[labels.iter().rposition(|l| *l == "*").map_or(0, |i| i + 1)..];
            if !well_formed || suffix.len() < 2 || is_shared_suffix(suffix) {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_upstream",
                    format!(
                        "{raw:?} is too wide or not a host pattern; give one such as *.example.com"
                    ),
                ));
            }
            host
        } else {
            unseenkey_core::broker::Upstream::parse(s)
                .map_err(|e| {
                    ApiError::new(
                        StatusCode::BAD_REQUEST,
                        "invalid_upstream",
                        format!("{raw:?}: {e}; give a host such as api.example.com"),
                    )
                })?
                .host
        };
        if !out.contains(&host) {
            out.push(host);
        }
    }
    Ok(out)
}

/// A domain under which anyone can get a name: a country's second level
/// (`co.uk`, `com.au`) or a hosting service's (`github.io`, `vercel.app`).
/// Not the whole public suffix list, but the ones a wildcard is likely to name.
fn is_shared_suffix(labels: &[&str]) -> bool {
    const SHARED: &[&str] = &[
        "github.io",
        "gitlab.io",
        "vercel.app",
        "netlify.app",
        "pages.dev",
        "workers.dev",
        "r2.dev",
        "herokuapp.com",
        "appspot.com",
        "web.app",
        "firebaseapp.com",
        "azurewebsites.net",
        "cloudfront.net",
        "blogspot.com",
        "onrender.com",
        "fly.dev",
        "railway.app",
        "glitch.me",
        "ngrok.io",
        "ngrok-free.app",
        "ngrok.app",
        "trycloudflare.com",
        "repl.co",
        "replit.dev",
        "deno.dev",
        "surge.sh",
    ];
    let joined = labels.join(".");
    if SHARED.contains(&joined.as_str()) {
        return true;
    }
    // `co.uk`, `com.au`, `ne.jp`: a generic second level under a country.
    matches!(
        labels,
        [second, tld] if tld.len() == 2
            && matches!(
                *second,
                "co" | "com" | "net" | "org" | "gov" | "edu" | "ac" | "or" | "ne" | "go"
                    | "gen" | "ltd" | "plc" | "me" | "biz" | "info" | "nom" | "sch"
            )
    )
}

/// `PATCH /v1/secrets/{ref}` body. Every field optional.
#[derive(Deserialize, Default)]
pub struct PatchSecret {
    /// Rename.
    pub name: Option<String>,
    /// Replace tags.
    pub tags: Option<Vec<String>>,
    /// Replace upstreams.
    pub upstreams: Option<Vec<String>>,
    /// Replace notes.
    pub notes: Option<Option<String>>,
    /// Set the provider.
    pub provider: Option<Option<String>>,
    /// Allow env injection.
    pub allow_injection: Option<bool>,
    /// Exclude from scrubbing.
    pub no_scrub: Option<bool>,
    /// New value (creates a new version).
    pub value: Option<Zeroizing<String>>,
    /// New fields, used with `value`.
    #[serde(default)]
    pub fields: BTreeMap<String, Zeroizing<String>>,
    /// New scopes for a service account or OAuth client (creates a new version).
    pub scope: Option<String>,
    /// The other part of a key in two parts (creates a new version).
    pub username: Option<String>,
}

/// `PATCH /v1/secrets/{ref}`. Changing where a secret may go (`upstreams`,
/// `provider`), how it may leave the vault (`allow_injection`, `no_scrub`) or
/// what its access tokens may do (`scope`) widens access and is owner only. So
/// are its other `fields`: a token URL says where a client secret goes.
///
/// What the secret is belongs to the owner too. A new `value` or `username`
/// from a program that only read `daemon.token` would put somebody else's
/// account behind the owner's handles, and the owner's data with it. A new
/// `name` would make an approval prompt name the wrong key. Tags and notes are
/// left to the session token.
pub async fn patch_secret(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
    headers: HeaderMap,
    Json(mut p): Json<PatchSecret>,
) -> ApiResult<SecretMeta> {
    let widens = p.allow_injection.is_some()
        || p.no_scrub.is_some()
        || p.upstreams.is_some()
        || p.provider.is_some()
        || p.scope.is_some()
        || !p.fields.is_empty();
    let replaces = p.value.is_some() || p.username.is_some() || p.name.is_some();
    if widens || replaces {
        require_owner(&s, &headers)?;
    }
    if let Some(value) = p.value.as_mut() {
        tidy_value(value);
    }
    let mut v = s.vault.lock().await;
    let id = resolve(&v, &r)?;
    // Everything is checked before anything changes: a refused request stores nothing.
    let kind = v.get(&id)?.kind;
    // As it will be after this request.
    let provider = match &p.provider {
        Some(changed) => changed.clone(),
        None => v.get(&id)?.provider.clone(),
    };
    let pair = provider
        .as_deref()
        .and_then(presets::get)
        .filter(|p| p.pair_labels().is_some());
    let is_aws = kind == SecretKind::AwsCredentials || provider.as_deref() == Some("aws");
    if let Some(value) = &p.value {
        if value.is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "empty_value",
                "value is empty",
            ));
        }
        if kind == SecretKind::GcpServiceAccount {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot_replace",
                "a service account's value is its whole key file, with its scopes beside it: remove it and add the new file",
            ));
        }
        // A new secret access key belongs to a new access key id, and a pasted
        // file is not a refresh token: storing either would break the key.
        if is_aws && !p.fields.contains_key("access_key_id") {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot_replace",
                "an AWS key's parts change together: remove it and add the new one, or send the access key id with it",
            ));
        }
        if kind == SecretKind::Oauth2Client && value.trim_start().starts_with('{') {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "cannot_replace",
                "only the refresh token can be replaced here: remove this key and add the new file",
            ));
        }
    }
    if let Some(scope) = &p.scope {
        if !matches!(
            kind,
            SecretKind::GcpServiceAccount | SecretKind::Oauth2Client
        ) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "scope_not_applicable",
                "scopes apply to Google service accounts and OAuth clients",
            ));
        }
        if scope.trim().is_empty() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "empty_scope",
                "scope is empty",
            ));
        }
    }
    if let Some(username) = &p.username {
        if pair.is_none() {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "username_not_applicable",
                "only keys that come in two parts have a username",
            ));
        }
        let username = username.trim();
        if username.is_empty() || username.contains([':', '\r', '\n']) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid_username",
                "a username cannot be empty or hold a colon or a line break",
            ));
        }
    }
    if let Some(name) = &p.name {
        let name = name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(VaultError::InvalidName.into());
        }
        if v.get_by_name(name).is_ok_and(|m| m.secret_id != id) {
            return Err(VaultError::NameExists(name.into()).into());
        }
    }
    let mut upstreams = match &p.upstreams {
        Some(u) => Some(normalize_upstreams(u)?),
        None => None,
    };
    // A new provider must exist, and brings its hosts along unless the owner
    // named hosts in the same call or the key already has its own host there.
    if let Some(Some(pid)) = &p.provider {
        let preset = presets::get(pid).ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "unknown_provider",
                format!("no preset {pid:?}; `usk presets` lists them"),
            )
        })?;
        if upstreams.is_none() && !preset.upstreams.is_empty() {
            // The owner's own host at a per-customer provider stays: it must not
            // turn back into a wildcard the key cannot be used on.
            let current = &v.get(&id)?.upstreams;
            let stays = preset.tenant.is_some()
                && !current.is_empty()
                && current.iter().all(|h| {
                    !h.contains('*')
                        && unseenkey_core::policy::eval::host_allowed(&preset.upstreams, h)
                });
            if !stays {
                upstreams = Some(preset.upstreams.clone());
            }
        }
    }
    // A call already out may still bring the old value back.
    if p.value.is_some() || p.username.is_some() {
        s.retire(&v, &id);
    }
    if p.no_scrub == Some(true) {
        s.forget_retired(&v.get(&id)?.name.clone());
    }
    if let Some(value) = &p.value {
        let mut fields: BTreeMap<String, SecretBytes> = p
            .fields
            .iter()
            .map(|(k, val)| (k.clone(), SecretBytes::from_slice(val.as_bytes())))
            .collect();
        let mut new_value = SecretBytes::from_slice(value.as_bytes());
        // A new password keeps its username. A colon only splits the value when
        // nothing is stored yet, or when what precedes it is the stored username:
        // otherwise it is a password with a colon in it, and its first half must
        // not end up in a field the scrubber leaves alone. Two lines are both parts.
        if pair.is_some() && !fields.contains_key("username") {
            let stored = v.reveal(&id)?.fields;
            let stored_user = ["username", "user", "account_sid"]
                .iter()
                .find_map(|k| stored.get(*k).map(|u| (*k, u.clone())));
            let two_lines = value.trim().contains('\n');
            match (providers::split_pair(value), stored_user) {
                (Some((user, pass)), None) => {
                    new_value = SecretBytes::from_slice(pass.as_bytes());
                    fields.insert("username".into(), SecretBytes::from_slice(user.as_bytes()));
                }
                // Both parts, also when what is stored is no account and the first
                // part is: that puts a wrong pair right.
                (Some((user, pass)), Some((k, u)))
                    if two_lines
                        || u.expose() == user.as_bytes()
                        || pair.is_some_and(|p| {
                            p.username_fits(&user)
                                && std::str::from_utf8(u.expose())
                                    .is_ok_and(|text| p.username_suspect(text))
                        }) =>
                {
                    new_value = SecretBytes::from_slice(pass.as_bytes());
                    fields.insert(k.to_string(), SecretBytes::from_slice(user.as_bytes()));
                }
                (_, Some((k, u))) => {
                    fields.insert(k.to_string(), u);
                }
                (None, None) => {}
            }
        }
        // What was not sent stays: a new refresh token keeps its client id. Except
        // the fields that would win over the new value; and an AWS key is whole as
        // sent, as an old session token belongs to the old key.
        if !is_aws {
            for (k, stored) in v.reveal(&id)?.fields {
                if !matches!(k.as_str(), "password" | "refresh_token") {
                    fields.entry(k).or_insert(stored);
                }
            }
        }
        if pair.is_some() {
            put_pair_right(provider.as_deref(), &mut new_value, &mut fields);
        }
        v.update_value(&id, new_value, fields)?;
    }
    if let Some(username) = &p.username {
        let username = username.trim();
        let revealed = v.reveal(&id)?;
        let mut fields = revealed.fields.clone();
        fields.insert("username".into(), SecretBytes::from(username));
        let mut value = revealed.value.clone();
        put_pair_right(provider.as_deref(), &mut value, &mut fields);
        v.update_value(&id, value, fields)?;
    }
    if let Some(scope) = &p.scope {
        let scope = scope.trim();
        let revealed = v.reveal(&id)?;
        let mut fields = revealed.fields.clone();
        fields.insert("scope".into(), SecretBytes::from(scope));
        v.update_value(&id, revealed.value.clone(), fields)?;
    }
    let has_meta = p.name.is_some()
        || p.tags.is_some()
        || p.upstreams.is_some()
        || p.notes.is_some()
        || p.provider.is_some()
        || p.allow_injection.is_some()
        || p.no_scrub.is_some();
    if has_meta {
        v.update_meta(&id, |m| {
            if let Some(n) = p.name.clone() {
                m.name = n;
            }
            if let Some(t) = p.tags.clone() {
                m.tags = t;
            }
            if let Some(u) = upstreams.clone() {
                m.upstreams = u;
            }
            if let Some(n) = p.notes.clone() {
                m.notes = n;
            }
            if let Some(pr) = p.provider.clone() {
                m.provider = pr;
            }
            if let Some(a) = p.allow_injection {
                m.allow_injection = a;
            }
            if let Some(n) = p.no_scrub {
                m.no_scrub = n;
            }
        })?;
    }
    s.audit_note(
        &mut v,
        kinds::SECRET_UPDATED,
        serde_json::json!({ "id": id.to_hex(), "value_changed": p.value.is_some(), "scope": p.scope, "username_changed": p.username.is_some() }),
    );
    if p.value.is_some()
        || p.no_scrub.is_some()
        || p.scope.is_some()
        || p.username.is_some()
        || p.provider.is_some()
    {
        s.rebuild_scrubber(&v);
    }
    s.emit(Event::SecretChanged {
        id: id.to_hex(),
        change: "updated",
    });
    Ok(Json(v.get(&id)?.clone()))
}

/// `DELETE /v1/secrets/{ref}`. Owner only: the key is gone for good, and
/// every handle for it with it.
pub async fn delete_secret(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
    headers: HeaderMap,
) -> ApiResult<serde_json::Value> {
    require_owner(&s, &headers)?;
    let mut v = s.vault.lock().await;
    let id = resolve(&v, &r)?;
    s.retire(&v, &id);
    let revoked = v.delete(&id)?;
    for hid in &revoked {
        s.audit_note(
            &mut v,
            kinds::HANDLE_REVOKED,
            serde_json::json!({ "id": hid.to_hex(), "reason": "secret_deleted", "secret": id.to_hex() }),
        );
    }
    s.audit_note(
        &mut v,
        kinds::SECRET_DELETED,
        serde_json::json!({ "id": id.to_hex(), "handles_revoked": revoked.len() }),
    );
    s.rebuild_scrubber(&v);
    s.emit(Event::SecretChanged {
        id: id.to_hex(),
        change: "deleted",
    });
    tracing::info!(secret = %id, handles_revoked = revoked.len(), "secret deleted");
    Ok(Json(
        serde_json::json!({ "ok": true, "handles_revoked": revoked.len() }),
    ))
}

/// `POST /v1/secrets/{ref}/reveal` body.
#[derive(Deserialize)]
pub struct RevealRequest {
    /// Must be `true`.
    pub confirm: bool,
    /// Why (recorded in the audit log from M1.4).
    pub reason: Option<String>,
}

/// `POST /v1/secrets/{ref}/reveal` response. The only route that returns plaintext.
#[derive(Serialize)]
pub struct RevealResponse {
    /// Value as text, or `hex:…` for binary.
    pub value: Zeroizing<String>,
    /// Extra fields.
    pub fields: BTreeMap<String, Zeroizing<String>>,
}

fn text_or_hex(b: &SecretBytes) -> Zeroizing<String> {
    Zeroizing::new(match std::str::from_utf8(b.expose()) {
        Ok(s) => s.to_string(),
        Err(_) => format!("hex:{}", hex_of(b.expose())),
    })
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `POST /v1/secrets/{ref}/reveal`. Owner only.
pub async fn reveal_secret(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
    headers: HeaderMap,
    Json(req): Json<RevealRequest>,
) -> ApiResult<RevealResponse> {
    require_owner(&s, &headers)?;
    if !req.confirm {
        return Err(ApiError::new(
            StatusCode::BAD_REQUEST,
            "confirm_required",
            "set confirm=true to reveal a value",
        ));
    }
    let mut v = s.vault.lock().await;
    let id = resolve(&v, &r)?;
    let revealed = v.reveal(&id)?;
    // In the log before it leaves: no record, no value.
    s.audit_must(
        &mut v,
        kinds::REVEAL,
        serde_json::json!({ "id": id.to_hex(), "reason": req.reason.as_deref().unwrap_or("") }),
    )?;
    s.emit(Event::Revealed { id: id.to_hex() });
    tracing::info!(secret = %id, reason = req.reason.as_deref().unwrap_or(""), "secret revealed");
    Ok(Json(RevealResponse {
        value: text_or_hex(&revealed.value),
        fields: revealed
            .fields
            .iter()
            .map(|(k, val)| (k.clone(), text_or_hex(val)))
            .collect(),
    }))
}

/// `GET /v1/events` (server-sent events)
pub async fn events(
    State(s): State<Arc<AppState>>,
) -> Sse<impl Stream<Item = Result<SseEvent, Infallible>>> {
    let rx = s.events.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|e| {
        e.ok()
            .and_then(|ev| serde_json::to_string(&ev).ok())
            .map(|json| Ok(SseEvent::default().data(json)))
    });
    Sse::new(stream).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

/// `POST /v1/shutdown` (the body is consumed for the same reason as in `lock`)
pub async fn shutdown(
    State(s): State<Arc<AppState>>,
    _body: axum::body::Bytes,
) -> ApiResult<serde_json::Value> {
    // Signal after this response has been written, so the client sees a clean reply
    // instead of a dropped connection.
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        s.request_shutdown();
    });
    Ok(Json(serde_json::json!({ "ok": true })))
}

/// `POST /v1/secrets/{ref}/inject` body.
#[derive(Deserialize)]
pub struct InjectRequest {
    /// Environment variable the value will be placed in (audited).
    pub var: Option<String>,
    /// Command line being started (audited; never the value).
    pub command: Option<String>,
}

/// `POST /v1/secrets/{ref}/inject` — plaintext for `usk run`. Only for secrets
/// with `allow_injection`, owner only, and every call is audited as `inject`.
pub async fn inject_secret(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
    headers: HeaderMap,
    Json(req): Json<InjectRequest>,
) -> ApiResult<RevealResponse> {
    require_owner(&s, &headers)?;
    let mut v = s.vault.lock().await;
    let id = resolve(&v, &r)?;
    let meta = v.get(&id)?.clone();
    if !meta.allow_injection {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "injection_not_allowed",
            format!(
                "injection is off for {n}; the process would see the value. Enable it with: usk secret set {n} --allow-injection true",
                n = meta.name
            ),
        ));
    }
    let revealed = v.reveal(&id)?;
    s.audit_must(
        &mut v,
        kinds::INJECT,
        serde_json::json!({
            "id": id.to_hex(), "name": meta.name,
            "var": req.var.as_deref().unwrap_or(""),
            "command": req.command.as_deref().unwrap_or(""),
        }),
    )?;
    tracing::info!(secret = %id, var = req.var.as_deref().unwrap_or(""), "secret injected into a process");
    Ok(Json(RevealResponse {
        value: text_or_hex(&revealed.value),
        fields: revealed
            .fields
            .iter()
            .map(|(k, val)| (k.clone(), text_or_hex(val)))
            .collect(),
    }))
}

// ---------- handles ----------

/// `POST /v1/handles` body.
#[derive(Deserialize)]
pub struct CreateHandle {
    /// Secret name or id.
    pub secret: String,
    /// Label; defaults to the secret name.
    pub label: Option<String>,
    /// A preset policy such as `stripe:payments`. When omitted and `policy` is
    /// absent, the provider's first (recommended) policy is used, or "full" for
    /// secrets without a provider.
    pub preset_policy: Option<String>,
    /// An inline policy document.
    pub policy: Option<Policy>,
    /// Expiry in days from now.
    pub expires_in_days: Option<u32>,
    /// Give the handle the shape of the provider's own keys (D-26), for tools
    /// that refuse anything else. Off by default: the canonical `usk_h_…` form
    /// cannot be mistaken for a key.
    #[serde(default)]
    pub camouflage: bool,
    /// Requests per day, replacing the policy's own limit. A hard stop.
    pub cap_per_day: Option<u32>,
    /// Requests per minute, replacing the policy's own limit.
    pub cap_per_minute: Option<u32>,
    /// A canary: a handle that never works. Any use at all means whoever sent
    /// it has the file it was planted in; the response is `on_anomaly`
    /// (`lock` unless told otherwise).
    #[serde(default)]
    pub canary: bool,
    /// What unusual activity does to the handle: `alert`, `throttle`
    /// (default), `approve`, `pause` or `lock`.
    pub on_anomaly: Option<AnomalyResponse>,
    /// The project (name or id) the handle is for; its requests count toward
    /// the project's daily limit. The secret must be one of the project's.
    pub project: Option<String>,
}

/// What a handle looks like to owners. Never includes the handle string
/// except in the creation response.
#[derive(Serialize)]
pub struct HandleView {
    /// Handle id (hex).
    pub id: String,
    /// Label.
    pub label: String,
    /// Secret name.
    pub secret: String,
    /// Secret id (hex).
    pub secret_id: String,
    /// Provider id.
    pub provider: Option<String>,
    /// Plain-English policy.
    pub policy_explanation: String,
    /// The policy itself.
    pub policy: Policy,
    /// Unix ms.
    pub created_at: i64,
    /// Unix ms.
    pub expires_at: Option<i64>,
    /// Unix ms.
    pub revoked_at: Option<i64>,
    /// Uses.
    pub use_count: u64,
    /// Unix ms.
    pub last_used_at: Option<i64>,
    /// Usable now?
    pub active: bool,
    /// Rules the owner approved with "allow always"; cleared when the policy changes.
    pub remembered: Vec<String>,
    /// A tripwire rather than a working handle.
    pub canary: bool,
    /// What unusual activity does to it.
    pub on_anomaly: AnomalyResponse,
    /// Standing right now: `normal`, `throttled` (with `until`),
    /// `approval_required` or `paused`.
    pub status: HandleStatus,
    /// The incident behind `status`, until the owner resumes the handle.
    pub last_anomaly: Option<Anomaly>,
    /// Project id (hex) the handle was made for.
    pub project_id: Option<String>,
    /// That project's name, while it exists.
    pub project: Option<String>,
}

/// Creation response: the only place the handle string appears.
#[derive(Serialize)]
pub struct HandleCreated {
    /// The view.
    #[serde(flatten)]
    pub view: HandleView,
    /// The handle string. Shown once.
    pub handle: String,
    /// Environment variables an SDK needs, when the provider has a preset.
    pub env: BTreeMap<String, String>,
    /// Base URL for this provider through the local broker.
    pub base_url: Option<String>,
}

fn handle_view(v: &crate::state::DaemonVault, h: &HandleRecord, now: i64) -> HandleView {
    let (secret, provider, hosts) = v
        .get(&h.secret_id)
        .map(|m| (m.name.clone(), m.provider.clone(), m.upstreams.clone()))
        .unwrap_or_else(|_| ("(deleted)".into(), None, Vec::new()));
    // A policy without hosts of its own goes where its secret may go: say so.
    let shown = if h.policy.upstreams.is_empty() {
        let mut p = h.policy.clone();
        p.upstreams = hosts;
        p
    } else {
        h.policy.clone()
    };
    HandleView {
        id: h.handle_id.to_hex(),
        label: h.label.clone(),
        secret,
        secret_id: h.secret_id.to_hex(),
        provider,
        policy_explanation: explain(&shown),
        policy: h.policy.clone(),
        created_at: h.created_at,
        expires_at: h.expires_at,
        revoked_at: h.revoked_at,
        use_count: h.use_count,
        last_used_at: h.last_used_at,
        active: h.is_active(now),
        remembered: h.remembered.clone(),
        canary: h.canary,
        on_anomaly: h.on_anomaly,
        status: h.status_at(now),
        last_anomaly: h.last_anomaly.clone(),
        project_id: h.project.map(|p| p.to_hex()),
        project: h
            .project
            .and_then(|p| v.project(&p).ok().map(|p| p.name.clone())),
    }
}

fn now_ms() -> i64 {
    unseenkey_core::time::Clock::now_unix_ms(&unseenkey_core::time::SystemClock)
}

fn resolve_handle(v: &crate::state::DaemonVault, r: &str) -> Result<Id, ApiError> {
    if let Some(id) = Id::from_hex(r) {
        if v.handle(&id).is_ok() {
            return Ok(id);
        }
    }
    Ok(v.handle_by_label(r)?.handle_id)
}

/// `POST /v1/handles`. A handle with the care-level default policy can be
/// made with the session token (that is what `usk guard fix` and AI tools
/// get); naming a policy of one's own is owner only, since that is how a
/// tool would give itself more than the care level allows.
pub async fn create_handle(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateHandle>,
) -> Result<(StatusCode, Json<HandleCreated>), ApiError> {
    if req.policy.is_some() || req.preset_policy.is_some() {
        require_owner(&s, &headers)?;
    }
    let mut v = s.vault.lock().await;
    let secret_id = resolve(&v, &req.secret)?;
    let meta = v.get(&secret_id)?.clone();
    let mut policy = match (&req.policy, &req.preset_policy) {
        // A canary never resolves, so its policy is the empty one: it can do nothing.
        _ if req.canary => Policy::default(),
        (Some(p), _) => p.clone(),
        (None, Some(spec)) => presets::policy_ref(spec)
            .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_policy", e.to_string()))?,
        (None, None) => {
            presets::policy_for(meta.provider.as_deref().and_then(presets::get), s.care())
        }
    };
    let follows_care = req.policy.is_none() && req.preset_policy.is_none() && !req.canary;
    for (cap, slot) in [
        (req.cap_per_day, &mut policy.limits.requests_per_day),
        (req.cap_per_minute, &mut policy.limits.requests_per_minute),
    ] {
        if let Some(n) = cap {
            if n == 0 {
                return Err(ApiError::new(
                    StatusCode::BAD_REQUEST,
                    "invalid_cap",
                    "a cap must be at least 1; revoke the handle to stop it entirely",
                ));
            }
            *slot = Some(n);
        }
    }
    let project = match req
        .project
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        Some(r) => Some(crate::projects::resolve_project(&v, r)?),
        None => None,
    };
    let opts = HandleOptions {
        canary: req.canary,
        on_anomaly: req.on_anomaly.unwrap_or(if req.canary {
            AnomalyResponse::Lock
        } else {
            AnomalyResponse::Throttle
        }),
        project,
        follows_care,
    };
    let label = req
        .label
        .clone()
        .filter(|l| !l.trim().is_empty())
        .unwrap_or_else(|| meta.name.clone());
    let now = now_ms();
    let expires_at = req.expires_in_days.map(|d| now + d as i64 * 86_400_000);
    let format = if req.camouflage {
        // The format can depend on the kind of key (live or test, project or
        // legacy), so look at the real one.
        let real = v.reveal(&secret_id)?;
        let format = meta
            .provider
            .as_deref()
            .and_then(presets::get)
            .and_then(|p| p.handle_format_for(real.value.expose()));
        Some(format.ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "no_camouflage_format",
                "there is no key-shaped handle format for this provider and kind of key; create a normal handle",
            )
        })?)
    } else {
        None
    };
    let (record, plain) = v.create_handle_with(
        &secret_id,
        &label,
        policy,
        expires_at,
        format.as_ref(),
        opts,
    )?;
    s.audit_note(
        &mut v,
        kinds::HANDLE_CREATED,
        serde_json::json!({
            "id": record.handle_id.to_hex(), "label": record.label, "secret": meta.name,
            "expires_at": expires_at, "camouflage": req.camouflage, "canary": record.canary,
            "on_anomaly": record.on_anomaly.as_str(),
            "cap_per_day": record.policy.limits.requests_per_day,
            "cap_per_minute": record.policy.limits.requests_per_minute,
        }),
    );
    let view = handle_view(&v, &record, now);
    drop(v);
    let preset = meta.provider.as_deref().and_then(presets::get);
    let base_url = preset.map(|p| format!("{}/p/{}{}", s.base_url, p.id, p.base_path));
    let mut env = BTreeMap::new();
    if let (Some(p), Some(b)) = (preset, &base_url) {
        if let Some(var) = p.env.get("base_url") {
            env.insert(var.clone(), b.clone());
        }
        // Bearer-kind secrets (e.g. Claude Code's OAuth token) go in the
        // provider's bearer variable when it declares one.
        let key_var = if meta.kind == SecretKind::BearerToken {
            p.env.get("oauth_token").or_else(|| p.env.get("api_key"))
        } else {
            p.env.get("api_key")
        };
        if let Some(var) = key_var {
            env.insert(var.clone(), plain.clone());
        }
        // Variables the SDK insists on that carry nothing secret.
        for (name, value) in &p.env_static {
            env.insert(name.clone(), value.clone());
        }
    }
    tracing::info!(handle = %record.handle_id, label = %record.label, "handle created");
    Ok((
        StatusCode::CREATED,
        Json(HandleCreated {
            view,
            handle: plain,
            env,
            base_url,
        }),
    ))
}

/// `GET /v1/handles`
pub async fn list_handles(State(s): State<Arc<AppState>>) -> ApiResult<Vec<HandleView>> {
    let v = s.vault.lock().await;
    let now = now_ms();
    Ok(Json(
        v.handles()?
            .into_iter()
            .map(|h| handle_view(&v, h, now))
            .collect(),
    ))
}

/// `GET /v1/handles/{ref}`
pub async fn get_handle(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
) -> ApiResult<HandleView> {
    let v = s.vault.lock().await;
    let id = resolve_handle(&v, &r)?;
    Ok(Json(handle_view(&v, v.handle(&id)?, now_ms())))
}

/// `PATCH /v1/handles/{ref}` body.
#[derive(Deserialize)]
pub struct PatchHandle {
    /// Replace the policy with a preset policy.
    pub preset_policy: Option<String>,
    /// Replace the policy with an inline document.
    pub policy: Option<Policy>,
    /// Change what unusual activity does to the handle.
    pub on_anomaly: Option<AnomalyResponse>,
}

/// `PATCH /v1/handles/{ref}`. Owner only.
pub async fn patch_handle(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
    headers: HeaderMap,
    Json(p): Json<PatchHandle>,
) -> ApiResult<HandleView> {
    require_owner(&s, &headers)?;
    let mut v = s.vault.lock().await;
    let id = resolve_handle(&v, &r)?;
    let policy = match (&p.policy, &p.preset_policy) {
        (Some(pol), _) => Some(pol.clone()),
        (None, Some(spec)) => Some(presets::policy_ref(spec).map_err(|e| {
            ApiError::new(StatusCode::BAD_REQUEST, "invalid_policy", e.to_string())
        })?),
        (None, None) if p.on_anomaly.is_some() => None,
        (None, None) => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "pass policy, preset_policy or on_anomaly",
            ))
        }
    };
    if let Some(policy) = policy {
        v.set_handle_policy(&id, policy)?;
        s.audit_note(
            &mut v,
            kinds::POLICY_CHANGED,
            serde_json::json!({ "id": id.to_hex() }),
        );
    }
    if let Some(r) = p.on_anomaly {
        v.set_handle_response(&id, r)?;
        s.audit_note(
            &mut v,
            kinds::POLICY_CHANGED,
            serde_json::json!({ "id": id.to_hex(), "on_anomaly": r.as_str() }),
        );
    }
    Ok(Json(handle_view(&v, v.handle(&id)?, now_ms())))
}

/// `POST /v1/handles/{ref}/resume` — back to normal after an incident: the
/// throttle, approval mode or pause ends and the burst detector starts afresh.
/// Owner only: the incident may be the tool's own doing.
pub async fn resume_handle(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
    headers: HeaderMap,
) -> ApiResult<HandleView> {
    require_owner(&s, &headers)?;
    let mut v = s.vault.lock().await;
    let id = resolve_handle(&v, &r)?;
    let changed = v.resume_handle(&id)?;
    s.reset_denials(&id).await;
    if changed {
        s.audit_note(
            &mut v,
            kinds::HANDLE_RESUMED,
            serde_json::json!({ "id": id.to_hex() }),
        );
        tracing::info!(handle = %id, "handle resumed");
    }
    Ok(Json(handle_view(&v, v.handle(&id)?, now_ms())))
}

/// `POST /v1/handles/{ref}/forget` body.
#[derive(Deserialize, Default)]
pub struct ForgetRules {
    /// Only this rule (e.g. `POST /v1/refunds`); all remembered rules when absent.
    pub rule: Option<String>,
}

/// `POST /v1/handles/{ref}/forget` — clear "allow always" decisions.
pub async fn forget_handle_rules(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
    body: Option<Json<ForgetRules>>,
) -> ApiResult<serde_json::Value> {
    let rule = body.and_then(|Json(b)| b.rule);
    let mut v = s.vault.lock().await;
    let id = resolve_handle(&v, &r)?;
    let removed = v.forget_rules(&id, rule.as_deref())?;
    if removed > 0 {
        s.audit_note(
            &mut v,
            kinds::APPROVAL_FORGOTTEN,
            serde_json::json!({ "id": id.to_hex(), "rule": rule, "removed": removed }),
        );
    }
    Ok(Json(serde_json::json!({ "ok": true, "removed": removed })))
}

/// `DELETE /v1/handles/{ref}` — revoke.
pub async fn revoke_handle(
    State(s): State<Arc<AppState>>,
    Path(r): Path<String>,
) -> ApiResult<serde_json::Value> {
    let mut v = s.vault.lock().await;
    let id = resolve_handle(&v, &r)?;
    v.revoke_handle(&id)?;
    s.audit_note(
        &mut v,
        kinds::HANDLE_REVOKED,
        serde_json::json!({ "id": id.to_hex() }),
    );
    tracing::info!(handle = %id, "handle revoked");
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ---------- approvals ----------

/// `GET /v1/approvals` — pending requests waiting for the owner.
pub async fn approvals_list(State(s): State<Arc<AppState>>) -> ApiResult<Vec<Value>> {
    let now = unseenkey_core::time::Clock::now_unix_ms(&unseenkey_core::time::SystemClock);
    let items = s
        .approvals_pending()
        .await
        .into_iter()
        .map(|p| {
            serde_json::json!({
                "id": p.id.to_hex(), "kind": p.kind, "handle_id": p.handle_id.to_hex(), "label": p.label,
                "secret": p.secret, "caller": p.caller, "method": p.method, "host": p.host, "path": p.path,
                "scope": p.scope, "remember_key": p.remember_key, "created_at": p.created_at,
                "expires_at": p.expires_at, "seconds_left": ((p.expires_at - now) / 1000).max(0),
            })
        })
        .collect();
    Ok(Json(items))
}

/// `POST /v1/approvals/{id}` body.
#[derive(Deserialize)]
pub struct Decide {
    /// `allow` or `deny`.
    pub decision: String,
    /// Remember for this handle and rule (only meaningful with `allow`).
    #[serde(default)]
    pub remember: bool,
}

/// `POST /v1/approvals/{id}`. Owner only: an approval is the owner's answer,
/// and the tool that asked holds the session token.
pub async fn approvals_decide(
    State(s): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(d): Json<Decide>,
) -> ApiResult<serde_json::Value> {
    require_owner(&s, &headers)?;
    let allow = match d.decision.as_str() {
        "allow" => true,
        "deny" => false,
        _ => {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "invalid",
                "decision must be allow or deny",
            ))
        }
    };
    // "latest" names the one pending request. With several waiting it is
    // refused: a tool could slip its own request in just before the owner
    // answers, and the owner would approve the wrong thing.
    let id = if id == "latest" {
        let pending = s.approvals_pending().await;
        match pending.as_slice() {
            [] => {
                return Err(ApiError::new(
                    StatusCode::NOT_FOUND,
                    "not_found",
                    "nothing is waiting for approval",
                ))
            }
            [one] => one.id,
            _ => {
                return Err(ApiError::new(
                    StatusCode::CONFLICT,
                    "ambiguous",
                    format!(
                        "{} requests are waiting; pass the id of the one you mean (usk approvals lists them)",
                        pending.len()
                    ),
                ))
            }
        }
    } else {
        Id::from_hex(&id)
            .ok_or_else(|| ApiError::new(StatusCode::BAD_REQUEST, "invalid", "bad approval id"))?
    };
    match s.approval_decide(&id, allow, d.remember).await {
        Some(p) => Ok(Json(
            serde_json::json!({ "ok": true, "id": id.to_hex(), "allowed": allow, "label": p.label, "secret": p.secret }),
        )),
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such pending approval (already decided or expired)",
        )),
    }
}

// ---------- callers (MCP clients) ----------

/// `POST /v1/callers` body.
#[derive(Deserialize)]
pub struct CreateCaller {
    /// Client name, e.g. `cursor`, `claude-code`.
    pub name: String,
    /// Replace the token of a client that is already registered (owner only).
    #[serde(default)]
    pub replace: bool,
}

/// `POST /v1/callers` — register an MCP client; returns its token once.
///
/// A new name needs only the session token: the client starts with what an
/// AI tool's first use of a key gets anyway. An existing name is refused with
/// `caller_exists` unless the request says `replace` and carries the owner
/// token, because the new token inherits everything approved for that name;
/// otherwise any program that read `daemon.token` could take over Claude
/// Code's identity. A name the owner removed is refused the same way
/// (`caller_removed`), so a tool that registers itself on start cannot undo a
/// disconnect. All of these need an unlocked vault, so every registration is
/// in the audit log.
pub async fn callers_create(
    State(s): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CreateCaller>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let mut v = s.vault.lock().await;
    if v.is_locked() {
        return Err(VaultError::Locked.into());
    }
    let replacing = s.callers.exists(&req.name);
    let reconnecting = !replacing && s.callers.is_removed(&req.name);
    if (replacing || reconnecting) && !req.replace {
        return Err(if replacing {
            ApiError::new(
                StatusCode::CONFLICT,
                "caller_exists",
                format!(
                    "an AI tool named {:?} is already registered; replacing it gives the new token everything approved for it, so it needs the owner (`usk mcp install {}`)",
                    req.name, req.name
                ),
            )
        } else {
            ApiError::new(
                StatusCode::CONFLICT,
                "caller_removed",
                format!(
                    "the owner disconnected the AI tool named {:?}; reconnecting it needs the owner (`usk mcp install {}`)",
                    req.name, req.name
                ),
            )
        });
    }
    if replacing || reconnecting {
        require_owner(&s, &headers)?;
    }
    let now = unseenkey_core::time::Clock::now_unix_ms(&unseenkey_core::time::SystemClock);
    let token = s
        .callers
        .create(&req.name, now)
        .map_err(|e| ApiError::new(StatusCode::BAD_REQUEST, "invalid_caller", e.to_string()))?;
    let (kind, change) = if replacing {
        (kinds::CALLER_REPLACED, "replaced")
    } else {
        (kinds::CALLER_REGISTERED, "registered")
    };
    s.audit_note(&mut v, kind, serde_json::json!({ "name": req.name }));
    drop(v);
    s.emit(Event::CallerChanged {
        name: req.name.clone(),
        change,
    });
    tracing::info!(caller = %req.name, change, "mcp client registered");
    Ok((
        StatusCode::CREATED,
        Json(
            serde_json::json!({ "name": req.name, "caller": format!("mcp:{}", req.name), "token": token }),
        ),
    ))
}

/// `GET /v1/callers`
pub async fn callers_list(State(s): State<Arc<AppState>>) -> ApiResult<Vec<Value>> {
    Ok(Json(
        s.callers
            .list()
            .into_iter()
            .map(|(n, e)| serde_json::json!({ "name": n, "caller": format!("mcp:{n}"), "created_at": e.created_at, "last_seen_at": e.last_seen_at }))
            .collect(),
    ))
}

/// `GET /v1/callers-removed`: names the owner disconnected, which stay that way
/// until the owner reconnects them.
pub async fn callers_removed(State(s): State<Arc<AppState>>) -> ApiResult<Vec<String>> {
    Ok(Json(s.callers.removed_names()))
}

/// `DELETE /v1/callers/{name}`
pub async fn callers_remove(
    State(s): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> ApiResult<Value> {
    let removed = s
        .callers
        .remove(&name)
        .map_err(|e| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "io", e.to_string()))?;
    if !removed {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "not_found",
            "no such caller",
        ));
    }
    // Removing only takes access away, so it works while locked too; the
    // audit entry is written when the vault is open to write it.
    {
        let mut v = s.vault.lock().await;
        s.audit_note(
            &mut v,
            kinds::CALLER_REMOVED,
            serde_json::json!({ "name": name }),
        );
    }
    s.emit(Event::CallerChanged {
        name,
        change: "removed",
    });
    Ok(Json(serde_json::json!({ "ok": true })))
}

// ---------- audit ----------

/// `GET /v1/audit` query.
#[derive(Deserialize)]
pub struct AuditQuery {
    /// Start at this sequence number.
    #[serde(default)]
    pub since: u64,
    /// Only this kind.
    pub kind: Option<String>,
    /// At most this many (default 100, max 1000).
    pub limit: Option<usize>,
    /// The newest events instead of those from `since` on.
    #[serde(default)]
    pub latest: bool,
}

/// `GET /v1/audit`
pub async fn audit_list(
    State(s): State<Arc<AppState>>,
    axum::extract::Query(q): axum::extract::Query<AuditQuery>,
) -> ApiResult<Vec<unseenkey_core::audit::AuditEvent>> {
    let v = s.vault.lock().await;
    let limit = q.limit.unwrap_or(100).min(1000);
    let events = if q.latest {
        v.audit_latest(q.kind.as_deref(), limit)?
    } else {
        v.audit_events(q.since, q.kind.as_deref(), limit)?
    };
    Ok(Json(events))
}

/// `GET /v1/audit/verify`
pub async fn audit_verify(State(s): State<Arc<AppState>>) -> ApiResult<serde_json::Value> {
    let v = s.vault.lock().await;
    let report = v.audit_verify()?;
    Ok(Json(serde_json::json!({
        "ok": report.ok(), "rows": report.rows, "first_broken": report.first_broken, "contiguous": report.contiguous,
        "head": report.head, "head_checked": report.head_checked(),
    })))
}

/// Fallback for unknown routes.
pub async fn not_found() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "not_found", "no such route")
}
