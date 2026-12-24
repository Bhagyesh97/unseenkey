//! Stay-ready unlock: the vault opens by itself when a tool needs a key.
//!
//! The owner turns it on once (`POST /v1/ready`, owner only). From then on a
//! request that finds the vault locked opens it, with no password and no
//! prompt, and the agent's call goes through. What still needs the owner is
//! unchanged: an owner token comes only from the password or a device
//! credential, and opening the vault this way hands out none.
//!
//! How: a device wrap of kind [`KIND`] in the vault header (see
//! `Vault::add_key_wrap`), whose 32-byte key is random, sealed to the
//! signed-in user by the operating system and kept in `ready.bin` beside the
//! vault. The idle, sleep and screen locks keep working: they wipe the keys
//! from memory, and the next use loads them again.
//!
//! The trade-off, stated in `docs/04-threat-model.md`: the sealed key can be
//! opened by any program running as this user, at any time. Without this
//! mode such a program has to catch the vault unlocked. It is off unless the
//! owner turns it on.
//!
//! A lock the owner asked for, or one an incident caused (a canary, a burst
//! of refusals), is *held*: the vault then stays locked until the owner
//! unlocks it with the password or a device credential.

use crate::api;
use crate::paths::VaultPaths;
use crate::state::{AppState, DaemonVault};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};
use unseenkey_core::crypto::SecretBytes;
use unseenkey_core::ids::Id;
use unseenkey_core::vault::VaultError;
use zeroize::Zeroizing;

/// The `kind` of the device wrap this mode keeps in the vault header.
pub const KIND: &str = "ready";

/// The lock reason when the owner closes their own view and leaves the mode
/// as it is (`POST /v1/lock {"ready": "keep"}`): not held, so the vault opens
/// again for the next tool.
pub const REASON_VIEW: &str = "view";

/// How long to leave a failed opening alone before trying again, so a broken
/// seal costs one warning and not one per request.
const RETRY_AFTER: Duration = Duration::from_secs(30);

/// Seals a small secret to the signed-in user, with no prompt.
pub trait Sealer: Send + Sync {
    /// Whether this platform can do it at all.
    fn available(&self) -> bool;
    /// Seal `data`; `context` is bound in and is not secret.
    fn seal(&self, data: &[u8], context: &[u8]) -> std::io::Result<Vec<u8>>;
    /// Open what [`Sealer::seal`] produced with the same `context`.
    fn open(&self, sealed: &[u8], context: &[u8]) -> std::io::Result<Zeroizing<Vec<u8>>>;
}

/// The operating system's own protection for the signed-in user (Windows
/// DPAPI today; see [`crate::platform::seal_for_user`]).
pub struct OsSealer;

impl Sealer for OsSealer {
    fn available(&self) -> bool {
        crate::platform::USER_SEAL_AVAILABLE
    }
    fn seal(&self, data: &[u8], context: &[u8]) -> std::io::Result<Vec<u8>> {
        crate::platform::seal_for_user(data, context)
    }
    fn open(&self, sealed: &[u8], context: &[u8]) -> std::io::Result<Zeroizing<Vec<u8>>> {
        crate::platform::open_for_user(sealed, context)
    }
}

/// What `ready.bin` holds. Nothing in it is usable without the user's seal.
#[derive(serde::Serialize, serde::Deserialize)]
struct ReadyFile {
    v: u32,
    wrap_id: String,
    sealed: String,
}

/// The daemon's side of the stay-ready unlock.
pub struct Ready {
    file: PathBuf,
    hold_file: PathBuf,
    sealer: Box<dyn Sealer>,
    /// `ready.bin` is there. Kept in memory so the request path does not ask
    /// the file system on every call.
    armed: AtomicBool,
    /// The owner or an incident locked the vault: it stays locked.
    held: AtomicBool,
    retry_at: std::sync::Mutex<Option<Instant>>,
}

fn context(vault_id: &Id, wrap_id: &Id) -> Vec<u8> {
    let mut c = Vec::with_capacity(48);
    c.extend_from_slice(b"usk/ready/v1/");
    c.extend_from_slice(vault_id.as_bytes());
    c.push(b'/');
    c.extend_from_slice(wrap_id.as_bytes());
    c
}

impl Ready {
    /// For the vault at `paths`, sealing with `sealer`.
    pub fn new(paths: &VaultPaths, sealer: Box<dyn Sealer>) -> Self {
        let file = paths.dir.join("ready.bin");
        let hold_file = paths.dir.join("ready.hold");
        Self {
            armed: AtomicBool::new(file.exists()),
            held: AtomicBool::new(hold_file.exists()),
            file,
            hold_file,
            sealer,
            retry_at: std::sync::Mutex::new(None),
        }
    }

    /// Whether this platform supports the mode.
    pub fn available(&self) -> bool {
        self.sealer.available()
    }

    /// Whether a sealed key is on disk.
    pub fn armed(&self) -> bool {
        self.armed.load(SeqCst)
    }

    /// Whether a lock is being held for the owner.
    pub fn is_held(&self) -> bool {
        self.held.load(SeqCst)
    }

    /// Keep the vault locked until the owner unlocks it. Written to disk so a
    /// restart of the daemon does not undo a lock made for an incident.
    pub fn hold(&self) {
        if !self.armed() {
            return;
        }
        self.held.store(true, SeqCst);
        if let Err(e) = std::fs::write(&self.hold_file, b"") {
            tracing::warn!(error = %e, "could not record that the vault is to stay locked; it will until this service restarts");
        }
    }

    /// The owner unlocked: the vault may open by itself again.
    pub fn release(&self) {
        self.held.store(false, SeqCst);
        let _ = std::fs::remove_file(&self.hold_file);
        *self.retry_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// `unsupported`, `off`, `held` or `on`, for `GET /v1/status`.
    pub fn state(&self, v: &DaemonVault) -> &'static str {
        if !self.available() {
            "unsupported"
        } else if !self.armed() || !v.key_wraps().iter().any(|w| w.kind == KIND) {
            "off"
        } else if self.is_held() {
            "held"
        } else {
            "on"
        }
    }

    /// Seal `kek` for wrap `wrap_id` and put it on disk.
    pub fn store(&self, vault_id: &Id, wrap_id: &Id, kek: &[u8]) -> std::io::Result<()> {
        use base64::Engine as _;
        let sealed = self.sealer.seal(kek, &context(vault_id, wrap_id))?;
        let body = serde_json::to_vec(&ReadyFile {
            v: 1,
            wrap_id: wrap_id.to_hex(),
            sealed: base64::engine::general_purpose::STANDARD.encode(sealed),
        })
        .map_err(std::io::Error::other)?;
        // Whole or not at all: a half-written file would read as a broken seal.
        let tmp = self.file.with_extension("bin.tmp");
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &self.file)?;
        self.armed.store(true, SeqCst);
        Ok(())
    }

    /// Forget the sealed key.
    pub fn clear(&self) {
        self.armed.store(false, SeqCst);
        let _ = std::fs::remove_file(&self.file);
        self.release();
    }

    fn load(&self, vault_id: &Id) -> std::io::Result<(Id, SecretBytes)> {
        use base64::Engine as _;
        let bad = |what: &'static str| std::io::Error::new(std::io::ErrorKind::InvalidData, what);
        let file: ReadyFile = serde_json::from_slice(&std::fs::read(&self.file)?)
            .map_err(|_| bad("ready.bin is not in the expected form"))?;
        if file.v != 1 {
            return Err(bad("ready.bin is from a newer version"));
        }
        let wrap_id =
            Id::from_hex(&file.wrap_id).ok_or_else(|| bad("ready.bin names no unlock method"))?;
        let sealed = base64::engine::general_purpose::STANDARD
            .decode(file.sealed)
            .map_err(|_| bad("ready.bin is not in the expected form"))?;
        let kek = self.sealer.open(&sealed, &context(vault_id, &wrap_id))?;
        if kek.len() != 32 {
            return Err(bad("the sealed key has the wrong length"));
        }
        Ok((wrap_id, SecretBytes::from_slice(&kek)))
    }

    fn backing_off(&self) -> bool {
        self.retry_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| Instant::now() < t)
    }

    fn back_off(&self) {
        *self.retry_at.lock().unwrap_or_else(|e| e.into_inner()) =
            Some(Instant::now() + RETRY_AFTER);
    }
}

/// Open the vault if it is locked, the mode is on and no lock is being held.
/// Called before a request that needs the vault. Hands out no owner token.
/// Returns whether the vault is open afterwards.
pub async fn open_if_ready(s: &Arc<AppState>) -> bool {
    let r = &s.ready;
    if !r.armed() || r.is_held() || r.backing_off() {
        return !s.vault.lock().await.is_locked();
    }
    let mut v = s.vault.lock().await;
    if !v.is_locked() {
        return true;
    }
    // Another process may have changed the unlock methods.
    if let Err(e) = v.reload_header() {
        tracing::warn!(error = %e, "stay-ready: the vault header could not be read");
        r.back_off();
        return false;
    }
    let (wrap_id, kek) = match r.load(&v.vault_id()) {
        Ok(x) => x,
        Err(e) => {
            tracing::warn!(error = %e, "stay-ready: the sealed key could not be opened; unlock with the password and turn the mode on again");
            r.back_off();
            return false;
        }
    };
    match v.unlock_with_kek(&wrap_id, &kek) {
        Ok(()) => {
            api::after_unlock(s, v, "ready");
            true
        }
        Err(VaultError::UnlockMethodNotFound) => {
            // The owner removed the method; the file is a leftover.
            tracing::info!(
                "stay-ready: its unlock method is gone from the vault, so the mode is off"
            );
            r.clear();
            false
        }
        Err(e) => {
            tracing::warn!(error = %e, "stay-ready: the vault did not open");
            r.back_off();
            false
        }
    }
}
