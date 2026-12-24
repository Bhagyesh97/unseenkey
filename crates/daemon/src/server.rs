//! Start and stop the daemon.

use crate::api;
use crate::guard::{ingress_guard, ready_gate, require_token};
use crate::paths::VaultPaths;
use crate::proxy;
use crate::state::AppState;
use crate::token::{self, SessionToken};
use axum::middleware::from_fn_with_state;
use axum::routing::{any, get, post};
use axum::Router;
use std::collections::HashMap;
use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::RwLock;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{broadcast, watch, Mutex};
use tokio::task::JoinHandle;
use unseenkey_core::audit::kinds;
use unseenkey_core::broker::scrub::Scrubber;
use unseenkey_core::presets;
use unseenkey_core::storage::sqlite::SqliteStorage;
use unseenkey_core::time::SystemClock;
use unseenkey_core::vault::Vault;

/// Read the whole request body before anything answers. A route that takes
/// no body, or a refusal sent before the body is read, leaves it unread;
/// hyper then closes the connection when the body arrives and the client
/// gets a reset that can discard a reply it already had (Windows) or fail a
/// socket call with "Invalid argument" (macOS).
async fn read_body(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use axum::response::IntoResponse;
    let (parts, body) = req.into_parts();
    match axum::body::to_bytes(body, proxy::MAX_BODY).await {
        Ok(bytes) => {
            next.run(axum::extract::Request::from_parts(
                parts,
                axum::body::Body::from(bytes),
            ))
            .await
        }
        Err(_) => api::ApiError::new(
            axum::http::StatusCode::PAYLOAD_TOO_LARGE,
            "body_too_large",
            "request body exceeds 32 MiB",
        )
        .into_response(),
    }
}

/// Startup failures.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// Refusing to listen anywhere but loopback.
    #[error("refusing to listen on non-loopback address {0}")]
    NotLoopback(String),
    /// Bad listen string.
    #[error("invalid listen address {0}")]
    BadAddress(String),
    /// Socket error.
    #[error("cannot bind {0}: {1}")]
    Bind(String, std::io::Error),
    /// Vault problems.
    #[error(transparent)]
    Vault(#[from] unseenkey_core::vault::VaultError),
    /// Storage problems.
    #[error(transparent)]
    Storage(#[from] unseenkey_core::storage::StorageError),
    /// Runtime file problems.
    #[error("cannot write {0}: {1}")]
    File(PathBuf, std::io::Error),
    /// Another daemon already serves this vault. Two would each hold their
    /// own copy of the index and drift apart.
    #[error("another daemon already serves this vault at {addr} (pid {pid}); stop it with `usk daemon stop`")]
    AlreadyRunning {
        /// Where it listens.
        addr: String,
        /// Its pid file, or `?`.
        pid: String,
    },
}

/// The address in the vault's runtime files if a daemon answers there.
/// Stale files from a crash answer nothing and are simply overwritten.
async fn live_daemon(http: &reqwest::Client, p: &VaultPaths) -> Option<String> {
    let addr = std::fs::read_to_string(&p.addr).ok()?.trim().to_string();
    let r = http
        .get(format!("http://{addr}/healthz"))
        .timeout(Duration::from_secs(2))
        .send()
        .await
        .ok()?;
    (r.status() == reqwest::StatusCode::OK).then_some(addr)
}

/// How to start.
#[derive(Debug, Clone)]
pub struct ServeOptions {
    /// The vault file (must exist).
    pub vault_path: PathBuf,
    /// Loopback `host:port`; port 0 for ephemeral.
    pub listen: String,
    /// Idle lock in minutes; 0 disables. Like the three switches below and
    /// the care level in `config.toml`, this is a starting value: once the
    /// vault holds the owner's settings, those apply on every unlock.
    pub idle_lock_minutes: u64,
    /// Write `daemon.token`, `daemon.addr`, `daemon.pid` next to the vault.
    pub write_runtime_files: bool,
    /// Logical host → origin to connect to instead (tests and staging only).
    pub upstream_overrides: Vec<(String, String)>,
    /// Enable the MCP `store_secret` tool.
    pub mcp_allow_store: bool,
    /// Lock when the machine suspends or wakes from a suspend.
    pub lock_on_sleep: bool,
    /// Lock when the interactive session locks (Windows only for now).
    pub lock_on_session_lock: bool,
}

/// A running daemon.
pub struct Running {
    /// Bound address.
    pub addr: SocketAddr,
    token: SessionToken,
    state: Arc<AppState>,
    handle: JoinHandle<()>,
    paths: Option<VaultPaths>,
}

impl Running {
    /// Plaintext session token (tests and in-process clients).
    pub fn token(&self) -> &str {
        self.token.plain()
    }

    /// The shared state, for tests that need to park an approval or look at
    /// counters without going through the HTTP API.
    pub fn state_for_tests(&self) -> Arc<AppState> {
        self.state.clone()
    }

    /// Request shutdown and wait for the server to finish.
    pub async fn shutdown(self) {
        self.state.request_shutdown();
        self.wait().await;
    }

    /// Lock the vault now (for hosts that get their own OS signals).
    pub async fn lock_vault(&self, reason: &'static str) -> bool {
        self.state.lock_vault(reason).await
    }

    /// Resolves once a shutdown has been requested (by the API or [`Running::shutdown`]).
    pub async fn shutdown_requested(&self) {
        let mut rx = self.state.shutdown.subscribe();
        let _ = rx.wait_for(|v| *v).await;
    }

    /// Wait until the server stops (after a shutdown request).
    pub async fn wait(self) {
        let _ = self.handle.await;
        // A sign-in under way may be about to store a new refresh token, and the
        // old one may already be dead: it gets a moment.
        let sign_in = tokio::time::timeout(SIGN_IN_GRACE, self.state.oauth.lock()).await;
        drop(sign_in);
        {
            let mut v = self.state.vault.lock().await;
            if !v.is_locked() {
                self.state.log_requests_out(&mut v, "stopped");
                self.state.audit_note(
                    &mut v,
                    kinds::LOCK,
                    serde_json::json!({ "reason": "shutdown" }),
                );
            }
            v.lock();
        }
        // Another daemon may have started while this one finished: its files stay.
        let ours = self.paths.as_ref().is_some_and(|p| {
            std::fs::read_to_string(&p.pid)
                .is_ok_and(|pid| pid.trim() == std::process::id().to_string())
        });
        if let Some(p) = self.paths.as_ref().filter(|_| ours) {
            let _ = std::fs::remove_file(&p.token);
            let _ = std::fs::remove_file(&p.addr);
            let _ = std::fs::remove_file(&p.pid);
        }
        tracing::info!("daemon stopped");
    }
}

/// How long a sign-in under way may finish after that.
const SIGN_IN_GRACE: std::time::Duration = std::time::Duration::from_secs(5);
/// How long requests in flight may finish after a stop was asked for.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(3);

fn allowed_hosts(addr: SocketAddr) -> HashSet<String> {
    let port = addr.port();
    [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("[::1]:{port}"),
    ]
    .into_iter()
    .collect()
}

/// Open the vault (locked), bind the loopback socket and start serving.
pub async fn serve(opts: ServeOptions) -> Result<Running, ServeError> {
    serve_with(opts, Box::new(crate::ready::OsSealer)).await
}

/// [`serve`] with the stay-ready key sealed by `sealer` in place of the
/// operating system (tests, which run on platforms without one).
pub async fn serve_with(
    opts: ServeOptions,
    sealer: Box<dyn crate::ready::Sealer>,
) -> Result<Running, ServeError> {
    let requested: SocketAddr = opts
        .listen
        .parse()
        .map_err(|_| ServeError::BadAddress(opts.listen.clone()))?;
    if !requested.ip().is_loopback() {
        return Err(ServeError::NotLoopback(opts.listen.clone()));
    }
    // Providers the owner added without rebuilding: `<vault dir>/presets/<id>.toml`.
    let (user_presets, problems) =
        presets::load_user_dir(&VaultPaths::from_vault_file(&opts.vault_path).presets);
    if !user_presets.is_empty() {
        tracing::info!(presets = ?user_presets, "user presets loaded");
    }
    for p in problems {
        tracing::warn!("user preset skipped: {p}");
    }
    let storage = SqliteStorage::open(&opts.vault_path)?;
    let vault = Vault::open(storage, SystemClock)?;
    // What this daemon was started with. It holds until the first unlock; a
    // vault with settings of its own then replaces all of it, and a vault
    // without takes it over once. `config.toml` can be edited by any program
    // running as the user, so it must not be able to loosen an unlocked vault.
    let seed = unseenkey_core::vault::OwnerSettings {
        care: crate::config::load(&VaultPaths::from_vault_file(&opts.vault_path).config)
            .ok()
            .and_then(|c| presets::Care::parse(&c.daemon.care))
            .unwrap_or_default(),
        idle_lock_minutes: opts.idle_lock_minutes,
        lock_on_sleep: opts.lock_on_sleep,
        lock_on_session_lock: opts.lock_on_session_lock,
        mcp_allow_store: opts.mcp_allow_store,
    }
    .clamped();
    // reqwest is built without a default TLS provider; use ring (pure Rust).
    let _ = rustls::crypto::ring::default_provider().install_default();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|e| ServeError::Bind("http client".into(), std::io::Error::other(e)))?;

    // One daemon per vault. Only daemons that register themselves compete;
    // embedded ones that keep no runtime files (tests) stay out of it.
    if opts.write_runtime_files {
        let p = VaultPaths::from_vault_file(&opts.vault_path);
        if let Some(addr) = live_daemon(&http, &p).await {
            let pid = std::fs::read_to_string(&p.pid)
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|_| "?".into());
            return Err(ServeError::AlreadyRunning { addr, pid });
        }
    }

    let listener = TcpListener::bind(requested)
        .await
        .map_err(|e| ServeError::Bind(opts.listen.clone(), e))?;
    let addr = listener
        .local_addr()
        .map_err(|e| ServeError::Bind(opts.listen.clone(), e))?;

    let token = SessionToken::generate();
    let (events, _) = broadcast::channel(64);
    let state = Arc::new(AppState {
        vault: Mutex::new(vault),
        ready: crate::ready::Ready::new(&VaultPaths::from_vault_file(&opts.vault_path), sealer),
        token_hash: token.hash(),
        owner_tokens: RwLock::new(Vec::new()),
        allowed_hosts: allowed_hosts(addr),
        last_activity: Mutex::new(Instant::now()),
        unlock_attempts: Mutex::new(Vec::new()),
        events,
        started: Instant::now(),
        seed_settings: seed,
        idle_lock_secs: Default::default(),
        care: std::sync::atomic::AtomicU8::new(1),
        lock_on_sleep: Default::default(),
        lock_on_session_lock: Default::default(),
        lock_watch_started: Default::default(),
        shutdown: watch::channel(false).0,
        retired: RwLock::new(Vec::new()),
        requests_out: std::sync::Mutex::new(HashMap::new()),
        next_request: std::sync::atomic::AtomicU64::new(0),
        scrubber: RwLock::new(Scrubber::empty()),
        usage: Default::default(),
        audit_health: Default::default(),
        denials: Mutex::new(HashMap::new()),
        http,
        upstream_overrides: opts.upstream_overrides.iter().cloned().collect(),
        base_url: format!("http://127.0.0.1:{}", addr.port()),
        approvals: Mutex::new(Default::default()),
        callers: crate::callers::Callers::load(
            &VaultPaths::from_vault_file(&opts.vault_path)
                .mcp
                .join("clients.json"),
        ),
        mcp_allow_store: Default::default(),
        oauth: Mutex::new(Default::default()),
        live_tokens: RwLock::new(Vec::new()),
    });
    state.apply_settings(&seed);

    let paths = if opts.write_runtime_files {
        let p = VaultPaths::from_vault_file(&opts.vault_path);
        token::write_token_file(&p.token, &token)
            .map_err(|e| ServeError::File(p.token.clone(), e))?;
        std::fs::write(&p.addr, addr.to_string())
            .map_err(|e| ServeError::File(p.addr.clone(), e))?;
        std::fs::write(&p.pid, std::process::id().to_string())
            .map_err(|e| ServeError::File(p.pid.clone(), e))?;
        Some(p)
    } else {
        None
    };

    let v1 = Router::new()
        .route("/status", get(api::status))
        .route("/unlock", post(api::unlock))
        .route("/confirm", post(api::confirm_owner))
        .route("/lock", post(api::lock))
        .route(
            "/unlock-methods",
            get(api::unlock_methods_list).post(api::unlock_methods_add),
        )
        .route(
            "/unlock-methods/{id}",
            axum::routing::delete(api::unlock_methods_remove),
        )
        .route("/secrets", get(api::list_secrets).post(api::create_secret))
        .route(
            "/secrets/{r}",
            get(api::get_secret)
                .patch(api::patch_secret)
                .delete(api::delete_secret),
        )
        .route("/secrets/{r}/reveal", post(api::reveal_secret))
        .route("/secrets/{r}/test", post(crate::keytest::test_secret))
        .route("/detect", post(crate::keytest::detect))
        .route("/secrets/{r}/inject", post(api::inject_secret))
        .route("/events", get(api::events))
        .route("/handles", get(api::list_handles).post(api::create_handle))
        .route(
            "/handles/{r}",
            get(api::get_handle)
                .patch(api::patch_handle)
                .delete(api::revoke_handle),
        )
        .route(
            "/projects",
            get(crate::projects::list).post(crate::projects::create),
        )
        .route(
            "/projects/{r}",
            get(crate::projects::get)
                .patch(crate::projects::patch)
                .delete(crate::projects::delete),
        )
        .route("/projects/{r}/secrets", post(crate::projects::attach))
        .route(
            "/projects/{r}/secrets/{secret}",
            axum::routing::delete(crate::projects::detach),
        )
        .route("/handles/{r}/forget", post(api::forget_handle_rules))
        .route("/handles/{r}/resume", post(api::resume_handle))
        .route("/audit", get(api::audit_list))
        .route("/audit/verify", get(api::audit_verify))
        .route("/approvals", get(api::approvals_list))
        .route("/approvals/{id}", post(api::approvals_decide))
        .route("/callers", get(api::callers_list).post(api::callers_create))
        .route("/callers-removed", get(api::callers_removed))
        .route(
            "/callers/{name}",
            axum::routing::delete(api::callers_remove),
        )
        .route("/settings", axum::routing::patch(api::patch_settings))
        .route("/ready", post(api::ready_on).delete(api::ready_off))
        .route("/ready/open", post(api::ready_open))
        .route("/shutdown", post(api::shutdown))
        // The token is checked first (the layer added last runs first): only
        // a caller holding it can make a stay-ready vault open.
        .route_layer(from_fn_with_state(state.clone(), ready_gate))
        .route_layer(from_fn_with_state(state.clone(), require_token));

    // The routes that use a key. A handle can only be checked against an
    // open vault, so here the stay-ready opening comes before any check.
    let broker = Router::new()
        .route("/p/{preset}", any(proxy::proxy))
        // AWS JSON and query protocols POST to the endpoint root: `/p/aws/`.
        .route("/p/{preset}/", any(proxy::proxy))
        .route("/p/{preset}/{*rest}", any(proxy::proxy))
        .route("/mcp", post(crate::mcp::mcp_http).get(crate::mcp::mcp_get))
        .route_layer(from_fn_with_state(state.clone(), ready_gate));

    let app = Router::new()
        .route("/healthz", get(api::healthz))
        .merge(broker)
        .nest("/v1", v1)
        .fallback(api::not_found)
        .layer(axum::middleware::from_fn(read_body))
        .layer(from_fn_with_state(state.clone(), ingress_guard))
        .with_state(state.clone());

    // Idle lock timer. Always running: the owner can turn the idle lock on,
    // off or change it while the daemon runs (`PATCH /v1/settings`).
    {
        let s = state.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(15));
            loop {
                tick.tick().await;
                let limit = s.idle_lock();
                if limit.is_zero() {
                    continue;
                }
                let idle = s.last_activity.lock().await.elapsed();
                if idle >= limit {
                    s.lock_vault("idle").await;
                }
            }
        });
    }

    let mut shutdown_rx = state.shutdown.subscribe();
    let mut grace_rx = state.shutdown.subscribe();
    let handle = tokio::spawn(async move {
        let server = axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = shutdown_rx.wait_for(|v| *v).await;
        });
        // A long stream must not keep the daemon up: what is in flight gets a
        // moment to finish, then the vault locks all the same.
        let grace = async move {
            let _ = grace_rx.wait_for(|v| *v).await;
            tokio::time::sleep(SHUTDOWN_GRACE).await;
        };
        tokio::select! {
            r = std::future::IntoFuture::into_future(server) => {
                if let Err(e) = r {
                    tracing::error!(error = %e, "server error");
                }
            }
            () = grace => tracing::warn!("stopping with requests still in flight"),
        }
    });
    tracing::info!(%addr, "daemon listening");

    Ok(Running {
        addr,
        token,
        state,
        handle,
        paths,
    })
}
