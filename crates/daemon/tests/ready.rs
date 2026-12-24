//! The stay-ready unlock: a locked vault opens when a tool needs a key, and
//! what needs the owner still does.

use serde_json::{json, Value};
use unseenkey_core::crypto::kdf::Argon2Profile;
use unseenkey_core::crypto::SecretBytes;
use unseenkey_core::storage::sqlite::SqliteStorage;
use unseenkey_core::time::SystemClock;
use unseenkey_core::vault::Vault;
use unseenkey_daemon::ready::Sealer;
use unseenkey_daemon::{serve_with, Running, ServeOptions};

const PW: &str = "test-password-123";

/// Stands in for the operating system: the same on every platform the tests
/// run on. It keeps what a real seal promises here: bound to its context, and
/// refusing changed bytes.
struct TestSealer {
    available: bool,
}

fn mask(context: &[u8]) -> [u8; 32] {
    *blake3::hash(context).as_bytes()
}

impl Sealer for TestSealer {
    fn available(&self) -> bool {
        self.available
    }
    fn seal(&self, data: &[u8], context: &[u8]) -> std::io::Result<Vec<u8>> {
        let m = mask(context);
        let mut out: Vec<u8> = data
            .iter()
            .zip(m.iter().cycle())
            .map(|(d, k)| d ^ k)
            .collect();
        out.extend_from_slice(blake3::hash(data).as_bytes());
        Ok(out)
    }
    fn open(&self, sealed: &[u8], context: &[u8]) -> std::io::Result<zeroize::Zeroizing<Vec<u8>>> {
        let bad = || std::io::Error::other("not sealed for this");
        if sealed.len() < 32 {
            return Err(bad());
        }
        let (body, tag) = sealed.split_at(sealed.len() - 32);
        let m = mask(context);
        let data: Vec<u8> = body
            .iter()
            .zip(m.iter().cycle())
            .map(|(d, k)| d ^ k)
            .collect();
        if blake3::hash(&data).as_bytes() != tag {
            return Err(bad());
        }
        Ok(zeroize::Zeroizing::new(data))
    }
}

fn make_vault(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("vault.db");
    let (_v, _kit) = Vault::create(
        SqliteStorage::open(&path).unwrap(),
        SystemClock,
        &SecretBytes::from(PW),
        Argon2Profile::MINIMUM,
    )
    .unwrap();
    path
}

async fn serve_at(vault_path: std::path::PathBuf, available: bool) -> Running {
    serve_with(
        ServeOptions {
            vault_path,
            listen: "127.0.0.1:0".into(),
            idle_lock_minutes: 0,
            write_runtime_files: false,
            upstream_overrides: vec![],
            mcp_allow_store: false,
            lock_on_sleep: false,
            lock_on_session_lock: false,
        },
        Box::new(TestSealer { available }),
    )
    .await
    .unwrap()
}

async fn start(dir: &std::path::Path) -> Running {
    serve_at(make_vault(dir), true).await
}

struct C {
    base: String,
    token: String,
    owner: std::sync::Mutex<Option<String>>,
    agent: ureq::Agent,
}

impl C {
    fn new(r: &Running) -> Self {
        Self {
            base: format!("http://{}", r.addr),
            token: r.token().to_string(),
            owner: std::sync::Mutex::new(None),
            agent: ureq::Agent::config_builder()
                .max_idle_connections(0)
                .http_status_as_error(false)
                .build()
                .new_agent(),
        }
    }
    fn send(&self, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
        let mut r = ureq::http::Request::builder()
            .method(method)
            .uri(format!("{}{}", self.base, path))
            .header("Authorization", &format!("Bearer {}", self.token));
        if let Some(o) = self.owner.lock().unwrap().as_ref() {
            r = r.header("X-Usk-Owner", o);
        }
        let resp = match body {
            Some(b) => self.agent.run(
                r.header("Content-Type", "application/json")
                    .body(b.to_string())
                    .unwrap(),
            ),
            None => self.agent.run(r.body(()).unwrap()),
        }
        .expect("transport error");
        let code = resp.status().as_u16();
        let v: Value = resp.into_body().read_json().unwrap_or(Value::Null);
        if code == 200 && (path == "/v1/unlock" || path == "/v1/confirm") {
            *self.owner.lock().unwrap() = v["owner_token"].as_str().map(str::to_string);
        }
        (code, v)
    }
    fn get(&self, path: &str) -> (u16, Value) {
        self.send("GET", path, None)
    }
    fn post(&self, path: &str, body: Value) -> (u16, Value) {
        self.send("POST", path, Some(body))
    }
    fn delete(&self, path: &str) -> (u16, Value) {
        self.send("DELETE", path, None)
    }
    fn unlock(&self) {
        assert_eq!(self.post("/v1/unlock", json!({ "password": PW })).0, 200);
    }
    /// Act as a program that holds only `daemon.token`.
    fn forget_owner(&self) {
        *self.owner.lock().unwrap() = None;
    }
    fn status(&self) -> Value {
        self.get("/v1/status").1
    }
    /// A request a tool would make: it needs the vault open.
    fn list(&self) -> u16 {
        self.get("/v1/secrets").0
    }
    fn add_secret(&self, name: &str) {
        let (code, body) = self.post(
            "/v1/secrets",
            json!({ "name": name, "value": "sk-test-0123456789abcdef", "upstreams": ["api.example.com"] }),
        );
        assert_eq!(code, 201, "{body}");
    }
    fn turn_on(&self) {
        let (code, body) = self.post("/v1/ready", json!({}));
        assert_eq!(code, 200, "{body}");
        assert_eq!(body["ready"], "on");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn off_until_the_owner_turns_it_on() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let c = C::new(&r);
    assert_eq!(c.status()["ready"], "off");
    // A locked vault stays locked for a tool.
    assert_eq!(c.list(), 401);
    assert_eq!(c.post("/v1/ready/open", json!({})).1["locked"], true);

    // Turning it on needs an open vault and the owner.
    assert_eq!(c.post("/v1/ready", json!({})).1["error"], "vault_locked");
    c.unlock();
    c.forget_owner();
    let (code, body) = c.post("/v1/ready", json!({}));
    assert_eq!(
        (code, body["error"].as_str()),
        (403, Some("owner_required"))
    );
    assert_eq!(c.status()["ready"], "off");
    assert!(!dir.path().join("ready.bin").exists());

    // An idle lock without the mode: still locked afterwards.
    r.lock_vault("idle").await;
    assert_eq!(c.list(), 401);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_locked_vault_opens_for_a_tool_and_not_for_the_owner_s_actions() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let c = C::new(&r);
    c.unlock();
    c.add_secret("alpha");
    c.turn_on();
    assert!(dir.path().join("ready.bin").exists());
    let methods = c.get("/v1/unlock-methods").1;
    assert_eq!(methods.as_array().unwrap().len(), 1);
    assert_eq!(methods[0]["kind"], "ready");

    for reason in ["idle", "sleep", "session_lock"] {
        assert!(r.lock_vault(reason).await, "{reason}");
        // Polling does not open it: the idle lock would be undone at once.
        let st = c.status();
        assert_eq!(
            (st["locked"].as_bool(), st["ready"].as_str()),
            (Some(true), Some("on"))
        );
        let _ = c.get("/v1/approvals");
        assert_eq!(c.status()["locked"], true);
        // A tool's request does.
        assert_eq!(c.list(), 200, "{reason}");
        assert_eq!(c.status()["locked"], false);
    }

    // The broker route too. With the vault open an unknown handle is told so;
    // locked, it would be told to unlock.
    r.lock_vault("idle").await;
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .new_agent();
    let resp = agent
        .get(&format!("http://{}/p/openai/v1/models", r.addr))
        .header(
            "Authorization",
            "Bearer usk_h_00000000000000000000000000000000",
        )
        .call()
        .unwrap();
    let body: Value = resp.into_body().read_json().unwrap();
    assert_eq!(body["error"], "unknown_handle", "{body}");
    assert_eq!(c.status()["locked"], false);

    // The opening made nobody the owner. The token from before the lock is
    // gone with the lock, and none was handed out since.
    r.lock_vault("idle").await;
    assert_eq!(c.list(), 200);
    let (code, body) = c.post("/v1/secrets/alpha/reveal", json!({ "confirm": true }));
    assert_eq!(
        (code, body["error"].as_str()),
        (403, Some("owner_required")),
        "{body}"
    );
    let (code, body) = c.delete("/v1/ready");
    assert_eq!(
        (code, body["error"].as_str()),
        (403, Some("owner_required"))
    );
    c.forget_owner();
    let (code, body) = c.post("/v1/ready/open", json!({}));
    assert_eq!(code, 200);
    assert!(body.get("owner_token").is_none(), "{body}");
    // The password still makes the owner.
    assert_eq!(c.post("/v1/confirm", json!({ "password": PW })).0, 200);
    assert_eq!(
        c.post("/v1/secrets/alpha/reveal", json!({ "confirm": true }))
            .0,
        200
    );

    // The log says how it was opened each time.
    let log = c.get("/v1/audit?kind=unlock").1;
    let methods: Vec<&str> = log
        .as_array()
        .or_else(|| log["events"].as_array())
        .expect("audit list")
        .iter()
        .filter_map(|e| {
            e["body"]["method"]
                .as_str()
                .or_else(|| e["method"].as_str())
        })
        .collect();
    assert!(methods.contains(&"password"), "{log}");
    assert!(
        methods.iter().filter(|m| **m == "ready").count() >= 5,
        "{log}"
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lock_by_the_owner_or_an_incident_is_held_until_the_owner_unlocks() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = make_vault(dir.path());
    for reason in ["request", "canary", "anomaly"] {
        let r = serve_at(vault_path.clone(), true).await;
        let c = C::new(&r);
        c.unlock();
        c.turn_on();
        if reason == "request" {
            assert_eq!(c.post("/v1/lock", json!({})).0, 200);
        } else {
            assert!(r.lock_vault(reason).await);
        }
        assert_eq!(c.status()["ready"], "held", "{reason}");
        assert_eq!(c.list(), 401, "{reason}");
        assert_eq!(c.post("/v1/ready/open", json!({})).1["locked"], true);

        // Restarting the service does not undo it.
        r.shutdown().await;
        let r = serve_at(vault_path.clone(), true).await;
        let c = C::new(&r);
        assert_eq!(c.status()["ready"], "held", "{reason} after a restart");
        assert_eq!(c.list(), 401, "{reason} after a restart");

        // The owner's unlock ends it, and the mode is as it was.
        c.unlock();
        assert_eq!(c.status()["ready"], "on");
        r.lock_vault("idle").await;
        assert_eq!(c.list(), 200, "{reason}: ready again");
        r.shutdown().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_owner_can_lock_their_own_view_and_leave_the_tools_working() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let c = C::new(&r);
    c.unlock();
    c.add_secret("alpha");

    // With the mode off, asking to keep it changes nothing: a lock is a lock.
    let (code, body) = c.post("/v1/lock", json!({ "ready": "keep" }));
    assert_eq!((code, body["ready"].as_str()), (200, Some("off")), "{body}");
    assert_eq!(c.list(), 401);

    c.unlock();
    c.turn_on();
    let (code, body) = c.post("/v1/lock", json!({ "ready": "keep" }));
    assert_eq!((code, body["ready"].as_str()), (200, Some("on")), "{body}");
    assert!(!dir.path().join("ready.hold").exists());
    let st = c.status();
    assert_eq!(
        (st["locked"].as_bool(), st["ready"].as_str()),
        (Some(true), Some("on"))
    );
    // The owner token from before is dead, as after any lock.
    assert_eq!(c.list(), 200);
    let (code, body) = c.post("/v1/secrets/alpha/reveal", json!({ "confirm": true }));
    assert_eq!(
        (code, body["error"].as_str()),
        (403, Some("owner_required")),
        "{body}"
    );
    // The owner comes back with the password while the vault is open for
    // the tools: a confirmation, or an unlock, both make the owner.
    assert_eq!(c.post("/v1/confirm", json!({ "password": PW })).0, 200);
    assert_eq!(
        c.post("/v1/secrets/alpha/reveal", json!({ "confirm": true }))
            .0,
        200
    );
    c.unlock();
    assert_eq!(c.status()["locked"], false);

    // A lock already held is not loosened by asking to keep the mode.
    assert_eq!(c.post("/v1/lock", json!({})).0, 200);
    assert_eq!(c.status()["ready"], "held");
    let (_, body) = c.post("/v1/lock", json!({ "ready": "keep" }));
    assert_eq!(body["ready"], "held", "{body}");
    assert_eq!(c.list(), 401);

    // The log names the two kinds of lock apart.
    c.unlock();
    let log = c.get("/v1/audit?kind=lock").1;
    let reasons: Vec<&str> = log
        .as_array()
        .or_else(|| log["events"].as_array())
        .expect("audit list")
        .iter()
        .filter_map(|e| e["body"]["reason"].as_str())
        .collect();
    assert!(
        reasons.contains(&"view") && reasons.contains(&"request"),
        "{log}"
    );
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn it_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = make_vault(dir.path());
    let r = serve_at(vault_path.clone(), true).await;
    let c = C::new(&r);
    c.unlock();
    c.add_secret("alpha");
    c.turn_on();
    r.shutdown().await;

    // A new service starts locked and opens on first use, with no password.
    let r = serve_at(vault_path.clone(), true).await;
    let c = C::new(&r);
    let st = c.status();
    assert_eq!(
        (st["locked"].as_bool(), st["ready"].as_str()),
        (Some(true), Some("on"))
    );
    assert_eq!(c.list(), 200);
    assert_eq!(c.get("/v1/secrets").1.as_array().unwrap().len(), 1);
    r.shutdown().await;

    // Turning it on twice leaves one method and one working key.
    let r = serve_at(vault_path.clone(), true).await;
    let c = C::new(&r);
    c.unlock();
    c.turn_on();
    assert_eq!(c.get("/v1/unlock-methods").1.as_array().unwrap().len(), 1);
    r.lock_vault("idle").await;
    assert_eq!(c.list(), 200);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn turning_it_off_removes_the_key_and_the_method() {
    let dir = tempfile::tempdir().unwrap();
    let r = start(dir.path()).await;
    let c = C::new(&r);
    c.unlock();
    c.turn_on();
    let (code, body) = c.delete("/v1/ready");
    assert_eq!((code, body["ready"].as_str()), (200, Some("off")), "{body}");
    assert!(!dir.path().join("ready.bin").exists());
    assert_eq!(c.get("/v1/unlock-methods").1.as_array().unwrap().len(), 0);
    r.lock_vault("idle").await;
    assert_eq!(c.list(), 401);

    // Removing the method through the general route turns it off as well.
    c.unlock();
    c.turn_on();
    let id = c.get("/v1/unlock-methods").1[0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(c.delete(&format!("/v1/unlock-methods/{id}")).0, 200);
    assert_eq!(c.status()["ready"], "off");
    assert!(!dir.path().join("ready.bin").exists());
    r.lock_vault("idle").await;
    assert_eq!(c.list(), 401);

    // And the general route cannot enroll one with a key of the caller's.
    c.unlock();
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let (code, body) = c.post(
        "/v1/unlock-methods",
        json!({ "kind": "ready", "label": "x", "salt": b64(&[1u8; 32]), "kek": b64(&[2u8; 32]) }),
    );
    assert_eq!((code, body["error"].as_str()), (400, Some("invalid")));
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_or_foreign_key_file_leaves_the_vault_locked() {
    let dir = tempfile::tempdir().unwrap();
    let vault_path = make_vault(dir.path());
    let r = serve_at(vault_path.clone(), true).await;
    let c = C::new(&r);
    c.unlock();
    c.turn_on();
    let file = dir.path().join("ready.bin");
    let good = std::fs::read(&file).unwrap();
    r.shutdown().await;

    for bad in [
        b"not json".to_vec(),
        br#"{"v":1,"wrap_id":"zz","sealed":"AAAA"}"#.to_vec(),
        br#"{"v":2,"wrap_id":"00","sealed":""}"#.to_vec(),
        // The right shape with another key inside.
        String::from_utf8(good.clone())
            .unwrap()
            .replace("\"sealed\":\"", "\"sealed\":\"AAAA")
            .into_bytes(),
    ] {
        std::fs::write(&file, &bad).unwrap();
        let r = serve_at(vault_path.clone(), true).await;
        let c = C::new(&r);
        assert_eq!(c.list(), 401, "{}", String::from_utf8_lossy(&bad));
        // The password is unaffected.
        c.unlock();
        assert_eq!(c.list(), 200);
        r.shutdown().await;
    }

    // The file put back as it was works again.
    std::fs::write(&file, &good).unwrap();
    let r = serve_at(vault_path.clone(), true).await;
    assert_eq!(C::new(&r).list(), 200);
    r.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_platform_without_a_user_seal_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let r = serve_at(make_vault(dir.path()), false).await;
    let c = C::new(&r);
    assert_eq!(c.status()["ready"], "unsupported");
    c.unlock();
    let (code, body) = c.post("/v1/ready", json!({}));
    assert_eq!(
        (code, body["error"].as_str()),
        (501, Some("ready_unsupported"))
    );
    r.shutdown().await;
}
