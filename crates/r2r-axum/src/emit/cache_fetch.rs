//! Stampede-safe `SokuryuCache` fetch, key namespacing, envelope codec, and cancel-safe single-flight.

pub(crate) const CACHE_FETCH_HELPERS: &str = r##"#[derive(Debug, Clone, Default)]
pub struct CacheFetchOptions {
    pub expires_in: Option<u64>,
    pub race_condition_ttl: Option<u64>,
    pub version: Option<String>,
    pub namespace: Option<String>,
    pub force: bool,
}

pub fn scoped_cache_key(default_ns: &str, override_ns: Option<&str>, key: &str) -> String {
    let ns = override_ns.unwrap_or(default_ns);
    if ns.is_empty() { key.to_string() } else { format!("{ns}:{key}") }
}

fn flight_key(full_key: &str, version: Option<&str>) -> String {
    format!("{full_key}\0{}", version.unwrap_or(""))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CacheEnvelope<T> {
    #[serde(rename = "__sokuryu_v")]
    tag: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ver: Option<String>,
    exp: i64,
    val: T,
}

enum DecodedEntry<T> { Fresh(T), Stale(T), Miss }

fn encode_envelope<T: serde::Serialize>(val: &T, version: Option<&str>, soft_exp: i64) -> Result<String, String> {
    let env = CacheEnvelope { tag: 1, ver: version.map(str::to_string), exp: soft_exp, val };
    serde_json::to_string(&env).map_err(|e| format!("cache envelope encode: {e}"))
}

fn decode_envelope<T: serde::de::DeserializeOwned>(raw: &str, expected_version: Option<&str>, now: i64) -> DecodedEntry<T> {
    if let Ok(env) = serde_json::from_str::<CacheEnvelope<T>>(raw) {
        if env.tag == 1 {
            if env.ver.as_deref() != expected_version { return DecodedEntry::Miss; }
            return if env.exp > now { DecodedEntry::Fresh(env.val) } else { DecodedEntry::Stale(env.val) };
        }
    }
    if expected_version.is_none() {
        if let Ok(val) = serde_json::from_str::<T>(raw) { return DecodedEntry::Fresh(val); }
    }
    DecodedEntry::Miss
}

struct FlightSlot { notify: ::tokio::sync::Notify, done: std::sync::atomic::AtomicBool }

impl FlightSlot {
    fn new() -> Self { Self { notify: ::tokio::sync::Notify::new(), done: std::sync::atomic::AtomicBool::new(false) } }
    async fn wait(&self) {
        let notified = self.notify.notified();
        ::tokio::pin!(notified);
        notified.as_mut().enable();
        if self.done.load(std::sync::atomic::Ordering::Acquire) { return; }
        notified.await;
    }
}

struct FlightGuard {
    map: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<FlightSlot>>>>,
    key: String,
    slot: std::sync::Arc<FlightSlot>,
}

impl Drop for FlightGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.map.lock() {
            if let Some(cur) = guard.get(&self.key) {
                if std::sync::Arc::ptr_eq(cur, &self.slot) { guard.remove(&self.key); }
            }
        }
        self.slot.done.store(true, std::sync::atomic::Ordering::Release);
        self.slot.notify.notify_waiters();
    }
}

enum FlightRole { Leader(FlightGuard), Waiter(std::sync::Arc<FlightSlot>) }

#[derive(Clone)]
struct SingleFlight {
    map: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<FlightSlot>>>>,
}

impl std::fmt::Debug for SingleFlight {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("SingleFlight").finish() }
}

impl SingleFlight {
    fn new() -> Self { Self { map: std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new())) } }
    fn acquire(&self, fkey: &str) -> FlightRole {
        let mut guard = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(fkey) { return FlightRole::Waiter(std::sync::Arc::clone(existing)); }
        let slot = std::sync::Arc::new(FlightSlot::new());
        guard.insert(fkey.to_string(), std::sync::Arc::clone(&slot));
        FlightRole::Leader(FlightGuard { map: std::sync::Arc::clone(&self.map), key: fkey.to_string(), slot })
    }
}

macro_rules! sokuryu_cache_await {
    (sync, $e:expr) => { $e };
    (async, $e:expr) => { $e.await };
}

macro_rules! impl_sokuryu_cache_fetch_body {
    ($mode:ident, $self:expr, $key:expr, $opts:expr, $compute:expr) => {{
        let full_key = scoped_cache_key(&$self.namespace, $opts.namespace.as_deref(), $key);
        let ttl = $opts.expires_in.unwrap_or($self.default_ttl_secs).max(1);
        let race_ttl = $opts.race_condition_ttl.unwrap_or($self.race_condition_ttl_secs);
        let hard_ttl = ttl.saturating_add(race_ttl);
        let fkey = flight_key(&full_key, $opts.version.as_deref());
        let mut compute = Some($compute);
        loop {
            let decoded = if $opts.force { DecodedEntry::Miss }
            else if let Some(raw) = sokuryu_cache_await!($mode, $self.read_raw_scoped(&full_key)) { decode_envelope::<T>(&raw, $opts.version.as_deref(), now_unix_secs()) }
            else { DecodedEntry::Miss };
            match decoded {
                DecodedEntry::Fresh(val) => return Ok(val),
                DecodedEntry::Stale(stale_val) => match $self.flights.acquire(&fkey) {
                    FlightRole::Waiter(_) => return Ok(stale_val),
                    FlightRole::Leader(_guard) => {
                        if let Some(raw) = sokuryu_cache_await!($mode, $self.read_raw_scoped(&full_key)) {
                            if let DecodedEntry::Fresh(v) = decode_envelope::<T>(&raw, $opts.version.as_deref(), now_unix_secs()) { return Ok(v); }
                        }
                        match compute.take().expect("leader compute")().await {
                            Ok(fresh) => {
                                let soft_exp = now_unix_secs().saturating_add(ttl.min(i64::MAX as u64) as i64);
                                let payload = encode_envelope(&fresh, $opts.version.as_deref(), soft_exp)?;
                                sokuryu_cache_await!($mode, $self.write_raw_scoped(&full_key, payload, Some(hard_ttl)))?;
                                return Ok(fresh);
                            }
                            Err(_) => {
                                let ext = race_ttl.max(1);
                                let soft_exp = now_unix_secs().saturating_add(ext.min(i64::MAX as u64) as i64);
                                if let Ok(payload) = encode_envelope(&stale_val, $opts.version.as_deref(), soft_exp) {
                                    let _ = sokuryu_cache_await!($mode, $self.write_raw_scoped(&full_key, payload, Some(ext.saturating_mul(2))));
                                }
                                return Ok(stale_val);
                            }
                        }
                    }
                },
                DecodedEntry::Miss => match $self.flights.acquire(&fkey) {
                    FlightRole::Leader(_guard) => {
                        if !$opts.force {
                            if let Some(raw) = sokuryu_cache_await!($mode, $self.read_raw_scoped(&full_key)) {
                                if let DecodedEntry::Fresh(v) = decode_envelope::<T>(&raw, $opts.version.as_deref(), now_unix_secs()) { return Ok(v); }
                            }
                        }
                        let val = compute.take().expect("leader compute")().await?;
                        let soft_exp = now_unix_secs().saturating_add(ttl.min(i64::MAX as u64) as i64);
                        let payload = encode_envelope(&val, $opts.version.as_deref(), soft_exp)?;
                        sokuryu_cache_await!($mode, $self.write_raw_scoped(&full_key, payload, Some(hard_ttl)))?;
                        return Ok(val);
                    }
                    FlightRole::Waiter(slot) => slot.wait().await,
                },
            }
        }
    }};
}
"##;

#[cfg(test)]
mod tests {
    use crate::{compile, emit_files};
    use std::process::Command;

    #[test]
    fn cache_dsl_emits_namespace_race_ttl_and_decoupled_runtime() {
        for backend in ["memory", "sqlite", "mysql", "postgres"] {
            let src = format!("application \"c_{backend}\" do\n  set :rust, :none\n  cache :{backend}, default_ttl: 45, namespace: \"prod_v1\", race_condition_ttl: 15\nend\n");
            let ir = compile("app.rbst", &src).unwrap();
            let files = emit_files(&ir);
            let c = &files["src/cache.rs"];
            assert!(c.contains("pub const CACHE_NAMESPACE: &str = \"prod_v1\";"));
            assert!(c.contains("pub const CACHE_RACE_CONDITION_TTL_SECS: u64 = 15;"));
            assert!(c.contains("pub async fn fetch_with_options"));
            assert!(!c.contains("axum::") && !c.contains("crate::routes"));
        }
    }

    #[test]
    fn cache_singleflight_stale_while_revalidate_cancel_and_version_live_oracle() {
        let src = "application \"sf_oracle\" do\n  set :rust, :none\n  cache :memory, default_ttl: 30, namespace: \"ns1\", race_condition_ttl: 20\n  get \"/ok\" do\n    text(\"ok\")\n  end\nend\n";
        let ir = compile("sf.rbst", src).unwrap();
        let mut files = emit_files(&ir);
        files.get_mut("src/main.rs").unwrap().push_str(LIVE_CACHE_TESTS);
        let out_dir = std::env::temp_dir().join(format!("r2r_cache_sf_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out_dir);
        for (rel, body) in &files {
            let p = out_dir.join(rel);
            if let Some(par) = p.parent() { std::fs::create_dir_all(par).unwrap(); }
            std::fs::write(p, body).unwrap();
        }
        let target_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/r2r_emitted_shared");
        let manifest = out_dir.join("Cargo.toml");
        let run = |offline: bool| {
            let mut cmd = Command::new("cargo");
            cmd.current_dir(&out_dir).arg("test").arg("--locked");
            if offline {
                cmd.arg("--offline");
            }
            cmd.arg("--manifest-path")
                .arg(&manifest)
                .arg("--target-dir")
                .arg(&target_dir)
                .env("RUSTFLAGS", "-Dwarnings")
                .output()
                .expect("spawn cargo")
        };
        let mut out = run(true);
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"]
                .iter()
                .any(|p| stderr.contains(p))
            {
                out = run(false);
            }
        }
        let ok = out.status.success();
        if ok { let _ = std::fs::remove_dir_all(&out_dir); }
        assert!(ok, "cache oracle failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    }

    const LIVE_CACHE_TESTS: &str = r##"
#[cfg(test)]
mod sf_tests {
    use super::*;
    use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
    #[tokio::test]
    async fn singleflight_coalesces_waiters_and_handles_cancel_version_ns_swr() {
        let c = Arc::new(cache::SokuryuCache::new(30, 64));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..10 {
            let (c2, calls2) = (Arc::clone(&c), Arc::clone(&calls));
            handles.push(tokio::spawn(async move {
                c2.fetch::<String, _, _>("sf_k", Some(30), || async move {
                    calls2.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(40)).await;
                    Ok("val1".to_string())
                }).await
            }));
        }
        for h in handles { assert_eq!(h.await.unwrap().unwrap(), "val1"); }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        c.write_versioned("vk", &"v1_data".to_string(), Some(30), Some("v1")).unwrap();
        assert_eq!(c.read_versioned::<String>("vk", Some("v1")).as_deref(), Some("v1_data"));
        assert!(c.read_versioned::<String>("vk", Some("v2")).is_none());
        assert!(c.read::<String>("vk").is_none());
        let c3 = Arc::clone(&c);
        let h_cancel = tokio::spawn(async move { c3.fetch::<String, _, _>("cancel_k", Some(30), || async { tokio::time::sleep(std::time::Duration::from_secs(5)).await; Ok("never".to_string()) }).await });
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        h_cancel.abort();
        let _ = h_cancel.await;
        assert_eq!(c.fetch::<String, _, _>("cancel_k", Some(30), || async { Ok("recovered".to_string()) }).await.unwrap(), "recovered");
        c.write_raw("raw_legacy", serde_json::to_string(&"leg").unwrap(), Some(30));
        assert_eq!(c.read::<String>("raw_legacy").as_deref(), Some("leg"));
        let other_ns = cache::SokuryuCache::new(30, 64).with_namespace("ns2");
        other_ns.write("k_iso", &"from_ns2".to_string(), Some(30)).unwrap();
        assert!(c.read::<String>("k_iso").is_none());
        c.write_raw("swr_k", "{\"__sokuryu_v\":1,\"exp\":0,\"val\":\"stale_v\"}".to_string(), Some(30));
        let got = c.fetch_with_options::<String, _, _>("swr_k", cache::CacheFetchOptions { race_condition_ttl: Some(10), ..Default::default() }, || async { Err("down".to_string()) }).await.unwrap();
        assert_eq!(got, "stale_v");
    }
}
"##;
}
