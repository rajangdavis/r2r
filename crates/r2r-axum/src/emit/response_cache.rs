//! Private GET response cache emission (`src/response_cache.rs`) with SQLite external-write sync.

/// Emit the generated application's `src/response_cache.rs` private GET cache
/// backed by `r2r-tower`'s bounded generation-invalidated store.
pub fn emit_private_response_cache_rs(cache_mb: usize) -> String {
    emit_private_response_cache_rs_with_env(cache_mb, None)
}

/// Emit `src/response_cache.rs` honoring an optional DSL cache-size env var.
pub fn emit_private_response_cache_rs_with_env(cache_mb: usize, env_var: Option<&str>) -> String {
    let mut out = r2r_tower::emit_response_cache_rs_with_env(cache_mb, env_var);
    out.push_str(AXUM_CACHE_MIDDLEWARE);
    out
}

const AXUM_CACHE_MIDDLEWARE: &str = r##"
#[inline]
fn fnv_update(hash: &mut u64, bytes: &[u8]) {
    for &byte in bytes {
        *hash ^= u64::from(byte);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

struct SharedCachedBody(std::sync::Arc<CachedResponse>);
impl AsRef<[u8]> for SharedCachedBody {
    fn as_ref(&self) -> &[u8] { &self.0.body }
}

fn write_cache_key(buf: &mut String, method: &str, path: &str, query: Option<&str>, headers: &axum::http::HeaderMap) {
    use std::fmt::Write as _;
    buf.clear();
    let cookie = headers.get(axum::http::header::COOKIE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let turbo = headers.get("turbo-frame").and_then(|v| v.to_str().ok()).unwrap_or("");
    let accept = headers.get(axum::http::header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let user_agent = headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
    let gzip = headers.get(axum::http::header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.as_bytes().windows(4).any(|w| w.eq_ignore_ascii_case(b"gzip")));
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    fnv_update(&mut hash, if gzip { b"1\0" } else { b"0\0" });
    fnv_update(&mut hash, cookie.as_bytes());
    fnv_update(&mut hash, b"\0");
    fnv_update(&mut hash, turbo.as_bytes());
    fnv_update(&mut hash, b"\0");
    fnv_update(&mut hash, accept.as_bytes());
    if !user_agent.is_empty() { fnv_update(&mut hash, b"\0"); fnv_update(&mut hash, user_agent.as_bytes()); }
    let q = query.unwrap_or("");
    buf.reserve(method.len() + 1 + path.len() + 1 + q.len() + 1 + 16);
    buf.push_str(method);
    buf.push(' ');
    buf.push_str(path);
    buf.push('?');
    buf.push_str(q);
    let _ = write!(buf, "#{hash:016x}");
}

/// Cache key: method + path + query + gzip/cookie/turbo-frame/accept/user-agent hash.
pub fn cache_key(method: &str, path: &str, query: Option<&str>, headers: &axum::http::HeaderMap) -> String {
    let mut buf = String::new();
    write_cache_key(&mut buf, method, path, query, headers);
    buf
}

fn etag_matches_inm(etag: &str, inm: &str) -> bool {
    fn norm(t: &str) -> &str { let t = t.trim(); t.strip_prefix("W/").unwrap_or(t) }
    let target = norm(etag);
    inm.split(',').any(|cand| cand.trim() == "*" || norm(cand) == target)
}

fn cached_into_response(entry: std::sync::Arc<CachedResponse>, if_none_match: Option<&str>) -> Option<axum::response::Response> {
    let not_modified = match (entry.etag.as_deref(), if_none_match) {
        (Some(etag), Some(inm)) => etag_matches_inm(etag, inm),
        _ => false,
    };
    let status = if not_modified {
        axum::http::StatusCode::NOT_MODIFIED
    } else {
        axum::http::StatusCode::from_u16(entry.status).ok()?
    };
    let mut builder = axum::response::Response::builder().status(status);
    if let Some(hdrs) = builder.headers_mut() {
        hdrs.reserve(entry.headers.len() + 3);
    }
    if !not_modified && !entry.content_type.is_empty() {
        builder = builder.header(axum::http::header::CONTENT_TYPE, entry.content_type.as_str());
    }
    if let Some(etag) = entry.etag.as_deref() {
        builder = builder.header(axum::http::header::ETAG, etag);
    }
    for (name, val) in &entry.headers {
        if not_modified && matches!(name.as_str(), "content-encoding" | "content-length") {
            continue;
        }
        builder = builder.header(name.as_str(), val.as_str());
    }
    #[cfg(test)]
    {
        builder = builder.header("x-r2r-cache", "hit");
    }
    let body = if not_modified {
        axum::body::Body::empty()
    } else {
        axum::body::Body::from(axum::body::Bytes::from_owner(SharedCachedBody(entry)))
    };
    builder.body(body).ok()
}

async fn store_response(key: String, res: axum::response::Response) -> axum::response::Response {
    if res.status() != axum::http::StatusCode::OK {
        return res;
    }
    let is_sse = res.headers().get(axum::http::header::CONTENT_TYPE).is_some_and(|v| {
        let bytes = v.as_bytes();
        bytes.len() >= 17 && bytes[..17].eq_ignore_ascii_case(b"text/event-stream")
    });
    let too_large = res.headers().get(axum::http::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<usize>().ok()).is_some_and(|n| n > MAX_BODY_BYTES);
    let clears_cookie = res.headers().get_all(axum::http::header::SET_COOKIE).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            let b = s.as_bytes();
            b.windows(9).any(|w| w.eq_ignore_ascii_case(b"max-age=0")) || b.windows(4).any(|w| w == b"1970")
        })
    });
    if is_sse || too_large || clears_cookie {
        return res;
    }
    let (parts, body) = res.into_parts();
    let bytes = match axum::body::to_bytes(body, MAX_BODY_BYTES + 1).await {
        Ok(bytes) => bytes,
        Err(_) => return axum::response::Response::from_parts(parts, axum::body::Body::empty()),
    };
    let body_out = if bytes.len() <= MAX_BODY_BYTES && cache_budget_bytes() > 0 {
        let content_type = parts.headers.get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let etag = parts.headers.get(axum::http::header::ETAG)
            .and_then(|v| v.to_str().ok()).map(str::to_string);
        let mut extra_headers = Vec::with_capacity(parts.headers.len());
        for (name, value) in &parts.headers {
            let k = name.as_str();
            if matches!(k, "content-type" | "etag" | "content-length" | "x-r2r-cache" | "date") {
                continue;
            }
            if let Ok(v) = value.to_str() {
                extra_headers.push((k.to_string(), v.to_string()));
            }
        }
        match put_with_headers_arc(key, 200, content_type, etag, extra_headers, Vec::from(bytes), CACHE_TTL_SECS) {
            Ok(arc) => axum::body::Body::from(axum::body::Bytes::from_owner(SharedCachedBody(arc))),
            Err(orig) => axum::body::Body::from(orig),
        }
    } else {
        axum::body::Body::from(bytes)
    };
    #[cfg(test)]
    let mut response = axum::response::Response::from_parts(parts, body_out);
    #[cfg(not(test))]
    let response = axum::response::Response::from_parts(parts, body_out);
    #[cfg(test)]
    response.headers_mut().insert("x-r2r-cache", axum::http::HeaderValue::from_static("miss"));
    response
}

fn route_is_private_cacheable(path: &str) -> bool {
    crate::cp5c_rt::PRIVATE_CACHE_ROUTES
        .iter()
        .any(|pat| crate::cp5c_rt::route_pattern_matches(pat, path))
}

type InflightMap = HashMap<(u64, String), tokio::sync::watch::Receiver<bool>>;
static INFLIGHT: OnceLock<std::sync::Mutex<InflightMap>> = OnceLock::new();
fn inflight() -> &'static std::sync::Mutex<InflightMap> {
    INFLIGHT.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}
struct InflightGuard {
    slot: (u64, String),
    tx: Option<tokio::sync::watch::Sender<bool>>,
}
impl Drop for InflightGuard {
    fn drop(&mut self) {
        inflight().lock().unwrap_or_else(|p| p.into_inner()).remove(&self.slot);
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(true);
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SqliteFileStamp {
    db_len: u64,
    db_mtime: Option<std::time::SystemTime>,
    wal_len: u64,
    wal_mtime: Option<std::time::SystemTime>,
}

static SQLITE_WATCH_STOP: OnceLock<std::sync::Mutex<Option<std::sync::mpsc::SyncSender<()>>>> = OnceLock::new();

// IMPORTANT: use stat(2) (std::fs::metadata) ONLY — never open()/close() SQLite db/wal/shm
// files in-process, because closing any fd to those inodes drops SQLite's POSIX fcntl locks.
fn read_sqlite_stamp(db: &std::path::Path, wal: &std::path::Path) -> SqliteFileStamp {
    let (db_len, db_mtime) = std::fs::metadata(db)
        .map(|m| (m.len(), m.modified().ok()))
        .unwrap_or((0, None));
    let (wal_len, wal_mtime) = std::fs::metadata(wal)
        .map(|m| (m.len(), m.modified().ok()))
        .unwrap_or((0, None));
    SqliteFileStamp { db_len, db_mtime, wal_len, wal_mtime }
}

/// Register the SQLite file path so external-process writes invalidate cached responses
/// asynchronously on a lightweight background watcher (zero hot-path locks or stat syscalls).
pub fn register_sqlite_target(target: &str) {
    if target.is_empty() || target == ":memory:" {
        return;
    }
    let db = std::path::PathBuf::from(target);
    let mut wal_os = db.as_os_str().to_os_string();
    wal_os.push("-wal");
    let wal = std::path::PathBuf::from(wal_os);
    let mut stamp = read_sqlite_stamp(&db, &wal);
    let (stop_tx, stop_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let cell = SQLITE_WATCH_STOP.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = cell.lock() {
        if let Some(prev) = guard.take() {
            let _ = prev.try_send(());
        }
        if std::thread::Builder::new()
            .name("r2r-resp-cache-sqlite-watch".into())
            .spawn(move || loop {
                match stop_rx.recv_timeout(std::time::Duration::from_millis(1)) {
                    Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                        let cur = read_sqlite_stamp(&db, &wal);
                        if cur != stamp {
                            stamp = cur;
                            bump_write_gen();
                        }
                    }
                }
            })
            .is_ok()
        {
            *guard = Some(stop_tx);
        }
    }
}

/// Cache opted-in GETs and invalidate the cache after every write route.
pub async fn cache_middleware(req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let is_get = req.method() == axum::http::Method::GET;
    let mutating = !is_get && req.method() != axum::http::Method::HEAD;
    if is_get && cache_budget_bytes() > 0 && route_is_private_cacheable(req.uri().path()) {
        thread_local! {
            static CACHE_KEY_BUF: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
        }
        enum CacheLookup {
            Hit(axum::response::Response),
            Miss(String),
        }
        let lookup = CACHE_KEY_BUF.with(|cell| {
            let mut guard = cell.try_borrow_mut();
            let mut fallback = String::new();
            let buf = match guard.as_mut() {
                Ok(s) => &mut **s,
                Err(_) => &mut fallback,
            };
            write_cache_key(buf, "GET", req.uri().path(), req.uri().query(), req.headers());
            if let Some(hit) = get_arc(buf).and_then(|entry| {
                let inm_ref = req.headers().get(axum::http::header::IF_NONE_MATCH).and_then(|v| v.to_str().ok());
                cached_into_response(entry, inm_ref)
            }) {
                return CacheLookup::Hit(hit);
            }
            CacheLookup::Miss(buf.to_owned())
        });
        let key = match lookup {
            CacheLookup::Hit(hit) => return hit,
            CacheLookup::Miss(k) => k,
        };
        let inm = req.headers().get(axum::http::header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()).map(str::to_owned);
        for attempt in 0..2 {
            let gen_before = current_write_gen();
            if let Some(hit) = get_arc(&key).and_then(|entry| cached_into_response(entry, inm.as_deref())) {
                return hit;
            }
            let slot = (gen_before, key.clone());
            let waiter = {
                let mut guard = inflight().lock().unwrap_or_else(|p| p.into_inner());
                if let Some(rx) = guard.get(&slot) {
                    Err(rx.clone())
                } else {
                    let (tx, rx) = tokio::sync::watch::channel(false);
                    guard.insert(slot.clone(), rx);
                    Ok(InflightGuard { slot, tx: Some(tx) })
                }
            };
            match waiter {
                Ok(_leader) => {
                    if let Some(hit) = get_arc(&key).and_then(|entry| cached_into_response(entry, inm.as_deref())) {
                        return hit;
                    }
                    let res = next.run(req).await;
                                return if current_write_gen() == gen_before {
                        store_response(key, res).await
                    } else {
                        res
                    };
                }
                Err(mut rx) => {
                    let _ = rx.wait_for(|&done| done).await;
                    if let Some(hit) = get_arc(&key).and_then(|entry| cached_into_response(entry, inm.as_deref())) {
                        return hit;
                    }
                    if attempt == 0 && current_write_gen() != gen_before {
                        continue;
                    }
                    break;
                }
            }
        }
        let gen_retry = current_write_gen();
        let res = next.run(req).await;
        return if current_write_gen() == gen_retry {
            store_response(key, res).await
        } else {
            res
        };
    }
    let res = next.run(req).await;
    if mutating {
        bump_write_gen();
    }
    res
}
"##;
