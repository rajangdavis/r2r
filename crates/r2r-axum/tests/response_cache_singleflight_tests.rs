//! Live concurrent executable-oracle tests for response-cache single-flight coalescing.

use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use crate::common;

static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_rc_sf_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const ORACLE_APP: &str = r##"
application "rc_singleflight_oracle" do
  set :rust, :none
  get "/items", cache: :private do
    text "ok"
  end
  law :smoke do
    res = respond(:get, "/items")
    assert_eq res.status, 200
    assert_eq res.header("x-r2r-cache"), "miss"
    assert res.body.include?("ok")
  end
end
"##;

const LIVE_ORACLE_MOD: &str = r##"
#[cfg(test)]
mod singleflight_oracle {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::sync::{Mutex, Notify};
    use tower::ServiceExt as _;

    static TEST_LOCK: Mutex<()> = Mutex::const_new(());

    fn get_req(uri: &str) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder().method("GET").uri(uri).body(axum::body::Body::empty()).unwrap()
    }

    async fn read_res(res: axum::response::Response) -> (u16, Option<String>, String) {
        let status = res.status().as_u16();
        let hdr = res.headers().get("x-r2r-cache").and_then(|v| v.to_str().ok()).map(str::to_string);
        let bytes = axum::body::to_bytes(res.into_body(), usize::MAX).await.unwrap();
        (status, hdr, String::from_utf8_lossy(&bytes).into_owned())
    }

    fn test_app(hits: Arc<AtomicUsize>, entered: Arc<Notify>, gate: Option<Arc<Notify>>, hang_first: bool, gate2: Option<(Arc<Notify>, Arc<Notify>)>) -> axum::Router {
        axum::Router::new()
            .route("/items", axum::routing::get(move || {
                let (hits, entered, gate, gate2) = (Arc::clone(&hits), Arc::clone(&entered), gate.clone(), gate2.clone());
                async move {
                    let n = hits.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == 1 {
                        entered.notify_one();
                        if hang_first { std::future::pending::<()>().await; } else if let Some(g) = gate { g.notified().await; }
                    } else if n == 2 {
                        if let Some((e2, g2)) = gate2 { e2.notify_one(); g2.notified().await; }
                    }
                    format!("items-v{n}")
                }
            }))
            .layer(axum::middleware::from_fn(crate::response_cache::cache_middleware))
    }

    #[tokio::test]
    async fn singleflight_coalesces_concurrent_misses() {
        let _guard = TEST_LOCK.lock().await;
        let (hits, entered, release) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()), Arc::new(Notify::new()));
        let app = test_app(Arc::clone(&hits), Arc::clone(&entered), Some(Arc::clone(&release)), false, None);
        let app_l = app.clone();
        let leader = tokio::spawn(async move { app_l.oneshot(get_req("/items?case=coalesce")).await.unwrap() });
        entered.notified().await;
        let waiters: Vec<_> = (0..7).map(|_| {
            let app_w = app.clone();
            tokio::spawn(async move { app_w.oneshot(get_req("/items?case=coalesce")).await.unwrap() })
        }).collect();
        for _ in 0..16 { tokio::task::yield_now().await; }
        release.notify_one();
        let (ls, lc, lb) = read_res(leader.await.unwrap()).await;
        assert_eq!((ls, lc.as_deref(), lb.as_str()), (200, Some("miss"), "items-v1"));
        for w in waiters {
            let (ws, wc, wb) = read_res(w.await.unwrap()).await;
            assert_eq!((ws, wc.as_deref(), wb.as_str()), (200, Some("hit"), "items-v1"));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stale_generation_does_not_poison_new_generation() {
        let _guard = TEST_LOCK.lock().await;
        let (hits, entered, release) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()), Arc::new(Notify::new()));
        let app = test_app(Arc::clone(&hits), Arc::clone(&entered), Some(Arc::clone(&release)), false, None);
        let app_l = app.clone();
        let leader = tokio::spawn(async move { app_l.oneshot(get_req("/items?case=stale")).await.unwrap() });
        entered.notified().await;
        crate::response_cache::bump_write_gen();
        release.notify_one();
        let (ls, lc, lb) = read_res(leader.await.unwrap()).await;
        assert_eq!((ls, lc.as_deref(), lb.as_str()), (200, None, "items-v1"));
        let (fs, fc, fb) = read_res(app.oneshot(get_req("/items?case=stale")).await.unwrap()).await;
        assert_eq!((fs, fc.as_deref(), fb.as_str()), (200, Some("miss"), "items-v2"));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn write_invalidation_recoalesces_woken_waiters() {
        let _guard = TEST_LOCK.lock().await;
        let (hits, e1, r1, e2, r2) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()), Arc::new(Notify::new()));
        let app = test_app(Arc::clone(&hits), Arc::clone(&e1), Some(Arc::clone(&r1)), false, Some((Arc::clone(&e2), Arc::clone(&r2))));
        let app_l = app.clone();
        let leader = tokio::spawn(async move { app_l.oneshot(get_req("/items?case=recoalesce")).await.unwrap() });
        e1.notified().await;
        let waiters: Vec<_> = (0..4).map(|_| {
            let app_w = app.clone();
            tokio::spawn(async move { app_w.oneshot(get_req("/items?case=recoalesce")).await.unwrap() })
        }).collect();
        for _ in 0..16 { tokio::task::yield_now().await; }
        crate::response_cache::bump_write_gen();
        r1.notify_one();
        assert_eq!(read_res(leader.await.unwrap()).await, (200, None, "items-v1".to_string()));
        e2.notified().await;
        for _ in 0..16 { tokio::task::yield_now().await; }
        r2.notify_one();
        let mut misses = 0usize;
        for w in waiters {
            let (ws, wc, wb) = read_res(w.await.unwrap()).await;
            assert_eq!((ws, wb.as_str()), (200, "items-v2"));
            if wc.as_deref() == Some("miss") { misses += 1; } else { assert_eq!(wc.as_deref(), Some("hit")); }
        }
        assert_eq!((misses, hits.load(Ordering::SeqCst)), (1, 2));
    }

    #[tokio::test]
    async fn dropped_leader_cleans_slot_and_wakes_waiter() {
        let _guard = TEST_LOCK.lock().await;
        let (hits, entered) = (Arc::new(AtomicUsize::new(0)), Arc::new(Notify::new()));
        let app = test_app(Arc::clone(&hits), Arc::clone(&entered), None, true, None);
        let app_l = app.clone();
        let leader = tokio::spawn(async move { app_l.oneshot(get_req("/items?case=cancel")).await.unwrap() });
        entered.notified().await;
        let app_w = app.clone();
        let waiter = tokio::spawn(async move { app_w.oneshot(get_req("/items?case=cancel")).await.unwrap() });
        for _ in 0..8 { tokio::task::yield_now().await; }
        leader.abort();
        assert!(leader.await.unwrap_err().is_cancelled());
        let (ws, wc, wb) = read_res(waiter.await.unwrap()).await;
        assert_eq!((ws, wc.as_deref(), wb.as_str()), (200, Some("miss"), "items-v2"));
        let (ns, nc, nb) = read_res(app.oneshot(get_req("/items?case=cancel")).await.unwrap()).await;
        assert_eq!((ns, nc.as_deref(), nb.as_str()), (200, Some("hit"), "items-v2"));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn cache_key_isolates_user_agent() {
        let _guard = TEST_LOCK.lock().await;
        let mut h_desk = axum::http::HeaderMap::new();
        h_desk.insert(axum::http::header::USER_AGENT, "Mozilla/5.0 Chrome/120.0".parse().unwrap());
        let mut h_mob = axum::http::HeaderMap::new();
        h_mob.insert(axum::http::header::USER_AGENT, "Mozilla/5.0 Android Mobile Chrome/120.0".parse().unwrap());
        let mut h_saf = axum::http::HeaderMap::new();
        h_saf.insert(axum::http::header::USER_AGENT, "Mozilla/5.0 Safari/605.1".parse().unwrap());
        let k_desk = crate::response_cache::cache_key("GET", "/rooms/1", None, &h_desk);
        let k_mob = crate::response_cache::cache_key("GET", "/rooms/1", None, &h_mob);
        let k_saf = crate::response_cache::cache_key("GET", "/rooms/1", None, &h_saf);
        assert_ne!(k_desk, k_mob);
        assert_ne!(k_mob, k_saf);
        assert_eq!(k_desk, crate::response_cache::cache_key("GET", "/rooms/1", None, &h_desk));
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        let app = axum::Router::new()
            .route("/items", axum::routing::get(move |headers: axum::http::HeaderMap| {
                let hits_c = Arc::clone(&hits_c);
                async move {
                    hits_c.fetch_add(1, Ordering::SeqCst);
                    let ua = headers.get(axum::http::header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or("");
                    format!("ua={ua}")
                }
            }))
            .layer(axum::middleware::from_fn(crate::response_cache::cache_middleware));
        let req_ua = |ua: &str| axum::http::Request::builder().method("GET").uri("/items?case=ua").header(axum::http::header::USER_AGENT, ua).body(axum::body::Body::empty()).unwrap();
        assert_eq!(read_res(app.clone().oneshot(req_ua("DesktopChrome")).await.unwrap()).await, (200, Some("miss".into()), "ua=DesktopChrome".into()));
        assert_eq!(read_res(app.clone().oneshot(req_ua("MobileAndroid")).await.unwrap()).await, (200, Some("miss".into()), "ua=MobileAndroid".into()));
        assert_eq!(read_res(app.clone().oneshot(req_ua("DesktopChrome")).await.unwrap()).await, (200, Some("hit".into()), "ua=DesktopChrome".into()));
        assert_eq!(read_res(app.oneshot(req_ua("MobileAndroid")).await.unwrap()).await, (200, Some("hit".into()), "ua=MobileAndroid".into()));
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }
}
"##;

#[test]
fn response_cache_singleflight_live_oracle() {
    let ir = compile("rc_singleflight.rbst", ORACLE_APP).expect("oracle app must compile");
    assert!(ir.has_response_cache());
    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "Cargo.lock must be pinned");
    files.get_mut("src/main.rs").unwrap().push_str(&format!("\n{LIVE_ORACLE_MOD}"));
    let out_dir = make_temp_dir("crate");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() { std::fs::create_dir_all(parent).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let manifest = out_dir.join("Cargo.toml");
    let law_out = common::run_cargo_offline_first(&["test", "--locked", "r2r_http_laws"], &manifest, Some(&target_dir), true);
    let law_stdout = String::from_utf8_lossy(&law_out.stdout).to_string();
    let law_stderr = String::from_utf8_lossy(&law_out.stderr).to_string();
    assert!(law_out.status.success(), "Law smoke oracle failed:\nSTDOUT:\n{law_stdout}\nSTDERR:\n{law_stderr}");
    assert!(law_stdout.contains("r2r_http_laws::law_smoke ... ok"), "missing passing law_smoke:\n{law_stdout}");
    let out = common::run_cargo_offline_first(&["test", "--locked", "singleflight_oracle"], &manifest, Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if out.status.success() { let _ = std::fs::remove_dir_all(&out_dir); }
    assert!(out.status.success(), "Single-flight oracle failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
    for name in [
        "singleflight_coalesces_concurrent_misses ... ok",
        "stale_generation_does_not_poison_new_generation ... ok",
        "write_invalidation_recoalesces_woken_waiters ... ok",
        "dropped_leader_cleans_slot_and_wakes_waiter ... ok",
        "cache_key_isolates_user_agent ... ok",
    ] {
        assert!(stdout.contains(name), "missing passing oracle test {name}:\n{stdout}");
    }
}

#[test]
fn response_cache_gates_diagnostic_header_for_non_test_builds() {
    let ir = compile("rc_gate_check.rbst", ORACLE_APP).expect("oracle app must compile");
    let files = emit_files(&ir);
    let rc_src = files.get("src/response_cache.rs").expect("src/response_cache.rs must be emitted");
    assert_eq!(
        rc_src.matches("x-r2r-cache").count(),
        3,
        "expected hit, skip-list, and miss x-r2r-cache occurrences in response_cache.rs"
    );
    assert!(
        rc_src.contains("#[cfg(test)]\n    {\n        builder = builder.header(\"x-r2r-cache\", \"hit\");\n    }"),
        "cache hit x-r2r-cache header must be gated by #[cfg(test)]:\n{rc_src}"
    );
    assert!(
        rc_src.contains("#[cfg(test)]\n    let mut response =")
            && rc_src.contains("#[cfg(not(test))]\n    let response =")
            && rc_src.contains("#[cfg(test)]\n    response.headers_mut().insert(\"x-r2r-cache\""),
        "cache miss x-r2r-cache header must be gated by #[cfg(test)]:\n{rc_src}"
    );

    let out_dir = make_temp_dir("non_test_check");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["check", "--locked", "--bins"],
        &out_dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if out.status.success() {
        let _ = std::fs::remove_dir_all(&out_dir);
    }
    assert!(
        out.status.success(),
        "Non-test binary check failed with -Dwarnings:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}

const SEAM1_PARITY_APP: &str = r##"
application "cp4_seam1_oracle" do
  set :rust, :none
  set :layout, "layouts/app"
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  database :sqlite, path: "cp4_seam1.db"
  table :items do
    column :id, :bigint, primary_key: true
    column :name, :string
  end
  query :count_items, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM items"
  execute :touch_items, args: {}, sql: "INSERT INTO items (name) VALUES ('item')"
  layout "layouts/app", template: "<html><meta name='vapid' content='{{ vapid_key }}'>{{ yield }}</html>"
  view "pages/incompatible", locals: [:reason, :vapid_key], template: "<p>{{ reason }}</p>"
  view "pages/index", locals: [:vapid_key], template: "<p>ok</p>"
  params :PageParams do
    field :blocked, :string, in: :query, optional: true
  end
  cable "/cable" do
    channel "RoomChannel", signed_stream: :secret_key, member_of: :count_items, on_subscribe: :touch_items
  end
  controller "Pages" do
    view_local :vapid_key do
      "vapid-test-key"
    end
    before_action :allow_browser
    def allow_browser
      return render("pages/incompatible", locals: { reason: "old" }, status: :bad_request) if params[:blocked] == "1"
    end
    def index
      render "pages/index", locals: {}
    end
  end
  get "/pages", to: "pages#index", params: :PageParams
  get "/items", cache: :private do
    n = db.count_items
    text("count=#{n}")
  end
  get "/get_write" do
    db.touch_items
    text("wrote")
  end
  law :blocked_and_cached do
    blocked = respond(:get, "/pages?blocked=1")
    assert_eq blocked.status, 400
    assert blocked.body.include?("vapid-test-key")
    assert blocked.body.include?("old")
    ok_page = respond(:get, "/pages")
    assert_eq ok_page.status, 200
    assert ok_page.body.include?("vapid-test-key")
    r1 = respond(:get, "/items")
    assert_eq r1.status, 200
    assert_eq r1.header("x-r2r-cache"), "miss"
    assert r1.body.include?("count=0")
    r2 = respond(:get, "/items")
    assert_eq r2.header("x-r2r-cache"), "hit"
    assert r2.body.include?("count=0")
    gw = respond(:get, "/get_write")
    assert_eq gw.status, 200
    r3 = respond(:get, "/items")
    assert_eq r3.header("x-r2r-cache"), "miss"
    assert r3.body.include?("count=1")
  end
end
"##;

#[test]
fn sqlite_write_notifier_cable_and_before_action_locals_live_oracle() {
    let ir = compile("cp4_seam1.rbst", SEAM1_PARITY_APP).expect("seam1 oracle app must compile");
    let files = emit_files(&ir);
    let main_rs = files.get("src/main.rs").expect("src/main.rs");
    assert_eq!(main_rs.matches("crate::db::register_write_notifier(crate::response_cache::bump_write_gen);").count(), 2);
    let cable_rs = files.get("src/cable.rs").expect("src/cable.rs");
    assert!(cable_rs.contains("crate::response_cache::bump_write_gen();"));
    let db_rs = files.get("src/db.rs").expect("src/db.rs");
    assert!(db_rs.contains("pub fn register_write_notifier"));
    let out_dir = make_temp_dir("seam1");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() { std::fs::create_dir_all(parent).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let manifest = out_dir.join("Cargo.toml");
    let law_out = common::run_cargo_offline_first(&["test", "--locked", "r2r_http_laws"], &manifest, Some(&target_dir), true);
    let law_stdout = String::from_utf8_lossy(&law_out.stdout).to_string();
    let law_stderr = String::from_utf8_lossy(&law_out.stderr).to_string();
    assert!(law_out.status.success(), "Seam1 law oracle failed:\nSTDOUT:\n{law_stdout}\nSTDERR:\n{law_stderr}");
    assert!(law_stdout.contains("r2r_http_laws::law_blocked_and_cached ... ok"), "missing law:\n{law_stdout}");
    let chk_out = common::run_cargo_offline_first(&["check", "--locked", "--bins"], &manifest, Some(&target_dir), true);
    let chk_stdout = String::from_utf8_lossy(&chk_out.stdout).to_string();
    let chk_stderr = String::from_utf8_lossy(&chk_out.stderr).to_string();
    if chk_out.status.success() { let _ = std::fs::remove_dir_all(&out_dir); }
    assert!(chk_out.status.success(), "Seam1 bins check failed:\nSTDOUT:\n{chk_stdout}\nSTDERR:\n{chk_stderr}");
}
