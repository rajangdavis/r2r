//! CP5b-1 compile-time guards, dep-bloat, and live `-Dwarnings --locked --offline` jobs/UDF oracle.

use r2r_axum::{compile, emit};
use std::path::PathBuf;
use crate::common;
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_cp5b1_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn first_code(source: &str) -> String {
    let err = compile("cp5b1_probe.rbst", source).expect_err("source must fail closed");
    err.diagnostics.first().and_then(|d| d.code.clone()).unwrap_or_default()
}

#[test]
fn later_blocks_and_job_bodies_fail_closed() {
    let later_render = r##"
application "later_render" do
  set :rust, :none
  view :home, template: "hi"
  get "/" do
    later do
      render :home
    end
    text("ok")
  end
end
"##;
    assert_eq!(first_code(later_render), "E-AXUM-LATER");

    let later_redirect = r##"
application "later_redirect" do
  set :rust, :none
  get "/" do
    later do
      redirect_to "/"
    end
    text("ok")
  end
end
"##;
    assert_eq!(first_code(later_redirect), "E-AXUM-LATER");

    let job_text = r##"
application "job_text" do
  set :rust, :none
  job :Bad do
    text("nope")
  end
  get "/" do
    text("ok")
  end
end
"##;
    assert_eq!(first_code(job_text), "E-JOBS-BODY");

    let unknown_job = r##"
application "unknown_job" do
  set :rust, :none
  get "/" do
    UnknownJob.perform_later(id: 1)
    text("ok")
  end
end
"##;
    assert_eq!(first_code(unknown_job), "E-JOBS-UNKNOWN");
}

#[test]
fn plain_app_has_zero_jobs_and_udf_bloat() {
    let ir = compile(
        "plain_cp5b1.rbst",
        "application \"plain_cp5b1\" do\n  set :rust, :none\n  get \"/\" do\n    text(\"ok\")\n  end\nend\n",
    )
    .expect("plain app must compile");
    let files = emit::files(&ir);
    assert!(!files.contains_key("src/job_handlers.rs"), "plain app must not emit src/job_handlers.rs");
    assert!(!files.contains_key("src/jobs.rs"), "plain app must not emit src/jobs.rs");
    let toml = &files["Cargo.toml"];
    assert!(!toml.contains("rusqlite"), "plain app must not depend on rusqlite:\n{toml}");
    assert!(!toml.contains("\"functions\""), "plain app must not enable rusqlite functions:\n{toml}");
    assert!(!files["src/main.rs"].contains("spawn_async_worker_loop"));
}

const UDF_DEP_APP: &str = r##"
application "cp5b1_udf_dep" do
  set :rust, :none
  set :jobs_backend, :sqlite
  database :sqlite, path: "cp5b1_udf.sqlite3", pool: 1
  table :notes do
    column :id, :i64, primary_key: true
    column :body, :string
    column :created_at, :string
  end
  execute :insert_note, args: { body: :string }, sql: "INSERT INTO notes (body, created_at) VALUES (:body, datetime('now'))"
  query :mention_ids, args: { body: :string }, returns: :string, sql: "SELECT json_group_array(value) FROM json_each(action_text_attachable_ids(:body, 'User'))"
  job :RecordNotice, args: { msg: :string }, queue: :default, retries: 2 do |msg|
    db.insert_note(body: msg)
  end
  get "/mentions/:body" do
    render json: db.mention_ids(body: params[:body])
  end
end
"##;

#[test]
fn sqlite_jobs_app_preserves_rusqlite_functions_feature() {
    let ir = compile("cp5b1_udf_dep.rbst", UDF_DEP_APP).expect("sqlite jobs app must compile");
    let files = emit::files(&ir);
    let toml = &files["Cargo.toml"];
    assert!(
        toml.contains("rusqlite = { version = \"0.42\", features = [\"bundled\", \"hooks\", \"functions\"] }"),
        "rusqlite functions feature must survive jobs deps:\n{toml}"
    );
    assert!(files.contains_key("src/job_handlers.rs"), "jobs app must emit src/job_handlers.rs");
    let handlers = &files["src/job_handlers.rs"];
    assert!(handlers.contains("pub struct AppJobHandler"));
    assert!(handlers.contains("impl crate::jobs::AsyncJobHandler for AppJobHandler"));
    assert!(handlers.contains("crate::db::insert_note"), "job body must lower real db dispatch:\n{handlers}");
    assert!(handlers.contains("crate::jobs::JobArgsRecordNotice"));
    let main_rs = &files["src/main.rs"];
    assert!(main_rs.contains("mod job_handlers;"));
    assert!(main_rs.contains("jobs::spawn_async_worker_loop("));
    assert!(main_rs.contains("job_handlers::AppJobHandler::new(db.clone())"));
    assert!(!main_rs.contains("FnJobHandler"));
}

const ORACLE_APP: &str = r##"
application "cp5b1_jobs_oracle", version: "0.1.0" do
  set :rust, :none
  set :jobs_backend, :sqlite
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  cookies secret: :secret_key, format: :rails7
  database :sqlite, path: "cp5b1_oracle.sqlite3", pool: 2
  table :notes do
    column :id, :i64, primary_key: true
    column :body, :string
    column :created_at, :string
  end
  execute :insert_note, args: { body: :string }, sql: "INSERT INTO notes (body, created_at) VALUES (:body, datetime('now'))"
  query :count_notes, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM notes"
  query :mention_ids, args: { body: :string }, returns: :string, sql: "SELECT json_group_array(value) FROM json_each(action_text_attachable_ids(:body, 'User'))"
  job :RecordNotice, args: { msg: :string, should_fail: :bool }, queue: :default, retries: 2 do |msg, should_fail|
    raise("boom") if should_fail
    db.insert_note(body: msg)
    broadcast("notices", msg)
  end
  job :PingAudit do
    db.insert_note(body: "zero-arg")
  end
  job :LegacyNoBody do
    arg :x, :i64
  end
  cable "/cable", authenticate_with: :user do
    channel "NoticesChannel" do
      stream_from { |user| "notices" }
    end
  end
  post "/enqueue" do
    RecordNotice.perform_later(msg: "hello", should_fail: false)
    perform_later_in(0, :RecordNotice, msg: "delayed", should_fail: false)
    PingAudit.perform_later
    text("queued")
  end
  get "/fail" do
    RecordNotice.set(wait: 0).perform_later(msg: "boom", should_fail: true)
    text("queued-fail")
  end
  post "/later" do
    later do
      db.insert_note(body: "from-later")
      broadcast("notices", "from-later")
    end
    text("accepted")
  end
  get "/mentions/:body" do
    html = "<action-text-attachment sgid=\"#{params[:body]}\"></action-text-attachment>"
    render json: db.mention_ids(body: html)
  end
end
"##;

#[test]
fn cp5b1_live_jobs_udf_oracle() {
    let ir = compile("cp5b1_jobs_oracle.rbst", ORACLE_APP).expect("CP5b1 oracle app must compile");
    let mut files = emit::files(&ir);
    assert!(files.contains_key("Cargo.lock"), "CP5b1 app must emit pinned Cargo.lock");
    assert!(files.contains_key("src/job_handlers.rs"));
    assert!(files.contains_key("src/cable.rs"));
    assert!(files["src/main.rs"].contains("jobs::spawn_async_worker_loop("));
    files.get_mut("src/main.rs").unwrap().push_str(CP5B1_LIVE_TESTS);

    let dir = make_temp_dir("oracle");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        test_out.status.success(),
        "CP5b1 emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
}
const CP5B1_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod cp5b1_oracle {
    use super::*;
    use base64::Engine as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn temp_db(tag: &str) -> String {
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        std::env::temp_dir().join(format!("cp5b1_{tag}_{}_{nanos}.sqlite3", std::process::id())).to_string_lossy().into_owned()
    }

    async fn oracle_db(tag: &str) -> std::sync::Arc<db::DbHandle> {
        let mut handle = db::open_db_at(&temp_db(tag), 1).expect("open sqlite handle");
        db::run_migrations(&mut handle).await.expect("run migrations");
        db::prepare_all_queries(&mut handle).await.expect("prepare queries");
        std::sync::Arc::new(handle)
    }

    async fn raw_http(addr: std::net::SocketAddr, method: &str, path: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").expect("http header split");
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let status: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, String::from_utf8_lossy(&buf[split + 4..]).to_string())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn jobs_later_and_mentions_oracle() {
        let db = oracle_db("jobs").await;
        let job_store = jobs::DurableJobStore::open(&temp_db("store")).expect("open job store");
        routes::init_job_store(job_store.clone());
        let handler = job_handlers::AppJobHandler::new(db.clone());

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(db.clone());
        let server = tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        let (status, body) = raw_http(addr, "POST", "/enqueue").await;
        assert_eq!(status, 200, "POST /enqueue body: {body}");
        assert_eq!(body, "queued");
        for _ in 0..3 {
            let ran = jobs::run_job_once_async(&job_store, &["default"], &handler, 1).await.unwrap();
            assert!(ran, "each queued job must run once");
        }
        assert_eq!(db::count_notes(&db).await.unwrap(), 3, "job bodies including zero-arg job must insert their rows");

        let (status, _) = raw_http(addr, "GET", "/fail").await;
        assert_eq!(status, 200);
        assert!(jobs::run_job_once_async(&job_store, &["default"], &handler, 1).await.unwrap());
        assert_eq!(db::count_notes(&db).await.unwrap(), 3, "a failing job must raise before inserting");
        let (pending, _running, done, dead) = job_store.counts().unwrap();
        assert_eq!(done, 3, "successful jobs must be acked");
        assert_eq!(dead, 0);
        assert_eq!(pending, 1, "fail_or_retry must requeue the failing job instead of acking it");

        let (status, body) = raw_http(addr, "POST", "/later").await;
        assert_eq!(status, 200, "POST /later body: {body}");
        assert_eq!(body, "accepted");
        let mut waited = 0;
        while db::count_notes(&db).await.unwrap() < 4 {
            waited += 1;
            assert!(waited < 200, "later task never inserted its row");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        let unsigned = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"gid://app/User/42");
        let marshal_gid = b"\x04\x08I\"\x1agid://campfire/User/7\x06:\x06ET";
        let inner = base64::engine::general_purpose::STANDARD.encode(marshal_gid);
        let envelope = format!("{{\"_rails\":{{\"message\":\"{inner}\",\"exp\":null,\"pur\":\"attachable\"}}}}");
        let outer = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(envelope.as_bytes());
        let sgid = format!("{outer}--0123456789abcdef");
        let html = format!("<action-text-attachment sgid=\"{unsigned}\"></action-text-attachment><action-text-attachment sgid=\"{sgid}\"></action-text-attachment>");
        let direct = db::mention_ids(&db, &db::MentionIdsParams { body: html }).await.unwrap();
        assert_eq!(direct, "[42,7]", "json_each(action_text_attachable_ids(...)) must decode both ids");

        let (status, body) = raw_http(addr, "GET", &format!("/mentions/{unsigned}")).await;
        assert_eq!(status, 200, "GET /mentions body: {body}");
        assert_eq!(body, "\"[42]\"");
        server.abort();
    }
}
"##;
