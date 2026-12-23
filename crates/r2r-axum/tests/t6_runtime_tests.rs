use r2r_axum::{
    compile, emit_files, CacheBackend, MailInboxMode, StorageBackend,
};
use r2r_jobs::MailTransport;
use r2r_tower::LayerKind;
use std::path::PathBuf;
use crate::common;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_t6_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn plain_app_emits_zero_t6_modules_or_extra_deps() {
    let src = r##"
application "plain_t6_check", version: "0.1.0" do
  set :rust, :none
  get "/health" do
    render plain: "ok"
  end
end
"##;
    let ir = compile("plain_t6_check.rbst", src).unwrap();
    assert!(!ir.has_jobs());
    assert!(!ir.has_storage());
    assert!(!ir.has_cache());
    assert!(!ir.has_dev_mail_inbox());
    let files = emit_files(&ir);
    assert!(!files.contains_key("src/jobs.rs"));
    assert!(!files.contains_key("src/mail_inbox.rs"));
    assert!(!files.contains_key("src/storage.rs"));
    assert!(!files.contains_key("src/cache.rs"));
    let cargo = &files["Cargo.toml"];
    assert!(cargo.contains(r#"features = ["macros", "net", "rt-multi-thread", "signal"]"#), "plain tokio features changed: {cargo}");
    assert!(!cargo.contains("sha2"));
    assert!(!cargo.contains("hex"));
    assert!(!cargo.contains("ring"));
    assert!(files.contains_key("Cargo.lock"));
}

#[test]
fn dsl_parses_all_t6_declarations_and_auto_wires_otel_layers() {
    let src = r##"
application "t6_parse_app", version: "0.1.0" do
  set :rust, :none
  set :jobs_backend, :sqlite
  set :mail_transport, :dev
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :i64, primary_key: true
    column :name, :string
  end
  model :User, table: :users do
    has_one_attached :avatar, content_types: ["image/png"], max_bytes: 2_000_000
    has_many_attached :docs
  end
  job :DigestJob, queue: :mailers, retries: 5 do
    arg :user_id, :i64
  end
  cron :NightlyDigest, schedule: "0 3 * * *", job: :DigestJob
  mailer :UserMailer, from: "hi@sokuryu.test" do
    mail :welcome, subject: "Welcome!", body: "Hello!" do
      arg :to, :string
    end
  end
  mail_inbox :dev
  storage :local, root: "uploads", max_bytes: 5_000_000
  cache :memory, default_ttl: 120, max_entries: 512
  telemetry :otel, service: "t6_parse_app", request_id: true
  get "/health" do
    text("ok")
  end
end
"##;
    let ir = compile("t6_parse_app.rbst", src).unwrap();
    assert_eq!(ir.jobs.mail_transport, MailTransport::Dev);
    assert_eq!(ir.jobs.crons.len(), 1);
    assert_eq!(ir.jobs.crons[0].name, "NightlyDigest");
    assert!(ir.sql.has_attachments());
    assert_eq!(ir.t6.mail_inbox, Some(MailInboxMode::Dev));
    assert!(ir.has_dev_mail_inbox());
    let st = ir.t6.storage.as_ref().expect("storage config");
    assert_eq!(st.backend, StorageBackend::Local);
    assert_eq!(st.root, "uploads");
    assert_eq!(st.max_bytes, 5_000_000);
    let ca = ir.t6.cache.as_ref().expect("cache config");
    assert_eq!(ca.backend, CacheBackend::Memory);
    assert_eq!(ca.default_ttl_secs, 120);
    assert_eq!(ca.max_entries, 512);
    assert!(ir.layers.iter().any(|l| l.kind == LayerKind::Trace));
    assert!(ir.layers.iter().any(|l| l.kind == LayerKind::RequestId));
}

#[test]
fn compile_refuses_invalid_t6_configs() {
    let cases = [
        ("E-STORAGE-BACKEND", "application \"bad\" do\n  storage :ftp\nend\n"),
        ("E-STORAGE-ROOT", "application \"bad\" do\n  storage :local, root: \"../escape\"\nend\n"),
        ("E-STORAGE-OPT", "application \"bad\" do\n  storage :s3, root: \"local\"\nend\n"),
        ("E-STORAGE-OPT", "application \"bad\" do\n  storage :s3, bucket_env: \"bad env\"\nend\n"),
        ("E-CACHE-BACKEND", "application \"bad\" do\n  cache :redis\nend\n"),
        ("E-CACHE-OPT", "application \"bad\" do\n  cache :memory, default_ttl: 0\nend\n"),
        ("E-CACHE-OPT", "application \"bad\" do\n  cache :memory, max_entries: 0\nend\n"),
        ("E-MAIL-INBOX", "application \"bad\" do\n  mail_inbox :bogus\nend\n"),
        ("E-TELEMETRY", "application \"bad\" do\n  telemetry :jaeger\nend\n"),
        ("E-SET", "application \"bad\" do\n  set :mail_transport, :pigeon\nend\n"),
        ("E-CRON-UNKNOWN-JOB", "application \"bad\" do\n  cron :Daily, schedule: \"0 0 * * *\", job: :MissingJob\nend\n"),
        ("E-STORAGE-DUP", "application \"bad\" do\n  storage :local\n  storage :s3\nend\n"),
    ];
    for (expected_code, src) in cases {
        let err = compile("bad.rbst", src).expect_err(&format!("expected failure {expected_code} for:\n{src}"));
        let msg = err.to_string();
        assert!(msg.contains(expected_code), "expected `{expected_code}` in error: {msg}");
    }
}

#[test]
fn full_t6_sqlite_app_pins_lockfile_and_passes_live_runtime_e2e_with_d_warnings() {
    let src = r##"
application "sokuryu_t6_e2e", version: "0.1.0" do
  set :rust, :none
  set :jobs_backend, :sqlite
  set :mail_transport, :dev
  database :sqlite, path: ":memory:"
  table :users do
    column :id, :i64, primary_key: true
    column :email, :string
  end
  model :User, table: :users do
    has_one_attached :avatar, content_types: ["image/png"], max_bytes: 1_048_576
  end
  job :WelcomeJob, queue: :mailers, retries: 3 do
    arg :email, :string
  end
  cron :NightlySweep, schedule: "*/5 * * * *", job: :WelcomeJob
  mailer :UserMailer, from: "no-reply@sokuryu.test" do
    mail :welcome, subject: "Welcome to Sokuryu", body: "Hello from Sokuryu!" do
      arg :to, :string
    end
  end
  mail_inbox :dev
  storage :local, root: "uploads", max_bytes: 1_048_576
  cache :sqlite, default_ttl: 60
  telemetry :otel, service: "sokuryu_t6_e2e"
  get "/cached/:key" do
    cache_fetch(params[:key], 30) { "computed-value" }
  end
  post "/cache/:key" do
    cache.write(params[:key], "stored-value", ttl: 30)
  end
  get "/cache-read/:key" do
    cache.read(params[:key])
  end
  delete "/cache/:key" do
    cache.delete(params[:key])
  end
  post "/enqueue" do
    enqueue_job(:WelcomeJob, { email: "a@sokuryu.test" })
  end
  post "/send-mail" do
    deliver_mail(:UserMailer, :welcome, "alice@sokuryu.test")
  end
  put "/blobs/:key" do
    storage_put(params[:key], upload)
  end
  get "/blobs/:key" do
    storage_get(params[:key])
  end
  delete "/blobs/:key" do
    storage_delete(params[:key])
  end
end
"##;
    let ir = compile("sokuryu_t6_e2e.rbst", src).unwrap();
    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "Cargo.lock must be pinned for full T6 app (0 new external crates)");
    assert!(files.contains_key("src/jobs.rs"));
    assert!(files.contains_key("src/mail_inbox.rs"));
    assert!(files.contains_key("src/storage.rs"));
    assert!(files.contains_key("src/cache.rs"));
    assert!(files.contains_key("src/layers.rs"));
    assert!(files.contains_key("src/db.rs"));

    // Modularity invariant: storage.rs & cache.rs decoupled from Axum internals
    assert!(!files["src/storage.rs"].contains("axum::"));
    assert!(!files["src/storage.rs"].contains("crate::routes"));
    assert!(!files["src/cache.rs"].contains("axum::"));
    assert!(!files["src/cache.rs"].contains("crate::routes"));

    // Zero unsafe and zero retired-prefix references across all emitted sources
    let legacy_prefix = concat!("rr", "ails");
    for (rel, body) in &files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unsafe found in {rel}");
            assert!(!body.contains(legacy_prefix), "retired prefix found in {rel}");
        }
    }

    files.get_mut("src/main.rs").unwrap().push_str(T6_SQLITE_LIVE_TESTS);
    let dir = make_temp_dir("sqlite_e2e");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }

    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    assert!(
        test_out.status.success(),
        "Emitted T6 SQLite crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn s3_sigv4_storage_and_memory_cache_pins_lockfile_and_verifies_sigv4_signature() {
    let src = r##"
application "sokuryu_t6_s3", version: "0.1.0" do
  set :rust, :none
  storage :s3, bucket_env: "APP_S3_BUCKET", region_env: "APP_S3_REGION", endpoint_env: "APP_S3_ENDPOINT"
  cache :memory, default_ttl: 30, max_entries: 4
  telemetry :otel, service: "sokuryu_t6_s3"
  get "/ping" do
    cache_fetch("ping", 15) { "pong" }
  end
end
"##;
    let ir = compile("sokuryu_t6_s3.rbst", src).unwrap();
    let mut files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "S3 + memory cache + OTel app must pin Cargo.lock");
    assert!(files["Cargo.toml"].contains("sha2 = { version = \"0.11\", default-features = false }"));
    assert!(files["Cargo.toml"].contains("hex = \"0.4\""));
    assert!(files["Cargo.toml"].contains("ring = \"0.17\""));
    files.get_mut("src/main.rs").unwrap().push_str(T6_S3_MEM_LIVE_TESTS);

    let dir = make_temp_dir("s3_mem");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    if !test_out.status.success() {
        let pinned = files["Cargo.lock"].clone();
        let _ = common::run_cargo_offline_first(&["metadata", "--format-version", "1"], &dir.join("Cargo.toml"), None, false);
        let actual = std::fs::read_to_string(dir.join("Cargo.lock")).unwrap_or_default();
        let a_pkgs: std::collections::BTreeMap<&str, &str> = pinned.split("[[package]]\n").skip(1).filter_map(|b| Some((b.lines().next()?, b))).collect();
        let b_pkgs: std::collections::BTreeMap<&str, &str> = actual.split("[[package]]\n").skip(1).filter_map(|b| Some((b.lines().next()?, b))).collect();
        let mut diffs = Vec::new();
        for (k, v) in &b_pkgs { if a_pkgs.get(k) != Some(v) { diffs.push(format!("DIFF {k}:\n--- pinned ---\n{}\n+++ cargo +++\n{v}", a_pkgs.get(k).copied().unwrap_or("<missing>"))); } }
        for k in a_pkgs.keys() { if !b_pkgs.contains_key(k) { diffs.push(format!("EXTRA {k}")); } }
        panic!("S3+Memory failed:\nSTDOUT:\n{}\nSTDERR:\n{}\nLOCK DIFF:\n{}", String::from_utf8_lossy(&test_out.stdout), String::from_utf8_lossy(&test_out.stderr), diffs.join("\n"));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

const T6_SQLITE_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod t6_e2e {
    use super::*;

    #[tokio::test]
    async fn storage_local_roundtrip_and_traversal_refusal() {
        let tmp = std::env::temp_dir().join(format!("sokuryu_t6_blob_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let svc = storage::StorageService::new(&tmp, 1024);
        assert!(storage::validate_storage_key("../secret").is_err());
        assert!(storage::validate_storage_key("/abs/path").is_err());
        assert!(storage::validate_storage_key("a\\b").is_err());
        assert!(svc.put("too_big.bin", &[0u8; 2048]).await.is_err());
        let obj = svc.put("avatars/u1.png", b"png-bytes").await.unwrap();
        assert_eq!(obj.byte_size, 9);
        assert_eq!(obj.checksum_sha256, storage::compute_sha256_hex(b"png-bytes"));
        assert!(svc.exists("avatars/u1.png").await.unwrap());
        assert_eq!(svc.get("avatars/u1.png").await.unwrap(), b"png-bytes");
        svc.delete("avatars/u1.png").await.unwrap();
        assert!(!svc.exists("avatars/u1.png").await.unwrap());
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[tokio::test]
    async fn sqlite_cache_and_mail_inbox_escaping() {
        let c = cache::SokuryuCache::open(":memory:", 60).unwrap();
        let v: String = c.fetch("k1", Some(60), || async { Ok("hello".to_string()) }).await.unwrap();
        assert_eq!(v, "hello");
        assert_eq!(c.read::<String>("k1").as_deref(), Some("hello"));
        assert!(c.delete("k1"));
        assert!(c.read::<String>("k1").is_none());

        let inbox = jobs::SharedMailInbox::new();
        inbox.record(jobs::MailMessage {
            id: 0,
            mailer: "UserMailer".to_string(),
            mail: "welcome".to_string(),
            from: "a@b.test".to_string(),
            subject: "<script>alert(1)</script>".to_string(),
            text_body: "hi <b>alice</b>".to_string(),
            html_body: String::new(),
            attachments: Vec::new(),
            payload_json: "{\"to\":\"alice@sokuryu.test\"}".to_string(),
            sent_at_unix: 1,
        });
        let html = mail_inbox::render_inbox_html(&inbox.list());
        assert!(!html.contains("<script>"), "XSS must be escaped: {html}");
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(inbox.to_json().contains("alice@sokuryu.test"));
    }
}
"##;

const T6_S3_MEM_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod t6_s3_mem {
    use super::*;

    #[tokio::test]
    async fn sigv4_signing_and_bounded_memory_cache() {
        let svc = storage::StorageService::new(
            "my-bucket".to_string(),
            "us-east-1".to_string(),
            "http://127.0.0.1:9000".to_string(),
            "AKIAEXAMPLE".to_string(),
            "SECRETEXAMPLE".to_string(),
            1024,
        );
        let req = svc.build_signed_request("PUT", "docs/a b.txt", b"hello", "20261208T000000Z").unwrap();
        assert_eq!(req.canonical_uri, "/my-bucket/docs/a%20b.txt");
        let auth = req.headers.iter().find(|(k, _)| k == "Authorization").map(|(_, v)| v.as_str()).unwrap();
        assert!(auth.starts_with("AWS4-HMAC-SHA256 Credential=AKIAEXAMPLE/20261208/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="));
        assert_eq!(auth.rsplit("Signature=").next().unwrap().len(), 64);

        let c = cache::SokuryuCache::new(30, 2);
        c.write("a", &"1", Some(30)).unwrap();
        c.write("b", &"2", Some(30)).unwrap();
        c.write("c", &"3", Some(30)).unwrap();
        assert_eq!(c.read::<String>("c").as_deref(), Some("3"));
    }
}
"##;


#[test]
fn postgres_sql_cache_jobs_share_pool_async_and_emit_vetted_lock() {
    let src = r##"
application "pg_t6_app", version: "0.1.0" do
  set :rust, :none
  set :jobs_backend, :postgres
  database :postgres, url: "postgres://u:p@127.0.0.1:5432/app", env: "DATABASE_URL", pool: 16
  table :notes do
    column :id, :i64, primary_key: true
    column :body, :string
  end
  record :Note do
    field :id, :i64
    field :body, :string
  end
  query :list_notes, args: {}, returns: list(:Note), sql: "SELECT id, body FROM notes ORDER BY id"
  job :PingJob, queue: :default, retries: 2 do
    arg :msg, :string
  end
  cache :postgres, default_ttl: 60
  get "/cached/:key" do
    cache_fetch(params[:key], 30) { "computed" }
  end
  post "/enqueue" do
    enqueue_job(:PingJob, { msg: "hi" })
  end
end
"##;
    let ir = compile("pg_t6_app.rbst", src).unwrap();
    assert_eq!(ir.t6.cache.as_ref().map(|c| c.backend), Some(CacheBackend::Postgres));
    let files = emit_files(&ir);
    let cargo = &files["Cargo.toml"];
    assert!(cargo.contains("sqlx = { version = \"0.9\""), "{cargo}");
    assert!(cargo.contains("\"postgres\""), "postgres feature missing: {cargo}");
    assert!(!cargo.contains("rusqlite"), "postgres app must not pull rusqlite: {cargo}");
    let lock = files.get("Cargo.lock").expect("Postgres Cargo.lock must be emitted");
    assert!(lock.contains("name = \"sqlx-postgres\"\nversion = \"0.9.1\""), "missing sqlx-postgres 0.9.1: {lock}");

    let main_rs = &files["src/main.rs"];
    assert!(main_rs.contains("db::open_db().await"));
    assert!(main_rs.contains("db::run_migrations(&mut db_handle).await"));
    assert!(main_rs.contains("db::prepare_all_queries(&mut db_handle).await"));
    assert!(main_rs.contains("let t6_cache = cache::SokuryuCache::new(db.pool().clone(), cache::CACHE_DEFAULT_TTL_SECS);"));
    assert!(main_rs.contains("t6_cache.init_schema().await"));
    assert!(main_rs.contains("let job_store = jobs::DurableJobStore::new(db.pool().clone());"));
    assert!(main_rs.contains("job_store.init_schema().await"));

    let cache_rs = &files["src/cache.rs"];
    assert!(cache_rs.contains("::sqlx::PgPool"));
    assert!(cache_rs.contains("ON CONFLICT (cache_key) DO UPDATE SET value_json = EXCLUDED.value_json, expires_at = EXCLUDED.expires_at"));
    assert!(cache_rs.contains("WHERE cache_key = $1"));

    let jobs_rs = &files["src/jobs.rs"];
    assert!(jobs_rs.contains("FOR UPDATE SKIP LOCKED"));
    assert!(jobs_rs.contains("::sqlx::PgPool"));

    let routes_rs = &files["src/routes.rs"];
    assert!(routes_rs.contains("pub fn job_store() -> &'static crate::jobs::DurableJobStore"));
    assert!(routes_rs.contains("routes::init_job_store must be called at startup"));
    assert!(routes_rs.contains(".await"), "postgres handlers must await async cache/jobs calls");
}

#[test]
fn storage_remains_axum_free_with_direct_uploads_analyzers_and_mirror() {
    let dir = make_temp_dir("axum_free_mirror");
    std::fs::create_dir_all(dir.join("config")).unwrap();
    std::fs::write(
        dir.join("config/storage.yml"),
        "pri:\n  service: Disk\n  root: storage/pri\nrep:\n  service: Disk\n  root: storage/rep\nmir:\n  service: Mirror\n  primary: pri\n  mirrors: [rep]\n",
    ).unwrap();
    let app_path = dir.join("app.rbst");
    let src = "application \"mirror_mod_check\" do\n  set :rust, :none\n  storage :mir, direct_uploads: true, analyzers: true\n  get \"/ok\" do\n    text(\"ok\")\n  end\nend\n";
    std::fs::write(&app_path, src).unwrap();
    let ir = compile(&app_path.to_string_lossy(), src).unwrap();
    let files = emit_files(&ir);
    assert!(files.contains_key("src/storage.rs"));
    assert!(files.contains_key("src/storage_routes.rs"));
    assert!(!files["src/storage.rs"].contains("axum::"), "storage.rs must stay Axum-free");
    assert!(!files["src/storage.rs"].contains("crate::routes"), "storage.rs must not depend on crate::routes");
    let _ = std::fs::remove_dir_all(&dir);
}
