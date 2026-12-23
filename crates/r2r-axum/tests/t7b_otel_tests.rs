use r2r_axum::{compile, emit_files};
use std::collections::BTreeMap;
use std::path::PathBuf;
use crate::common;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_t7b_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_no_unsafe(files: &BTreeMap<String, String>) {
    for (rel, body) in files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("unsafe "), "unexpected unsafe in {rel}");
        }
    }
}

fn run_cargo_check_locked_offline(prefix: &str, files: &BTreeMap<String, String>) {
    let dir = make_temp_dir(prefix);
    for (rel, content) in files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["check", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "Emitted {prefix} crate failed RUSTFLAGS=-Dwarnings cargo check --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn telemetry_otel_wires_otel_layers_db_jobs_and_pins_lockfile() {
    let src = r##"
application "billing_svc", version: "0.1.0" do
  set :rust, :none
  set :jobs_backend, :sqlite
  database :sqlite, path: ":memory:"
  table :invoices do
    column :id, :i64, primary_key: true
    column :amount_cents, :i64
  end
  query :count_invoices, returns: :i64, sql: "SELECT COUNT(*) FROM invoices"
  job :InvoiceJob, queue: :default, retries: 2 do
    arg :invoice_id, :i64
  end
  telemetry :otel, service: "billing-api"
  get "/health" do
    render plain: "ok"
  end
end
"##;
    let ir = compile("billing_svc.rbst", src).unwrap();
    assert!(ir.has_telemetry());
    assert!(!ir.has_otel_collector());
    let files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "Cargo.lock must be pinned");
    assert!(files.contains_key("src/otel.rs"));
    assert!(!files.contains_key("src/otel_collector.rs"));
    assert!(files["src/otel.rs"].contains(r#"pub const DEFAULT_SERVICE_NAME: &str = "billing-api";"#));
    assert!(files["src/layers.rs"].contains("crate::otel::apply_trace"));
    assert!(files["src/layers.rs"].contains("crate::otel::apply_request_id"));
    assert!(files["src/db.rs"].contains("crate::otel::record_child_span"));
    assert!(files["src/jobs.rs"].contains("crate::otel::with_trace_context"));
    assert_no_unsafe(&files);

    // Pack :traces mount fallback when collector_mount is not explicitly specified
    let pack_src = r##"
application "traced_pack_app", version: "0.1.0" do
  set :rust, :none
  pack :traces do
    get "/ping" do
      render plain: "pong"
    end
  end
  mount :traces, at: "/ops/traces"
  telemetry :otel, service: "traced-pack", collector: true
  get "/health" do
    render plain: "ok"
  end
end
"##;
    let pack_ir = compile("traced_pack_app.rbst", pack_src).unwrap();
    assert!(pack_ir.has_otel_collector());
    let pack_files = emit_files(&pack_ir);
    assert!(pack_files["src/otel_collector.rs"].contains(r#"pub const COLLECTOR_MOUNT_PREFIX: &str = "/ops/traces";"#));
    assert!(pack_files["src/otel_collector.rs"].contains("pub const COLLECTOR_FAIL_CLOSED_IN_PROD: bool = true;"));
}

#[test]
fn full_sqlite_jobs_otel_collector_app_compiles_under_locked_offline_dwarnings() {
    let src = r##"
application "billing_api_full", version: "0.1.0" do
  set :rust, :none
  set :jobs_backend, :sqlite
  database :sqlite, path: ":memory:"
  table :invoices do
    column :id, :i64, primary_key: true
    column :amount_cents, :i64
  end
  query :count_invoices, returns: :i64, sql: "SELECT COUNT(*) FROM invoices"
  execute :add_invoice, args: { amount_cents: :i64 }, sql: "INSERT INTO invoices (amount_cents) VALUES (:amount_cents)"
  job :NotifyInvoiceJob, queue: :default, retries: 3 do
    arg :invoice_id, :i64
  end
  telemetry :otel, service: "billing-api", collector: true
  get "/health" do
    render plain: "ok"
  end
  post "/enqueue" do
    enqueue_job(:NotifyInvoiceJob, { invoice_id: 1 })
  end
end
"##;
    let ir = compile("billing_api_full.rbst", src).unwrap();
    assert!(ir.has_telemetry());
    assert!(ir.has_otel_collector());
    let files = emit_files(&ir);
    for req in [
        "Cargo.toml",
        "Cargo.lock",
        "src/otel.rs",
        "src/otel_collector.rs",
        "src/layers.rs",
        "src/db.rs",
        "src/jobs.rs",
        "src/main.rs",
    ] {
        assert!(files.contains_key(req), "missing emitted file {req}");
    }
    assert!(files["src/otel_collector.rs"].contains("pub const COLLECTOR_FAIL_CLOSED_IN_PROD: bool = true;"));
    assert!(files["src/otel_collector.rs"].contains(r#"pub const COLLECTOR_MOUNT_PREFIX: &str = "/sokuryu/traces";"#));
    assert!(files["src/main.rs"].contains("otel::register_span_sink"));
    assert!(files["src/main.rs"].contains("otel_collector::otel_collector_router(__otel_collector)"));
    assert_no_unsafe(&files);
    run_cargo_check_locked_offline("collector_full", &files);
}

#[test]
fn standalone_collector_emits_fail_open_and_compiles_under_locked_offline_dwarnings() {
    let src = r##"
application "r2r_otel_collector", version: "0.1.0" do
  set :rust, :none
  telemetry :otel, service: "r2r-otel-collector", collector: :standalone
  get "/health" do
    render plain: "ok"
  end
end
"##;
    let ir = compile("r2r_otel_collector.rbst", src).unwrap();
    assert!(ir.has_telemetry());
    assert!(ir.has_otel_collector());
    let tc = ir.t6.telemetry.as_ref().unwrap();
    assert!(!tc.collector_fail_closed, ":standalone must disable prod fail-closed guard");
    let files = emit_files(&ir);
    assert!(files.contains_key("Cargo.lock"), "standalone collector must pin Cargo.lock");
    assert!(files["Cargo.toml"].contains("rusqlite"));
    assert!(files["Cargo.toml"].contains(r#"ring = "0.17""#));
    assert!(files["src/otel_collector.rs"].contains("pub const COLLECTOR_FAIL_CLOSED_IN_PROD: bool = false;"));
    assert_no_unsafe(&files);
    run_cargo_check_locked_offline("collector_standalone", &files);
}

#[test]
fn plain_app_without_telemetry_emits_zero_otel_artifacts() {
    let src = r##"
application "plain_no_otel", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :notes do
    column :id, :i64, primary_key: true
    column :body, :string
  end
  query :count_notes, returns: :i64, sql: "SELECT COUNT(*) FROM notes"
  job :CleanupJob, queue: :default do
    arg :limit, :i64
  end
  get "/health" do
    render plain: "ok"
  end
end
"##;
    let ir = compile("plain_no_otel.rbst", src).unwrap();
    assert!(!ir.has_telemetry());
    assert!(!ir.has_otel_collector());
    let files = emit_files(&ir);
    assert!(!files.contains_key("src/otel.rs"));
    assert!(!files.contains_key("src/otel_collector.rs"));
    for (rel, body) in &files {
        if rel.ends_with(".rs") {
            assert!(!body.contains("crate::otel::"), "unexpected crate::otel:: reference in {rel}");
        }
    }
}

#[test]
fn t7a_polish_root_uncalled_query_and_execute_on_pack_tables_validated_at_compile_time() {
    let write_src = r##"
application "root_write_violation", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :accounts do
    column :id, :i64, primary_key: true
    column :name, :string
  end
  pack :billing do
    owns_tables [:accounts]
  end
  execute :rogue_root_insert, args: { name: :string }, sql: "INSERT INTO accounts (name) VALUES (:name)"
  get "/health" do
    render plain: "ok"
  end
end
"##;
    let err = compile("root_write_violation.rbst", write_src)
        .expect_err("uncalled root execute writing to pack-owned table must fail at compile time");
    let msg = err.to_string();
    assert!(msg.contains("PACK_TABLE_WRITE_DENIED"), "expected PACK_TABLE_WRITE_DENIED, got: {msg}");

    let private_read_src = r##"
application "root_private_read", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :accounts do
    column :id, :i64, primary_key: true
    column :name, :string
  end
  pack :billing do
    owns_tables [:accounts]
  end
  query :rogue_root_select, returns: :i64, sql: "SELECT COUNT(*) FROM accounts"
  get "/health" do
    render plain: "ok"
  end
end
"##;
    let err = compile("root_private_read.rbst", private_read_src)
        .expect_err("uncalled root query reading private pack-owned table must fail at compile time");
    let msg = err.to_string();
    assert!(msg.contains("PACK_PRIVATE_SYMBOL"), "expected PACK_PRIVATE_SYMBOL, got: {msg}");

    let exported_read_src = r##"
application "root_exported_read", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :accounts do
    column :id, :i64, primary_key: true
    column :name, :string
  end
  pack :billing do
    owns_tables [:accounts]
    exports [:accounts]
  end
  query :ok_root_select, returns: :i64, sql: "SELECT COUNT(*) FROM accounts"
  get "/health" do
    render plain: "ok"
  end
end
"##;
    compile("root_exported_read.rbst", exported_read_src)
        .expect("root query reading exported pack-owned table should succeed");
}

#[test]
fn opt2_axum_form_gating_crypto_cache_and_sanitizer_p_oracle() {
    let src = r##"
application "opt2_axum_oracle", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  setting :secret_key, env: "SECRET_KEY_BASE", default: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", secret: true
  cookies secret: :secret_key, format: :rails7
  sanitizer :body, tags: ["p", "a"], attributes: ["href", "target"], autolink_target: "_blank"
  table :notes do
    column :id, :i64, primary_key: true
    column :body, :string
  end
  query :count_notes, args: {}, returns: :i64, sql: "SELECT COUNT(*) FROM notes"
  params :NoteParams do
    field :body, :string, in: :form, optional: true
    field :file, :upload, in: :form, optional: true
  end
  post "/notes", params: :NoteParams do
    n = db.count_notes()
    b = params[:body] || ""
    render plain: "body=#{b}|n=#{n}"
  end
  post "/tokens" do
    sid = rails_signed_id_for(1, purpose: "join", secret: :secret_key)
    v = find_signed(sid, purpose: "join", secret: :secret_key)
    render plain: "sid=#{v}"
  end
  post "/san" do
    render plain: sanitize_html(params[:b] || "", :body)
  end
end
"##;
    let ir = compile("opt2_axum_oracle.rbst", src).unwrap();
    let mut files = emit_files(&ir);
    let routes_rs = files.get("src/routes.rs").expect("routes.rs");
    assert!(routes_rs.contains("eq_ignore_ascii_case(b\"multipart/form-data\")"), "multipart must be content-type gated: {routes_rs}");
    assert!(!routes_rs.contains("__form_multi"), "scalar urlencoded route must skip __form_multi: {routes_rs}");
    files.get_mut("src/main.rs").unwrap().push_str(OPT2_AXUM_ORACLE_TESTS);

    let dir = make_temp_dir("opt2_axum_oracle");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "Emitted opt2_axum_oracle crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

const OPT2_AXUM_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod opt2_axum_oracles {
    use super::*;

    async fn send_http(addr: std::net::SocketAddr, req: &[u8]) -> String {
        let req = req.to_vec();
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(&req).unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }).await.unwrap()
    }

    #[tokio::test]
    async fn form_gating_rails_crypto_cache_and_sanitizer_p_fast_path() {
        let mut db_handle = db::open_db().await.unwrap();
        db::run_migrations(&mut db_handle).await.unwrap();
        db::prepare_all_queries(&mut db_handle).await.unwrap();
        let db = std::sync::Arc::new(db_handle);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let db_srv = db.clone();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, routes::router(db_srv)).await;
        });

        let mp_body = "--b\r\nContent-Disposition: form-data; name=\"body\"\r\n\r\nfrom-mp\r\n--b--\r\n";
        let spoof_req = format!(
            "POST /notes HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded; boundary=b\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mp_body}",
            mp_body.len()
        );
        let r1 = send_http(addr, spoof_req.as_bytes()).await;
        assert!(r1.contains("200 OK"), "urlencoded spoof POST failed: {r1}");
        assert!(!r1.contains("from-mp"), "urlencoded POST must skip parse_multipart: {r1}");

        let url_body = "body=hello+url";
        let url_req = format!(
            "POST /notes HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{url_body}",
            url_body.len()
        );
        let r2 = send_http(addr, url_req.as_bytes()).await;
        assert!(r2.contains("200 OK") && r2.contains("body=hello url"), "urlencoded POST failed: {r2}");

        let mp_req = format!(
            "POST /notes HTTP/1.1\r\nHost: localhost\r\nContent-Type: multipart/form-data; boundary=b\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mp_body}",
            mp_body.len()
        );
        let r3 = send_http(addr, mp_req.as_bytes()).await;
        assert!(r3.contains("200 OK") && r3.contains("body=from-mp"), "multipart POST failed: {r3}");
        srv.abort();

        let sec_a = b"secret-a-0123456789abcdef01234567";
        let sec_b = b"secret-b-0123456789abcdef01234567";
        let raw_cookie = rails_crypto::sign_rails7_cookie(sec_a, "session_token", "user-42");
        assert_eq!(rails_crypto::verify_rails7_cookie(sec_a, "session_token", &raw_cookie).as_deref(), Some("user-42"));
        assert_eq!(rails_crypto::verify_rails7_cookie(sec_a, "session_token", &raw_cookie).as_deref(), Some("user-42"));
        assert_eq!(rails_crypto::verify_rails7_cookie(sec_b, "session_token", &raw_cookie), None);
        assert_eq!(rails_crypto::verify_rails7_cookie(sec_a, "other_cookie", &raw_cookie), None);

        let sid_a = rails_crypto::rails_signed_id_for(sec_a, 42, "join");
        assert_eq!(rails_crypto::rails_signed_id_for(sec_a, 42, "join"), sid_a);
        assert_eq!(rails_crypto::find_signed(sec_a, &sid_a, "join", false), Some(42));
        assert_eq!(rails_crypto::find_signed(sec_a, &sid_a, "other", false), None);
        let sid_b = rails_crypto::rails_signed_id_for(sec_b, 42, "join");
        assert_ne!(sid_a, sid_b);
        assert_eq!(rails_crypto::find_signed(sec_a, &sid_b, "join", false), None);
        let sid_other = rails_crypto::rails_signed_id_for(sec_a, 42, "other");
        assert_ne!(sid_a, sid_other);
        assert_eq!(rails_crypto::find_signed(sec_a, &sid_other, "other", false), Some(42));

        assert_eq!(sanitizer::sanitize_profile_body("<p>hello</p>", "", "[]"), "<p>hello</p>");
        let xss = sanitizer::sanitize_profile_body("<p><script>x</script></p>", "", "[]");
        assert!(!xss.contains("<script>"), "XSS must still be sanitized: {xss}");
        let linked = sanitizer::sanitize_profile_body("<p>https://example.com</p>", "", "[]");
        assert!(linked.contains("<a "), "autolink must not be bypassed on <p> URL: {linked}");
    }
}
"##;

#[test]
fn opt3_direct_record_render_from_oracle() {
    let src = r##"
application "opt3_render_from_oracle", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :items do
    column :id, :i64, primary_key: true
    column :title, :string, null: false
    column :active, :bool, null: false
    column :subtitle, :string
    column :flag, :bool
    column :score, :i64
  end
  table :item_tags do
    column :id, :i64, primary_key: true
    column :item_id, :i64, null: false
    column :name, :string, null: false
  end
  record :TagRow do
    field :id, :i64
    field :name, :string
  end
  record :ItemRow do
    field :id, :i64
    field :title, :string
    field :active, :bool
    field :subtitle, :string, optional: true
    field :flag, :bool, optional: true
    field :score, :i64, optional: true
    field :tags, list(:TagRow), from: :item_tags_for_item
  end
  query :item_tags_for_item, args: { id: :i64 }, returns: list(:TagRow), sql: "SELECT id, name FROM item_tags WHERE item_id = :id ORDER BY id ASC"
  query :get_item, args: { id: :i64 }, returns: :ItemRow, sql: "SELECT id, title, active, subtitle, flag, score FROM items WHERE id = :id"
  params :ItemIdParams do
    field :id, :i64, in: :path
  end
  view :item, locals: [:id, :title, :active, :subtitle, :flag, :score, :tags, :extra], template: "{{ id }}|{{ title }}|{{ active }}|{{ subtitle }}|{{ flag }}|{{ score }}|{{ tags }}|{{ extra }}"
  get "/ping" do
    session[:ok] = "1"
    render plain: "ok"
  end
  get "/items/:id", params: :ItemIdParams do
    row = db.get_item(id: params[:id])
    render "item", layout: false, from: row, locals: { extra: "hi" }
  end
  get "/items_override/:id", params: :ItemIdParams do
    row = db.get_item(id: params[:id])
    render "item", layout: false, from: row, locals: { extra: "hi", title: "overridden" }
  end
end
"##;
    let ir = compile("opt3_render_from_oracle.rbst", src).unwrap();
    let mut files = emit_files(&ir);
    let routes_rs = files.get("src/routes.rs").expect("routes.rs");
    assert!(routes_rs.contains("crate::views::SliceLocals(&["), "routes.rs must emit SliceLocals: {routes_rs}");
    assert!(routes_rs.contains("crate::views::ItoaBuf"), "routes.rs must emit ItoaBuf: {routes_rs}");
    assert!(!routes_rs.contains("BTreeMap"), "routes.rs must not emit BTreeMap: {routes_rs}");
    assert!(!routes_rs.contains("serde_json::to_value"), "routes.rs must not emit serde_json::to_value for direct record render from:: {routes_rs}");
    assert!(!routes_rs.contains("json_value_to_locals"), "routes.rs must not emit json_value_to_locals for direct record render from:: {routes_rs}");
    assert!(routes_rs.contains("__from_rec."), "routes.rs must populate locals directly via __from_rec.: {routes_rs}");
    files.get_mut("src/main.rs").unwrap().push_str(OPT3_RENDER_FROM_ORACLE_TESTS);

    let dir = make_temp_dir("opt3_render_from_oracle");
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "Emitted opt3_render_from_oracle crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

const OPT3_RENDER_FROM_ORACLE_TESTS: &str = r##"
#[cfg(test)]
mod opt3_render_from_oracles {
    use super::*;

    async fn get_http_body(addr: std::net::SocketAddr, path: &str) -> String {
        let path = path.to_string();
        tokio::task::spawn_blocking(move || {
            use std::io::{Read, Write};
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf).into_owned();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap();
            assert!(head.contains("200 OK"), "unexpected status for {path}: {head}");
            body.to_string()
        }).await.unwrap()
    }

    fn render_via_json_oracle(row: &db::ItemRow, overrides: &[(&str, &str)]) -> String {
        let val = serde_json::to_value(row).unwrap();
        let pairs = crate::web_runtime::json_value_to_locals(&val);
        let mut locals: std::collections::BTreeMap<&str, String> = std::collections::BTreeMap::new();
        for (k, v) in &pairs {
            locals.insert(k.as_str(), v.clone());
        }
        for (k, v) in overrides {
            locals.insert(*k, (*v).to_string());
        }
        crate::views::render_view_item(Some(""), &locals)
    }

    #[tokio::test]
    async fn direct_record_render_matches_json_value_to_locals() {
        let db_path = std::env::temp_dir().join(format!("opt3_rf_live_{}.sqlite3", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let db_path_str = db_path.to_string_lossy().into_owned();
        let mut db_handle = db::open_db_at(&db_path_str, 2).unwrap();
        db::run_migrations(&mut db_handle).await.unwrap();
        db::prepare_all_queries(&mut db_handle).await.unwrap();
        {
            let conn = rusqlite::Connection::open(&db_path_str).unwrap();
            conn.execute("INSERT INTO items (id, title, active, subtitle, flag, score) VALUES (1, 'Alpha', 1, 'Sub', 0, 99)", []).unwrap();
            conn.execute("INSERT INTO items (id, title, active, subtitle, flag, score) VALUES (2, 'Beta', 0, NULL, NULL, NULL)", []).unwrap();
            conn.execute("INSERT INTO item_tags (id, item_id, name) VALUES (10, 1, 'rust'), (11, 1, 'axum')", []).unwrap();
        }
        let db = std::sync::Arc::new(db_handle);
        let row1 = db::get_item(&db, &db::GetItemParams { id: 1 }).await.unwrap();
        let row2 = db::get_item(&db, &db::GetItemParams { id: 2 }).await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let db_srv = db.clone();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, routes::router(db_srv)).await;
        });

        let body1 = get_http_body(addr, "/items/1").await;
        assert_eq!(body1, render_via_json_oracle(&row1, &[("extra", "hi")]));
        assert!(body1.starts_with("1|Alpha|true|Sub|false|99|[") && body1.ends_with("|hi"));

        let body2 = get_http_body(addr, "/items/2").await;
        assert_eq!(body2, render_via_json_oracle(&row2, &[("extra", "hi")]));
        assert_eq!(body2, "2|Beta|false|||||hi");

        let body_ovr = get_http_body(addr, "/items_override/1").await;
        assert_eq!(body_ovr, render_via_json_oracle(&row1, &[("extra", "hi"), ("title", "overridden")]));
        assert!(body_ovr.starts_with("1|overridden|true|Sub|false|99|[") && body_ovr.ends_with("|hi"));

        srv.abort();
        let _ = std::fs::remove_file(&db_path);
    }
}
"##;
