use r2r_axum::{compile, emit_files};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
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
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join(format!("axum_emitted_t7b_{prefix}")))
        .unwrap_or_else(|| std::env::temp_dir().join(format!("r2r_axum_emitted_t7b_{prefix}")));
    let out = Command::new("cargo")
        .args(["check", "--locked", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo check should execute");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "Emitted {prefix} crate failed RUSTFLAGS=-Dwarnings cargo check --locked --offline:\nSTDOUT:\n{}\nSTDERR:\n{}",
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
    assert!(files["src/otel_collector.rs"].contains(r#"pub const COLLECTOR_MOUNT_PREFIX: &str = "/trax/traces";"#));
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
