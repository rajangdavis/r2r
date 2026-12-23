use crate::common;

use common::{
    check_unmodified_db_with_serde_proc_macro, strip_serde_for_rlib_check, RUSQLITE_STUB, SQLX_STUB,
};
use r2r_core::runtime_check::{check_crate_with_stubs, StubCrate};
use std::collections::BTreeMap;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const NOOP_RUN_MIGRATIONS: &str = "pub async fn run_migrations(handle: &mut DbHandle) -> Result<usize, String> {\n    let _ = handle;\n    Ok(0)\n}";

const SQLITE_EXISTING: &str = r##"sql "existing_sqlite" do
  database :sqlite, path: "legacy.sqlite3", env: "DATABASE_PATH", existing_db: true

  record :User do
    field :id, :i64
    field :email, :string
    field :name, :string
  end

  query :get_user, args: { id: :i64 }, returns: :User, sql: "SELECT id, email, name FROM users WHERE id = :id"
  query :list_users, returns: list(:User), sql: "SELECT id, email, name FROM users ORDER BY id"
  execute :insert_user, args: { email: :string, name: :string }, sql: "INSERT INTO users (email, name) VALUES (:email, :name)"
  execute :rename_user, args: { id: :i64, name: :string }, sql: "UPDATE users SET name = :name WHERE id = :id"
end
"##;

const MYSQL_EXISTING: &str = r##"sql "existing_mysql" do
  database :mysql, url: "mysql://legacy:secret@127.0.0.1:3306/legacy", existing_db: true
  query :count_users, returns: :i64, sql: "SELECT COUNT(*) FROM users"
end
"##;

const POSTGRES_EXISTING: &str = r##"sql "existing_postgres" do
  database :postgres, url: "postgres://legacy:secret@127.0.0.1:5432/legacy", existing_db: true
  query :count_users, returns: :i64, sql: "SELECT COUNT(*) FROM users"
end
"##;

fn emitted_db(src: &str, path: &str) -> String {
    let ir = r2r_sql::compile(path, src).expect("sql dsl compiles");
    let files = r2r_sql::emit_files(&ir);
    files.get("src/db.rs").expect("src/db.rs emitted").clone()
}

#[test]
fn parses_existing_db_flag_and_defaults_to_false() {
    let ir = r2r_sql::compile("existing_sqlite.rbst", SQLITE_EXISTING).unwrap();
    assert!(ir.database.as_ref().unwrap().existing_db, "existing_db should be true");
    assert_eq!(ir.database.as_ref().unwrap().adapter, r2r_sql::SqlAdapter::Sqlite);

    let omitted = emitted_db(
        "sql \"plain_sqlite\" do\n  database :sqlite, path: \"app.sqlite3\"\n  query :n, returns: :i64, sql: \"SELECT 1\"\nend\n",
        "plain_sqlite.rbst",
    );
    assert!(omitted.contains("CREATE TABLE IF NOT EXISTS _r2r_migrations"));
}

#[test]
fn sqlite_existing_db_run_migrations_is_safe_noop() {
    let db = emitted_db(SQLITE_EXISTING, "existing_sqlite.rbst");
    assert!(db.contains(NOOP_RUN_MIGRATIONS), "sqlite run_migrations must be a no-op");
    for forbidden in [
        "CREATE TABLE IF NOT EXISTS _r2r_migrations",
        "INSERT INTO _r2r_migrations",
        "FROM _r2r_migrations",
        "let mut to_apply",
    ] {
        assert!(!db.contains(forbidden), "existing_db must not emit migration DDL/bookkeeping: {forbidden}");
    }
}

#[test]
fn mysql_existing_db_run_migrations_is_safe_noop() {
    let db = emitted_db(MYSQL_EXISTING, "existing_mysql.rbst");
    assert!(db.contains(NOOP_RUN_MIGRATIONS), "mysql run_migrations must be a no-op");
    assert!(!db.contains("_r2r_migrations"), "existing_db must not touch _r2r_migrations");
}

#[test]
fn postgres_existing_db_run_migrations_is_safe_noop() {
    let db = emitted_db(POSTGRES_EXISTING, "existing_postgres.rbst");
    assert!(db.contains(NOOP_RUN_MIGRATIONS), "postgres run_migrations must be a no-op");
    assert!(!db.contains("r2r_schema_migrations"), "existing_db must not touch r2r_schema_migrations");
}

#[test]
fn explicit_false_and_omitted_emit_normal_migrations() {
    for (src, needle) in [
        ("sql \"sqlite_false\" do\n  database :sqlite, path: \"a.sqlite3\", existing_db: false\n  query :n, returns: :i64, sql: \"SELECT 1\"\nend\n", "_r2r_migrations"),
        ("sql \"sqlite_omit\" do\n  database :sqlite, path: \"a.sqlite3\"\n  query :n, returns: :i64, sql: \"SELECT 1\"\nend\n", "_r2r_migrations"),
        ("sql \"pg_false\" do\n  database :postgres, url: \"postgres://u:p@h/db\", existing_db: false\n  query :n, returns: :i64, sql: \"SELECT 1\"\nend\n", "r2r_schema_migrations"),
    ] {
        let db = emitted_db(src, "x.rbst");
        assert!(db.contains("let mut to_apply"), "default path must queue migrations for {src}");
        assert!(db.contains(needle), "default path must create migration bookkeeping for {src}");
    }
}

#[test]
fn refuses_non_boolean_existing_db() {
    let src = "sql \"bad_existing\" do\n  database :sqlite, path: \"a.sqlite3\", existing_db: \"yes\"\n  query :n, returns: :i64, sql: \"SELECT 1\"\nend\n";
    let err = r2r_sql::compile("bad_existing.rbst", src).expect_err("non-boolean existing_db must be refused");
    assert!(
        err.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-SQL-DB-EXISTING")),
        "expected E-SQL-DB-EXISTING, got {:?}",
        err.diagnostics
    );
}

#[test]
fn sqlite_existing_db_generated_rust_is_warning_free() {
    let predb = emitted_db(SQLITE_EXISTING, "existing_sqlite.rbst");
    let mut files = BTreeMap::new();
    files.insert("src/lib.rs".to_string(), "pub mod db;\npub use db::*;\n".to_string());
    files.insert("src/db.rs".to_string(), strip_serde_for_rlib_check(&predb));
    let stubs = vec![StubCrate::new("rusqlite", RUSQLITE_STUB)];
    check_crate_with_stubs("existing_sqlite_check", &files, "src/lib.rs", "lib", &stubs)
        .expect("SQLite existing_db crate must compile under -Dwarnings");
    check_unmodified_db_with_serde_proc_macro("existing_sqlite_unmod", &predb, "rusqlite", RUSQLITE_STUB, None);
}

#[test]
fn postgres_existing_db_generated_rust_is_warning_free() {
    let predb = emitted_db(POSTGRES_EXISTING, "existing_postgres.rbst");
    let mut files = BTreeMap::new();
    files.insert("src/lib.rs".to_string(), "pub mod db;\npub use db::*;\n".to_string());
    files.insert("src/db.rs".to_string(), strip_serde_for_rlib_check(&predb));
    let stubs = vec![StubCrate::new("sqlx", SQLX_STUB)];
    check_crate_with_stubs("existing_pg_check", &files, "src/lib.rs", "lib", &stubs)
        .expect("Postgres existing_db crate must compile under -Dwarnings");
    check_unmodified_db_with_serde_proc_macro("existing_pg_unmod", &predb, "sqlx", SQLX_STUB, None);
}

const LIVE_RUNTIME_TEST: &str = r##"use existing_sqlite::*;
use rusqlite::Connection;

#[test]
fn run_migrations_noop_and_typed_io_preserve_legacy_columns() {
    let dir = std::env::temp_dir().join(format!("r2r_existing_db_live_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("legacy.sqlite3");
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE ar_internal_metadata (key TEXT PRIMARY KEY, value TEXT);\n\
             CREATE TABLE schema_migrations (version TEXT PRIMARY KEY);\n\
             CREATE TABLE laravel_migrations (id INTEGER PRIMARY KEY, migration TEXT, batch INTEGER);\n\
             CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL, name TEXT NOT NULL, encrypted_password TEXT, remember_token TEXT, created_at TEXT NOT NULL DEFAULT '2020-01-01 00:00:00');\n\
             INSERT INTO users (email, name, encrypted_password, remember_token) VALUES ('ada@example.com', 'Ada', 'super-secret-hash', 'remember-token-123');"
        ).unwrap();
    }
    std::env::set_var("DATABASE_PATH", db.to_str().unwrap());

    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let mut handle = open_db().await.unwrap();
        assert_eq!(run_migrations(&mut handle).await.unwrap(), 0, "existing_db run_migrations must be a no-op");
        let prepared = schema_check().await.unwrap();
        assert!(prepared >= 4, "schema_check should prepare declared statements, got {prepared}");

        let user = get_user(&handle, &GetUserParams { id: 1 }).await.unwrap();
        assert_eq!(user.email, "ada@example.com");
        assert_eq!(user.name, "Ada");

        insert_user(&handle, &InsertUserParams { email: "grace@example.com".to_string(), name: "Grace".to_string() }).await.unwrap();
        rename_user(&handle, &RenameUserParams { id: 1, name: "Ada Lovelace".to_string() }).await.unwrap();

        let listed = list_users(&handle).await.unwrap();
        assert_eq!(listed.len(), 2);
    });

    let conn = Connection::open(&db).unwrap();
    let r2r: i64 = conn.query_row("SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='_r2r_migrations'", [], |r| r.get(0)).unwrap();
    assert_eq!(r2r, 0, "_r2r_migrations must not be created");
    let legacy: i64 = conn.query_row("SELECT COUNT(*) FROM users WHERE id = 1 AND encrypted_password = 'super-secret-hash' AND remember_token = 'remember-token-123' AND created_at = '2020-01-01 00:00:00'", [], |r| r.get(0)).unwrap();
    assert_eq!(legacy, 1, "unmapped legacy columns must be preserved");
    let name: String = conn.query_row("SELECT name FROM users WHERE id = 1", [], |r| r.get(0)).unwrap();
    assert_eq!(name, "Ada Lovelace");
    let _ = std::fs::remove_dir_all(&dir);
}
"##;

#[test]
fn sqlite_existing_db_live_runtime_preserves_legacy_columns() {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_sql_existing_db_live_{}_{}", std::process::id(), seq));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let ir = r2r_sql::compile("existing_sqlite.rbst", SQLITE_EXISTING).expect("sql dsl compiles");
    for (rel, content) in r2r_sql::emit_files(&ir) {
        let full = dir.join(&rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let tests_dir = dir.join("tests");
    std::fs::create_dir_all(&tests_dir).unwrap();
    std::fs::write(tests_dir.join("live_existing_db.rs"), LIVE_RUNTIME_TEST).unwrap();

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| std::path::PathBuf::from(d).join("r2r_sql_emitted_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_sql_emitted_shared"));
    let run_cargo = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("test");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .arg("--test")
            .arg("live_existing_db")
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .expect("cargo test should run for the emitted existing_db crate")
    };
    let mut out = run_cargo(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("attempting to make an HTTP request")
            || err.contains("failed to select a version")
            || err.contains("cannot access the network")
        {
            out = run_cargo(false);
        }
    }
    let ok = out.status.success();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ok, "emitted existing_db live test failed: stdout={stdout} stderr={stderr}");
}
