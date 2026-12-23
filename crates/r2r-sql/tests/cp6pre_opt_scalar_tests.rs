//! Compile, multi-adapter emission, and live SQLite oracle tests for optional scalar query returns.

use crate::common;

use r2r_core::types::ScalarType;
use r2r_sql::{compile, emit_db_rs, emit_files, MigrationFileSpec, QueryReturn};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn opt_scalar_dsl(adapter: &str, db_tail: &str) -> String {
    format!(
        r##"sql "opt_scalar_{adapter}", version: "0.1.0" do
  database :{adapter}, {db_tail}

  table :accounts do
    column :id, :i64, primary_key: true
    column :custom_styles, :text, null: true
    column :owner_id, :i64, null: true
    column :active, :bool, null: true
    column :seats, :i32, null: true
    column :ratio, :f64, null: true
  end

  query :find_owner_id, args: {{ id: :i64 }}, returns: :i64?,
    sql: "SELECT owner_id FROM accounts WHERE id = :id"
  query :find_custom_styles, args: {{ id: :i64 }}, returns: :string?,
    sql: "SELECT custom_styles FROM accounts WHERE id = :id"
  query :find_active, args: {{ id: :i64 }}, returns: :bool?,
    sql: "SELECT active FROM accounts WHERE id = :id"
  query :find_seats, args: {{ id: :i64 }}, returns: :i32?,
    sql: "SELECT seats FROM accounts WHERE id = :id"
  query :find_ratio, args: {{ id: :i64 }}, returns: :f64?,
    sql: "SELECT ratio FROM accounts WHERE id = :id"
end"##
    )
}

#[test]
fn parses_optional_scalar_returns_and_rejects_invalid() {
    let dsl = opt_scalar_dsl("sqlite", r#"path: "app.sqlite3", env: "DATABASE_PATH", pool: 2"#);
    let ir = compile("opt_scalar.rbst", &dsl).expect("optional scalar queries compile");
    assert_eq!(ir.queries.len(), 5);
    assert_eq!(ir.queries[0].returns, QueryReturn::OptionalScalar(ScalarType::I64));
    assert_eq!(ir.queries[0].returns.rust_type(), "Option<i64>");
    assert_eq!(ir.queries[0].returns.dsl_type(), "i64?");
    assert_eq!(ir.queries[0].returns.referenced_record(), None);
    assert_eq!(ir.queries[1].returns, QueryReturn::OptionalScalar(ScalarType::String));
    assert_eq!(ir.queries[1].returns.rust_type(), "Option<String>");
    assert_eq!(ir.queries[1].returns.dsl_type(), "string?");
    assert_eq!(ir.queries[2].returns, QueryReturn::OptionalScalar(ScalarType::Bool));
    assert_eq!(ir.queries[2].returns.rust_type(), "Option<bool>");
    assert_eq!(ir.queries[2].returns.dsl_type(), "bool?");
    assert_eq!(ir.queries[3].returns, QueryReturn::OptionalScalar(ScalarType::I32));
    assert_eq!(ir.queries[3].returns.rust_type(), "Option<i32>");
    assert_eq!(ir.queries[4].returns, QueryReturn::OptionalScalar(ScalarType::F64));
    assert_eq!(ir.queries[4].returns.rust_type(), "Option<f64>");

    let bad = r##"sql "bad_opt", version: "0.1.0" do
  database :sqlite, path: "bad.sqlite3", env: "DATABASE_PATH", pool: 1
  query :bad_q, returns: :bogus?, sql: "SELECT 1"
end"##;
    let err = compile("bad_opt.rbst", bad).expect_err("unknown optional scalar must fail");
    assert!(err.to_string().contains("E-SQL-RETURN"), "unexpected error: {err}");
}

#[test]
fn emits_compilable_optional_scalar_for_sqlite_mysql_and_postgres() {
    let sqlite_dsl = opt_scalar_dsl("sqlite", r#"path: "app.sqlite3", env: "DATABASE_PATH", pool: 2"#);
    let sqlite_ir = compile("sqlite_opt.rbst", &sqlite_dsl).expect("sqlite dsl compiles");
    let sqlite_db = emit_db_rs(&sqlite_ir);
    assert!(sqlite_db.contains("row.get::<_, Option<i64>>(0)"));
    assert!(sqlite_db.contains("row.get::<_, Option<String>>(0)"));
    assert!(sqlite_db.contains("row.get::<_, Option<bool>>(0)"));
    common::check_unmodified_db_with_serde_proc_macro(
        "opt_scalar_sqlite",
        &sqlite_db,
        "rusqlite",
        common::RUSQLITE_STUB,
        None,
    );

    for (adapter, url, marker) in [
        ("mysql", r#"env: "DATABASE_URL", pool: 2"#, "db_get_opt_string(&row, 0usize)"),
        ("postgres", r#"env: "DATABASE_URL", pool: 2"#, "pg_get_opt_string(&row, 0usize)"),
    ] {
        let dsl = opt_scalar_dsl(adapter, url);
        let ir = compile(&format!("{adapter}_opt.rbst"), &dsl).expect("adapter dsl compiles");
        let raw_db = emit_db_rs(&ir);
        assert!(raw_db.contains("q.fetch_optional(exec).await"));
        assert!(raw_db.contains(marker), "missing {marker} in {adapter} output");
        common::check_unmodified_db_with_serde_proc_macro(
            &format!("opt_scalar_{adapter}"),
            &raw_db,
            "sqlx",
            common::SQLX_STUB,
            None,
        );
    }
}

fn shared_sql_oracle_target_dir() -> PathBuf {
    std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| {
            let p = PathBuf::from(d);
            let abs = if p.is_absolute() {
                p
            } else {
                std::env::current_dir().map(|c| c.join(&p)).unwrap_or(p)
            };
            abs.join("sql_cp6pre_oracle")
        })
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_sql_cp6pre_oracle"))
}

fn run_cargo_offline_first(manifest: &Path, target_dir: &Path) -> Output {
    let run = |offline: bool| -> Output {
        let mut cmd = Command::new("cargo");
        cmd.current_dir(manifest.parent().unwrap())
            .args(["test", "--manifest-path"])
            .arg(manifest)
            .arg("--target-dir")
            .arg(target_dir)
            .env("RUSTFLAGS", "-Dwarnings");
        if offline {
            cmd.arg("--offline");
        }
        cmd.output().expect("cargo test should spawn")
    };
    let out = run(true);
    let err = String::from_utf8_lossy(&out.stderr);
    if !out.status.success()
        && (err.contains("--offline")
            || err.contains("no matching package")
            || err.contains("cannot access the network"))
    {
        return run(false);
    }
    out
}

#[test]
fn sqlite_executable_oracle_returns_some_none_and_sql_null() {
    let dsl = opt_scalar_dsl("sqlite", r#"path: "app.sqlite3", env: "DATABASE_PATH", pool: 2"#);
    let mut ir = compile("sqlite_opt_oracle.rbst", &dsl).expect("sqlite dsl compiles");
    ir.migration_files.push(MigrationFileSpec {
        name: "001_seed.sql".to_string(),
        sql: concat!(
            "INSERT INTO accounts (id, custom_styles, owner_id, active, seats, ratio) ",
            "VALUES (1, 'body { color: lime; }', 42, 1, 7, 1.5);\n",
            "INSERT INTO accounts (id, custom_styles, owner_id, active, seats, ratio) ",
            "VALUES (2, NULL, NULL, NULL, NULL, NULL);\n",
        )
        .to_string(),
    });
    let files = emit_files(&ir);
    let dir = std::env::temp_dir().join(format!("r2r_sql_opt_scalar_oracle_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    for (rel, content) in &files {
        let dest = dir.join(rel);
        if let Some(p) = dest.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(dest, content).unwrap();
    }
    let oracle_test = r##"use opt_scalar_sqlite::*;

#[tokio::test]
async fn executes_optional_scalar_some_missing_and_null() {
    let mut db = open_db_at(":memory:", 1).expect("open sqlite");
    run_migrations(&mut db).await.expect("apply ddl");
    prepare_all_queries(&mut db).await.expect("prepare all queries");

    assert_eq!(find_owner_id(&db, &FindOwnerIdParams { id: 1 }).await.unwrap(), Some(42));
    assert_eq!(find_custom_styles(&db, &FindCustomStylesParams { id: 1 }).await.unwrap(), Some("body { color: lime; }".to_string()));
    assert_eq!(find_active(&db, &FindActiveParams { id: 1 }).await.unwrap(), Some(true));
    assert_eq!(find_seats(&db, &FindSeatsParams { id: 1 }).await.unwrap(), Some(7));
    assert_eq!(find_ratio(&db, &FindRatioParams { id: 1 }).await.unwrap(), Some(1.5));

    assert_eq!(find_owner_id(&db, &FindOwnerIdParams { id: 2 }).await.unwrap(), None);
    assert_eq!(find_custom_styles(&db, &FindCustomStylesParams { id: 2 }).await.unwrap(), None);
    assert_eq!(find_active(&db, &FindActiveParams { id: 2 }).await.unwrap(), None);
    assert_eq!(find_seats(&db, &FindSeatsParams { id: 2 }).await.unwrap(), None);
    assert_eq!(find_ratio(&db, &FindRatioParams { id: 2 }).await.unwrap(), None);

    assert_eq!(find_owner_id(&db, &FindOwnerIdParams { id: 999 }).await.unwrap(), None);
    assert_eq!(find_custom_styles(&db, &FindCustomStylesParams { id: 999 }).await.unwrap(), None);
    assert_eq!(find_active(&db, &FindActiveParams { id: 999 }).await.unwrap(), None);
    assert_eq!(find_seats(&db, &FindSeatsParams { id: 999 }).await.unwrap(), None);
    assert_eq!(find_ratio(&db, &FindRatioParams { id: 999 }).await.unwrap(), None);
}
"##;
    fs::write(dir.join("tests/oracle.rs"), oracle_test).unwrap();
    let out = run_cargo_offline_first(&dir.join("Cargo.toml"), &shared_sql_oracle_target_dir());
    let _ = fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "SQLite oracle failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
