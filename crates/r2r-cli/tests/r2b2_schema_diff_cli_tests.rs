//! CLI integration tests for `r2r schema_diff --ddl sqlite|mysql|postgres`.

use serde_json::Value;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-schema-diff-cli-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn run_r2r(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(r2r_bin())
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn schema_diff_ddl_sqlite_initial_schema_from_dash() {
    let dir = temp_dir("sqlite-init");
    let new_path = dir.join("schema.rbst");
    fs::write(
        &new_path,
        r#"schema version: 1 do
  table :posts do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
    index :title
  end
end
"#,
    )
    .unwrap();

    let (code, out, err) = run_r2r(&[
        "schema-diff",
        "--ddl",
        "sqlite",
        "-",
        new_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("CREATE TABLE IF NOT EXISTS posts ("), "out={out}");
    assert!(out.contains("CREATE INDEX IF NOT EXISTS idx_posts_title ON posts (title);"), "out={out}");
}

#[test]
fn schema_diff_ddl_sqlite_additive_and_rebuild_warning() {
    let dir = temp_dir("sqlite-diff");
    let old_path = dir.join("old.rbst");
    let new_path = dir.join("new.rbst");
    fs::write(
        &old_path,
        r#"schema version: 1 do
  table :users do
    column :id, :bigint, primary_key: true
    column :status, :string, null: true
  end
end
"#,
    )
    .unwrap();
    fs::write(
        &new_path,
        r#"schema version: 2 do
  table :users do
    column :id, :bigint, primary_key: true
    column :status, :text, null: false
    column :email, :string, null: true
    index :email, unique: true
  end
end
"#,
    )
    .unwrap();

    let (code, out, err) = run_r2r(&[
        "schema-diff",
        "--ddl",
        "sqlite",
        old_path.to_str().unwrap(),
        new_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("ALTER TABLE users ADD COLUMN email TEXT;"), "out={out}");
    assert!(out.contains("CREATE UNIQUE INDEX IF NOT EXISTS idx_u_users_email ON users (email);"), "out={out}");
    assert!(out.contains("SQLite table rebuild required"), "out={out}");
}

#[test]
fn schema_diff_ddl_postgres_json_output() {
    let dir = temp_dir("pg-json");
    let old_path = dir.join("old.rbst");
    let new_path = dir.join("new.rbst");
    fs::write(
        &old_path,
        r#"schema version: 1 do
  table :items do
    column :id, :bigint, primary_key: true
    column :legacy, :string, null: true
  end
end
"#,
    )
    .unwrap();
    fs::write(
        &new_path,
        r#"schema version: 2 do
  table :items do
    column :id, :bigint, primary_key: true
    column :sku, :string, null: false, limit: 64
  end
end
"#,
    )
    .unwrap();

    let (code, out, err) = run_r2r(&[
        "schema-diff",
        "--ddl",
        "postgres",
        old_path.to_str().unwrap(),
        new_path.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(code, 0, "stderr={err}");
    let v: Value = serde_json::from_str(&out).expect("valid JSON output");
    assert_eq!(v["adapter"], "postgres");
    assert_eq!(v["empty"], false);
    assert_eq!(v["destructive"], true);
    let stmts = v["statements"].as_array().expect("statements array");
    assert!(!stmts.is_empty(), "expected DDL statements: {v}");
    assert!(v["diff"].is_object(), "expected diff object: {v}");
}

#[test]
fn schema_diff_ddl_mysql_modify_column_and_drop_index() {
    let dir = temp_dir("mysql-diff");
    let old_path = dir.join("old.rbst");
    let new_path = dir.join("new.rbst");
    fs::write(
        &old_path,
        r#"schema version: 1 do
  table :items do
    column :id, :bigint, primary_key: true
    column :sku, :string, null: true, limit: 50
    index :sku
  end
end
"#,
    )
    .unwrap();
    fs::write(
        &new_path,
        r#"schema version: 2 do
  table :items do
    column :id, :bigint, primary_key: true
    column :sku, :text, null: false
  end
end
"#,
    )
    .unwrap();

    let (code, out, err) = run_r2r(&[
        "schema-diff",
        "--ddl",
        "mysql",
        old_path.to_str().unwrap(),
        new_path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("ALTER TABLE items MODIFY COLUMN sku TEXT NOT NULL;"), "out={out}");
    assert!(out.contains("DROP INDEX idx_items_sku ON items;"), "out={out}");
}

#[test]
fn schema_diff_ddl_identical_schemas_reports_up_to_date() {
    let dir = temp_dir("identical");
    let path = dir.join("schema.rbst");
    fs::write(
        &path,
        r#"schema version: 1 do
  table :users do
    column :id, :bigint, primary_key: true
    column :email, :string, null: false
  end
end
"#,
    )
    .unwrap();

    let (code, out, err) = run_r2r(&[
        "schema-diff",
        "--ddl",
        "sqlite",
        path.to_str().unwrap(),
        path.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr={err}");
    assert_eq!(out.trim(), "-- schema is up to date (no changes)");
}

#[test]
fn schema_diff_without_ddl_preserves_wire_evolution() {
    let dir = temp_dir("wire-compat");
    let v1 = dir.join("v1.rbst");
    let v2 = dir.join("v2.rbst");
    fs::write(
        &v1,
        r#"mcp "calc", version: "0.1.0" do
  params :Args do
    field :a, :i32
  end
  tool :ping, params: :Args, description: "Ping" do
    body do |a|
      a.to_s
    end
  end
  transport :stdio
end
"#,
    )
    .unwrap();
    fs::write(&v2, fs::read_to_string(&v1).unwrap()).unwrap();

    let (code, out_same, err) = run_r2r(&["schema-diff", v1.to_str().unwrap(), v1.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out_same.contains("IDENTICAL"), "out={out_same}");

    let (code, out_compat, err) = run_r2r(&["schema-diff", v1.to_str().unwrap(), v2.to_str().unwrap()]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out_compat.contains("COMPATIBLE"), "out={out_compat}");
}

#[test]
fn schema_diff_rejects_invalid_ddl_adapter() {
    let dir = temp_dir("invalid-ddl");
    let path = dir.join("schema.rbst");
    fs::write(
        &path,
        r#"schema version: 1 do
  table :users do
    column :id, :bigint, primary_key: true
  end
end
"#,
    )
    .unwrap();

    let (code, _out, err) = run_r2r(&[
        "schema-diff",
        "--ddl",
        "oracle",
        "-",
        path.to_str().unwrap(),
    ]);
    assert_ne!(code, 0, "expected invalid --ddl adapter to fail");
    assert!(err.contains("oracle"), "err={err}");
}
