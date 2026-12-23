use crate::common;

use common::{
    check_unmodified_db_with_serde_proc_macro, strip_serde_for_rlib_check, RUSQLITE_STUB,
    SQLX_STUB,
};
use r2r_core::runtime_check::{check_composed_module_with_stubs, check_crate_with_stubs, StubCrate};
use r2r_sql::{MigrationFileSpec, SqlDomain};
use std::collections::BTreeMap;

const FULL_SQLITE_DSL: &str = r##"sql "chirper_sqlite", version: "0.1.0" do
  database :sqlite, path: "chirper.sqlite3", env: "DATABASE_PATH", pool: 4
  migrations "db/migrate"

  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 255, null: false
    column :active, :bool, null: false, default: true
    column :rating, :f64, default: 1.0
    column :bio, :text
    column :created_at, :string, limit: 32, null: false
    index [:username], name: "idx_authors_username", unique: true
  end

  table :chirps do
    column :id, :i64, primary_key: true
    column :author_id, :i64, null: false
    column :body, :text, null: false
    index [:author_id], name: "idx_chirps_author_id"
    foreign_key :author_id, references: :authors
  end

  record :Author do
    field :id, :i64
    field :username, :string
    field :active, :bool
    field :rating, :f64
    field :bio, :string, optional: true
  end

  query :count_authors, returns: :i64, sql: "SELECT COUNT(*) FROM authors"
  query :get_author, args: { id: :i64 }, returns: :Author, sql: "SELECT id, username, active, rating, bio FROM authors WHERE id = :id"
  query :find_author, args: { username: :string }, returns: :Author?, sql: "SELECT id, username, active, rating, bio FROM authors WHERE username = :username"
  query :list_authors, args: { limit: :i64 }, returns: list(:Author), sql: "SELECT id, username, active, rating, bio FROM authors ORDER BY id DESC LIMIT :limit"
  query :insert_author, args: { username: :string }, returns: :i64, sql: "INSERT INTO authors (username, created_at) VALUES (:username, datetime('now')) RETURNING id"
  execute :delete_author, args: { id: :i64 }, sql: "DELETE FROM authors WHERE id = :id"
  execute :touch_all, sql: "UPDATE authors SET active = 1"
end
"##;

const FULL_MYSQL_DSL: &str = r##"sql "chirper_mysql", version: "0.1.0" do
  database :mysql, url: "mysql://root:pass@127.0.0.1:3306/chirper", env: "DATABASE_URL", pool: 32
  migrations "db/migrate"

  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 255, null: false
    column :active, :bool, null: false, default: true
    column :rating, :f64
    column :bio, :text
    column :created_at, :timestamp, null: false
    index [:username], name: "idx_authors_username", unique: true
  end

  record :Author do
    field :id, :i64
    field :username, :string
    field :active, :bool
    field :opt_active, :bool, optional: true
    field :rating, :f64
    field :opt_rating, :f64, optional: true
    field :bio, :string, optional: true
    field :rank, :i32, optional: true
  end

  query :count_authors, returns: :i64, sql: "SELECT COUNT(*) FROM authors"
  query :top_username, returns: :string, sql: "SELECT username FROM authors LIMIT 1"
  query :any_active, returns: :bool, sql: "SELECT active FROM authors LIMIT 1"
  query :avg_rating, returns: :f64, sql: "SELECT AVG(rating) FROM authors"
  query :get_author, args: { id: :i64 }, returns: :Author, sql: "SELECT id, username, active, opt_active, rating, opt_rating, bio, rank FROM authors WHERE id = :id"
  query :find_author, args: { q: :string }, returns: :Author?, sql: "SELECT id, username, active, opt_active, rating, opt_rating, bio, rank FROM authors WHERE username = :q OR bio = :q"
  query :list_authors, args: { limit: :i64 }, returns: list(:Author), sql: "SELECT id, username, active, opt_active, rating, opt_rating, bio, rank FROM authors ORDER BY id DESC LIMIT :limit"
  execute :delete_author, args: { id: :i64 }, sql: "DELETE FROM authors WHERE id = :id"
  execute :touch_all, sql: "UPDATE authors SET active = 1"
end
"##;

#[test]
fn emitted_sqlite_wal_db_rs_compiles_with_deny_warnings() {
    let mut ir = r2r_sql::compile("chirper_sqlite.rbst", FULL_SQLITE_DSL).expect("sqlite dsl compiles");
    ir.migration_files.push(MigrationFileSpec {
        name: "001_seed.sql".to_string(),
        sql: "INSERT INTO authors (username, created_at) VALUES ('ada', '2026-01-01');".to_string(),
    });
    let raw_files = r2r_sql::emit_files(&ir);
    let raw_db = raw_files.get("src/db.rs").unwrap();
    assert!(raw_db.contains("use serde::{Deserialize, Serialize};"));

    let mut files = BTreeMap::new();
    files.insert("src/lib.rs".to_string(), "pub mod db;\npub use db::*;\n".to_string());
    files.insert("src/db.rs".to_string(), strip_serde_for_rlib_check(raw_db));

    let stubs = vec![StubCrate::new("rusqlite", RUSQLITE_STUB)];
    check_crate_with_stubs("sqlite_wal_check", &files, "src/lib.rs", "lib", &stubs)
        .expect("SQLite WAL crate must compile with rustc -D warnings");
    check_composed_module_with_stubs("sqlite_wal_comp", "db_part", &files, &stubs)
        .expect("SQLite WAL composed module must compile with rustc -D warnings");

    check_unmodified_db_with_serde_proc_macro("sqlite_wal_unmod", raw_db, "rusqlite", RUSQLITE_STUB, None);
}

#[test]
fn emitted_mysql_84_db_rs_compiles_with_deny_warnings() {
    let mut ir = r2r_sql::compile("chirper_mysql.rbst", FULL_MYSQL_DSL).expect("mysql dsl compiles");
    ir.migration_files.push(MigrationFileSpec {
        name: "001_seed.sql".to_string(),
        sql: "INSERT INTO authors (username, created_at) VALUES ('ada', '2026-01-01 00:00:00');".to_string(),
    });
    let raw_files = r2r_sql::emit_files(&ir);
    let raw_db = raw_files.get("src/db.rs").unwrap();
    assert!(raw_db.contains("use serde::{Deserialize, Serialize};"));

    let mut files = BTreeMap::new();
    files.insert("src/lib.rs".to_string(), "pub mod db;\npub use db::*;\n".to_string());
    files.insert("src/db.rs".to_string(), strip_serde_for_rlib_check(raw_db));

    let stubs = vec![StubCrate::new("sqlx", SQLX_STUB)];
    check_crate_with_stubs("mysql_84_check", &files, "src/lib.rs", "lib", &stubs)
        .expect("MySQL 8.4 crate must compile with rustc -D warnings");
    check_composed_module_with_stubs("mysql_84_comp", "db_part", &files, &stubs)
        .expect("MySQL 8.4 composed module must compile with rustc -D warnings");

    check_unmodified_db_with_serde_proc_macro("mysql_84_unmod", raw_db, "sqlx", SQLX_STUB, None);
}

#[test]
fn emitted_no_database_fallback_compiles_with_deny_warnings() {
    use r2r_core::Domain;
    let src = r##"sql "meta_only" do
  record :Item do
    field :id, :i64
    field :name, :string
  end
  query :all_items, returns: list(:Item), sql: "SELECT id, name FROM items"
end
"##;
    let raw_files = SqlDomain.emit("meta.rbst", src).unwrap();
    let mut files = BTreeMap::new();
    files.insert("src/lib.rs".to_string(), "pub mod db;\npub use db::*;\n".to_string());
    files.insert("src/db.rs".to_string(), strip_serde_for_rlib_check(raw_files.get("src/db.rs").unwrap()));
    check_crate_with_stubs("none_db_check", &files, "src/lib.rs", "lib", &[])
        .expect("No-database fallback must compile with zero external deps and -D warnings");
}
