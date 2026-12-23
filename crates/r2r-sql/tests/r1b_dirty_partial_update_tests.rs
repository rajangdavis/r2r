//! Executable-oracle tests for Stage 2 R1b partial dirty-column UPDATE, insert_record, destroy_record, and r2r-record SQL isolation.

use crate::common;

use common::{check_unmodified_db_with_serde_proc_macro, RUSQLITE_STUB, SQLX_STUB};
use r2r_sql::{compile, emit_db_rs, SqlAdapter};
use std::path::PathBuf;
use std::process::Command;

const PARTIAL_SQLITE_DSL: &str = r##"sql "partial_app", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "partial.sqlite3"

  create_table :posts do |t|
    t.string :title, null: false
    t.string :body, null: false
    t.integer :views, null: false
    t.boolean :published, null: false
    t.string :note
  end

  record :PostRow do
    field :id, :i64
    field :title, :string
    field :body, :string
    field :views, :i32
    field :published, :bool
    field :note, :string, optional: true
  end

  query :load_post, args: { id: :i64 }, returns: :PostRow?,
    sql: "SELECT id, title, body, views, published, note FROM posts WHERE id = :id"

  execute :bump_views_raw, args: { id: :i64, views: :i64 },
    sql: "UPDATE posts SET views = :views WHERE id = :id"

  model :Post, table: :posts do
    validates :title, presence: true
    before_save { self.body = "normalized" if self.body.blank? }
  end
end
"##;

const LIVE_PARTIAL_MAIN: &str = r##"mod db;
use db::{
    bump_views_raw, destroy_record_post, insert_record_post, load_post, open_db_at,
    prepare_all_queries, run_migrations, update_dirty_post, BumpViewsRawParams, LoadPostParams,
    Post, ValidationContext,
};
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(f);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("sqlite future must resolve synchronously"),
    }
}

fn main() {
    let mut h = open_db_at(":memory:", 1).expect("open memory sqlite");
    block_on(run_migrations(&mut h)).expect("migrations");
    block_on(prepare_all_queries(&mut h)).expect("prepare queries");

    let p1 = Post {
        id: 0,
        title: "Hello".to_string(),
        body: "World".to_string(),
        views: 1,
        published: false,
        note: None,
    };
    let id1 = block_on(insert_record_post(&h, &p1)).expect("insert auto pk");
    assert_eq!(id1, 1);

    let p_explicit = Post {
        id: 42,
        title: "Pinned".to_string(),
        body: "Explicit PK".to_string(),
        views: 7,
        published: true,
        note: Some("keep".to_string()),
    };
    assert_eq!(block_on(insert_record_post(&h, &p_explicit)).expect("insert explicit pk"), 42);
    assert_eq!(block_on(load_post(&h, &LoadPostParams { id: 42 })).unwrap().unwrap().title, "Pinned");

    let row = block_on(load_post(&h, &LoadPostParams { id: id1 })).unwrap().unwrap();
    let loaded = Post {
        id: row.id,
        title: row.title,
        body: row.body,
        views: row.views,
        published: row.published,
        note: row.note,
    };
    let mut tracked = loaded.track();

    assert_eq!(block_on(bump_views_raw(&h, &BumpViewsRawParams { id: id1, views: 99 })).unwrap(), 1);
    assert_eq!(block_on(update_dirty_post(&h, &tracked)).expect("clean no-op"), 0);
    let after_noop = block_on(load_post(&h, &LoadPostParams { id: id1 })).unwrap().unwrap();
    assert_eq!(after_noop.views, 99);

    tracked.set_title("Updated".to_string());
    assert_eq!(block_on(update_dirty_post(&h, &tracked)).expect("partial update title"), 1);
    let after_title = block_on(load_post(&h, &LoadPostParams { id: id1 })).unwrap().unwrap();
    assert_eq!(after_title.title, "Updated");
    assert_eq!(after_title.views, 99);
    assert_eq!(after_title.body, "World");

    tracked.commit_changes();
    assert!(tracked.saved_change_to_title());
    assert!(!tracked.saved_change_to_views());
    assert_eq!(block_on(update_dirty_post(&h, &tracked)).expect("post-commit clean no-op"), 0);

    tracked.set_published(true);
    tracked.set_note(Some("reviewed".to_string()));
    tracked.set_body(" ".to_string());
    tracked.run_save_and_commit(ValidationContext::Update, |tr| {
        h.with_tx(|conn| db::update_dirty_post_on_conn(conn, tr).map(|_| ()))
    }).expect("run_save_and_commit partial update");
    let after_cb = block_on(load_post(&h, &LoadPostParams { id: id1 })).unwrap().unwrap();
    assert!(after_cb.published);
    assert_eq!(after_cb.note.as_deref(), Some("reviewed"));
    assert_eq!(after_cb.body, "normalized");
    assert_eq!(after_cb.views, 99);
    assert!(tracked.saved_change_to_published());
    assert!(tracked.saved_change_to_body());
    assert!(!tracked.saved_change_to_title());

    assert_eq!(block_on(destroy_record_post(&h, id1)).expect("destroy post"), 1);
    assert_eq!(block_on(destroy_record_post(&h, id1)).expect("destroy missing"), 0);
    assert!(block_on(load_post(&h, &LoadPostParams { id: id1 })).unwrap().is_none());
}
"##;

#[test]
fn live_sqlite_partial_dirty_update_insert_destroy_oracle() {
    let ir = compile("partial.rbst", PARTIAL_SQLITE_DSL).expect("partial dsl compiles");
    let db_rs = emit_db_rs(&ir);

    check_unmodified_db_with_serde_proc_macro("r1b_sqlite_stub", &db_rs, "rusqlite", RUSQLITE_STUB, None);

    let dir = std::env::temp_dir().join(format!("r2r_r1b_partial_live_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r1b_partial_live"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = { version = "0.42", features = ["bundled", "hooks"] }
serde = { version = "1", features = ["derive"] }
"##;
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(dir.join("src/db.rs"), db_rs).unwrap();
    std::fs::write(dir.join("src/main.rs"), LIVE_PARTIAL_MAIN).unwrap();

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_sql_emitted_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_sql_emitted_shared"));
    let mut out = Command::new("cargo")
        .args(["run", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .output()
        .unwrap();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline") || err.contains("no matching package named") || err.contains("cannot access the network") {
            out = Command::new("cargo")
                .args(["run", "--manifest-path"])
                .arg(dir.join("Cargo.toml"))
                .arg("--target-dir")
                .arg(&target_dir)
                .output()
                .unwrap();
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "live partial dirty update oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

const RICH_PG_MYSQL_DSL: &str = r##"sql "ledger_app", version: "0.1.0" do
  set :rust, :none
  database :postgres, env: "DATABASE_URL"

  create_table :ledger_entries do |t|
    t.uuid :id, primary_key: true
    t.decimal :amount, precision: 12, scale: 2, null: false
    t.jsonb :payload, null: false
    t.boolean :settled, null: false
    t.string :memo
  end

  model :LedgerEntry, table: :ledger_entries do
    validates :amount, presence: true
  end
end
"##;

#[test]
fn mysql_and_postgres_partial_update_uuid_decimal_jsonb_compile() {
    let mut ir = compile("ledger.rbst", RICH_PG_MYSQL_DSL).expect("ledger dsl compiles");

    let pg_db = emit_db_rs(&ir);
    assert!(pg_db.contains("pub async fn update_dirty_ledger_entry("));
    assert!(pg_db.contains("pub async fn insert_record_ledger_entry("));
    assert!(pg_db.contains("pub async fn destroy_record_ledger_entry("));
    assert!(pg_db.contains("amount = ${idx}::numeric"));
    assert!(pg_db.contains("payload = ${idx}::jsonb"));
    assert!(pg_db.contains("WHERE id = ${idx}::uuid"));
    assert!(pg_db.contains("DELETE FROM ledger_entries WHERE id = $1::uuid"));
    assert!(pg_db.contains("INSERT INTO ledger_entries (id, amount, payload, settled, memo) VALUES ($1::uuid, $2::numeric, $3::jsonb, $4, $5)"));
    check_unmodified_db_with_serde_proc_macro("r1b_pg_ledger", &pg_db, "sqlx", SQLX_STUB, None);

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Mysql;
    let mysql_db = emit_db_rs(&ir);
    assert!(mysql_db.contains("pub async fn update_dirty_ledger_entry("));
    assert!(mysql_db.contains("pub async fn insert_record_ledger_entry("));
    assert!(mysql_db.contains("pub async fn destroy_record_ledger_entry("));
    assert!(mysql_db.contains("DELETE FROM ledger_entries WHERE id = ?"));
    check_unmodified_db_with_serde_proc_macro("r1b_mysql_ledger", &mysql_db, "sqlx", SQLX_STUB, None);
}

#[test]
fn r2r_record_has_zero_sql_driver_or_hydrate_refs() {
    let rec_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .join("r2r-record");
    let cargo_toml = std::fs::read_to_string(rec_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(!cargo_toml.contains("rusqlite"));
    assert!(!cargo_toml.contains("sqlx"));
    let rec_src_dir = rec_dir.join("src");
    for entry in std::fs::read_dir(&rec_src_dir).expect("read r2r-record/src") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let src = std::fs::read_to_string(&path).expect("read rs");
        for (idx, line) in src.lines().enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for forbidden in [
                "rusqlite",
                "sqlx",
                "DbHandle",
                "emit_sqlite_hydrate_fn",
                "emit_async_hydrate_fn",
                "emit_async_query_dispatch",
            ] {
                assert!(
                    !line.contains(forbidden),
                    "{}:{} must not reference `{forbidden}`",
                    path.display(),
                    idx + 1
                );
            }
        }
    }
}
