//! Executable-oracle tests against live `rusqlite 0.42` for SQLite WAL group-commit
//! batching: per-job savepoint rollback isolation, panic catch_unwind isolation,
//! deferred-FK commit failure cleanup, outer-tx abort handling, and single-job fast path.

use r2r_sql::{compile, emit_files, MigrationFileSpec, SqlIr};
use std::path::PathBuf;
use std::process::Command;

const GROUP_COMMIT_DSL: &str = r##"sql "group_commit_app", version: "0.1.0" do
  database :sqlite, path: "group_commit.sqlite3", env: "DATABASE_PATH", pool: 4

  table :items do
    column :id, :i64, primary_key: true
    column :code, :string, null: false
    column :note, :string, null: false
    index :code, unique: true
  end

  table :tags do
    column :id, :i64, primary_key: true
    column :label, :string, null: false
    index :label, unique: true
  end

  record :Item do
    field :id, :i64
    field :code, :string
    field :note, :string
  end

  record :Tag do
    field :id, :i64
    field :label, :string
  end

  query :item_by_code, args: { code: :string }, returns: :Item?, sql: "SELECT id, code, note FROM items WHERE code = :code"
  query :tag_by_label, args: { label: :string }, returns: :Tag?, sql: "SELECT id, label FROM tags WHERE label = :label"

  execute :insert_item, args: { code: :string, note: :string }, sql: "INSERT INTO items (code, note) VALUES (:code, :note)"
  execute :insert_tag, args: { label: :string }, sql: "INSERT INTO tags (label) VALUES (:label)"
end
"##;

const DEFERRED_FK_MIGRATION: &str = r##"
CREATE TABLE parents (id INTEGER PRIMARY KEY);
CREATE TABLE deferred_children (
    id INTEGER PRIMARY KEY,
    parent_id INTEGER NOT NULL REFERENCES parents(id) DEFERRABLE INITIALLY DEFERRED
);
"##;

const LIVE_WHITEBOX_HELPERS: &str = r##"
pub fn test_gen_snapshot(h: &DbHandle) -> Vec<u64> {
    h.table_gens.gens.iter().map(|g| g.load(std::sync::atomic::Ordering::Acquire)).collect()
}
pub fn test_own_commits(h: &DbHandle) -> u64 {
    h.table_gens.own_commits.load(std::sync::atomic::Ordering::Acquire)
}
"##;

const LIVE_HARNESS_PRELUDE: &str = r##"#![allow(dead_code)]
#[allow(dead_code)]
mod db;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

fn poll_once<F: Future>(mut fut: Pin<&mut F>) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    fut.as_mut().poll(&mut cx)
}

fn finish_fut<F: Future>(mut fut: Pin<&mut F>) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let start = Instant::now();
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        assert!(start.elapsed() < Duration::from_secs(15), "future timed out");
        std::thread::yield_now();
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let fut = std::pin::pin!(f);
    finish_fut(fut)
}

struct TempDbDir(std::path::PathBuf);
impl Drop for TempDbDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open_test_db(tag: &str) -> (TempDbDir, db::DbHandle) {
    let base = std::env::temp_dir().join(format!("r2r_gc_live_db_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let db_path = base.join("group_commit.sqlite3");
    let mut h = db::open_db_at(db_path.to_str().unwrap(), 2).expect("open db");
    block_on(db::run_migrations(&mut h)).expect("migrate");
    block_on(db::prepare_all_queries(&mut h)).expect("prepare");
    block_on(db::db_tx_async(&h, |conn| {
        conn.execute_batch("INSERT INTO parents (id) VALUES (0); DELETE FROM parents WHERE id = 0;")
            .map_err(|e| e.to_string())?;
        Ok(())
    }))
    .expect("sync observer after migrations");
    (TempDbDir(base), h)
}

fn count_rows(h: &db::DbHandle, table: &str) -> i64 {
    let sql = format!("SELECT COUNT(*) FROM {table}");
    h.with_tx(|conn| {
        conn.query_row(&sql, [], |r| r.get::<_, i64>(0)).map_err(|e| e.to_string())
    })
    .expect("count_rows")
}

fn run_barrier_2<T1, F1, T2, F2>(
    h: &db::DbHandle,
    w1: F1,
    w2: F2,
) -> (Result<T1, String>, Result<T2, String>, Vec<u64>, u64)
where
    T1: Send + 'static,
    F1: FnOnce(&::rusqlite::Connection) -> Result<T1, String> + Send + 'static,
    T2: Send + 'static,
    F2: FnOnce(&::rusqlite::Connection) -> Result<T2, String> + Send + 'static,
{
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let mut bf = std::pin::pin!(db::db_tx_async(h, move |_| {
        entered_tx.send(()).map_err(|e| e.to_string())?;
        let _ = release_rx.recv();
        Ok(())
    }));
    assert!(poll_once(bf.as_mut()).is_pending(), "barrier must pend");
    entered_rx.recv_timeout(Duration::from_secs(5)).expect("writer entered barrier");
    let mut f1 = std::pin::pin!(db::db_tx_async(h, w1));
    let mut f2 = std::pin::pin!(db::db_tx_async(h, w2));
    assert!(poll_once(f1.as_mut()).is_pending());
    assert!(poll_once(f2.as_mut()).is_pending());
    let snap_before = db::test_gen_snapshot(h);
    let own_before = db::test_own_commits(h);
    release_tx.send(()).unwrap();
    finish_fut(bf.as_mut()).expect("barrier job");
    (finish_fut(f1.as_mut()), finish_fut(f2.as_mut()), snap_before, own_before)
}

fn run_barrier_3<T1, F1, T2, F2, T3, F3>(
    h: &db::DbHandle,
    w1: F1,
    w2: F2,
    w3: F3,
) -> (Result<T1, String>, Result<T2, String>, Result<T3, String>, Vec<u64>, u64)
where
    T1: Send + 'static,
    F1: FnOnce(&::rusqlite::Connection) -> Result<T1, String> + Send + 'static,
    T2: Send + 'static,
    F2: FnOnce(&::rusqlite::Connection) -> Result<T2, String> + Send + 'static,
    T3: Send + 'static,
    F3: FnOnce(&::rusqlite::Connection) -> Result<T3, String> + Send + 'static,
{
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let mut bf = std::pin::pin!(db::db_tx_async(h, move |_| {
        entered_tx.send(()).map_err(|e| e.to_string())?;
        let _ = release_rx.recv();
        Ok(())
    }));
    assert!(poll_once(bf.as_mut()).is_pending(), "barrier must pend");
    entered_rx.recv_timeout(Duration::from_secs(5)).expect("writer entered barrier");
    let mut f1 = std::pin::pin!(db::db_tx_async(h, w1));
    let mut f2 = std::pin::pin!(db::db_tx_async(h, w2));
    let mut f3 = std::pin::pin!(db::db_tx_async(h, w3));
    assert!(poll_once(f1.as_mut()).is_pending());
    assert!(poll_once(f2.as_mut()).is_pending());
    assert!(poll_once(f3.as_mut()).is_pending());
    let snap_before = db::test_gen_snapshot(h);
    let own_before = db::test_own_commits(h);
    release_tx.send(()).unwrap();
    finish_fut(bf.as_mut()).expect("barrier job");
    (finish_fut(f1.as_mut()), finish_fut(f2.as_mut()), finish_fut(f3.as_mut()), snap_before, own_before)
}

fn run_barrier_4<T1, F1, T2, F2, T3, F3, T4, F4>(
    h: &db::DbHandle,
    w1: F1,
    w2: F2,
    w3: F3,
    w4: F4,
) -> (Result<T1, String>, Result<T2, String>, Result<T3, String>, Result<T4, String>, Vec<u64>, u64)
where
    T1: Send + 'static,
    F1: FnOnce(&::rusqlite::Connection) -> Result<T1, String> + Send + 'static,
    T2: Send + 'static,
    F2: FnOnce(&::rusqlite::Connection) -> Result<T2, String> + Send + 'static,
    T3: Send + 'static,
    F3: FnOnce(&::rusqlite::Connection) -> Result<T3, String> + Send + 'static,
    T4: Send + 'static,
    F4: FnOnce(&::rusqlite::Connection) -> Result<T4, String> + Send + 'static,
{
    let (entered_tx, entered_rx) = std::sync::mpsc::channel::<()>();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let mut bf = std::pin::pin!(db::db_tx_async(h, move |_| {
        entered_tx.send(()).map_err(|e| e.to_string())?;
        let _ = release_rx.recv();
        Ok(())
    }));
    assert!(poll_once(bf.as_mut()).is_pending(), "barrier must pend");
    entered_rx.recv_timeout(Duration::from_secs(5)).expect("writer entered barrier");
    let mut f1 = std::pin::pin!(db::db_tx_async(h, w1));
    let mut f2 = std::pin::pin!(db::db_tx_async(h, w2));
    let mut f3 = std::pin::pin!(db::db_tx_async(h, w3));
    let mut f4 = std::pin::pin!(db::db_tx_async(h, w4));
    assert!(poll_once(f1.as_mut()).is_pending());
    assert!(poll_once(f2.as_mut()).is_pending());
    assert!(poll_once(f3.as_mut()).is_pending());
    assert!(poll_once(f4.as_mut()).is_pending());
    let snap_before = db::test_gen_snapshot(h);
    let own_before = db::test_own_commits(h);
    release_tx.send(()).unwrap();
    finish_fut(bf.as_mut()).expect("barrier job");
    (
        finish_fut(f1.as_mut()),
        finish_fut(f2.as_mut()),
        finish_fut(f3.as_mut()),
        finish_fut(f4.as_mut()),
        snap_before,
        own_before,
    )
}
"##;

fn live_cargo_toml(tag: &str) -> String {
    format!(r##"[package]
name = "sqlite_gc_{tag}"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = {{ version = "0.42", features = ["bundled", "hooks"] }}
serde = {{ version = "1", features = ["derive"] }}
"##)
}

fn build_group_commit_ir(name: &str) -> SqlIr {
    let mut ir = compile(name, GROUP_COMMIT_DSL).expect("compile group commit dsl");
    ir.migration_files.push(MigrationFileSpec {
        name: "001_deferred_fk.sql".to_string(),
        sql: DEFERRED_FK_MIGRATION.to_string(),
    });
    ir
}

fn parse_write_slot(db_rs: &str, fn_name: &str) -> usize {
    let body = db_rs.split(&format!("pub fn {fn_name}(")).nth(1).expect("writer fn");
    let hex = body.split("db_note_table_write(0x").nth(1).expect("write mask").split("u64)").next().expect("hex mask");
    u64::from_str_radix(hex, 16).expect("valid hex mask").trailing_zeros() as usize
}

fn run_live_crate(tag: &str, main_body: &str) {
    let ir = build_group_commit_ir(&format!("group_commit_{tag}.rbst"));
    let files = emit_files(&ir);
    let db_rs = format!("{}\n{LIVE_WHITEBOX_HELPERS}", files.get("src/db.rs").expect("src/db.rs"));
    let items_slot = parse_write_slot(&db_rs, "insert_item_on_conn");
    let tags_slot = parse_write_slot(&db_rs, "insert_tag_on_conn");
    let main_rs = format!("{LIVE_HARNESS_PRELUDE}\nconst ITEMS_SLOT: usize = {items_slot};\nconst TAGS_SLOT: usize = {tags_slot};\n{main_body}");
    let dir = std::env::temp_dir().join(format!("r2r_sqlite_gc_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("Cargo.toml"), live_cargo_toml(tag)).unwrap();
    std::fs::write(dir.join("src/db.rs"), db_rs).unwrap();
    std::fs::write(dir.join("src/main.rs"), main_rs).unwrap();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("r2r_sql_emitted_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_sql_emitted_shared"));
    let run_cargo = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("run");
        if offline { cmd.arg("--offline"); }
        cmd.arg("--manifest-path")
            .arg(dir.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .expect("cargo run sqlite group commit oracle")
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
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "live SQLite group commit oracle `{tag}` failed:
STDOUT:
{}
STDERR:
{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn live_oracle_per_job_rollback_isolation() {
    run_live_crate("rollback_iso", r##"
fn main() {
    let (_dir, h) = open_test_db("rollback_iso");
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "a1".into() })).unwrap().is_none());
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "b_partial".into() })).unwrap().is_none());
    assert!(block_on(db::tag_by_label(&h, &db::TagByLabelParams { label: "t_partial".into() })).unwrap().is_none());

    let (r1, r2, r3, r4, snap_before, own_before) = run_barrier_4(
        &h,
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "a1".into(), note: "ok1".into() })?;
            Ok(101i64)
        },
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "b_partial".into(), note: "rollback".into() })?;
            Err::<i64, String>("domain rejected".into())
        },
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "c1".into(), note: "ok3".into() })?;
            Ok(303i64)
        },
        |conn| {
            db::insert_tag_on_conn(conn, &db::InsertTagParams { label: "t_partial".into() })?;
            db::insert_tag_on_conn(conn, &db::InsertTagParams { label: "t_partial".into() })?;
            Ok(404i64)
        },
    );

    assert_eq!(r1, Ok(101));
    assert_eq!(r2, Err("domain rejected".to_string()));
    assert_eq!(r3, Ok(303));
    let e4 = r4.expect_err("duplicate tag insert must fail UNIQUE constraint").to_ascii_lowercase();
    assert!(e4.contains("unique") || e4.contains("constraint"), "unexpected r4 error: {e4}");
    assert_eq!(db::test_own_commits(&h) - own_before, 1, "batch must produce exactly 1 WAL commit");

    let snap_after = db::test_gen_snapshot(&h);
    assert!(snap_after[ITEMS_SLOT] > snap_before[ITEMS_SLOT], "items slot must bump: {snap_before:?} -> {snap_after:?}");
    assert_eq!(snap_after[TAGS_SLOT], snap_before[TAGS_SLOT], "rolled-back tags job must not bump tags slot");

    assert_eq!(count_rows(&h, "items"), 2);
    assert_eq!(count_rows(&h, "tags"), 0);
    assert_eq!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "a1".into() })).unwrap().unwrap().note, "ok1");
    assert_eq!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "c1".into() })).unwrap().unwrap().note, "ok3");
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "b_partial".into() })).unwrap().is_none());
    assert!(block_on(db::tag_by_label(&h, &db::TagByLabelParams { label: "t_partial".into() })).unwrap().is_none());
}
"##);
}

#[test]
fn live_oracle_panic_isolation() {
    run_live_crate("panic_iso", r##"
fn main() {
    let (_dir, h) = open_test_db("panic_iso");
    let (r1, r2, r3, _snap_before, own_before) = run_barrier_3(
        &h,
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "p1".into(), note: "ok".into() })?;
            Ok("p1".to_string())
        },
        |conn| -> Result<String, String> {
            let _ = db::insert_item_on_conn(conn, &db::InsertItemParams { code: "p2_ghost".into(), note: "ghost".into() });
            panic!("intentional batch boom");
        },
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "p3".into(), note: "ok".into() })?;
            Ok("p3".to_string())
        },
    );
    assert_eq!(r1, Ok("p1".to_string()));
    assert!(r2.as_ref().unwrap_err().contains("intentional batch boom"), "r2={r2:?}");
    assert_eq!(r3, Ok("p3".to_string()));
    assert_eq!(db::test_own_commits(&h) - own_before, 1);
    assert_eq!(count_rows(&h, "items"), 2);
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "p1".into() })).unwrap().is_some());
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "p3".into() })).unwrap().is_some());
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "p2_ghost".into() })).unwrap().is_none());

    let snap_b = db::test_gen_snapshot(&h);
    let own_b = db::test_own_commits(&h);
    let single_panic = block_on(db::db_tx_async(&h, |conn| -> Result<(), String> {
        let _ = db::insert_item_on_conn(conn, &db::InsertItemParams { code: "p_single_ghost".into(), note: "ghost".into() });
        panic!("intentional single boom");
    }));
    assert!(single_panic.as_ref().unwrap_err().contains("intentional single boom"), "single={single_panic:?}");
    assert_eq!(db::test_own_commits(&h) - own_b, 0);
    assert_eq!(db::test_gen_snapshot(&h), snap_b);
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "p_single_ghost".into() })).unwrap().is_none());

    let own_c = db::test_own_commits(&h);
    block_on(db::db_tx_async(&h, |conn| {
        db::insert_item_on_conn(conn, &db::InsertItemParams { code: "after_panic".into(), note: "alive".into() })?;
        Ok(())
    }))
    .expect("writer healthy after panics");
    assert_eq!(db::test_own_commits(&h) - own_c, 1);
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "after_panic".into() })).unwrap().is_some());
}
"##);
}

#[test]
fn live_oracle_commit_failure_safety() {
    run_live_crate("commit_fail", r##"
fn main() {
    let (_dir, h) = open_test_db("commit_fail");
    let (r1, r2, r3, snap_a, own_a) = run_barrier_3(
        &h,
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "cf_item_1".into(), note: "ok1".into() })?;
            Ok(1i64)
        },
        |conn| {
            conn.execute("INSERT INTO deferred_children (id, parent_id) VALUES (1, 99999)", [])
                .map_err(|e| e.to_string())?;
            Ok(2i64)
        },
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "cf_item_3".into(), note: "ok3".into() })?;
            Ok(3i64)
        },
    );
    assert!(r1.as_ref().unwrap_err().contains("sqlite commit tx:"), "r1={r1:?}");
    assert!(r2.as_ref().unwrap_err().contains("sqlite commit tx:"), "r2={r2:?}");
    assert!(r3.as_ref().unwrap_err().contains("sqlite commit tx:"), "r3={r3:?}");
    assert_eq!(db::test_own_commits(&h) - own_a, 0);
    assert_eq!(db::test_gen_snapshot(&h), snap_a);
    assert_eq!(count_rows(&h, "items"), 0);
    assert_eq!(count_rows(&h, "deferred_children"), 0);
    block_on(db::db_tx_async(&h, |conn| {
        db::insert_item_on_conn(conn, &db::InsertItemParams { code: "after_batch_cf".into(), note: "ok".into() })?;
        Ok(())
    }))
    .expect("writer clean after batch commit failure");
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "after_batch_cf".into() })).unwrap().is_some());

    let snap_b = db::test_gen_snapshot(&h);
    let own_b = db::test_own_commits(&h);
    let single_cf = block_on(db::db_tx_async(&h, |conn| {
        db::insert_item_on_conn(conn, &db::InsertItemParams { code: "cf_single".into(), note: "nope".into() })?;
        conn.execute("INSERT INTO deferred_children (id, parent_id) VALUES (2, 88888)", [])
            .map_err(|e| e.to_string())?;
        Ok(())
    }));
    assert!(single_cf.as_ref().unwrap_err().contains("sqlite commit tx:"), "single_cf={single_cf:?}");
    assert_eq!(db::test_own_commits(&h) - own_b, 0);
    assert_eq!(db::test_gen_snapshot(&h), snap_b);
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "cf_single".into() })).unwrap().is_none());
    block_on(db::db_tx_async(&h, |conn| {
        db::insert_item_on_conn(conn, &db::InsertItemParams { code: "after_single_cf".into(), note: "ok".into() })?;
        Ok(())
    }))
    .expect("writer clean after single commit failure");
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "after_single_cf".into() })).unwrap().is_some());

    let withtx_cf = h.with_tx(|conn| {
        db::insert_item_on_conn(conn, &db::InsertItemParams { code: "cf_withtx".into(), note: "nope".into() })?;
        conn.execute("INSERT INTO deferred_children (id, parent_id) VALUES (3, 77777)", [])
            .map_err(|e| e.to_string())?;
        Ok(())
    });
    assert!(withtx_cf.as_ref().unwrap_err().contains("sqlite commit tx:"), "withtx_cf={withtx_cf:?}");
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "cf_withtx".into() })).unwrap().is_none());
    h.with_tx(|conn| {
        db::insert_item_on_conn(conn, &db::InsertItemParams { code: "after_withtx".into(), note: "ok".into() })?;
        Ok(())
    })
    .expect("with_tx clean after commit failure");
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "after_withtx".into() })).unwrap().is_some());

    block_on(db::db_tx_async(&h, |conn| {
        db::insert_item_on_conn(conn, &db::InsertItemParams { code: "dup_key".into(), note: "seed".into() })?;
        Ok(())
    }))
    .expect("seed dup_key");
    let (o1, o2, o3, _snap_d, _own_d) = run_barrier_3(
        &h,
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "before_or_rb".into(), note: "b1".into() })?;
            Ok(())
        },
        |conn| {
            conn.execute("INSERT OR ROLLBACK INTO items (code, note) VALUES ('dup_key', 'boom')", [])
                .map_err(|e| e.to_string())?;
            Ok(())
        },
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "after_or_rb".into(), note: "b3".into() })?;
            Ok(())
        },
    );
    assert!(o1.as_ref().unwrap_err().contains("sqlite batch aborted:"), "o1={o1:?}");
    assert!(o2.is_err(), "o2 must fail on UNIQUE constraint");
    assert_eq!(o3, Ok(()));
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "before_or_rb".into() })).unwrap().is_none());
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "after_or_rb".into() })).unwrap().is_some());
}
"##);
}

#[test]
fn live_oracle_single_job_fast_path_and_batch_edge_cases() {
    run_live_crate("fast_edge", r##"
fn main() {
    let (_dir, h) = open_test_db("fast_edge");
    let own_a = db::test_own_commits(&h);
    block_on(db::db_tx_async(&h, |conn| {
        let err = conn
            .execute_batch("RELEASE SAVEPOINT r2r_j;")
            .expect_err("single-job fast path must not open SAVEPOINT r2r_j")
            .to_string();
        assert!(err.contains("no such savepoint"), "unexpected savepoint error: {err}");
        db::insert_item_on_conn(conn, &db::InsertItemParams { code: "fast_1".into(), note: "ok".into() })?;
        Ok(())
    }))
    .expect("fast path ok");
    assert_eq!(db::test_own_commits(&h) - own_a, 1);
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "fast_1".into() })).unwrap().is_some());

    let (af1, af2, snap_b, own_b) = run_barrier_2(
        &h,
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "all_fail_1".into(), note: "n1".into() })?;
            Err::<(), String>("batch fail 1".into())
        },
        |conn| -> Result<(), String> {
            let _ = db::insert_item_on_conn(conn, &db::InsertItemParams { code: "all_fail_2".into(), note: "n2".into() });
            panic!("batch fail panic");
        },
    );
    assert_eq!(af1, Err("batch fail 1".to_string()));
    assert!(af2.as_ref().unwrap_err().contains("batch fail panic"), "af2={af2:?}");
    assert_eq!(db::test_own_commits(&h) - own_b, 0);
    assert_eq!(db::test_gen_snapshot(&h), snap_b);
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "all_fail_1".into() })).unwrap().is_none());
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "all_fail_2".into() })).unwrap().is_none());

    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "mix_1".into() })).unwrap().is_none());
    assert!(block_on(db::tag_by_label(&h, &db::TagByLabelParams { label: "raw_tag".into() })).unwrap().is_none());
    let (m1, m2, snap_c, own_c) = run_barrier_2(
        &h,
        |conn| {
            db::insert_item_on_conn(conn, &db::InsertItemParams { code: "mix_1".into(), note: "v".into() })?;
            Ok(())
        },
        |conn| {
            conn.execute("INSERT INTO tags (label) VALUES ('raw_tag')", [])
                .map_err(|e| e.to_string())?;
            Ok(())
        },
    );
    assert_eq!(m1, Ok(()));
    assert_eq!(m2, Ok(()));
    assert_eq!(db::test_own_commits(&h) - own_c, 1);
    let snap_after = db::test_gen_snapshot(&h);
    assert!(snap_after[ITEMS_SLOT] > snap_c[ITEMS_SLOT], "items slot must bump");
    assert!(snap_after[TAGS_SLOT] > snap_c[TAGS_SLOT], "tags slot must bump conservatively on raw SQL job");
    assert_eq!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "mix_1".into() })).unwrap().unwrap().note, "v");
    assert_eq!(block_on(db::tag_by_label(&h, &db::TagByLabelParams { label: "raw_tag".into() })).unwrap().unwrap().label, "raw_tag");
}
"##);
}
