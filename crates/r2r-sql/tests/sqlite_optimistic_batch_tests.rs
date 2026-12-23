//! Live rusqlite 0.42 oracle tests for optimistic savepoint-free group commit (db_tx_async_replay):
//! zero-savepoint happy path, error + panic rollback & single-commit replay, and deferred-FK commit-failure replay.

use r2r_sql::{compile, emit_files, MigrationFileSpec, SqlIr};
use std::path::PathBuf;
use std::process::Command;

const OPTIMISTIC_DSL: &str = r##"sql "optimistic_batch_app", version: "0.1.0" do
  database :sqlite, path: "optimistic.sqlite3", env: "DATABASE_PATH", pool: 4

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

  query :item_by_code, args: { code: :string }, returns: :Item?, sql: "SELECT id, code, note FROM items WHERE code = :code"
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
mod db;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

fn poll_once<F: Future>(mut fut: Pin<&mut F>) -> Poll<F::Output> { fut.as_mut().poll(&mut Context::from_waker(Waker::noop())) }
fn finish_fut<F: Future>(mut fut: Pin<&mut F>) -> F::Output {
    let (mut cx, start) = (Context::from_waker(Waker::noop()), Instant::now());
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) { return v; }
        assert!(start.elapsed() < Duration::from_secs(15), "future timed out");
        std::thread::yield_now();
    }
}
fn block_on<F: Future>(f: F) -> F::Output { finish_fut(std::pin::pin!(f)) }
struct TempDbDir(std::path::PathBuf);
impl Drop for TempDbDir { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }

fn open_test_db(tag: &str) -> (TempDbDir, db::DbHandle) {
    let base = std::env::temp_dir().join(format!("r2r_opt_live_db_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let db_path = base.join("optimistic.sqlite3");
    let mut h = db::open_db_at(db_path.to_str().unwrap(), 2).expect("open db");
    block_on(db::run_migrations(&mut h)).expect("migrate");
    block_on(db::prepare_all_queries(&mut h)).expect("prepare");
    block_on(db::db_tx_async_replay(&h, |conn| {
        conn.execute_batch("INSERT INTO parents (id) VALUES (0); DELETE FROM parents WHERE id = 0;")
            .map_err(|e| e.to_string())?;
        Ok(())
    }))
    .expect("sync observer");
    (TempDbDir(base), h)
}

fn count_rows(h: &db::DbHandle, table: &str) -> i64 {
    let sql = format!("SELECT COUNT(*) FROM {table}");
    h.with_tx(|conn| conn.query_row(&sql, [], |r| r.get::<_, i64>(0)).map_err(|e| e.to_string())).expect("count_rows")
}

fn run_replay_2<T1: Send + 'static, F1: FnMut(&::rusqlite::Connection) -> Result<T1, String> + Send + 'static, T2: Send + 'static, F2: FnMut(&::rusqlite::Connection) -> Result<T2, String> + Send + 'static>(
    h: &db::DbHandle, w1: F1, w2: F2,
) -> (Result<T1, String>, Result<T2, String>, Vec<u64>, u64) {
    let (etx, erx) = std::sync::mpsc::channel::<()>();
    let (rtx, rrx) = std::sync::mpsc::channel::<()>();
    let mut bf = std::pin::pin!(db::db_tx_async(h, move |_| { etx.send(()).map_err(|e| e.to_string())?; let _ = rrx.recv(); Ok(()) }));
    assert!(poll_once(bf.as_mut()).is_pending());
    erx.recv_timeout(Duration::from_secs(5)).expect("barrier");
    let (mut f1, mut f2) = (std::pin::pin!(db::db_tx_async_replay(h, w1)), std::pin::pin!(db::db_tx_async_replay(h, w2)));
    assert!(poll_once(f1.as_mut()).is_pending() && poll_once(f2.as_mut()).is_pending());
    let (snap, own) = (db::test_gen_snapshot(h), db::test_own_commits(h));
    rtx.send(()).unwrap();
    finish_fut(bf.as_mut()).expect("barrier");
    (finish_fut(f1.as_mut()), finish_fut(f2.as_mut()), snap, own)
}

fn run_replay_4<T1: Send + 'static, F1: FnMut(&::rusqlite::Connection) -> Result<T1, String> + Send + 'static, T2: Send + 'static, F2: FnMut(&::rusqlite::Connection) -> Result<T2, String> + Send + 'static, T3: Send + 'static, F3: FnMut(&::rusqlite::Connection) -> Result<T3, String> + Send + 'static, T4: Send + 'static, F4: FnMut(&::rusqlite::Connection) -> Result<T4, String> + Send + 'static>(
    h: &db::DbHandle, w1: F1, w2: F2, w3: F3, w4: F4,
) -> (Result<T1, String>, Result<T2, String>, Result<T3, String>, Result<T4, String>, Vec<u64>, u64) {
    let (etx, erx) = std::sync::mpsc::channel::<()>();
    let (rtx, rrx) = std::sync::mpsc::channel::<()>();
    let mut bf = std::pin::pin!(db::db_tx_async(h, move |_| { etx.send(()).map_err(|e| e.to_string())?; let _ = rrx.recv(); Ok(()) }));
    assert!(poll_once(bf.as_mut()).is_pending());
    erx.recv_timeout(Duration::from_secs(5)).expect("barrier");
    let (mut f1, mut f2, mut f3, mut f4) = (std::pin::pin!(db::db_tx_async_replay(h, w1)), std::pin::pin!(db::db_tx_async_replay(h, w2)), std::pin::pin!(db::db_tx_async_replay(h, w3)), std::pin::pin!(db::db_tx_async_replay(h, w4)));
    assert!(poll_once(f1.as_mut()).is_pending() && poll_once(f2.as_mut()).is_pending() && poll_once(f3.as_mut()).is_pending() && poll_once(f4.as_mut()).is_pending());
    let (snap, own) = (db::test_gen_snapshot(h), db::test_own_commits(h));
    rtx.send(()).unwrap();
    finish_fut(bf.as_mut()).expect("barrier");
    (finish_fut(f1.as_mut()), finish_fut(f2.as_mut()), finish_fut(f3.as_mut()), finish_fut(f4.as_mut()), snap, own)
}
"##;

fn parse_write_slot(db_rs: &str, fn_name: &str) -> usize {
    let body = db_rs.split(&format!("pub fn {fn_name}(")).nth(1).expect("writer fn");
    let hex = body.split("db_note_table_write(0x").nth(1).expect("write mask").split("u64)").next().expect("hex mask");
    u64::from_str_radix(hex, 16).expect("hex").trailing_zeros() as usize
}

fn run_live_crate(tag: &str, main_body: &str) {
    let mut ir: SqlIr = compile(&format!("opt_{tag}.rbst"), OPTIMISTIC_DSL).expect("compile dsl");
    ir.migration_files.push(MigrationFileSpec { name: "001_deferred_fk.sql".into(), sql: DEFERRED_FK_MIGRATION.into() });
    let files = emit_files(&ir);
    let db_rs = format!("{}\n{LIVE_WHITEBOX_HELPERS}", files.get("src/db.rs").expect("src/db.rs"));
    let items_slot = parse_write_slot(&db_rs, "insert_item_on_conn");
    let tags_slot = parse_write_slot(&db_rs, "insert_tag_on_conn");
    let main_rs = format!("{LIVE_HARNESS_PRELUDE}\nconst ITEMS_SLOT: usize = {items_slot};\nconst TAGS_SLOT: usize = {tags_slot};\n{main_body}");
    let dir = std::env::temp_dir().join(format!("r2r_sqlite_opt_{tag}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    std::fs::write(dir.join("Cargo.toml"), format!("[package]\nname = \"sqlite_opt_{tag}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n[dependencies]\nrusqlite = {{ version = \"0.42\", features = [\"bundled\", \"hooks\"] }}\nserde = {{ version = \"1\", features = [\"derive\"] }}\n")).unwrap();
    std::fs::write(dir.join("src/db.rs"), db_rs).unwrap();
    std::fs::write(dir.join("src/main.rs"), main_rs).unwrap();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR").map(|d| PathBuf::from(d).join("r2r_sql_emitted_shared")).unwrap_or_else(|| std::env::temp_dir().join("r2r_sql_emitted_shared"));
    let run_cargo = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("run");
        if offline { cmd.arg("--offline"); }
        cmd.arg("--manifest-path").arg(dir.join("Cargo.toml")).arg("--target-dir").arg(&target_dir).env("RUSTFLAGS", "-Dwarnings").output().expect("cargo run")
    };
    let mut out = run_cargo(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline") || err.contains("no matching package named") || err.contains("attempting to make an HTTP request") || err.contains("failed to select a version") || err.contains("cannot access the network") {
            out = run_cargo(false);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "live optimistic oracle '{tag}' failed:\nSTDOUT:\n{}\nSTDERR:\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

#[test]
fn live_oracle_optimistic_happy_path() {
    run_live_crate("happy", r##"
fn main() {
    let (_dir, h) = open_test_db("happy");
    let owned_tag = String::from("moved_in_fnmut");
    let (r1, r2, r3, r4, snap_b, own_b) = run_replay_4(
        &h,
        move |conn| { assert!(conn.execute_batch("RELEASE SAVEPOINT r2r_j;").is_err(), "optimistic batch must not open SAVEPOINT r2r_j"); let s = owned_tag.clone(); db::insert_item_on_conn(conn, &db::InsertItemParams { code: "h1".into(), note: s })?; Ok(1i64) },
        |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "h2".into(), note: "n2".into() })?; Ok(2i64) },
        |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "h3".into(), note: "n3".into() })?; Ok(3i64) },
        |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "h4".into(), note: "n4".into() })?; Ok(4i64) },
    );
    assert_eq!((r1, r2, r3, r4), (Ok(1), Ok(2), Ok(3), Ok(4)));
    assert_eq!(db::test_own_commits(&h) - own_b, 1);
    let snap_a = db::test_gen_snapshot(&h);
    assert!(snap_a[ITEMS_SLOT] > snap_b[ITEMS_SLOT]);
    assert_eq!(snap_a[TAGS_SLOT], snap_b[TAGS_SLOT]);
    assert_eq!(count_rows(&h, "items"), 4);
    assert_eq!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "h1".into() })).unwrap().unwrap().note, "moved_in_fnmut");
    let mut mem = db::open_db_at(":memory:", 1).expect("open memory");
    block_on(db::run_migrations(&mut mem)).expect("mem migrate");
    assert_eq!(block_on(db::db_tx_async_replay(&mem, |c| { db::insert_item_on_conn(c, &db::InsertItemParams { code: "m1".into(), note: "mem".into() })?; Ok(9i64) })), Ok(9));
    assert_eq!(count_rows(&mem, "items"), 1);
    let (etx, erx) = std::sync::mpsc::channel::<()>();
    let (rtx, rrx) = std::sync::mpsc::channel::<()>();
    let mut bf = std::pin::pin!(db::db_tx_async(&h, move |_| { etx.send(()).map_err(|e| e.to_string())?; let _ = rrx.recv(); Ok(()) }));
    assert!(poll_once(bf.as_mut()).is_pending());
    erx.recv_timeout(Duration::from_secs(5)).expect("mixed barrier");
    let mut fm1 = std::pin::pin!(db::db_tx_async(&h, |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "mix_once".into(), note: "ok".into() })?; Ok(7i64) }));
    let mut fm2 = std::pin::pin!(db::db_tx_async_replay(&h, |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "mix_ghost".into(), note: "no".into() })?; Err::<i64, String>("mix err".into()) }));
    assert!(poll_once(fm1.as_mut()).is_pending() && poll_once(fm2.as_mut()).is_pending());
    let own_m = db::test_own_commits(&h);
    rtx.send(()).unwrap();
    finish_fut(bf.as_mut()).expect("mixed barrier");
    assert_eq!(finish_fut(fm1.as_mut()), Ok(7));
    assert_eq!(finish_fut(fm2.as_mut()), Err("mix err".to_string()));
    assert_eq!(db::test_own_commits(&h) - own_m, 1);
    assert_eq!(count_rows(&h, "items"), 5);
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "mix_once".into() })).unwrap().is_some());
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "mix_ghost".into() })).unwrap().is_none());
}
"##);
}

#[test]
fn live_oracle_optimistic_rollback_and_single_replay() {
    run_live_crate("replay", r##"
fn main() {
    let (_dir, h) = open_test_db("replay");
    let (r1, r2, r3, r4, snap_b, own_b) = run_replay_4(
        &h,
        |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "ok1".into(), note: "one".into() })?; Ok(101i64) },
        |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "err2_ghost".into(), note: "g".into() })?; Err::<i64, String>("domain err2".into()) },
        |conn| -> Result<i64, String> { let _ = db::insert_item_on_conn(conn, &db::InsertItemParams { code: "p3_ghost".into(), note: "g".into() }); panic!("replay panic boom"); },
        |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "ok4".into(), note: "four".into() })?; Ok(404i64) },
    );
    assert_eq!(r1, Ok(101));
    assert_eq!(r2, Err("domain err2".to_string()));
    assert!(r3.as_ref().unwrap_err().contains("replay panic boom"), "r3={r3:?}");
    assert_eq!(r4, Ok(404));
    assert_eq!(db::test_own_commits(&h) - own_b, 1);
    assert_eq!(count_rows(&h, "items"), 2);
    let snap_a = db::test_gen_snapshot(&h);
    assert!(snap_a[ITEMS_SLOT] > snap_b[ITEMS_SLOT]);
    assert_eq!(snap_a[TAGS_SLOT], snap_b[TAGS_SLOT]);
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "ok1".into() })).unwrap().is_some());
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "ok4".into() })).unwrap().is_some());
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "err2_ghost".into() })).unwrap().is_none());
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "p3_ghost".into() })).unwrap().is_none());
    assert_eq!(block_on(db::db_tx_async_replay(&h, |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "after".into(), note: "ok".into() })?; Ok(1i64) })), Ok(1));
}
"##);
}

#[test]
fn live_oracle_optimistic_deferred_fk_replay() {
    run_live_crate("fk_replay", r##"
fn main() {
    let (_dir, h) = open_test_db("fk_replay");
    let (r1, r2, snap_b, _own_b) = run_replay_2(
        &h,
        |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "fk_ok1".into(), note: "valid".into() })?; Ok(11i64) },
        |conn| { conn.execute("INSERT INTO deferred_children (id, parent_id) VALUES (1, 99999)", []).map_err(|e| e.to_string())?; Ok(22i64) },
    );
    assert_eq!(r1, Ok(11));
    assert!(r2.as_ref().unwrap_err().contains("sqlite commit tx:"), "r2={r2:?}");
    assert_eq!(count_rows(&h, "items"), 1);
    assert_eq!(count_rows(&h, "deferred_children"), 0);
    assert!(db::test_gen_snapshot(&h)[ITEMS_SLOT] > snap_b[ITEMS_SLOT]);
    assert!(block_on(db::item_by_code(&h, &db::ItemByCodeParams { code: "fk_ok1".into() })).unwrap().is_some());
    assert_eq!(block_on(db::db_tx_async_replay(&h, |conn| { db::insert_item_on_conn(conn, &db::InsertItemParams { code: "fk_after".into(), note: "ok".into() })?; Ok(2i64) })), Ok(2));
}
"##);
}
