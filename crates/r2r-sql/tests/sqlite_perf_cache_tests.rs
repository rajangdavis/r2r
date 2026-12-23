//! Executable-oracle tests for SQLite WAL `wal_hook` checkpointing and generic
//! per-table / column-aware query caching with transitive view expansion and
//! external-write observation.

use crate::common;

use r2r_core::types::ScalarType;
use r2r_sql::{
    cargo_sql_deps, compile, emit_files, FilterOp, MigrationFileSpec, ModelQueryKind,
    ModelQuerySpec, SqlIr, WhereFilter,
};
use std::path::PathBuf;
use std::process::Command;

const PERF_CACHE_DSL: &str = r##"sql "perf_cache_app", version: "0.1.0" do
  database :sqlite, path: "perf_cache.sqlite3", env: "DATABASE_PATH", pool: 4

  table :users do
    column :id, :i64, primary_key: true
    column :name, :string, null: false
    column :status, :i64, null: false, default: 0
    column :updated_at, :string, null: false
  end

  table :sessions do
    column :id, :i64, primary_key: true
    column :user_id, :i64, null: false
    column :token, :string, null: false
  end

  table :rooms do
    column :id, :i64, primary_key: true
    column :type, :string, null: false
    column :name, :string, null: false
    column :updated_at, :string, null: false
  end

  table :memberships do
    column :id, :i64, primary_key: true
    column :room_id, :i64, null: false
    column :user_id, :i64, null: false
  end

  table :bans do
    column :id, :i64, primary_key: true
    column :ip_address, :string, null: false
  end

  table :notes do
    column :id, :i64, primary_key: true
    column :body, :string, null: false
  end

  model :Ban, table: :bans do
  end

  record :UserRow do
    field :id, :i64
    field :name, :string
    field :avatar_version, :string
  end

  record :RoomClass do
    field :id, :i64
    field :class_name, :string
    field :label, :string
  end

  query :user_for_session, args: { token: :string }, returns: :UserRow?, sql: "SELECT u.id, u.name, u.avatar_version FROM user_directory u JOIN sessions s ON s.user_id = u.id WHERE s.token = :token AND u.status = 0 LIMIT 1"
  query :room_class_for_user, args: { id: :i64, user_id: :i64 }, returns: :RoomClass?, sql: "SELECT r.id AS id, r.type AS class_name, rl.label AS label FROM rooms r JOIN memberships m ON m.room_id = r.id JOIN room_labels rl ON rl.room_id = r.id WHERE r.id = :id AND m.user_id = :user_id LIMIT 1"
  query :user_by_id_now, args: { id: :i64 }, returns: :UserRow?, sql: "SELECT id, name, datetime('now') AS avatar_version FROM users WHERE id = :id LIMIT 1"
  query :user_exists_bool, args: { name: :string }, returns: :bool, sql: "SELECT EXISTS(SELECT 1 FROM users WHERE name = :name)"

  execute :insert_user, args: { name: :string, updated_at: :string }, sql: "INSERT INTO users (name, status, updated_at) VALUES (:name, 0, :updated_at)"
  execute :update_user_updated_at, args: { id: :i64, updated_at: :string }, sql: "UPDATE users SET updated_at = :updated_at WHERE id = :id"
  execute :insert_session, args: { user_id: :i64, token: :string }, sql: "INSERT INTO sessions (user_id, token) VALUES (:user_id, :token)"
  execute :insert_room, args: { kind: :string, name: :string, updated_at: :string }, sql: "INSERT INTO rooms (type, name, updated_at) VALUES (:kind, :name, :updated_at)"
  execute :update_room_updated_at, args: { id: :i64, updated_at: :string }, sql: "UPDATE rooms SET updated_at = :updated_at WHERE id = :id"
  execute :update_room_name, args: { id: :i64, name: :string }, sql: "UPDATE rooms SET name = :name WHERE id = :id"
  execute :insert_membership, args: { room_id: :i64, user_id: :i64 }, sql: "INSERT INTO memberships (room_id, user_id) VALUES (:room_id, :user_id)"
  execute :insert_note, args: { body: :string }, sql: "INSERT INTO notes (body) VALUES (:body)"
  execute :replace_room_updated_at, args: { id: :i64, updated_at: :string }, sql: "UPDATE OR REPLACE rooms SET updated_at = :updated_at WHERE id = :id"
end
"##;

const VIEWS_MIGRATION: &str = r##"
CREATE VIEW IF NOT EXISTS user_directory AS
SELECT u.id AS id,
       u.name AS name,
       u.status AS status,
       COALESCE(strftime('%Y%m%d%H%M%S', u.updated_at), '') AS avatar_version
FROM users u;

CREATE VIEW IF NOT EXISTS room_labels_inner AS
SELECT r.id AS room_id, r.type AS rtype, r.name AS rname FROM rooms r;

CREATE VIEW IF NOT EXISTS room_labels AS
SELECT ri.room_id AS room_id,
       CASE WHEN ri.rtype = 'Rooms::Direct'
            THEN COALESCE((SELECT u.name FROM memberships m JOIN users u ON u.id = m.user_id WHERE m.room_id = ri.room_id ORDER BY u.id LIMIT 1), '')
            ELSE ri.rname END AS label
FROM room_labels_inner ri;
"##;

const TRIGGER_MIGRATION: &str = r##"
CREATE TRIGGER IF NOT EXISTS tr_notes_touch AFTER INSERT ON notes BEGIN
  UPDATE rooms SET name = NEW.body WHERE id = 1;
END;
"##;

fn live_cargo_toml(tag: &str) -> String {
    format!(r##"[package]
name = "sqlite_perf_cache_{tag}"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = {{ version = "0.42", features = ["bundled", "hooks"] }}
serde = {{ version = "1", features = ["derive"] }}
"##)
}

const LIVE_WHITEBOX_HELPERS: &str = r##"
#[allow(dead_code)]
pub fn test_gen_snapshot(h: &DbHandle) -> Vec<u64> {
    h.table_gens.gens.iter().map(|g| g.load(std::sync::atomic::Ordering::Acquire)).collect()
}
#[allow(dead_code)]
pub fn test_own_commits(h: &DbHandle) -> u64 {
    h.table_gens.own_commits.load(std::sync::atomic::Ordering::Acquire)
}
#[allow(dead_code)]
pub fn test_wal_woken_at(h: &DbHandle) -> i32 {
    h.wal_state.woken_at.load(std::sync::atomic::Ordering::Acquire)
}
#[allow(dead_code)]
pub fn test_checkpoint_stats(conn: &::rusqlite::Connection, sql: &str) -> (i64, i64, i64) {
    db_checkpoint_stats(conn, sql)
}
"##;

fn run_live_crate(tag: &str, db_rs: &str, main_rs: &str) {
    let dir = std::env::temp_dir().join(format!("r2r_sqlite_perf_{tag}_{}", std::process::id()));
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
            .expect("cargo run sqlite perf oracle")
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
        "live SQLite perf oracle `{tag}` failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

fn build_perf_ir(name: &str, migration_sql: String) -> SqlIr {
    let mut ir = compile(name, PERF_CACHE_DSL).expect("compile dsl");
    ir.migration_files.push(MigrationFileSpec {
        name: "001_views.sql".to_string(),
        sql: migration_sql,
    });
    let ip_filter = WhereFilter {
        column: "ip_address".into(),
        op: FilterOp::Eq,
        param_name: "ip_address".into(),
        ty: ScalarType::String,
        table_alias: None,
        negated: false,
    };
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "ban_exists_by_ip".into(),
            model: "Ban".into(),
            kind: ModelQueryKind::Exists { filters: vec![ip_filter.clone()], joins: vec![] },
            line: 1,
        },
        ModelQuerySpec {
            fn_name: "insert_ban".into(),
            model: "Ban".into(),
            kind: ModelQueryKind::Insert {
                columns: vec!["ip_address".into()],
                returning_col: Some("id".into()),
                on_duplicate_skip: false,
            },
            line: 1,
        },
        ModelQuerySpec {
            fn_name: "delete_ban_by_ip".into(),
            model: "Ban".into(),
            kind: ModelQueryKind::DeleteAll { filters: vec![ip_filter] },
            line: 1,
        },
    ];
    ir
}

#[test]
fn emitted_sqlite_removes_mmap_enables_hooks_and_plans_column_cache() {
    let ir = build_perf_ir("perf_cache.rbst", VIEWS_MIGRATION.to_string());
    let deps = cargo_sql_deps(&ir);
    let (_, rdep) = deps.iter().find(|(k, _)| *k == "rusqlite").expect("rusqlite dep");
    assert_eq!(*rdep, r#"{ version = "0.42", features = ["bundled", "hooks"] }"#);

    let files = emit_files(&ir);
    let db = files.get("src/db.rs").expect("db.rs");
    assert!(!db.contains("mmap_size"), "mmap_size must be removed:\n{db}");
    assert!(!db.contains("DB_WAL_HARD_LIMIT_PAGES"));
    assert!(!db.contains("restart_backoff_until"));
    assert!(!db.contains("wal.checkpoint_running.try_lock()"));
    assert!(db.contains("const DB_AUTOCHECKPOINT_PAGES: i32 = 1000;"));
    assert!(db.contains("fn db_checkpoint_stats("));
    assert!(db.contains("prepare_cached(\"SAVEPOINT r2r_j\")"));
    assert!(db.contains("prepare_cached(\"RELEASE SAVEPOINT r2r_j\")"));
    assert!(db.contains("writer.wal_hook(Some(db_note_wal_size))"));
    assert!(db.contains("fn db_after_write_checkpoint("));
    assert!(db.contains("CACHE_USER_FOR_SESSION"));
    assert!(db.contains("CACHE_ROOM_CLASS_FOR_USER"));
    assert!(db.contains("CACHE_BAN_EXISTS_BY_IP"));
    assert!(db.contains("CACHE_USER_EXISTS_BOOL"));
    assert!(!db.contains("CACHE_USER_BY_ID_NOW"), "datetime('now') query must not be cached");

    common::check_unmodified_db_with_serde_proc_macro(
        "sqlite_perf_stub",
        db,
        "rusqlite",
        common::RUSQLITE_STUB,
        None,
    );
}

const LIVE_MAIN_NORMAL: &str = r##"mod db;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(f);
    let start = Instant::now();
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) { return v; }
        assert!(start.elapsed() < Duration::from_secs(5), "future timed out");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn thread_count() -> Option<usize> {
    std::fs::read_dir("/proc/self/task").ok().map(|rd| rd.count())
}

fn main() {
    let base = std::env::temp_dir().join(format!("r2r_perf_live_db_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let p1 = base.join("a.sqlite3");
    let p2 = base.join("b.sqlite3");
    let threads_before = thread_count();

    {
        let mut h = db::open_db_at(p1.to_str().unwrap(), 2).expect("open p1");
        block_on(db::run_migrations(&mut h)).expect("migrate p1");
        block_on(db::prepare_all_queries(&mut h)).expect("prepare p1");

        block_on(db::insert_user(&h, &db::InsertUserParams { name: "Alice".into(), updated_at: "2026-01-01 00:00:00".into() })).unwrap();
        block_on(db::insert_user(&h, &db::InsertUserParams { name: "Bob".into(), updated_at: "2026-01-01 00:00:00".into() })).unwrap();
        block_on(db::insert_session(&h, &db::InsertSessionParams { user_id: 1, token: "tok_a".into() })).unwrap();
        block_on(db::insert_room(&h, &db::InsertRoomParams { kind: "Rooms::Open".into(), name: "General".into(), updated_at: "2026-01-01 00:00:00".into() })).unwrap();
        block_on(db::insert_membership(&h, &db::InsertMembershipParams { room_id: 1, user_id: 1 })).unwrap();

        let u1 = block_on(db::user_for_session(&h, &db::UserForSessionParams { token: "tok_a".into() })).unwrap().unwrap();
        assert_eq!(u1.name, "Alice");
        assert_eq!(u1.avatar_version, "20260101000000");
        let rc1 = block_on(db::room_class_for_user(&h, &db::RoomClassForUserParams { id: 1, user_id: 1 })).unwrap().unwrap();
        assert_eq!(rc1.label, "General");
        assert!(block_on(db::room_class_for_user(&h, &db::RoomClassForUserParams { id: 1, user_id: 2 })).unwrap().is_none());
        assert!(!block_on(db::ban_exists_by_ip(&h, &db::BanExistsByIpParams { ip_address: "1.2.3.4".into() })).unwrap());
        assert!(block_on(db::user_exists_bool(&h, &db::UserExistsBoolParams { name: "Alice".into() })).unwrap());

        std::thread::sleep(Duration::from_millis(10));
        let snap_before = db::test_gen_snapshot(&h);
        let own_before = db::test_own_commits(&h);

        block_on(db::update_room_updated_at(&h, &db::UpdateRoomUpdatedAtParams { id: 1, updated_at: "2026-02-02 00:00:00".into() })).unwrap();
        block_on(db::db_tx_async(&h, |conn| {
            db::update_room_updated_at_on_conn(conn, &db::UpdateRoomUpdatedAtParams { id: 1, updated_at: "2026-02-03 00:00:00".into() })?;
            db::insert_note_on_conn(conn, &db::InsertNoteParams { body: "hello".into() })?;
            Ok(())
        })).unwrap();
        assert!(db::test_own_commits(&h) >= own_before + 2);

        std::thread::sleep(Duration::from_millis(20));
        let snap_after_touch = db::test_gen_snapshot(&h);
        let bumped_count = snap_before.iter().zip(&snap_after_touch).filter(|(a, b)| a != b).count();
        assert!(bumped_count <= 2, "own writes to rooms.updated_at and notes must not trigger bump_all: before={snap_before:?} after={snap_after_touch:?}");

        let rc_cached = block_on(db::room_class_for_user(&h, &db::RoomClassForUserParams { id: 1, user_id: 1 })).unwrap().unwrap();
        assert_eq!(rc_cached.label, "General");

        block_on(db::update_room_name(&h, &db::UpdateRoomNameParams { id: 1, name: "Lounge".into() })).unwrap();
        let rc2 = block_on(db::room_class_for_user(&h, &db::RoomClassForUserParams { id: 1, user_id: 1 })).unwrap().unwrap();
        assert_eq!(rc2.label, "Lounge");

        block_on(db::insert_membership(&h, &db::InsertMembershipParams { room_id: 1, user_id: 2 })).unwrap();
        let rc_bob = block_on(db::room_class_for_user(&h, &db::RoomClassForUserParams { id: 1, user_id: 2 })).unwrap();
        assert_eq!(rc_bob.unwrap().label, "Lounge");

        block_on(db::update_user_updated_at(&h, &db::UpdateUserUpdatedAtParams { id: 1, updated_at: "2026-03-04 05:06:07".into() })).unwrap();
        let u2 = block_on(db::user_for_session(&h, &db::UserForSessionParams { token: "tok_a".into() })).unwrap().unwrap();
        assert_eq!(u2.avatar_version, "20260304050607");

        let rc_snap0 = db::test_gen_snapshot(&h);
        block_on(db::replace_room_updated_at(&h, &db::ReplaceRoomUpdatedAtParams { id: 1, updated_at: "2026-04-05 00:00:00".into() })).unwrap();
        let rc_snap1 = db::test_gen_snapshot(&h);
        assert!(rc_snap0.iter().zip(&rc_snap1).filter(|(a, b)| a != b).count() >= 2, "UPDATE OR REPLACE must conservatively invalidate column-cached room_class_for_user: {rc_snap0:?} -> {rc_snap1:?}");

        block_on(db::db_tx_async(&h, |conn| {
            db::insert_note_on_conn(conn, &db::InsertNoteParams { body: "mixed".into() })?;
            db::db_note_table_write(u64::MAX);
            conn.execute("UPDATE users SET name = 'MixedTxAlice' WHERE id = 1", []).map_err(|e| e.to_string())?;
            Ok(())
        })).unwrap();
        let u3 = block_on(db::user_for_session(&h, &db::UserForSessionParams { token: "tok_a".into() })).unwrap().unwrap();
        assert_eq!(u3.name, "MixedTxAlice");
        block_on(db::db_tx_async(&h, |conn| {
            db::db_note_table_write(u64::MAX);
            conn.execute("UPDATE users SET name = 'Alice' WHERE id = 1", []).map_err(|e| e.to_string())?;
            Ok(())
        })).unwrap();

        let ban_snap0 = db::test_gen_snapshot(&h);
        let ban_own0 = db::test_own_commits(&h);
        let ban_id = block_on(db::insert_ban(&h, &db::InsertBanParams { ip_address: "1.2.3.4".into() })).unwrap();
        let ban_snap1 = db::test_gen_snapshot(&h);
        let ban_own1 = db::test_own_commits(&h);
        let is_banned = block_on(db::ban_exists_by_ip(&h, &db::BanExistsByIpParams { ip_address: "1.2.3.4".into() })).unwrap();
        assert!(is_banned, "ban_id={ban_id} own={ban_own0}->{ban_own1} snap0={ban_snap0:?} snap1={ban_snap1:?}");
        block_on(db::delete_ban_by_ip(&h, &db::DeleteBanByIpParams { ip_address: "1.2.3.4".into() })).unwrap();
        assert!(!block_on(db::ban_exists_by_ip(&h, &db::BanExistsByIpParams { ip_address: "1.2.3.4".into() })).unwrap());

        let mut h2 = db::open_db_at(p2.to_str().unwrap(), 1).expect("open p2");
        block_on(db::run_migrations(&mut h2)).expect("migrate p2");
        block_on(db::insert_user(&h2, &db::InsertUserParams { name: "Zara".into(), updated_at: "2026-09-09 00:00:00".into() })).unwrap();
        block_on(db::insert_session(&h2, &db::InsertSessionParams { user_id: 1, token: "tok_a".into() })).unwrap();
        let u_h2 = block_on(db::user_for_session(&h2, &db::UserForSessionParams { token: "tok_a".into() })).unwrap().unwrap();
        let u_h1 = block_on(db::user_for_session(&h, &db::UserForSessionParams { token: "tok_a".into() })).unwrap().unwrap();
        assert_eq!(u_h2.name, "Zara");
        assert_eq!(u_h1.name, "Alice");
        drop(h2);

        std::thread::sleep(Duration::from_millis(10));
        let ext = ::rusqlite::Connection::open(&p1).expect("external conn");
        ext.execute("UPDATE users SET name = 'ExternalAlice' WHERE id = 1", []).unwrap();
        drop(ext);
        let deadline = Instant::now() + Duration::from_secs(1);
        let mut saw_external = false;
        while Instant::now() < deadline {
            let cur = block_on(db::user_for_session(&h, &db::UserForSessionParams { token: "tok_a".into() })).unwrap().unwrap();
            if cur.name == "ExternalAlice" { saw_external = true; break; }
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(saw_external, "external SQLite write must invalidate cached query via observer");
    }

    if let Some(before) = threads_before {
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if thread_count().is_some_and(|n| n <= before) { break; }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(thread_count().unwrap_or(before) <= before, "background threads must exit after DbHandle drop");
    }
    let _ = std::fs::remove_dir_all(&base);
}
"##;

const LIVE_MAIN_TRIGGER: &str = r##"mod db;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

fn block_on<F: Future>(f: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(f);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("expected synchronous completion"),
    }
}

fn main() {
    let mut h = db::open_db_at(":memory:", 1).expect("open memory");
    block_on(db::run_migrations(&mut h)).expect("migrate");
    block_on(db::insert_user(&h, &db::InsertUserParams { name: "Alice".into(), updated_at: "2026-01-01 00:00:00".into() })).unwrap();
    block_on(db::insert_room(&h, &db::InsertRoomParams { kind: "Rooms::Open".into(), name: "Initial".into(), updated_at: "2026-01-01 00:00:00".into() })).unwrap();
    block_on(db::insert_membership(&h, &db::InsertMembershipParams { room_id: 1, user_id: 1 })).unwrap();

    let r1 = block_on(db::room_class_for_user(&h, &db::RoomClassForUserParams { id: 1, user_id: 1 })).unwrap().unwrap();
    assert_eq!(r1.label, "Initial");

    block_on(db::insert_note(&h, &db::InsertNoteParams { body: "MutatedByTrigger".into() })).unwrap();
    let r2 = block_on(db::room_class_for_user(&h, &db::RoomClassForUserParams { id: 1, user_id: 1 })).unwrap().unwrap();
    assert_eq!(r2.label, "MutatedByTrigger", "CREATE TRIGGER must conservatively invalidate all cached queries");
}
"##;

#[test]
fn live_sqlite_wal_hook_column_cache_observer_isolation_and_drop() {
    let ir = build_perf_ir("perf_cache_live.rbst", VIEWS_MIGRATION.to_string());
    let files = emit_files(&ir);
    let db_rs = format!("{}\n{LIVE_WHITEBOX_HELPERS}", files.get("src/db.rs").unwrap());
    run_live_crate("normal", &db_rs, LIVE_MAIN_NORMAL);
}

#[test]
fn live_sqlite_trigger_migration_falls_back_to_full_invalidation() {
    let ir = build_perf_ir("perf_cache_trigger.rbst", format!("{VIEWS_MIGRATION}\n{TRIGGER_MIGRATION}"));
    let files = emit_files(&ir);
    let db_rs = files.get("src/db.rs").unwrap();
    run_live_crate("trigger", db_rs, LIVE_MAIN_TRIGGER);
}

const LIVE_MAIN_WAL_BOUND: &str = r##"#![allow(dead_code)]
#[allow(dead_code)]
mod db;
use std::future::Future;
use std::pin::{pin, Pin};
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
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) { return v; }
        assert!(start.elapsed() < Duration::from_secs(15), "future timed out");
        std::thread::yield_now();
    }
}
fn run_batch_4<F1, F2, F3, F4>(h: &db::DbHandle, w1: F1, w2: F2, w3: F3, w4: F4) -> (Result<i64, String>, Result<i64, String>, Result<i64, String>, Result<i64, String>)
where
    F1: FnOnce(&::rusqlite::Connection) -> Result<i64, String> + Send + 'static,
    F2: FnOnce(&::rusqlite::Connection) -> Result<i64, String> + Send + 'static,
    F3: FnOnce(&::rusqlite::Connection) -> Result<i64, String> + Send + 'static,
    F4: FnOnce(&::rusqlite::Connection) -> Result<i64, String> + Send + 'static,
{
    let (etx, erx) = std::sync::mpsc::channel::<()>();
    let (rtx, rrx) = std::sync::mpsc::channel::<()>();
    let mut bf = pin!(db::db_tx_async(h, move |_| { etx.send(()).map_err(|e| e.to_string())?; let _ = rrx.recv(); Ok(()) }));
    assert!(poll_once(bf.as_mut()).is_pending());
    erx.recv_timeout(Duration::from_secs(5)).expect("barrier");
    let (mut f1, mut f2, mut f3, mut f4) = (pin!(db::db_tx_async(h, w1)), pin!(db::db_tx_async(h, w2)), pin!(db::db_tx_async(h, w3)), pin!(db::db_tx_async(h, w4)));
    assert!(poll_once(f1.as_mut()).is_pending()); assert!(poll_once(f2.as_mut()).is_pending());
    assert!(poll_once(f3.as_mut()).is_pending()); assert!(poll_once(f4.as_mut()).is_pending());
    rtx.send(()).unwrap();
    finish_fut(bf.as_mut()).unwrap();
    (finish_fut(f1.as_mut()), finish_fut(f2.as_mut()), finish_fut(f3.as_mut()), finish_fut(f4.as_mut()))
}
fn main() {
    let base = std::env::temp_dir().join(format!("r2r_wal_bound_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    let p = base.join("wal.sqlite3");
    {
        let mut h = db::open_db_at(p.to_str().unwrap(), 2).expect("open");
        finish_fut(pin!(db::run_migrations(&mut h))).expect("migrate");
        finish_fut(pin!(db::prepare_all_queries(&mut h))).expect("prepare");
        let (b0, _, _) = { let c = ::rusqlite::Connection::open(&p).expect("probe"); db::test_checkpoint_stats(&c, "PRAGMA wal_checkpoint(PASSIVE)") };
        assert_eq!(b0, 0);
        let payload = "w".repeat(65536);
        let (mut saw_woken, mut saw_reset) = (false, false);
        for _ in 0..320usize {
            let (s1, s2, s3, s4) = (payload.clone(), payload.clone(), payload.clone(), payload.clone());
            let r = run_batch_4(
                &h,
                move |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: s1 })?; Ok(1) },
                move |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: s2 })?; Ok(2) },
                move |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: s3 })?; Ok(3) },
                move |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: s4 })?; Ok(4) },
            );
            assert_eq!(r, (Ok(1), Ok(2), Ok(3), Ok(4)));
            let w = db::test_wal_woken_at(&h);
            if w > 0 { saw_woken = true; } else if saw_woken && w == 0 { saw_reset = true; break; }
        }
        assert!(saw_woken, "PASSIVE checkpointer must wake after 1000 WAL pages");
        assert!(saw_reset, "RESTART checkpoint must bound WAL at 10_000 pages and reset woken_at");
        std::thread::sleep(Duration::from_millis(20));
        let (busy, log, ckpt) = { let c = ::rusqlite::Connection::open(&p).expect("probe"); db::test_checkpoint_stats(&c, "PRAGMA wal_checkpoint(PASSIVE)") };
        assert_eq!(busy, 0);
        assert!(log >= 0 && log.saturating_sub(ckpt) < 250, "WAL must drain: log={log} ckpt={ckpt}");
        let (r1, r2, r3, r4) = run_batch_4(
            &h,
            |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: "iso_ok_1".into() })?; Ok(10) },
            |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: "iso_err_2".into() })?; Err("domain err".into()) },
            |c| { let _ = db::insert_note_on_conn(c, &db::InsertNoteParams { body: "iso_panic_3".into() }); panic!("boom"); },
            |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: "iso_ok_4".into() })?; Ok(40) },
        );
        assert_eq!(r1, Ok(10)); assert_eq!(r2, Err("domain err".to_string()));
        assert!(r3.unwrap_err().contains("boom")); assert_eq!(r4, Ok(40));
        let (a1, a2, a3, a4) = run_batch_4(
            &h,
            |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: "after_1".into() })?; Ok(1) },
            |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: "after_2".into() })?; Ok(2) },
            |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: "after_3".into() })?; Ok(3) },
            |c| { db::insert_note_on_conn(c, &db::InsertNoteParams { body: "after_4".into() })?; Ok(4) },
        );
        assert_eq!((a1, a2, a3, a4), (Ok(1), Ok(2), Ok(3), Ok(4)));
        let kept: i64 = h.with_tx(|c| c.query_row("SELECT COUNT(*) FROM notes WHERE body IN ('iso_ok_1','iso_err_2','iso_panic_3','iso_ok_4','after_1')", [], |r| r.get(0)).map_err(|e| e.to_string())).unwrap();
        assert_eq!(kept, 3);
    }
    let _ = std::fs::remove_dir_all(&base);
}
"##;

#[test]
fn live_sqlite_wal_bound_and_cached_savepoints() {
    let ir = build_perf_ir("perf_cache_wal_bound.rbst", VIEWS_MIGRATION.to_string());
    let files = emit_files(&ir);
    let db_rs = format!("{}\n{LIVE_WHITEBOX_HELPERS}", files.get("src/db.rs").unwrap());
    run_live_crate("wal_bound", &db_rs, LIVE_MAIN_WAL_BOUND);
}

#[test]
fn s4_sqlite_static_ordinals_and_capacity() {
    let mut ir = compile("s4_sqlite_model.rbst", r##"sql "s4_sqlite_model", version: "0.1.0" do
  database :sqlite, path: "s4_model.sqlite3", env: "DATABASE_PATH", pool: 4
  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, null: false
  end
  table :chirps do
    column :id, :i64, primary_key: true
    column :body, :string, null: false
    column :author_id, :i64, null: false
    foreign_key :author_id, references: :authors
  end
  model :Author do
    has_many :chirps, model: :Chirp, foreign_key: :author_id
  end
  model :Chirp do
    belongs_to :author, model: :Author, foreign_key: :author_id
  end
  execute :insert_author, args: { username: :string }, sql: "INSERT INTO authors (username) VALUES (:username)"
  execute :insert_chirp, args: { body: :string, author_id: :i64 }, sql: "INSERT INTO chirps (body, author_id) VALUES (:body, :author_id)"
end"##).expect("compile");
    let ord = vec![r2r_sql::OrderClause { column: "id".into(), desc: true }];
    ir.model_queries = vec![
        ModelQuerySpec { fn_name: "find_chirp".into(), model: "Chirp".into(), kind: ModelQueryKind::Find { eager_load: Some("author".into()) }, line: 1 },
        ModelQuerySpec {
            fn_name: "list_chirps".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::List { filters: vec![], order: ord.clone(), joins: vec![], distinct: false, has_limit: true, has_offset: false, reverse_rows: false, eager_load: Some("author".into()) },
            line: 2,
        },
        ModelQuerySpec { fn_name: "paginate_chirps".into(), model: "Chirp".into(), kind: ModelQueryKind::Paginate { filters: vec![], order: ord, eager_load: Some("author".into()) }, line: 3 },
        ModelQuerySpec {
            fn_name: "chirp_counts".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::GroupHaving { filters: vec![], group_by: vec!["author_id".into()], having_op: FilterOp::Gte, having_param: "min_count".into(), order: vec![], has_limit: true },
            line: 4,
        },
    ];
    let files = emit_files(&ir);
    let db = files.get("src/db.rs").expect("db.rs");
    assert!(!db.contains("mmap_size"));
    assert!(db.contains("stop_rx.recv_timeout(std::time::Duration::from_millis(1))"));
    let model_idx = db.split("struct ModelIdxAuthor").nth(1).unwrap().split("pub fn find_chirp_on_conn").next().unwrap_or("");
    assert!(!model_idx.contains("column_index"), "synthesized ModelIdx must use static ordinals:\n{model_idx}");
    let model_fns = db.split("pub fn find_chirp_on_conn").nth(1).unwrap();
    assert!(!model_fns.contains("column_index"), "synthesized model fns must use static ordinals:\n{model_fns}");
    assert!(model_fns.contains("Vec::with_capacity((params.limit.max(0) as usize).min(1024))"));
    assert!(model_fns.contains("Vec::with_capacity((per_page as usize).min(1024))"));
    assert!(model_fns.contains("let idx_a_username = 4usize;"));
    let live_main = r##"mod db;
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
fn block_on<F: Future>(f: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut fut = pin!(f);
    match fut.as_mut().poll(&mut cx) { Poll::Ready(v) => v, Poll::Pending => panic!("pending") }
}
fn main() {
    let mut h = db::open_db_at(":memory:", 1).unwrap();
    block_on(db::run_migrations(&mut h)).unwrap();
    block_on(db::insert_author(&h, &db::InsertAuthorParams { username: "alice".into() })).unwrap();
    block_on(db::insert_chirp(&h, &db::InsertChirpParams { body: "hi".into(), author_id: 1 })).unwrap();
    let found = block_on(db::find_chirp(&h, &db::FindChirpParams { id: 1 })).unwrap().unwrap();
    assert_eq!(found.body, "hi"); assert_eq!(found.author.username, "alice");
    let listed = block_on(db::list_chirps(&h, &db::ListChirpsParams { limit: 10 })).unwrap();
    assert_eq!(listed.len(), 1); assert_eq!(listed[0].author.username, "alice");
    let page = block_on(db::paginate_chirps(&h, 1, 10)).unwrap();
    assert_eq!(page.items.len(), 1); assert_eq!(page.items[0].author.username, "alice");
    let counts = block_on(db::chirp_counts(&h, &db::ChirpCountsParams { min_count: 1, limit: 5 })).unwrap();
    assert_eq!(counts.len(), 1); assert_eq!(counts[0].author_id, 1); assert_eq!(counts[0].aggregate_count, 1);
    let mut seen_body = String::new();
    block_on(db::for_each_paginate_chirps_ref(&h, 1, 10, |r| { seen_body = format!("{}:{}", r.body, r.author.username); Ok(()) })).unwrap();
    assert_eq!(seen_body, "hi:alice");
}
"##;
    run_live_crate("s4_static_ord", db, live_main);
}
