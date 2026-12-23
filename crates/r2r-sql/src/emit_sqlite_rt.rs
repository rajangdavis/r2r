//! Emitted runtime templates for SQLite WAL async writer gate, dedicated writer thread,
//! native `wal_hook` non-blocking checkpoint handoff, per-table generation tracking,
//! external-write observer, and cached query wrappers (safe Rust, zero extra crates).

use crate::emit::{emit_otel_sync_close, emit_otel_sync_open};
use crate::emit_sqlite_cache::{CacheKeyShape, CachedQueryPlan};
use std::fmt::Write as _;

pub(crate) const SQLITE_ASYNC_RT: &str = r##"struct AsyncGateState {
    locked: bool,
    next_id: u64,
    waiters: std::collections::VecDeque<(u64, std::task::Waker)>,
}
struct AsyncGate { state: std::sync::Mutex<AsyncGateState> }
impl AsyncGate {
    fn new() -> Self { Self { state: std::sync::Mutex::new(AsyncGateState { locked: false, next_id: 1, waiters: std::collections::VecDeque::new() }) } }
    fn acquire(&self) -> AsyncGateFut<'_> { AsyncGateFut { gate: self, id: 0 } }
}
struct AsyncGateGuard<'a>(&'a AsyncGate);
impl Drop for AsyncGateGuard<'_> {
    fn drop(&mut self) {
        let w = { let mut s = self.0.state.lock().unwrap_or_else(|p| p.into_inner()); s.locked = false; s.waiters.pop_front().map(|(_, w)| w) };
        if let Some(w) = w { w.wake(); }
    }
}
struct AsyncGateFut<'a> { gate: &'a AsyncGate, id: u64 }
impl<'a> std::future::Future for AsyncGateFut<'a> {
    type Output = AsyncGateGuard<'a>;
    fn poll(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> {
        let mut s = self.gate.state.lock().unwrap_or_else(|p| p.into_inner());
        if !s.locked {
            s.locked = true;
            if self.id != 0 { s.waiters.retain(|(id, _)| *id != self.id); self.id = 0; }
            return std::task::Poll::Ready(AsyncGateGuard(self.gate));
        }
        if self.id == 0 {
            let id = s.next_id; s.next_id = s.next_id.wrapping_add(1).max(1); self.id = id;
            s.waiters.push_back((id, cx.waker().clone()));
        } else if let Some(slot) = s.waiters.iter_mut().find(|(id, _)| *id == self.id) {
            slot.1 = cx.waker().clone();
        } else {
            s.waiters.push_back((self.id, cx.waker().clone()));
        }
        std::task::Poll::Pending
    }
}
impl Drop for AsyncGateFut<'_> {
    fn drop(&mut self) {
        if self.id != 0 {
            let w = { let mut s = self.gate.state.lock().unwrap_or_else(|p| p.into_inner()); s.waiters.retain(|(id, _)| *id != self.id); if !s.locked { s.waiters.pop_front().map(|(_, w)| w) } else { None } };
            if let Some(w) = w { w.wake(); }
        }
    }
}

struct OneShotState<T> { value: Option<T>, waker: Option<std::task::Waker> }
struct OneShotSender<T>(std::sync::Arc<std::sync::Mutex<OneShotState<T>>>);
impl<T> OneShotSender<T> {
    fn send(self, val: T) {
        let w = { let mut s = self.0.lock().unwrap_or_else(|p| p.into_inner()); s.value = Some(val); s.waker.take() };
        if let Some(w) = w { w.wake(); }
    }
}
struct OneShotReceiver<T>(std::sync::Arc<std::sync::Mutex<OneShotState<T>>>);
impl<T> std::future::Future for OneShotReceiver<T> {
    type Output = T;
    fn poll(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<T> {
        let mut s = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(v) = s.value.take() { return std::task::Poll::Ready(v); }
        s.waker = Some(cx.waker().clone());
        std::task::Poll::Pending
    }
}
fn oneshot_pair<T>() -> (OneShotSender<T>, OneShotReceiver<T>) {
    let st = std::sync::Arc::new(std::sync::Mutex::new(OneShotState { value: None, waker: None }));
    (OneShotSender(st.clone()), OneShotReceiver(st))
}

const DB_AUTOCHECKPOINT_PAGES: i32 = 1000;
const DB_WAL_LIMIT_PAGES: i32 = 10_000;
const DB_WRITE_BATCH_MAX: usize = 64;
static NEXT_DB_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

thread_local! {
    static DB_WAL_PAGES: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
    static DB_TX_WRITE_MASK: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn db_note_wal_size(_: &mut ::rusqlite::hooks::Wal, pages: std::os::raw::c_int) -> ::rusqlite::Result<()> {
    DB_WAL_PAGES.with(|p| p.set(pages));
    Ok(())
}

#[allow(dead_code)]
fn db_clear_table_write_mask() { DB_TX_WRITE_MASK.with(|m| m.set(0)); }

#[allow(dead_code)]
pub fn db_note_table_write(mask: u64) { DB_TX_WRITE_MASK.with(|m| m.set(m.get() | mask)); }

struct WalCheckpointState {
    woken_at: std::sync::atomic::AtomicI32,
    restart_wanted: std::sync::atomic::AtomicBool,
    checkpoint_running: std::sync::Mutex<()>,
    checkpoint_wake: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
}
impl WalCheckpointState {
    fn new() -> Self { Self { woken_at: std::sync::atomic::AtomicI32::new(0), restart_wanted: std::sync::atomic::AtomicBool::new(false), checkpoint_running: std::sync::Mutex::new(()), checkpoint_wake: std::sync::Mutex::new(None) } }
}

static DB_WRITE_NOTIFIER: std::sync::OnceLock<fn()> = std::sync::OnceLock::new();
#[allow(dead_code)]
pub fn register_write_notifier(f: fn()) { let _ = DB_WRITE_NOTIFIER.set(f); }
#[inline]
fn notify_db_write() { if let Some(f) = DB_WRITE_NOTIFIER.get() { f(); } }

struct TableGenTable {
    gens: [std::sync::atomic::AtomicU64; DB_TABLE_GEN_COUNT],
    own_commits: std::sync::atomic::AtomicU64,
}
impl TableGenTable {
    fn new() -> Self { Self { gens: [const { std::sync::atomic::AtomicU64::new(1) }; DB_TABLE_GEN_COUNT], own_commits: std::sync::atomic::AtomicU64::new(0) } }
    #[allow(dead_code)]
    fn bump_mask(&self, mask: u64) {
        let mut bits = mask;
        while bits != 0 {
            let i = bits.trailing_zeros() as usize;
            if i >= DB_TABLE_GEN_COUNT { break; }
            self.gens[i].fetch_add(1, std::sync::atomic::Ordering::Release);
            bits &= bits - 1;
        }
    }
    #[allow(dead_code)]
    fn bump_all(&self) {
        for g in &self.gens { g.fetch_add(1, std::sync::atomic::Ordering::Release); }
    }
    #[allow(dead_code)]
    fn commit_tx_mask(&self, record_own: bool) {
        let mask = DB_TX_WRITE_MASK.with(|m| m.replace(0));
        if record_own { self.own_commits.fetch_add(1, std::sync::atomic::Ordering::Release); }
        if mask == 0 || mask == u64::MAX { self.bump_all(); } else { self.bump_mask(mask); }
        notify_db_write();
    }
    #[allow(dead_code)]
    fn version(&self, mask: u64) -> u64 {
        let mut sum = 0u64;
        let mut bits = mask;
        while bits != 0 {
            let i = bits.trailing_zeros() as usize;
            if i >= DB_TABLE_GEN_COUNT { break; }
            sum = sum.wrapping_add(self.gens[i].load(std::sync::atomic::Ordering::Acquire));
            bits &= bits - 1;
        }
        sum
    }
}

fn db_panic_msg(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() { format!("sqlite writer job panicked: {s}") }
    else if let Some(s) = payload.downcast_ref::<String>() { format!("sqlite writer job panicked: {s}") }
    else { "sqlite writer job panicked".to_string() }
}
trait WriterJob: Send {
    fn exec_in_tx(&mut self, conn: &::rusqlite::Connection) -> Result<(), String>;
    fn finish_ok(self: Box<Self>);
    fn finish_err(self: Box<Self>, err: String);
    fn is_replayable(&self) -> bool { false }
    fn reset_for_replay(&mut self) {}
}
struct ReplayWriterJob<T, F> { work: F, reply: Option<OneShotSender<Result<T, String>>>, out: Option<T> }
impl<T: Send + 'static, F: FnMut(&::rusqlite::Connection) -> Result<T, String> + Send + 'static> WriterJob for ReplayWriterJob<T, F> {
    fn exec_in_tx(&mut self, conn: &::rusqlite::Connection) -> Result<(), String> { self.out = Some((self.work)(conn)?); Ok(()) }
    fn is_replayable(&self) -> bool { true }
    fn reset_for_replay(&mut self) { self.out = None; }
    fn finish_ok(mut self: Box<Self>) { if let (Some(reply), Some(val)) = (self.reply.take(), self.out.take()) { reply.send(Ok(val)); } }
    fn finish_err(mut self: Box<Self>, err: String) { self.out = None; if let Some(reply) = self.reply.take() { reply.send(Err(err)); } }
}
struct TypedWriterJob<T, F> { work: Option<F>, reply: Option<OneShotSender<Result<T, String>>>, out: Option<T> }
impl<T: Send + 'static, F: FnOnce(&::rusqlite::Connection) -> Result<T, String> + Send + 'static> WriterJob for TypedWriterJob<T, F> {
    fn exec_in_tx(&mut self, conn: &::rusqlite::Connection) -> Result<(), String> { let w = self.work.take().ok_or_else(|| "sqlite writer job already ran".to_string())?; self.out = Some(w(conn)?); Ok(()) }
    fn finish_ok(mut self: Box<Self>) { if let (Some(reply), Some(val)) = (self.reply.take(), self.out.take()) { reply.send(Ok(val)); } }
    fn finish_err(mut self: Box<Self>, err: String) { self.out = None; if let Some(reply) = self.reply.take() { reply.send(Err(err)); } }
}
type WriterTxJob = Box<dyn WriterJob>;

fn db_checkpoint_stats(conn: &::rusqlite::Connection, sql: &str) -> (i64, i64, i64) {
    conn.query_row(sql, [], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?))).unwrap_or((1, 0, 0))
}

fn db_after_write_checkpoint(conn: &::rusqlite::Connection, pages: i32, wal: &WalCheckpointState) {
    if pages <= 0 { return; }
    if pages >= DB_WAL_LIMIT_PAGES {
        wal.restart_wanted.store(true, std::sync::atomic::Ordering::Release);
        let _running = wal.checkpoint_running.lock().unwrap_or_else(|p| p.into_inner());
        let (busy, _, _) = db_checkpoint_stats(conn, "PRAGMA wal_checkpoint(RESTART)");
        wal.restart_wanted.store(false, std::sync::atomic::Ordering::Release);
        if busy == 0 { wal.woken_at.store(0, std::sync::atomic::Ordering::Relaxed); }
    } else {
        wal.restart_wanted.store(false, std::sync::atomic::Ordering::Release);
        let mut woken_at = wal.woken_at.load(std::sync::atomic::Ordering::Relaxed);
        if pages < woken_at {
            wal.woken_at.store(0, std::sync::atomic::Ordering::Relaxed);
            woken_at = 0;
        }
        if pages - woken_at >= DB_AUTOCHECKPOINT_PAGES {
            let sent = wal.checkpoint_wake.lock().ok().and_then(|g| g.as_ref().map(|w| w.try_send(()).is_ok())).unwrap_or(false);
            if sent { wal.woken_at.store(pages, std::sync::atomic::Ordering::Relaxed); }
        }
    }
}

fn run_writer_job(conn: &mut ::rusqlite::Connection, mut job: WriterTxJob, wal: &WalCheckpointState, table_gens: &TableGenTable, is_memory: bool) {
    DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask();
    let tx = match conn.transaction_with_behavior(::rusqlite::TransactionBehavior::Immediate) {
        Ok(tx) => tx,
        Err(e) => { job.finish_err(format!("sqlite begin tx: {e}")); return; }
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job.exec_in_tx(&tx))) {
        Ok(Ok(())) => {}
        Ok(Err(e)) => { drop(tx); DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); job.finish_err(e); return; }
        Err(p) => { drop(tx); DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); job.finish_err(db_panic_msg(p)); return; }
    }
    match tx.commit() {
        Ok(()) => {
            let pages = DB_WAL_PAGES.with(|p| p.replace(0));
            if pages > 0 || is_memory { table_gens.commit_tx_mask(pages > 0); } else { db_clear_table_write_mask(); }
            job.finish_ok();
            if pages > 0 { db_after_write_checkpoint(conn, pages, wal); }
        }
        Err(e) => { let _ = conn.execute_batch("ROLLBACK"); DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); job.finish_err(format!("sqlite commit tx: {e}")); }
    }
}

fn run_writer_batch(conn: &mut ::rusqlite::Connection, batch: &mut std::collections::VecDeque<WriterTxJob>, wal: &WalCheckpointState, table_gens: &TableGenTable, is_memory: bool) {
    if batch.len() == 1 { run_writer_job(conn, batch.pop_front().unwrap(), wal, table_gens, is_memory); return; }
    if batch.len() > 1 && batch.iter().all(|j| j.is_replayable()) {
        let mut jobs: Vec<WriterTxJob> = batch.drain(..).collect();
        DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask();
        let tx = match conn.transaction_with_behavior(::rusqlite::TransactionBehavior::Immediate) {
            Ok(tx) => tx,
            Err(e) => { let msg = format!("sqlite begin tx: {e}"); for j in jobs { j.finish_err(msg.clone()); } return; }
        };
        let (mut batch_mask, mut all_ok) = (0u64, true);
        for job in jobs.iter_mut() {
            db_clear_table_write_mask();
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job.exec_in_tx(&tx))) {
                Ok(Ok(())) => { let jmask = DB_TX_WRITE_MASK.with(|m| m.replace(0)); batch_mask = if jmask == 0 || batch_mask == u64::MAX { u64::MAX } else { batch_mask | jmask }; }
                Ok(Err(_)) | Err(_) => { all_ok = false; break; }
            }
        }
        let committed_ok = if all_ok { tx.commit().is_ok() } else { drop(tx); false };
        if committed_ok {
            let pages = DB_WAL_PAGES.with(|p| p.replace(0));
            if pages > 0 || is_memory { DB_TX_WRITE_MASK.with(|m| m.set(batch_mask)); table_gens.commit_tx_mask(pages > 0); } else { db_clear_table_write_mask(); }
            for j in jobs { j.finish_ok(); }
            if pages > 0 { db_after_write_checkpoint(conn, pages, wal); }
            return;
        }
        let _ = conn.execute_batch("ROLLBACK"); DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask();
        if all_ok { for mut j in jobs { j.reset_for_replay(); run_writer_job(conn, j, wal, table_gens, is_memory); } return; }
        for mut j in jobs { j.reset_for_replay(); batch.push_back(j); }
    }
    while !batch.is_empty() {
        if batch.len() == 1 { run_writer_job(conn, batch.pop_front().unwrap(), wal, table_gens, is_memory); return; }
        DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask();
        let tx = match conn.transaction_with_behavior(::rusqlite::TransactionBehavior::Immediate) {
            Ok(tx) => tx,
            Err(e) => { let msg = format!("sqlite begin tx: {e}"); while let Some(job) = batch.pop_front() { job.finish_err(msg.clone()); } return; }
        };
        let mut committed: Vec<WriterTxJob> = Vec::with_capacity(batch.len());
        let mut batch_mask: u64 = 0;
        let mut aborted: Option<String> = None;
        while let Some(mut job) = batch.pop_front() {
            if let Err(e) = tx.prepare_cached("SAVEPOINT r2r_j").and_then(|mut s| s.execute([])) {
                let msg = format!("sqlite savepoint: {e}");
                job.finish_err(msg.clone());
                aborted = Some(msg);
                break;
            }
            db_clear_table_write_mask();
            let step = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| job.exec_in_tx(&tx)));
            let job_err = match step {
                Ok(Ok(())) => {
                    if let Err(e) = tx.prepare_cached("RELEASE SAVEPOINT r2r_j").and_then(|mut s| s.execute([])) {
                        let msg = format!("sqlite release savepoint: {e}");
                        job.finish_err(msg.clone());
                        aborted = Some(msg);
                        break;
                    }
                    let jmask = DB_TX_WRITE_MASK.with(|m| m.replace(0));
                    batch_mask = if jmask == 0 || batch_mask == u64::MAX { u64::MAX } else { batch_mask | jmask };
                    committed.push(job);
                    continue;
                }
                Ok(Err(e)) => e,
                Err(p) => db_panic_msg(p),
            };
            db_clear_table_write_mask();
            if let Err(rb_err) = tx.execute_batch("ROLLBACK TO SAVEPOINT r2r_j; RELEASE SAVEPOINT r2r_j;") {
                job.finish_err(job_err);
                aborted = Some(format!("sqlite batch aborted: {rb_err}"));
                break;
            }
            job.finish_err(job_err);
        }
        if let Some(abort_msg) = aborted {
            drop(tx); let _ = conn.execute_batch("ROLLBACK"); DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask();
            for j in committed { j.finish_err(abort_msg.clone()); }
            continue;
        }
        if committed.is_empty() { drop(tx); DB_WAL_PAGES.with(|p| p.set(0)); db_clear_table_write_mask(); return; }
        match tx.commit() {
            Ok(()) => {
                let pages = DB_WAL_PAGES.with(|p| p.replace(0));
                if pages > 0 || is_memory { DB_TX_WRITE_MASK.with(|m| m.set(batch_mask)); table_gens.commit_tx_mask(pages > 0); } else { db_clear_table_write_mask(); }
                for j in committed { j.finish_ok(); }
                if pages > 0 { db_after_write_checkpoint(conn, pages, wal); }
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                DB_WAL_PAGES.with(|p| p.set(0));
                db_clear_table_write_mask();
                let msg = format!("sqlite commit tx: {e}");
                for j in committed { j.finish_err(msg.clone()); }
            }
        }
    }
}

#[allow(dead_code)]
fn spawn_sqlite_observer(target: &str, gens: std::sync::Arc<TableGenTable>) -> Option<std::sync::mpsc::SyncSender<()>> {
    let flags = ::rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | ::rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let obs = ::rusqlite::Connection::open_with_flags(target, flags).ok()?;
    let _ = obs.execute_batch("PRAGMA query_only = ON;\nPRAGMA busy_timeout = 1000;");
    let mut seen: i64 = obs.query_row("PRAGMA data_version", [], |row| row.get(0)).unwrap_or(0);
    let (stop_tx, stop_rx) = std::sync::mpsc::sync_channel::<()>(1);
    std::thread::Builder::new()
        .name("r2r-sqlite-observer".into())
        .spawn(move || {
            let mut last_own = gens.own_commits.load(std::sync::atomic::Ordering::Acquire);
            loop {
                if matches!(stop_rx.recv_timeout(std::time::Duration::from_millis(1)), Ok(()) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected)) { break; }
                let own_before = gens.own_commits.load(std::sync::atomic::Ordering::Acquire);
                let current = obs.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0)).unwrap_or(seen.wrapping_add(1));
                if current != seen {
                    seen = current;
                    let own_after = gens.own_commits.load(std::sync::atomic::Ordering::Acquire);
                    let own_changed = own_before != last_own || own_after != last_own;
                    last_own = own_after;
                    if !own_changed { gens.bump_all(); notify_db_write(); }
                } else {
                    last_own = own_before;
                }
            }
        })
        .ok()?;
    Some(stop_tx)
}
"##;

/// Emit `DbHandle`, its `Drop`/`Debug` impls, transaction helpers, and `db_tx` / `db_tx_async`.
pub(crate) fn emit_sqlite_handle_and_tx_fns(out: &mut String) {
    out.push_str(r##"pub struct DbHandle {
    #[allow(dead_code)]
    db_id: u64,
    #[allow(dead_code)]
    is_memory: bool,
    writer: std::sync::Arc<std::sync::Mutex<::rusqlite::Connection>>,
    writer_gate: AsyncGate,
    writer_tx: Option<std::sync::mpsc::SyncSender<WriterTxJob>>,
    wal_state: std::sync::Arc<WalCheckpointState>,
    #[allow(dead_code)]
    table_gens: std::sync::Arc<TableGenTable>,
    #[allow(dead_code)]
    observer_stop: Option<std::sync::mpsc::SyncSender<()>>,
    readers: Vec<std::sync::Mutex<::rusqlite::Connection>>,
    next_reader: std::sync::atomic::AtomicUsize,
    pub adapter: &'static str,
    pub target: String,
    pub reading_target: Option<String>,
    pub migrations_dir: Option<&'static str>,
    pub applied_migrations: Vec<String>,
    pub prepared_queries: usize,
}

impl Drop for DbHandle {
    fn drop(&mut self) { self.writer_tx = None; self.observer_stop = None; if let Ok(mut w) = self.wal_state.checkpoint_wake.lock() { *w = None; } }
}

impl std::fmt::Debug for DbHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DbHandle").field("adapter", &self.adapter).field("target", &self.target).field("reading_target", &self.reading_target).field("readers", &self.readers.len()).field("applied_migrations", &self.applied_migrations).field("prepared_queries", &self.prepared_queries).finish()
    }
}

impl DbHandle {
    #[allow(dead_code)] pub fn has_read_replica(&self) -> bool { self.reading_target.is_some() }
    #[allow(dead_code)] pub fn read_target(&self) -> &str { self.reading_target.as_deref().unwrap_or(&self.target) }
    #[allow(dead_code)] fn lock_writer_raw(&self) -> Result<std::sync::MutexGuard<'_, ::rusqlite::Connection>, String> { self.writer.lock().map_err(|_| "sqlite writer lock poisoned".to_string()) }
    #[allow(dead_code)] fn lock_writer(&self) -> Result<std::sync::MutexGuard<'_, ::rusqlite::Connection>, String> { guard_write_role(current_db_role())?; self.lock_writer_raw() }

    #[allow(dead_code)]
    fn lock_reader(&self) -> Result<std::sync::MutexGuard<'_, ::rusqlite::Connection>, String> {
        if self.readers.is_empty() { return self.lock_writer_raw(); }
        let start = self.next_reader.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % self.readers.len();
        for off in 0..self.readers.len() {
            if let Ok(guard) = self.readers[(start + off) % self.readers.len()].try_lock() { return Ok(guard); }
        }
        self.readers[start].lock().map_err(|_| "sqlite reader lock poisoned".to_string())
    }

    #[allow(dead_code)]
    fn lock_for_read(&self, role: DbRole) -> Result<std::sync::MutexGuard<'_, ::rusqlite::Connection>, String> {
        if role == DbRole::Writing && self.reading_target.is_some() { self.lock_writer_raw() } else { self.lock_reader() }
    }

    #[allow(dead_code)]
    fn note_write_commit(&self, conn: &::rusqlite::Connection) {
        let pages = DB_WAL_PAGES.with(|p| p.replace(0));
        if pages > 0 || self.is_memory { self.table_gens.commit_tx_mask(pages > 0); } else { db_clear_table_write_mask(); }
        if pages > 0 { db_after_write_checkpoint(conn, pages, &self.wal_state); }
    }

    #[allow(dead_code)]
    pub fn with_tx<T, F: FnOnce(&::rusqlite::Connection) -> Result<T, String>>(&self, work: F) -> Result<T, String> {
        guard_write_role(current_db_role())?;
        let mut conn = self.lock_writer()?;
        DB_WAL_PAGES.with(|p| p.set(0));
        db_clear_table_write_mask();
        let tx = conn
            .transaction_with_behavior(::rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("sqlite begin tx: {e}"))?;
        let out = match work(&tx) {
            Ok(v) => v,
            Err(e) => {
                drop(tx);
                DB_WAL_PAGES.with(|p| p.set(0));
                db_clear_table_write_mask();
                return Err(e);
            }
        };
        if let Err(e) = tx.commit() {
            let _ = conn.execute_batch("ROLLBACK");
            DB_WAL_PAGES.with(|p| p.set(0));
            db_clear_table_write_mask();
            return Err(format!("sqlite commit tx: {e}"));
        }
        self.note_write_commit(&conn);
        Ok(out)
    }
}

#[allow(dead_code)]
pub async fn db_tx<T, F: FnOnce(&::rusqlite::Connection) -> Result<T, String>>(handle: &DbHandle, work: F) -> Result<T, String> {
    guard_write_role(current_db_role())?;
    let _gate = handle.writer_gate.acquire().await;
    handle.with_tx(work)
}

#[allow(dead_code)]
pub async fn db_tx_async<T: Send + 'static, F: FnOnce(&::rusqlite::Connection) -> Result<T, String> + Send + 'static>(handle: &DbHandle, work: F) -> Result<T, String> {
    guard_write_role(current_db_role())?;
    if let Some(ref wtx) = handle.writer_tx {
        let (tx_reply, rx) = oneshot_pair::<Result<T, String>>();
        let job: WriterTxJob = Box::new(TypedWriterJob { work: Some(work), reply: Some(tx_reply), out: None });
        return match wtx.send(job) { Ok(()) => rx.await, Err(_) => Err("sqlite writer closed".to_string()) };
    }
    let _gate = handle.writer_gate.acquire().await;
    handle.with_tx(work)
}

#[allow(dead_code)]
pub async fn db_tx_async_replay<T: Send + 'static, F: FnMut(&::rusqlite::Connection) -> Result<T, String> + Send + 'static>(handle: &DbHandle, mut work: F) -> Result<T, String> {
    guard_write_role(current_db_role())?;
    if let Some(ref wtx) = handle.writer_tx {
        let (tx_reply, rx) = oneshot_pair::<Result<T, String>>();
        let job: WriterTxJob = Box::new(ReplayWriterJob { work, reply: Some(tx_reply), out: None });
        return match wtx.send(job) { Ok(()) => rx.await, Err(_) => Err("sqlite writer closed".to_string()) };
    }
    let _gate = handle.writer_gate.acquire().await;
    handle.with_tx(|c| work(c))
}

"##);
}

/// Emit a cached `pub async fn <fn_name>` wrapper using per-`DbHandle` generation slots.
pub(crate) fn emit_sqlite_cached_async_fn(
    fn_name: &str,
    params_sig: &str,
    params_arg: &str,
    cp: &CachedQueryPlan,
    has_read_replica: bool,
    enable_otel: bool,
    out: &mut String,
) {
    let upper = fn_name.to_ascii_uppercase();
    let (key_ty, key_lookup, key_owned) = match cp.key_shape {
        CacheKeyShape::StringArg => ("String", format!("params.{}.as_str()", cp.arg_names[0]), format!("params.{}.clone()", cp.arg_names[0])),
        CacheKeyShape::I64Arg => ("i64", format!("&params.{}", cp.arg_names[0]), format!("params.{}", cp.arg_names[0])),
        CacheKeyShape::I64PairArg => ("(i64, i64)", format!("&(params.{}, params.{})", cp.arg_names[0], cp.arg_names[1]), format!("(params.{}, params.{})", cp.arg_names[0], cp.arg_names[1])),
    };
    let val_ty = &cp.val_rust_type;
    let mask = cp.read_mask;
    let _ = writeln!(out, "static CACHE_{upper}: std::sync::OnceLock<std::sync::RwLock<(u64, u64, std::collections::HashMap<{key_ty}, {val_ty}>)>> = std::sync::OnceLock::new();");
    let _ = writeln!(out, "pub async fn {fn_name}(handle: &DbHandle{params_sig}) -> Result<{val_ty}, String> {{");
    emit_otel_sync_open(out, val_ty, enable_otel);
    let _ = writeln!(out, "    let __c_ver = handle.table_gens.version({mask:#x}u64);");
    let _ = writeln!(out, "    let __cache = CACHE_{upper}.get_or_init(|| std::sync::RwLock::new((0, 0, std::collections::HashMap::new())));");
    let _ = writeln!(out, "    if handle.reading_target.is_none() {{");
    let _ = writeln!(out, "        if let Ok(__g) = __cache.read() {{");
    let _ = writeln!(out, "            if __g.0 == handle.db_id && __g.1 == __c_ver {{");
    let _ = writeln!(out, "                if let Some(__v) = __g.2.get({key_lookup}) {{ return Ok(__v.clone()); }}");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let role_expr = if has_read_replica { "current_db_role_or(DbRole::Reading)" } else { "current_db_role()" };
    let _ = writeln!(out, "    let __res = {{ let conn = handle.lock_for_read({role_expr})?; {fn_name}_on_conn(&conn{params_arg}) }};");
    let _ = writeln!(out, "    if handle.reading_target.is_none() {{");
    let _ = writeln!(out, "    if let Ok(ref __val) = __res {{");
    let _ = writeln!(out, "        if handle.table_gens.version({mask:#x}u64) == __c_ver {{");
    let _ = writeln!(out, "            if let Ok(mut __g) = __cache.write() {{");
    let _ = writeln!(out, "                if __g.0 != handle.db_id || __g.1 != __c_ver {{ __g.2.clear(); __g.0 = handle.db_id; __g.1 = __c_ver; }} else if __g.2.len() >= 4096 {{ __g.2.clear(); }}");
    let _ = writeln!(out, "                __g.2.insert({key_owned}, __val.clone());");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "    __res");
    emit_otel_sync_close(out, fn_name, enable_otel);
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

pub(crate) fn emit_sqlite_record_decoders(records: &[crate::ir::RecordSpec], out: &mut String) {
    for rec in records {
        let snake = crate::emit::to_snake(&rec.name);
        let row_param = if rec.fields.is_empty() { "_row" } else { "row" };
        let stmt_param = if rec.fields.is_empty() { "_stmt" } else { "stmt" };
        let idx_param = if rec.fields.is_empty() { "_idx" } else { "idx" };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "struct RowIdx{} {{", rec.name);
        for f in &rec.fields {
            let _ = writeln!(out, "    {}: usize,", f.name);
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "impl RowIdx{} {{", rec.name);
        let _ = writeln!(out, "    #[allow(dead_code)]");
        let _ = writeln!(out, "    fn from_stmt({stmt_param}: &::rusqlite::Statement<'_>) -> ::rusqlite::Result<Self> {{");
        let _ = writeln!(out, "        Ok(Self {{");
        for f in &rec.fields {
            let _ = writeln!(out, "            {}: stmt.column_index({})?,", f.name, crate::emit::rust_str_lit(&f.name));
        }
        let _ = writeln!(out, "        }})");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_row_{snake}({row_param}: &::rusqlite::Row<'_>) -> ::rusqlite::Result<{}> {{", rec.name);
        let _ = writeln!(out, "    Ok({} {{", rec.name);
        for f in &rec.fields {
            let _ = writeln!(out, "        {}: row.get::<_, {}>({})?,", f.name, f.rust_type(), crate::emit::rust_str_lit(&f.name));
        }
        for h in &rec.hydrated_fields {
            let _ = writeln!(out, "        {}: Vec::new(),", h.name);
        }
        let _ = writeln!(out, "    }})");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "fn decode_row_{snake}_idx({row_param}: &::rusqlite::Row<'_>, {idx_param}: &RowIdx{}) -> ::rusqlite::Result<{}> {{", rec.name, rec.name);
        let _ = writeln!(out, "    Ok({} {{", rec.name);
        for f in &rec.fields {
            let _ = writeln!(out, "        {}: row.get::<_, {}>(idx.{})?,", f.name, f.rust_type(), f.name);
        }
        for h in &rec.hydrated_fields {
            let _ = writeln!(out, "        {}: Vec::new(),", h.name);
        }
        let _ = writeln!(out, "    }})");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }
}
