use crate::emit::rust_str_lit;
use crate::emit_worker_postgres::{POSTGRES_JOBS_DDL, POSTGRES_STORE_RUNTIME};
use crate::ir::{JobsBackend, JobsIr};
use std::fmt::Write as _;

/// Return the SQL schema DDL for `r2r_jobs` and `r2r_cron_runs` for `backend`.
pub(crate) fn ddl_for_backend(backend: JobsBackend) -> &'static str {
    match backend {
        JobsBackend::Mysql => concat!(
            "CREATE TABLE IF NOT EXISTS r2r_jobs (\n",
            "  id BIGINT AUTO_INCREMENT PRIMARY KEY,\n",
            "  queue VARCHAR(128) NOT NULL,\n",
            "  job_name VARCHAR(255) NOT NULL,\n",
            "  payload_json TEXT NOT NULL,\n",
            "  status VARCHAR(32) NOT NULL DEFAULT 'pending',\n",
            "  attempts INT NOT NULL DEFAULT 0,\n",
            "  max_retries INT NOT NULL DEFAULT 3,\n",
            "  last_error TEXT NULL,\n",
            "  traceparent VARCHAR(128) NULL,\n",
            "  priority INT NOT NULL DEFAULT 0,\n",
            "  batch_id VARCHAR(128) NULL,\n",
            "  checkpoint_json TEXT NULL,\n",
            "  concurrency_key VARCHAR(255) NULL,\n",
            "  run_at BIGINT NOT NULL DEFAULT 0,\n",
            "  created_at BIGINT NOT NULL DEFAULT 0,\n",
            "  updated_at BIGINT NOT NULL DEFAULT 0,\n",
            "  INDEX idx_r2r_jobs_dispatch (status, queue, priority, run_at)\n",
            ");\n",
            "CREATE TABLE IF NOT EXISTS r2r_cron_runs (\n",
            "  cron_name VARCHAR(255) NOT NULL,\n",
            "  minute_bucket BIGINT NOT NULL,\n",
            "  fired_at BIGINT NOT NULL,\n",
            "  PRIMARY KEY (cron_name, minute_bucket)\n",
            ");\n",
            "CREATE TABLE IF NOT EXISTS r2r_job_concurrency_locks (concurrency_key VARCHAR(255) NOT NULL, job_id BIGINT NOT NULL, expires_at BIGINT NOT NULL, PRIMARY KEY (concurrency_key, job_id));\n",
            "CREATE TABLE IF NOT EXISTS r2r_job_batches (id VARCHAR(128) PRIMARY KEY, name VARCHAR(255) NOT NULL, total_jobs BIGINT NOT NULL, completed_jobs BIGINT NOT NULL DEFAULT 0, failed_jobs BIGINT NOT NULL DEFAULT 0, status VARCHAR(32) NOT NULL DEFAULT 'running', on_complete_job VARCHAR(255) NULL, on_success_job VARCHAR(255) NULL, payload_json TEXT NOT NULL, created_at BIGINT NOT NULL DEFAULT 0);\n",
            "CREATE TABLE IF NOT EXISTS r2r_job_dead_letters (id BIGINT AUTO_INCREMENT PRIMARY KEY, job_id BIGINT NOT NULL, queue VARCHAR(128) NOT NULL, job_name VARCHAR(255) NOT NULL, payload_json TEXT NOT NULL, error TEXT NOT NULL, attempts INT NOT NULL, failed_at BIGINT NOT NULL, requeued_at BIGINT NULL);"
        ),
        JobsBackend::Postgres => POSTGRES_JOBS_DDL,
        JobsBackend::Sqlite | JobsBackend::Memory => concat!(
            "CREATE TABLE IF NOT EXISTS r2r_jobs (\n",
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,\n",
            "  queue TEXT NOT NULL,\n",
            "  job_name TEXT NOT NULL,\n",
            "  payload_json TEXT NOT NULL,\n",
            "  status TEXT NOT NULL DEFAULT 'pending',\n",
            "  attempts INTEGER NOT NULL DEFAULT 0,\n",
            "  max_retries INTEGER NOT NULL DEFAULT 3,\n",
            "  last_error TEXT,\n",
            "  traceparent TEXT,\n",
            "  priority INTEGER NOT NULL DEFAULT 0,\n",
            "  batch_id TEXT,\n",
            "  checkpoint_json TEXT,\n",
            "  concurrency_key TEXT,\n",
            "  run_at INTEGER NOT NULL DEFAULT 0,\n",
            "  created_at INTEGER NOT NULL DEFAULT 0,\n",
            "  updated_at INTEGER NOT NULL DEFAULT 0\n",
            ");\n",
            "CREATE INDEX IF NOT EXISTS idx_r2r_jobs_dispatch ON r2r_jobs (status, queue, priority, run_at);\n",
            "CREATE TABLE IF NOT EXISTS r2r_cron_runs (\n",
            "  cron_name TEXT NOT NULL,\n",
            "  minute_bucket INTEGER NOT NULL,\n",
            "  fired_at INTEGER NOT NULL,\n",
            "  PRIMARY KEY (cron_name, minute_bucket)\n",
            ");\n",
            "CREATE TABLE IF NOT EXISTS r2r_job_concurrency_locks (concurrency_key TEXT NOT NULL, job_id INTEGER NOT NULL, expires_at INTEGER NOT NULL, PRIMARY KEY (concurrency_key, job_id));\n",
            "CREATE TABLE IF NOT EXISTS r2r_job_batches (id TEXT PRIMARY KEY, name TEXT NOT NULL, total_jobs INTEGER NOT NULL, completed_jobs INTEGER NOT NULL DEFAULT 0, failed_jobs INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'running', on_complete_job TEXT, on_success_job TEXT, payload_json TEXT NOT NULL DEFAULT '{}', created_at INTEGER NOT NULL DEFAULT 0);\n",
            "CREATE TABLE IF NOT EXISTS r2r_job_dead_letters (id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL, queue TEXT NOT NULL, job_name TEXT NOT NULL, payload_json TEXT NOT NULL, error TEXT NOT NULL, attempts INTEGER NOT NULL, failed_at INTEGER NOT NULL, requeued_at INTEGER);"
        ),
    }
}

const SHARED_WORKER_HELPERS: &str = r#"#[allow(dead_code)]
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[allow(dead_code)]
pub fn compute_backoff_secs(backoff_base_secs: u64, attempts: u32) -> i64 {
    let shift = attempts.saturating_sub(1).min(10);
    let delay = backoff_base_secs.max(1).saturating_mul(1u64 << shift);
    delay.min(i64::MAX as u64) as i64
}

#[allow(dead_code)]
pub fn worker_poll_interval() -> std::time::Duration {
    let ms = std::env::var("SOKURYU_JOB_POLL_MS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map(|n| n.clamp(10, 60_000))
        .unwrap_or(250);
    std::time::Duration::from_millis(ms)
}

#[allow(dead_code)]
pub trait JobHandler: Send + Sync {
    fn handle(&self, env: &JobEnvelope) -> Result<(), String>;
}

#[allow(dead_code)]
pub struct FnJobHandler<F>(pub F);

impl<F> JobHandler for FnJobHandler<F>
where
    F: Fn(&JobEnvelope) -> Result<(), String> + Send + Sync,
{
    fn handle(&self, env: &JobEnvelope) -> Result<(), String> {
        (self.0)(env)
    }
}

#[allow(dead_code)]
pub type BoxJobFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>;

#[allow(dead_code)]
pub trait AsyncJobHandler: Send + Sync {
    fn handle<'a>(&'a self, env: &'a JobEnvelope) -> BoxJobFuture<'a>;
}

"#;

const SQLITE_STORE_RUNTIME: &str = r#"#[derive(Clone)]
#[allow(dead_code)]
pub struct DurableJobStore {
    conn: std::sync::Arc<std::sync::Mutex<::rusqlite::Connection>>,
}

#[allow(dead_code)]
impl DurableJobStore {
    pub fn open(path: &str) -> Result<Self, String> {
        let conn = if path == ":memory:" {
            ::rusqlite::Connection::open_in_memory()
        } else {
            ::rusqlite::Connection::open(path)
        }.map_err(|e| format!("jobs sqlite open: {e}"))?;
        conn.execute_batch("PRAGMA journal_mode = WAL;\nPRAGMA synchronous = NORMAL;\nPRAGMA busy_timeout = 5000;")
            .map_err(|e| format!("jobs sqlite pragmas: {e}"))?;
        let store = Self::from_conn(std::sync::Arc::new(std::sync::Mutex::new(conn)));
        store.init_schema()?;
        Ok(store)
    }
    pub fn from_conn(conn: std::sync::Arc<std::sync::Mutex<::rusqlite::Connection>>) -> Self { Self { conn } }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, ::rusqlite::Connection>, String> {
        self.conn.lock().map_err(|_| "jobs sqlite lock poisoned".to_string())
    }
    pub fn init_schema(&self) -> Result<(), String> {
        self.lock()?.execute_batch(R2R_JOBS_DDL).map_err(|e| format!("jobs init_schema: {e}"))
    }
    pub fn enqueue_with_traceparent(&self, queue: &str, job_name: &str, payload_json: &str, max_retries: u32, delay_secs: i64, traceparent: Option<&str>) -> Result<u64, String> {
        self.enqueue_with_options(queue, job_name, payload_json, max_retries, delay_secs, job_priority(job_name), None, None, traceparent)
    }
    pub fn claim_next(&self, queues: &[&str], now_unix: i64) -> Result<Option<JobEnvelope>, String> {
        let conn = self.lock()?;
        conn.execute_batch("BEGIN IMMEDIATE").map_err(|e| format!("jobs begin: {e}"))?;
        let claimed = (|| -> Result<Option<JobEnvelope>, String> {
            let mut params: Vec<::rusqlite::types::Value> = Vec::with_capacity(1 + queues.len());
            params.push(::rusqlite::types::Value::Integer(now_unix));
            let cols = "id, queue, job_name, payload_json, attempts, max_retries, last_error, traceparent, priority, batch_id, checkpoint_json, concurrency_key";
            let sql = if queues.is_empty() {
                format!("SELECT {cols} FROM r2r_jobs WHERE status = 'pending' AND run_at <= ?1 ORDER BY priority ASC, run_at ASC, id ASC LIMIT 1")
            } else {
                let mut ph = Vec::with_capacity(queues.len());
                for (idx, q) in queues.iter().enumerate() {
                    ph.push(format!("?{}", idx + 2));
                    params.push(::rusqlite::types::Value::Text((*q).to_string()));
                }
                format!("SELECT {cols} FROM r2r_jobs WHERE status = 'pending' AND run_at <= ?1 AND queue IN ({}) ORDER BY priority ASC, run_at ASC, id ASC LIMIT 1", ph.join(", "))
            };
            let env_opt = {
                let mut stmt = conn.prepare(&sql).map_err(|e| format!("jobs prepare: {e}"))?;
                let mut rows = stmt.query(::rusqlite::params_from_iter(params.iter())).map_err(|e| format!("jobs query: {e}"))?;
                if let Some(row) = rows.next().map_err(|e| format!("jobs row: {e}"))? {
                    Some(JobEnvelope {
                        id: row.get::<_, i64>(0).map_err(|e| e.to_string())? as u64,
                        queue: row.get(1).map_err(|e| e.to_string())?,
                        job_name: row.get(2).map_err(|e| e.to_string())?,
                        payload_json: row.get(3).map_err(|e| e.to_string())?,
                        status: JobStatus::Running,
                        attempts: (row.get::<_, i64>(4).map_err(|e| e.to_string())? as u32).saturating_add(1),
                        max_retries: row.get::<_, i64>(5).map_err(|e| e.to_string())? as u32,
                        last_error: row.get(6).map_err(|e| e.to_string())?,
                        traceparent: row.get(7).map_err(|e| e.to_string())?,
                        priority: row.get::<_, i64>(8).map_err(|e| e.to_string())? as i32,
                        batch_id: row.get(9).map_err(|e| e.to_string())?,
                        checkpoint_json: row.get(10).map_err(|e| e.to_string())?,
                        concurrency_key: row.get(11).map_err(|e| e.to_string())?,
                    })
                } else { None }
            };
            if let Some(ref env) = env_opt {
                conn.execute(
                    "UPDATE r2r_jobs SET status = 'running', attempts = attempts + 1, updated_at = ?1 WHERE id = ?2",
                    ::rusqlite::params![now_unix, env.id as i64],
                ).map_err(|e| format!("jobs claim update: {e}"))?;
            }
            Ok(env_opt)
        })();
        match claimed {
            Ok(v) => { conn.execute_batch("COMMIT").map_err(|e| format!("jobs commit: {e}"))?; Ok(v) }
            Err(e) => { let _ = conn.execute_batch("ROLLBACK"); Err(e) }
        }
    }
    pub fn ack(&self, job_id: u64) -> Result<(), String> {
        self.lock()?.execute("UPDATE r2r_jobs SET status = 'done', updated_at = ?1 WHERE id = ?2", ::rusqlite::params![now_unix_secs(), job_id as i64])
            .map_err(|e| format!("jobs ack: {e}"))?;
        Ok(())
    }
    pub fn fail_or_retry(&self, job_id: u64, err: &str, backoff_base_secs: u64, now_unix: i64) -> Result<JobStatus, String> {
        let conn = self.lock()?;
        let (attempts, max_retries): (i64, i64) = conn.query_row(
            "SELECT attempts, max_retries FROM r2r_jobs WHERE id = ?1", ::rusqlite::params![job_id as i64], |r| Ok((r.get(0)?, r.get(1)?)),
        ).map_err(|e| format!("jobs fail lookup: {e}"))?;
        if (attempts as u32) < (max_retries as u32) {
            let next_run = now_unix.saturating_add(compute_backoff_secs(backoff_base_secs, attempts as u32));
            conn.execute("UPDATE r2r_jobs SET status = 'pending', run_at = ?1, last_error = ?2, updated_at = ?3 WHERE id = ?4", ::rusqlite::params![next_run, err, now_unix, job_id as i64])
                .map_err(|e| format!("jobs retry update: {e}"))?;
            Ok(JobStatus::Pending)
        } else {
            conn.execute("UPDATE r2r_jobs SET status = 'dead', last_error = ?1, updated_at = ?2 WHERE id = ?3", ::rusqlite::params![err, now_unix, job_id as i64])
                .map_err(|e| format!("jobs dead update: {e}"))?;
            Ok(JobStatus::Dead)
        }
    }
    pub fn counts(&self) -> Result<(u64, u64, u64, u64), String> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT status, COUNT(*) FROM r2r_jobs GROUP BY status").map_err(|e| e.to_string())?;
        let mut rows = stmt.query([]).map_err(|e| e.to_string())?;
        let (mut p, mut r, mut d, mut x) = (0u64, 0u64, 0u64, 0u64);
        while let Some(row) = rows.next().map_err(|e| e.to_string())? {
            let status: String = row.get(0).map_err(|e| e.to_string())?;
            let n: i64 = row.get(1).map_err(|e| e.to_string())?;
            match status.as_str() { "pending" => p = n as u64, "running" => r = n as u64, "done" => d = n as u64, "dead" => x = n as u64, _ => {} }
        }
        Ok((p, r, d, x))
    }
    pub fn record_cron_run(&self, cron_name: &str, minute_bucket: i64, fired_at: i64) -> Result<bool, String> {
        let changed = self.lock()?.execute("INSERT OR IGNORE INTO r2r_cron_runs (cron_name, minute_bucket, fired_at) VALUES (?1, ?2, ?3)", ::rusqlite::params![cron_name, minute_bucket, fired_at])
            .map_err(|e| format!("cron record: {e}"))?;
        Ok(changed > 0)
    }
}

"#;

const MYSQL_STORE_RUNTIME: &str = r#"#[derive(Clone)]
#[allow(dead_code)]
pub struct DurableJobStore {
    pool: ::sqlx::MySqlPool,
}

#[allow(dead_code)]
impl DurableJobStore {
    pub fn new(pool: ::sqlx::MySqlPool) -> Self { Self { pool } }
    pub async fn init_schema(&self) -> Result<(), String> {
        for stmt in R2R_JOBS_DDL.split(';') {
            let s = stmt.trim();
            if !s.is_empty() {
                ::sqlx::query(::sqlx::AssertSqlSafe(s.to_string())).execute(&self.pool).await.map_err(|e| format!("jobs init_schema: {e}"))?;
            }
        }
        Ok(())
    }
    pub async fn enqueue_with_traceparent(&self, queue: &str, job_name: &str, payload_json: &str, max_retries: u32, delay_secs: i64, traceparent: Option<&str>) -> Result<u64, String> {
        self.enqueue_with_options(queue, job_name, payload_json, max_retries, delay_secs, job_priority(job_name), None, None, traceparent).await
    }
    pub async fn claim_next(&self, queues: &[&str], now_unix: i64) -> Result<Option<JobEnvelope>, String> {
        let mut tx = self.pool.begin().await.map_err(|e| format!("jobs begin: {e}"))?;
        let cols = "id, queue, job_name, payload_json, attempts, max_retries, last_error, traceparent, priority, batch_id, checkpoint_json, concurrency_key";
        let sql = if queues.is_empty() {
            format!("SELECT {cols} FROM r2r_jobs WHERE status = 'pending' AND run_at <= ? ORDER BY priority ASC, run_at ASC, id ASC LIMIT 1 FOR UPDATE SKIP LOCKED")
        } else {
            let ph = vec!["?"; queues.len()].join(", ");
            format!("SELECT {cols} FROM r2r_jobs WHERE status = 'pending' AND run_at <= ? AND queue IN ({ph}) ORDER BY priority ASC, run_at ASC, id ASC LIMIT 1 FOR UPDATE SKIP LOCKED")
        };
        let mut q = ::sqlx::query(::sqlx::AssertSqlSafe(sql)).bind(now_unix);
        for name in queues { q = q.bind(*name); }
        let env_opt = match q.fetch_optional(&mut *tx).await.map_err(|e| format!("jobs claim: {e}"))? {
            None => None,
            Some(row) => {
                let id: i64 = ::sqlx::Row::try_get(&row, 0usize).map_err(|e| e.to_string())?;
                let attempts: i32 = ::sqlx::Row::try_get(&row, 4usize).map_err(|e| e.to_string())?;
                let max_retries: i32 = ::sqlx::Row::try_get(&row, 5usize).map_err(|e| e.to_string())?;
                let env = JobEnvelope {
                    id: id as u64,
                    queue: ::sqlx::Row::try_get(&row, 1usize).map_err(|e| e.to_string())?,
                    job_name: ::sqlx::Row::try_get(&row, 2usize).map_err(|e| e.to_string())?,
                    payload_json: ::sqlx::Row::try_get(&row, 3usize).map_err(|e| e.to_string())?,
                    status: JobStatus::Running,
                    attempts: (attempts as u32).saturating_add(1),
                    max_retries: max_retries as u32,
                    last_error: ::sqlx::Row::try_get(&row, 6usize).map_err(|e| e.to_string())?,
                    traceparent: ::sqlx::Row::try_get(&row, 7usize).map_err(|e| e.to_string())?,
                    priority: ::sqlx::Row::try_get(&row, 8usize).map_err(|e| e.to_string())?,
                    batch_id: ::sqlx::Row::try_get(&row, 9usize).map_err(|e| e.to_string())?,
                    checkpoint_json: ::sqlx::Row::try_get(&row, 10usize).map_err(|e| e.to_string())?,
                    concurrency_key: ::sqlx::Row::try_get(&row, 11usize).map_err(|e| e.to_string())?,
                };
                ::sqlx::query("UPDATE r2r_jobs SET status = 'running', attempts = attempts + 1, updated_at = ? WHERE id = ?")
                    .bind(now_unix).bind(id).execute(&mut *tx).await.map_err(|e| format!("jobs claim update: {e}"))?;
                Some(env)
            }
        };
        tx.commit().await.map_err(|e| format!("jobs commit: {e}"))?;
        Ok(env_opt)
    }
    pub async fn ack(&self, job_id: u64) -> Result<(), String> {
        ::sqlx::query("UPDATE r2r_jobs SET status = 'done', updated_at = ? WHERE id = ?")
            .bind(now_unix_secs()).bind(job_id as i64).execute(&self.pool).await.map_err(|e| format!("jobs ack: {e}"))?;
        Ok(())
    }
    pub async fn fail_or_retry(&self, job_id: u64, err: &str, backoff_base_secs: u64, now_unix: i64) -> Result<JobStatus, String> {
        let row = ::sqlx::query("SELECT attempts, max_retries FROM r2r_jobs WHERE id = ?")
            .bind(job_id as i64).fetch_one(&self.pool).await.map_err(|e| format!("jobs fail lookup: {e}"))?;
        let attempts: i32 = ::sqlx::Row::try_get(&row, 0usize).map_err(|e| e.to_string())?;
        let max_retries: i32 = ::sqlx::Row::try_get(&row, 1usize).map_err(|e| e.to_string())?;
        if (attempts as u32) < (max_retries as u32) {
            let next_run = now_unix.saturating_add(compute_backoff_secs(backoff_base_secs, attempts as u32));
            ::sqlx::query("UPDATE r2r_jobs SET status = 'pending', run_at = ?, last_error = ?, updated_at = ? WHERE id = ?")
                .bind(next_run).bind(err).bind(now_unix).bind(job_id as i64).execute(&self.pool).await.map_err(|e| format!("jobs retry update: {e}"))?;
            Ok(JobStatus::Pending)
        } else {
            ::sqlx::query("UPDATE r2r_jobs SET status = 'dead', last_error = ?, updated_at = ? WHERE id = ?")
                .bind(err).bind(now_unix).bind(job_id as i64).execute(&self.pool).await.map_err(|e| format!("jobs dead update: {e}"))?;
            Ok(JobStatus::Dead)
        }
    }
    pub async fn counts(&self) -> Result<(u64, u64, u64, u64), String> {
        let rows = ::sqlx::query("SELECT status, COUNT(*) FROM r2r_jobs GROUP BY status").fetch_all(&self.pool).await.map_err(|e| format!("jobs counts: {e}"))?;
        let (mut p, mut r, mut d, mut x) = (0u64, 0u64, 0u64, 0u64);
        for row in rows {
            let status: String = ::sqlx::Row::try_get(&row, 0usize).map_err(|e| e.to_string())?;
            let n: i64 = ::sqlx::Row::try_get(&row, 1usize).map_err(|e| e.to_string())?;
            match status.as_str() { "pending" => p = n as u64, "running" => r = n as u64, "done" => d = n as u64, "dead" => x = n as u64, _ => {} }
        }
        Ok((p, r, d, x))
    }
    pub async fn record_cron_run(&self, cron_name: &str, minute_bucket: i64, fired_at: i64) -> Result<bool, String> {
        let res = ::sqlx::query("INSERT IGNORE INTO r2r_cron_runs (cron_name, minute_bucket, fired_at) VALUES (?, ?, ?)")
            .bind(cron_name).bind(minute_bucket).bind(fired_at).execute(&self.pool).await.map_err(|e| format!("cron record: {e}"))?;
        Ok(res.rows_affected() > 0)
    }
}

"#;

const MEMORY_STORE_RUNTIME: &str = r#"#[derive(Debug, Default)]
#[allow(dead_code)]
struct MemoryJobStoreInner {
    next_id: u64,
    next_dlq_id: u64,
    rows: Vec<(JobEnvelope, i64)>,
    cron_runs: std::collections::BTreeSet<(String, i64)>,
    locks: std::collections::BTreeMap<(String, u64), i64>,
    batches: std::collections::BTreeMap<String, SokuryuBatch>,
    dead_letters: Vec<DeadLetterRecord>,
}

#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct DurableJobStore {
    inner: std::sync::Arc<std::sync::Mutex<MemoryJobStoreInner>>,
}

#[allow(dead_code)]
impl DurableJobStore {
    pub fn new() -> Self { Self::default() }
    pub fn init_schema(&self) -> Result<(), String> { Ok(()) }
    pub fn enqueue_with_traceparent(&self, queue: &str, job_name: &str, payload_json: &str, max_retries: u32, delay_secs: i64, traceparent: Option<&str>) -> Result<u64, String> {
        self.enqueue_with_options(queue, job_name, payload_json, max_retries, delay_secs, job_priority(job_name), None, None, traceparent)
    }
    pub fn claim_next(&self, queues: &[&str], now_unix: i64) -> Result<Option<JobEnvelope>, String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        let mut best: Option<usize> = None;
        for (idx, (env, run_at)) in g.rows.iter().enumerate() {
            if env.status != JobStatus::Pending || *run_at > now_unix { continue; }
            if !queues.is_empty() && !queues.contains(&env.queue.as_str()) { continue; }
            let replace = match best { None => true, Some(b) => (env.priority, *run_at, env.id) < (g.rows[b].0.priority, g.rows[b].1, g.rows[b].0.id) };
            if replace { best = Some(idx); }
        }
        if let Some(idx) = best {
            let (env, _) = &mut g.rows[idx];
            env.status = JobStatus::Running;
            env.attempts = env.attempts.saturating_add(1);
            Ok(Some(env.clone()))
        } else { Ok(None) }
    }
    pub fn ack(&self, job_id: u64) -> Result<(), String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        if let Some((env, _)) = g.rows.iter_mut().find(|(e, _)| e.id == job_id) { env.status = JobStatus::Done; }
        Ok(())
    }
    pub fn fail_or_retry(&self, job_id: u64, err: &str, backoff_base_secs: u64, now_unix: i64) -> Result<JobStatus, String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        let Some((env, run_at)) = g.rows.iter_mut().find(|(e, _)| e.id == job_id) else {
            return Err(format!("job {job_id} not found"));
        };
        env.last_error = Some(err.to_string());
        if env.attempts < env.max_retries {
            env.status = JobStatus::Pending;
            *run_at = now_unix.saturating_add(compute_backoff_secs(backoff_base_secs, env.attempts));
        } else {
            env.status = JobStatus::Dead;
        }
        Ok(env.status)
    }
    pub fn counts(&self) -> Result<(u64, u64, u64, u64), String> {
        let g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        let (mut p, mut r, mut d, mut x) = (0u64, 0u64, 0u64, 0u64);
        for (env, _) in &g.rows {
            match env.status { JobStatus::Pending => p += 1, JobStatus::Running => r += 1, JobStatus::Done => d += 1, JobStatus::Dead | JobStatus::Discarded => x += 1 }
        }
        Ok((p, r, d, x))
    }
    pub fn record_cron_run(&self, cron_name: &str, minute_bucket: i64, _fired_at: i64) -> Result<bool, String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        Ok(g.cron_runs.insert((cron_name.to_string(), minute_bucket)))
    }
}

"#;

/// Emit durable store (`DurableJobStore`), `JobHandler`, backoff math, and async `spawn_worker_loop`.
pub(crate) fn emit_worker_runtime(ir: &JobsIr, enable_otel: bool, out: &mut String) {
    out.push_str(SHARED_WORKER_HELPERS);
    emit_job_metadata_fns(ir, out);
    match ir.backend {
        JobsBackend::Sqlite => out.push_str(SQLITE_STORE_RUNTIME),
        JobsBackend::Mysql => out.push_str(MYSQL_STORE_RUNTIME),
        JobsBackend::Postgres => out.push_str(POSTGRES_STORE_RUNTIME),
        JobsBackend::Memory => out.push_str(MEMORY_STORE_RUNTIME),
    }
    crate::emit_worker_dlq::emit_dlq_runtime(ir.backend, out);
    emit_durable_enqueue_fn(ir.backend, enable_otel, out);
    emit_worker_loop(ir.backend, enable_otel, out);
    crate::emit_worker_async::emit_async_worker_loop(ir.backend, enable_otel, out);
}

fn emit_durable_enqueue_fn(backend: JobsBackend, enable_otel: bool, out: &mut String) {
    let (async_kw, aw) = if matches!(backend, JobsBackend::Mysql | JobsBackend::Postgres) {
        ("async ", ".await")
    } else {
        ("", "")
    };
    let _ = writeln!(out, "#[allow(dead_code)]\nimpl DurableJobStore {{");
    let _ = writeln!(
        out,
        "    pub {async_kw}fn enqueue(&self, queue: &str, job_name: &str, payload_json: &str, max_retries: u32, delay_secs: i64) -> Result<u64, String> {{"
    );
    if enable_otel {
        let _ = writeln!(out, "        let tp = crate::otel::current_traceparent();");
        let _ = writeln!(
            out,
            "        self.enqueue_with_traceparent(queue, job_name, payload_json, max_retries, delay_secs, tp.as_deref()){aw}"
        );
    } else {
        let _ = writeln!(
            out,
            "        self.enqueue_with_traceparent(queue, job_name, payload_json, max_retries, delay_secs, None){aw}"
        );
    }
    let _ = writeln!(out, "    }}\n}}\n");
}

fn emit_job_metadata_fns(ir: &JobsIr, out: &mut String) {
    let _ = writeln!(out, "#[allow(dead_code)]\npub fn job_queue_name(job_name: &str) -> &'static str {{");
    if ir.jobs.is_empty() {
        let _ = writeln!(out, "    let _ = job_name;\n    \"default\"\n}}\n");
    } else {
        let _ = writeln!(out, "    match job_name {{");
        for job in &ir.jobs {
            let _ = writeln!(out, "        {} => {},", rust_str_lit(&job.name), rust_str_lit(&job.queue));
        }
        let _ = writeln!(out, "        _ => \"default\",\n    }}\n}}\n");
    }
    let _ = writeln!(out, "#[allow(dead_code)]\npub fn job_max_retries(job_name: &str) -> u32 {{");
    if ir.jobs.is_empty() {
        let _ = writeln!(out, "    let _ = job_name;\n    3\n}}\n");
    } else {
        let _ = writeln!(out, "    match job_name {{");
        for job in &ir.jobs {
            let _ = writeln!(out, "        {} => {},", rust_str_lit(&job.name), job.retries);
        }
        let _ = writeln!(out, "        _ => 3,\n    }}\n}}\n");
    }
    let _ = writeln!(out, "#[allow(dead_code)]\npub fn job_backoff_secs(job_name: &str) -> u64 {{");
    if ir.jobs.is_empty() {
        let _ = writeln!(out, "    let _ = job_name;\n    5\n}}\n");
    } else {
        let _ = writeln!(out, "    match job_name {{");
        for job in &ir.jobs {
            let _ = writeln!(out, "        {} => {},", rust_str_lit(&job.name), job.backoff_secs);
        }
        let _ = writeln!(out, "        _ => 5,\n    }}\n}}\n");
    }
    let _ = writeln!(out, "#[allow(dead_code)]\npub fn job_priority(job_name: &str) -> i32 {{");
    let _ = writeln!(out, "    match job_name {{");
    for job in &ir.jobs {
        if job.priority != 0 {
            let _ = writeln!(out, "        {} => {},", rust_str_lit(&job.name), job.priority);
        }
    }
    let _ = writeln!(out, "        _ => 0,\n    }}\n}}\n");
    let _ = writeln!(out, "#[allow(dead_code)]\npub fn job_retry_policies(job_name: &str) -> &'static [RetryPolicy] {{");
    let _ = writeln!(out, "    match job_name {{");
    for job in &ir.jobs {
        if !job.retry_on.is_empty() {
            let items: Vec<String> = job.retry_on.iter().map(|r| format!(
                "RetryPolicy {{ error: {}, wait_secs: {}, attempts: {}, polynomial: {} }}",
                rust_str_lit(&r.error), r.wait_secs, r.attempts, r.polynomial
            )).collect();
            let _ = writeln!(out, "        {} => &[{}],", rust_str_lit(&job.name), items.join(", "));
        }
    }
    let _ = writeln!(out, "        _ => &[],\n    }}\n}}\n");
    let _ = writeln!(out, "#[allow(dead_code)]\npub fn job_discard_policies(job_name: &str) -> &'static [DiscardPolicy] {{");
    let _ = writeln!(out, "    match job_name {{");
    for job in &ir.jobs {
        if !job.discard_on.is_empty() {
            let items: Vec<String> = job.discard_on.iter().map(|d| format!(
                "DiscardPolicy {{ error: {}, dlq: {} }}",
                rust_str_lit(&d.error), d.dlq
            )).collect();
            let _ = writeln!(out, "        {} => &[{}],", rust_str_lit(&job.name), items.join(", "));
        }
    }
    let _ = writeln!(out, "        _ => &[],\n    }}\n}}\n");
    let _ = writeln!(out, "#[allow(dead_code)]\npub fn job_concurrency_policy(job_name: &str) -> Option<ConcurrencyPolicy> {{");
    let _ = writeln!(out, "    match job_name {{");
    for job in &ir.jobs {
        if let Some(ref c) = job.concurrency {
            let _ = writeln!(out, "        {} => Some(ConcurrencyPolicy {{ limit: {}, key: {}, duration_secs: {} }}),",
                rust_str_lit(&job.name), c.limit, rust_str_lit(&c.key), c.duration_secs);
        }
    }
    let _ = writeln!(out, "        _ => None,\n    }}\n}}\n");
    let _ = writeln!(out, "#[allow(dead_code)]\npub fn job_steps(job_name: &str) -> &'static [&'static str] {{");
    let _ = writeln!(out, "    match job_name {{");
    for job in &ir.jobs {
        if !job.steps.is_empty() {
            let items: Vec<String> = job.steps.iter().map(|s| rust_str_lit(s)).collect();
            let _ = writeln!(out, "        {} => &[{}],", rust_str_lit(&job.name), items.join(", "));
        }
    }
    let _ = writeln!(out, "        _ => &[],\n    }}\n}}\n");
}

fn emit_worker_loop(backend: JobsBackend, enable_otel: bool, out: &mut String) {
    let aw = if matches!(backend, JobsBackend::Mysql | JobsBackend::Postgres) { ".await" } else { "" };
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub fn spawn_worker_loop(");
    let _ = writeln!(out, "    store: DurableJobStore,");
    let _ = writeln!(out, "    queues: Vec<String>,");
    let _ = writeln!(out, "    handler: std::sync::Arc<dyn JobHandler>,");
    let _ = writeln!(out, "    mut shutdown: ::tokio::sync::watch::Receiver<bool>,");
    let _ = writeln!(out, ") -> ::tokio::task::JoinHandle<()> {{");
    let _ = writeln!(out, "    ::tokio::spawn(async move {{");
    let _ = writeln!(out, "        let poll = worker_poll_interval();");
    let _ = writeln!(out, "        loop {{");
    let _ = writeln!(out, "            if *shutdown.borrow() {{ break; }}");
    let _ = writeln!(out, "            let q_refs: Vec<&str> = queues.iter().map(String::as_str).collect();");
    let _ = writeln!(out, "            match store.claim_next(&q_refs, now_unix_secs()){aw} {{");
    let _ = writeln!(out, "                Ok(Some(env)) => {{");
    if enable_otel {
        let _ = writeln!(out, "                    let __job_ctx = match env.traceparent.as_deref().and_then(crate::otel::parse_traceparent) {{");
        let _ = writeln!(out, "                        Some((tid, psid, flags)) => crate::otel::child_context(&crate::otel::TraceContext {{");
        let _ = writeln!(out, "                            trace_id: tid, span_id: psid, parent_span_id: None, trace_flags: flags,");
        let _ = writeln!(out, "                        }}),");
        let _ = writeln!(out, "                        None => crate::otel::new_root_context(),");
        let _ = writeln!(out, "                    }};");
        let _ = writeln!(out, "                    let __t0 = crate::otel::unix_time_nanos();");
        let _ = writeln!(out, "                    let __res = crate::otel::with_trace_context(__job_ctx.clone(), async {{ handler.handle(&env) }}).await;");
        let _ = writeln!(out, "                    let __t1 = crate::otel::unix_time_nanos();");
        let _ = writeln!(out, "                    let __ok = __res.is_ok();");
        let _ = writeln!(out, "                    let __err = __res.as_ref().err().cloned();");
        let _ = writeln!(out, "                    let __id_str = env.id.to_string();");
        let _ = writeln!(out, "                    let __att_str = env.attempts.to_string();");
        let _ = writeln!(out, "                    crate::otel::record_span_with_context(");
        let _ = writeln!(out, r#"                        &__job_ctx, "job.process", 5, __t0, __t1, __ok, __err.as_deref(),"#);
        let _ = writeln!(out, "                        &[");
        let _ = writeln!(out, r#"                            ("messaging.system", "r2r-jobs"),"#);
        let _ = writeln!(out, r#"                            ("messaging.destination.name", &env.queue),"#);
        let _ = writeln!(out, r#"                            ("r2r.job.name", &env.job_name),"#);
        let _ = writeln!(out, r#"                            ("r2r.job.id", &__id_str),"#);
        let _ = writeln!(out, r#"                            ("r2r.job.attempt", &__att_str),"#);
        let _ = writeln!(out, "                        ],");
        let _ = writeln!(out, "                    );");
        let _ = writeln!(out, "                    match __res {{");
    } else {
        let _ = writeln!(out, "                    match handler.handle(&env) {{");
    }
    let _ = writeln!(out, "                        Ok(()) => {{ let _ = store.ack(env.id){aw}; }}");
    let _ = writeln!(out, "                        Err(err) => {{");
    let _ = writeln!(out, "                            let base = job_backoff_secs(&env.job_name);");
    let _ = writeln!(out, "                            let _ = store.fail_or_retry(env.id, &err, base, now_unix_secs()){aw};");
    let _ = writeln!(out, "                        }}");
    let _ = writeln!(out, "                    }}");
    let _ = writeln!(out, "                    continue;");
    let _ = writeln!(out, "                }}");
    let _ = writeln!(out, "                Ok(None) | Err(_) => {{}}");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "            ::tokio::select! {{");
    let _ = writeln!(out, "                _ = ::tokio::time::sleep(poll) => {{}}");
    let _ = writeln!(out, "                changed = shutdown.changed() => {{");
    let _ = writeln!(out, "                    if changed.is_err() || *shutdown.borrow() {{ break; }}");
    let _ = writeln!(out, "                }}");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }})");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}
