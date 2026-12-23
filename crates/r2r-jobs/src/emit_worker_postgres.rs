//! Postgres-backed `r2r_jobs` DDL and `DurableJobStore` runtime,
//! generated into `src/jobs.rs` when the jobs backend is `:postgres`.

use crate::ir::JobsBackend;

/// Postgres-native `r2r_jobs`, `r2r_cron_runs`, concurrency, batch, and DLQ schema.
pub(crate) const POSTGRES_JOBS_DDL: &str = r##"CREATE TABLE IF NOT EXISTS r2r_jobs (
  id BIGSERIAL PRIMARY KEY,
  queue VARCHAR(128) NOT NULL,
  job_name VARCHAR(255) NOT NULL,
  payload_json TEXT NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_retries INTEGER NOT NULL DEFAULT 3,
  last_error TEXT NULL,
  traceparent VARCHAR(128) NULL,
  priority INTEGER NOT NULL DEFAULT 0,
  batch_id TEXT NULL,
  checkpoint_json TEXT NULL,
  concurrency_key TEXT NULL,
  run_at BIGINT NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL DEFAULT 0,
  updated_at BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_r2r_jobs_claim ON r2r_jobs (queue, status, priority, run_at);
CREATE TABLE IF NOT EXISTS r2r_cron_runs (
  cron_name VARCHAR(255) NOT NULL,
  minute_bucket BIGINT NOT NULL,
  fired_at BIGINT NOT NULL,
  PRIMARY KEY (cron_name, minute_bucket)
);
CREATE TABLE IF NOT EXISTS r2r_job_concurrency_locks (
  concurrency_key VARCHAR(255) NOT NULL,
  job_id BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  PRIMARY KEY (concurrency_key, job_id)
);
CREATE TABLE IF NOT EXISTS r2r_job_batches (
  id VARCHAR(128) PRIMARY KEY,
  name VARCHAR(255) NOT NULL,
  total_jobs BIGINT NOT NULL,
  completed_jobs BIGINT NOT NULL DEFAULT 0,
  failed_jobs BIGINT NOT NULL DEFAULT 0,
  status VARCHAR(32) NOT NULL DEFAULT 'running',
  on_complete_job VARCHAR(255) NULL,
  on_success_job VARCHAR(255) NULL,
  payload_json TEXT NOT NULL DEFAULT '{}',
  created_at BIGINT NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS r2r_job_dead_letters (
  id BIGSERIAL PRIMARY KEY,
  job_id BIGINT NOT NULL,
  queue VARCHAR(128) NOT NULL,
  job_name VARCHAR(255) NOT NULL,
  payload_json TEXT NOT NULL,
  error TEXT NOT NULL,
  attempts INTEGER NOT NULL,
  failed_at BIGINT NOT NULL,
  requeued_at BIGINT NULL
);"##;

/// `DurableJobStore` implementation over `::sqlx::PgPool` using
/// `FOR UPDATE SKIP LOCKED` claims and `$1..$N` placeholders.
pub(crate) const POSTGRES_STORE_RUNTIME: &str = r##"#[derive(Clone)]
#[allow(dead_code)]
pub struct DurableJobStore {
    pool: ::sqlx::PgPool,
}

#[allow(dead_code)]
impl DurableJobStore {
    pub fn new(pool: ::sqlx::PgPool) -> Self { Self { pool } }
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
        let returning = "RETURNING r2r_jobs.id, r2r_jobs.queue, r2r_jobs.job_name, r2r_jobs.payload_json, r2r_jobs.attempts, r2r_jobs.max_retries, r2r_jobs.last_error, r2r_jobs.traceparent, r2r_jobs.priority, r2r_jobs.batch_id, r2r_jobs.checkpoint_json, r2r_jobs.concurrency_key";
        let sql = if queues.is_empty() {
            format!("WITH picked AS (SELECT id FROM r2r_jobs WHERE status = 'pending' AND run_at <= $1 ORDER BY priority ASC, run_at ASC, id ASC LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE r2r_jobs SET status = 'running', attempts = r2r_jobs.attempts + 1, updated_at = $1 FROM picked WHERE r2r_jobs.id = picked.id {returning}")
        } else if queues.len() == 1 {
            format!("WITH picked AS (SELECT id FROM r2r_jobs WHERE queue = $1 AND status = 'pending' AND run_at <= $2 ORDER BY priority ASC, run_at ASC, id ASC LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE r2r_jobs SET status = 'running', attempts = r2r_jobs.attempts + 1, updated_at = $2 FROM picked WHERE r2r_jobs.id = picked.id {returning}")
        } else {
            let ph = (2..=queues.len() + 1).map(|i| format!("${i}")).collect::<Vec<_>>().join(", ");
            format!("WITH picked AS (SELECT id FROM r2r_jobs WHERE queue IN ({ph}) AND status = 'pending' AND run_at <= $1 ORDER BY priority ASC, run_at ASC, id ASC LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE r2r_jobs SET status = 'running', attempts = r2r_jobs.attempts + 1, updated_at = $1 FROM picked WHERE r2r_jobs.id = picked.id {returning}")
        };
        let mut q = ::sqlx::query(::sqlx::AssertSqlSafe(sql));
        if queues.is_empty() {
            q = q.bind(now_unix);
        } else if queues.len() == 1 {
            q = q.bind(*queues.first().unwrap_or(&"default")).bind(now_unix);
        } else {
            q = q.bind(now_unix);
            for name in queues { q = q.bind(*name); }
        }
        let row_opt = q.fetch_optional(&self.pool).await.map_err(|e| format!("jobs claim: {e}"))?;
        match row_opt {
            None => Ok(None),
            Some(row) => {
                let id: i64 = ::sqlx::Row::try_get(&row, 0usize).map_err(|e| e.to_string())?;
                let attempts: i32 = ::sqlx::Row::try_get(&row, 4usize).map_err(|e| e.to_string())?;
                let max_retries: i32 = ::sqlx::Row::try_get(&row, 5usize).map_err(|e| e.to_string())?;
                Ok(Some(JobEnvelope {
                    id: id as u64,
                    queue: ::sqlx::Row::try_get(&row, 1usize).map_err(|e| e.to_string())?,
                    job_name: ::sqlx::Row::try_get(&row, 2usize).map_err(|e| e.to_string())?,
                    payload_json: ::sqlx::Row::try_get(&row, 3usize).map_err(|e| e.to_string())?,
                    status: JobStatus::Running,
                    attempts: attempts as u32,
                    max_retries: max_retries as u32,
                    last_error: ::sqlx::Row::try_get(&row, 6usize).map_err(|e| e.to_string())?,
                    traceparent: ::sqlx::Row::try_get(&row, 7usize).map_err(|e| e.to_string())?,
                    priority: ::sqlx::Row::try_get(&row, 8usize).map_err(|e| e.to_string())?,
                    batch_id: ::sqlx::Row::try_get(&row, 9usize).map_err(|e| e.to_string())?,
                    checkpoint_json: ::sqlx::Row::try_get(&row, 10usize).map_err(|e| e.to_string())?,
                    concurrency_key: ::sqlx::Row::try_get(&row, 11usize).map_err(|e| e.to_string())?,
                }))
            }
        }
    }
    pub async fn ack(&self, job_id: u64) -> Result<(), String> {
        ::sqlx::query("UPDATE r2r_jobs SET status = 'done', updated_at = $1 WHERE id = $2")
            .bind(now_unix_secs()).bind(job_id as i64).execute(&self.pool).await.map_err(|e| format!("jobs ack: {e}"))?;
        Ok(())
    }
    pub async fn fail_or_retry(&self, job_id: u64, err: &str, backoff_base_secs: u64, now_unix: i64) -> Result<JobStatus, String> {
        let row = ::sqlx::query("SELECT attempts, max_retries FROM r2r_jobs WHERE id = $1")
            .bind(job_id as i64).fetch_one(&self.pool).await.map_err(|e| format!("jobs fail lookup: {e}"))?;
        let attempts: i32 = ::sqlx::Row::try_get(&row, 0usize).map_err(|e| e.to_string())?;
        let max_retries: i32 = ::sqlx::Row::try_get(&row, 1usize).map_err(|e| e.to_string())?;
        if (attempts as u32) < (max_retries as u32) {
            let next_run = now_unix.saturating_add(compute_backoff_secs(backoff_base_secs, attempts as u32));
            ::sqlx::query("UPDATE r2r_jobs SET status = 'pending', run_at = $1, last_error = $2, updated_at = $3 WHERE id = $4")
                .bind(next_run).bind(err).bind(now_unix).bind(job_id as i64).execute(&self.pool).await.map_err(|e| format!("jobs retry update: {e}"))?;
            Ok(JobStatus::Pending)
        } else {
            ::sqlx::query("UPDATE r2r_jobs SET status = 'dead', last_error = $1, updated_at = $2 WHERE id = $3")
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
        let res = ::sqlx::query("INSERT INTO r2r_cron_runs (cron_name, minute_bucket, fired_at) VALUES ($1, $2, $3) ON CONFLICT (cron_name, minute_bucket) DO NOTHING")
            .bind(cron_name).bind(minute_bucket).bind(fired_at).execute(&self.pool).await.map_err(|e| format!("cron record: {e}"))?;
        Ok(res.rows_affected() > 0)
    }
}
"##;

/// Emit async concurrency, checkpoint, batch, and DLQ methods for MySQL and Postgres.
pub(crate) fn emit_sqlx_dlq_methods(backend: JobsBackend, out: &mut String) {
    let is_pg = backend == JobsBackend::Postgres;
    let p = |idx: usize| if is_pg { format!("${}", idx) } else { "?".to_string() };
    let (p1, p2, p3, p4, p5, p6, p7, p8, p9, p10) = (p(1), p(2), p(3), p(4), p(5), p(6), p(7), p(8), p(9), p(10));
    let insert_job_sql = if is_pg {
        format!("INSERT INTO r2r_jobs (queue, job_name, payload_json, status, attempts, max_retries, traceparent, priority, batch_id, concurrency_key, run_at, created_at, updated_at) VALUES ({p1}, {p2}, {p3}, 'pending', 0, {p4}, {p5}, {p6}, {p7}, {p8}, {p9}, {p10}, {p10}) RETURNING id")
    } else {
        format!("INSERT INTO r2r_jobs (queue, job_name, payload_json, status, attempts, max_retries, traceparent, priority, batch_id, concurrency_key, run_at, created_at, updated_at) VALUES ({p1}, {p2}, {p3}, 'pending', 0, {p4}, {p5}, {p6}, {p7}, {p8}, {p9}, {p10}, {p10})")
    };
    let enqueue_body = if is_pg {
        format!("let id: i64 = ::sqlx::query_scalar(\"{insert_job_sql}\").bind(queue).bind(job_name).bind(payload_json).bind(max_retries.min(i32::MAX as u32) as i32).bind(traceparent).bind(priority).bind(batch_id).bind(concurrency_key).bind(run_at).bind(now).fetch_one(&self.pool).await.map_err(|e| format!(\"jobs enqueue: {{e}}\"))?; Ok(id as u64)")
    } else {
        format!("let res = ::sqlx::query(\"{insert_job_sql}\").bind(queue).bind(job_name).bind(payload_json).bind(max_retries).bind(traceparent).bind(priority).bind(batch_id).bind(concurrency_key).bind(run_at).bind(now).execute(&self.pool).await.map_err(|e| format!(\"jobs enqueue: {{e}}\"))?; Ok(res.last_insert_id())")
    };
    let upsert_lock = if is_pg {
        format!("INSERT INTO r2r_job_concurrency_locks (concurrency_key, job_id, expires_at) VALUES ({p1}, {p2}, {p3}) ON CONFLICT (concurrency_key, job_id) DO UPDATE SET expires_at = EXCLUDED.expires_at")
    } else {
        format!("REPLACE INTO r2r_job_concurrency_locks (concurrency_key, job_id, expires_at) VALUES ({p1}, {p2}, {p3})")
    };
    let block = format!(r##"#[allow(dead_code)]
impl DurableJobStore {{
    pub async fn enqueue_with_options(&self, queue: &str, job_name: &str, payload_json: &str, max_retries: u32, delay_secs: i64, priority: i32, batch_id: Option<&str>, concurrency_key: Option<&str>, traceparent: Option<&str>) -> Result<u64, String> {{
        let now = now_unix_secs();
        let run_at = now.saturating_add(delay_secs.max(0));
        {enqueue_body}
    }}
    pub async fn acquire_concurrency_lock(&self, key: &str, limit: u32, duration_secs: u64, job_id: u64, now_unix: i64) -> Result<bool, String> {{
        ::sqlx::query("DELETE FROM r2r_job_concurrency_locks WHERE expires_at <= {p1}").bind(now_unix).execute(&self.pool).await.map_err(|e| e.to_string())?;
        let held: i64 = ::sqlx::query_scalar("SELECT COUNT(*) FROM r2r_job_concurrency_locks WHERE concurrency_key = {p1} AND job_id = {p2}").bind(key).bind(job_id as i64).fetch_one(&self.pool).await.map_err(|e| e.to_string())?;
        if held > 0 {{ return Ok(true); }}
        let active: i64 = ::sqlx::query_scalar("SELECT COUNT(*) FROM r2r_job_concurrency_locks WHERE concurrency_key = {p1}").bind(key).fetch_one(&self.pool).await.map_err(|e| e.to_string())?;
        if (active as u32) < limit {{
            let exp = now_unix.saturating_add(duration_secs.max(1) as i64);
            ::sqlx::query("{upsert_lock}").bind(key).bind(job_id as i64).bind(exp).execute(&self.pool).await.map_err(|e| e.to_string())?;
            Ok(true)
        }} else {{ Ok(false) }}
    }}
    pub async fn release_concurrency_lock(&self, key: &str, job_id: u64) -> Result<(), String> {{
        ::sqlx::query("DELETE FROM r2r_job_concurrency_locks WHERE concurrency_key = {p1} AND job_id = {p2}").bind(key).bind(job_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }}
    pub async fn requeue_deferred(&self, job_id: u64, next_run_at: i64) -> Result<(), String> {{
        ::sqlx::query("UPDATE r2r_jobs SET status = 'pending', run_at = {p1}, attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END, updated_at = {p2} WHERE id = {p3}").bind(next_run_at).bind(now_unix_secs()).bind(job_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }}
    pub async fn save_checkpoint(&self, job_id: u64, cont: &JobContinuation) -> Result<(), String> {{
        let json = cont.to_checkpoint_json()?;
        ::sqlx::query("UPDATE r2r_jobs SET checkpoint_json = {p1}, updated_at = {p2} WHERE id = {p3}").bind(json).bind(now_unix_secs()).bind(job_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }}
    pub async fn load_checkpoint(&self, job_id: u64) -> Result<Option<JobContinuation>, String> {{
        let raw: Option<String> = ::sqlx::query_scalar("SELECT checkpoint_json FROM r2r_jobs WHERE id = {p1}").bind(job_id as i64).fetch_one(&self.pool).await.map_err(|e| e.to_string())?;
        match raw {{ None => Ok(None), Some(s) => Ok(Some(JobContinuation::from_checkpoint_json(&s)?)) }}
    }}
    pub async fn create_batch(&self, id: &str, name: &str, total_jobs: u64, on_complete_job: Option<&str>, on_success_job: Option<&str>, payload_json: &str) -> Result<SokuryuBatch, String> {{
        let now = now_unix_secs();
        ::sqlx::query("INSERT INTO r2r_job_batches (id, name, total_jobs, completed_jobs, failed_jobs, status, on_complete_job, on_success_job, payload_json, created_at) VALUES ({p1}, {p2}, {p3}, 0, 0, 'running', {p4}, {p5}, {p6}, {p7})")
            .bind(id).bind(name).bind(total_jobs as i64).bind(on_complete_job).bind(on_success_job).bind(payload_json).bind(now).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(SokuryuBatch {{ id: id.to_string(), name: name.to_string(), total_jobs, completed_jobs: 0, failed_jobs: 0, status: "running".to_string(), on_complete_job: on_complete_job.map(str::to_string), on_success_job: on_success_job.map(str::to_string), payload_json: payload_json.to_string(), created_at: now }})
    }}
    pub async fn enqueue_in_batch(&self, batch_id: &str, queue: &str, job_name: &str, payload_json: &str, max_retries: u32, delay_secs: i64) -> Result<u64, String> {{
        self.enqueue_with_options(queue, job_name, payload_json, max_retries, delay_secs, job_priority(job_name), Some(batch_id), None, None).await
    }}
    pub async fn get_batch(&self, batch_id: &str) -> Result<Option<SokuryuBatch>, String> {{
        let row_opt = ::sqlx::query("SELECT id, name, total_jobs, completed_jobs, failed_jobs, status, on_complete_job, on_success_job, payload_json, created_at FROM r2r_job_batches WHERE id = {p1}").bind(batch_id).fetch_optional(&self.pool).await.map_err(|e| e.to_string())?;
        match row_opt {{
            None => Ok(None),
            Some(r) => Ok(Some(SokuryuBatch {{
                id: ::sqlx::Row::try_get(&r, 0usize).map_err(|e| e.to_string())?,
                name: ::sqlx::Row::try_get(&r, 1usize).map_err(|e| e.to_string())?,
                total_jobs: ::sqlx::Row::try_get::<i64, _>(&r, 2usize).map_err(|e| e.to_string())? as u64,
                completed_jobs: ::sqlx::Row::try_get::<i64, _>(&r, 3usize).map_err(|e| e.to_string())? as u64,
                failed_jobs: ::sqlx::Row::try_get::<i64, _>(&r, 4usize).map_err(|e| e.to_string())? as u64,
                status: ::sqlx::Row::try_get(&r, 5usize).map_err(|e| e.to_string())?,
                on_complete_job: ::sqlx::Row::try_get(&r, 6usize).map_err(|e| e.to_string())?,
                on_success_job: ::sqlx::Row::try_get(&r, 7usize).map_err(|e| e.to_string())?,
                payload_json: ::sqlx::Row::try_get(&r, 8usize).map_err(|e| e.to_string())?,
                created_at: ::sqlx::Row::try_get(&r, 9usize).map_err(|e| e.to_string())?,
            }}))
        }}
    }}
    pub async fn record_batch_job_outcome(&self, batch_id: &str, succeeded: bool) -> Result<Option<SokuryuBatch>, String> {{
        let col = if succeeded {{ "completed_jobs" }} else {{ "failed_jobs" }};
        ::sqlx::query(::sqlx::AssertSqlSafe(format!("UPDATE r2r_job_batches SET {{col}} = {{col}} + 1 WHERE id = {p1}"))).bind(batch_id).execute(&self.pool).await.map_err(|e| e.to_string())?;
        if let Some(b) = self.get_batch(batch_id).await? {{
            if b.status == "running" && b.completed_jobs + b.failed_jobs >= b.total_jobs {{
                let next_status = if b.failed_jobs == 0 {{ "completed" }} else {{ "completed_with_failures" }};
                let res = ::sqlx::query("UPDATE r2r_job_batches SET status = {p1} WHERE id = {p2} AND status = 'running'").bind(next_status).bind(batch_id).execute(&self.pool).await.map_err(|e| e.to_string())?;
                if res.rows_affected() > 0 {{
                    if let Some(cb) = b.on_complete_job {{ self.enqueue(job_queue_name(&cb), &cb, &b.payload_json, job_max_retries(&cb), 0).await?; }}
                    if b.failed_jobs == 0 {{ if let Some(cb) = b.on_success_job {{ self.enqueue(job_queue_name(&cb), &cb, &b.payload_json, job_max_retries(&cb), 0).await?; }} }}
                }}
            }}
        }}
        self.get_batch(batch_id).await
    }}
    pub async fn mark_discarded(&self, job_id: u64, err: &str, record_dlq: bool, now_unix: i64) -> Result<(), String> {{
        ::sqlx::query("UPDATE r2r_jobs SET status = 'discarded', last_error = {p1}, updated_at = {p2} WHERE id = {p3}").bind(err).bind(now_unix).bind(job_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        if record_dlq {{
            ::sqlx::query("INSERT INTO r2r_job_dead_letters (job_id, queue, job_name, payload_json, error, attempts, failed_at) SELECT id, queue, job_name, payload_json, {p1}, attempts, {p2} FROM r2r_jobs WHERE id = {p3}").bind(err).bind(now_unix).bind(job_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        }}
        Ok(())
    }}
    pub async fn retry_with_delay(&self, job_id: u64, err: &str, wait_secs: i64, now_unix: i64) -> Result<(), String> {{
        let next_run = now_unix.saturating_add(wait_secs.max(0));
        ::sqlx::query("UPDATE r2r_jobs SET status = 'pending', run_at = {p1}, last_error = {p2}, updated_at = {p3} WHERE id = {p4}").bind(next_run).bind(err).bind(now_unix).bind(job_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }}
    pub async fn mark_dead_with_dlq(&self, job_id: u64, err: &str, now_unix: i64) -> Result<(), String> {{
        ::sqlx::query("UPDATE r2r_jobs SET status = 'dead', last_error = {p1}, updated_at = {p2} WHERE id = {p3}").bind(err).bind(now_unix).bind(job_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        ::sqlx::query("INSERT INTO r2r_job_dead_letters (job_id, queue, job_name, payload_json, error, attempts, failed_at) SELECT id, queue, job_name, payload_json, {p1}, attempts, {p2} FROM r2r_jobs WHERE id = {p3}").bind(err).bind(now_unix).bind(job_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(())
    }}
    pub async fn list_dead_letters(&self, limit: usize) -> Result<Vec<DeadLetterRecord>, String> {{
        let rows = ::sqlx::query("SELECT id, job_id, queue, job_name, payload_json, error, attempts, failed_at, requeued_at FROM r2r_job_dead_letters ORDER BY id DESC LIMIT {p1}").bind(limit as i64).fetch_all(&self.pool).await.map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for r in rows {{
            out.push(DeadLetterRecord {{
                id: ::sqlx::Row::try_get::<i64, _>(&r, 0usize).map_err(|e| e.to_string())? as u64,
                job_id: ::sqlx::Row::try_get::<i64, _>(&r, 1usize).map_err(|e| e.to_string())? as u64,
                queue: ::sqlx::Row::try_get(&r, 2usize).map_err(|e| e.to_string())?,
                job_name: ::sqlx::Row::try_get(&r, 3usize).map_err(|e| e.to_string())?,
                payload_json: ::sqlx::Row::try_get(&r, 4usize).map_err(|e| e.to_string())?,
                error: ::sqlx::Row::try_get(&r, 5usize).map_err(|e| e.to_string())?,
                attempts: ::sqlx::Row::try_get::<i32, _>(&r, 6usize).map_err(|e| e.to_string())? as u32,
                failed_at: ::sqlx::Row::try_get(&r, 7usize).map_err(|e| e.to_string())?,
                requeued_at: ::sqlx::Row::try_get(&r, 8usize).map_err(|e| e.to_string())?,
            }});
        }}
        Ok(out)
    }}
    pub async fn requeue_dead_letter(&self, dlq_id: u64) -> Result<Option<u64>, String> {{
        let row_opt = ::sqlx::query("SELECT queue, job_name, payload_json FROM r2r_job_dead_letters WHERE id = {p1}").bind(dlq_id as i64).fetch_optional(&self.pool).await.map_err(|e| e.to_string())?;
        let Some(r) = row_opt else {{ return Ok(None); }};
        let q: String = ::sqlx::Row::try_get(&r, 0usize).map_err(|e| e.to_string())?;
        let jn: String = ::sqlx::Row::try_get(&r, 1usize).map_err(|e| e.to_string())?;
        let pj: String = ::sqlx::Row::try_get(&r, 2usize).map_err(|e| e.to_string())?;
        let new_id = self.enqueue(&q, &jn, &pj, job_max_retries(&jn), 0).await?;
        ::sqlx::query("UPDATE r2r_job_dead_letters SET requeued_at = {p1} WHERE id = {p2}").bind(now_unix_secs()).bind(dlq_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(Some(new_id))
    }}
    pub async fn discard_dead_letter(&self, dlq_id: u64) -> Result<bool, String> {{
        let res = ::sqlx::query("DELETE FROM r2r_job_dead_letters WHERE id = {p1}").bind(dlq_id as i64).execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(res.rows_affected() > 0)
    }}
    pub async fn purge_dead_letters(&self) -> Result<u64, String> {{
        let res = ::sqlx::query("DELETE FROM r2r_job_dead_letters").execute(&self.pool).await.map_err(|e| e.to_string())?;
        Ok(res.rows_affected())
    }}
}}
"##);
    out.push_str(&block);
}

