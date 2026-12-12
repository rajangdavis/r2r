// Postgres-backed `r2r_jobs` DDL and `DurableJobStore` runtime,
// generated into `src/jobs.rs` when the jobs backend is `:postgres`.

/// Postgres-native `r2r_jobs` + `r2r_cron_runs` schema.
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
  run_at BIGINT NOT NULL DEFAULT 0,
  created_at BIGINT NOT NULL DEFAULT 0,
  updated_at BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_r2r_jobs_claim ON r2r_jobs (queue, status, run_at);
CREATE TABLE IF NOT EXISTS r2r_cron_runs (
  cron_name VARCHAR(255) NOT NULL,
  minute_bucket BIGINT NOT NULL,
  fired_at BIGINT NOT NULL,
  PRIMARY KEY (cron_name, minute_bucket)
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
        let now = now_unix_secs();
        let run_at = now.saturating_add(delay_secs.max(0));
        let id: i64 = ::sqlx::query_scalar("INSERT INTO r2r_jobs (queue, job_name, payload_json, status, attempts, max_retries, traceparent, run_at, created_at, updated_at) VALUES ($1, $2, $3, 'pending', 0, $4, $5, $6, $7, $8) RETURNING id")
            .bind(queue).bind(job_name).bind(payload_json).bind(max_retries.min(i32::MAX as u32) as i32).bind(traceparent).bind(run_at).bind(now).bind(now)
            .fetch_one(&self.pool).await.map_err(|e| format!("jobs enqueue: {e}"))?;
        Ok(id as u64)
    }
    pub async fn claim_next(&self, queues: &[&str], now_unix: i64) -> Result<Option<JobEnvelope>, String> {
        let returning = "RETURNING r2r_jobs.id, r2r_jobs.queue, r2r_jobs.job_name, r2r_jobs.payload_json, r2r_jobs.attempts, r2r_jobs.max_retries, r2r_jobs.last_error, r2r_jobs.traceparent";
        let sql = if queues.is_empty() {
            format!("WITH picked AS (SELECT id FROM r2r_jobs WHERE status = 'pending' AND run_at <= $1 ORDER BY run_at ASC, id ASC LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE r2r_jobs SET status = 'running', attempts = r2r_jobs.attempts + 1, updated_at = $1 FROM picked WHERE r2r_jobs.id = picked.id {returning}")
        } else if queues.len() == 1 {
            format!("WITH picked AS (SELECT id FROM r2r_jobs WHERE queue = $1 AND status = 'pending' AND run_at <= $2 ORDER BY run_at ASC, id ASC LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE r2r_jobs SET status = 'running', attempts = r2r_jobs.attempts + 1, updated_at = $2 FROM picked WHERE r2r_jobs.id = picked.id {returning}")
        } else {
            let ph = (2..=queues.len() + 1).map(|i| format!("${i}")).collect::<Vec<_>>().join(", ");
            format!("WITH picked AS (SELECT id FROM r2r_jobs WHERE queue IN ({ph}) AND status = 'pending' AND run_at <= $1 ORDER BY run_at ASC, id ASC LIMIT 1 FOR UPDATE SKIP LOCKED) UPDATE r2r_jobs SET status = 'running', attempts = r2r_jobs.attempts + 1, updated_at = $1 FROM picked WHERE r2r_jobs.id = picked.id {returning}")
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
