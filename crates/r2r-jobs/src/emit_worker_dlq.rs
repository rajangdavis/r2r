//! Concurrency leases, continuations, batches, retry/discard policies, and DLQ runtime.

use crate::ir::JobsBackend;

/// Shared policy, continuation, batch, and DLQ types emitted into \`src/jobs.rs\`.
pub(crate) const DLQ_SHARED_TYPES: &str = r##"#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct JobError {
    pub class: String,
    pub message: String,
}

#[allow(dead_code)]
impl JobError {
    pub fn parse(raw: &str) -> Self {
        if let Some((cls, msg)) = raw.split_once(": ") {
            if !cls.is_empty() && !cls.chars().any(char::is_whitespace) {
                return Self { class: cls.to_string(), message: msg.to_string() };
            }
        }
        Self { class: "RuntimeError".to_string(), message: raw.to_string() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum JobOutcome {
    Done,
    Retried,
    Dead,
    Discarded,
    Deferred,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct RetryPolicy {
    pub error: &'static str,
    pub wait_secs: u64,
    pub attempts: u32,
    pub polynomial: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct DiscardPolicy {
    pub error: &'static str,
    pub dlq: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct ConcurrencyPolicy {
    pub limit: u32,
    pub key: &'static str,
    pub duration_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum FailureDecision {
    Retry { wait_secs: i64 },
    Discard { dlq: bool },
    Dead,
}

#[allow(dead_code)]
pub struct JobContinuation {
    pub step: String,
    pub cursor: serde_json::Value,
    pub completed_steps: Vec<String>,
}

#[allow(dead_code)]
impl JobContinuation {
    pub fn new() -> Result<Self, String> {
        let cursor: serde_json::Value = serde_json::from_str("null").map_err(|e| e.to_string())?;
        Ok(Self { step: String::new(), cursor, completed_steps: Vec::new() })
    }
    pub fn to_checkpoint_json(&self) -> Result<String, String> {
        let step_j = serde_json::to_string(&self.step).map_err(|e| e.to_string())?;
        let cursor_s = serde_json::to_string(&self.cursor).map_err(|e| e.to_string())?;
        let cursor_j = serde_json::to_string(&cursor_s).map_err(|e| e.to_string())?;
        let steps_s = self.completed_steps.join("\n");
        let steps_j = serde_json::to_string(&steps_s).map_err(|e| e.to_string())?;
        Ok(format!("{{\"step\":{step_j},\"cursor_json\":{cursor_j},\"completed_steps_str\":{steps_j}}}"))
    }
    pub fn from_checkpoint_json(raw: &str) -> Result<Self, String> {
        let v: serde_json::Value = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        let step = v.get("step").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let cursor_raw = v.get("cursor_json").and_then(|x| x.as_str()).unwrap_or("null");
        let cursor: serde_json::Value = serde_json::from_str(cursor_raw).map_err(|e| e.to_string())?;
        let steps_raw = v.get("completed_steps_str").and_then(|x| x.as_str()).unwrap_or("");
        let completed_steps = if steps_raw.is_empty() {
            Vec::new()
        } else {
            steps_raw.split('\n').map(str::to_string).collect()
        };
        Ok(Self { step, cursor, completed_steps })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct SokuryuBatch {
    pub id: String,
    pub name: String,
    pub total_jobs: u64,
    pub completed_jobs: u64,
    pub failed_jobs: u64,
    pub status: String,
    pub on_complete_job: Option<String>,
    pub on_success_job: Option<String>,
    pub payload_json: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct DeadLetterRecord {
    pub id: u64,
    pub job_id: u64,
    pub queue: String,
    pub job_name: String,
    pub payload_json: String,
    pub error: String,
    pub attempts: u32,
    pub failed_at: i64,
    pub requeued_at: Option<i64>,
}

#[allow(dead_code)]
pub fn compute_polynomial_wait_secs(attempts: u32) -> i64 {
    let a = (attempts as u64).max(1);
    let wait = a.saturating_pow(4).saturating_add(2);
    wait.min(i64::MAX as u64) as i64
}

#[allow(dead_code)]
pub fn evaluate_failure(
    job_name: &str,
    err: &str,
    attempts: u32,
    default_max_retries: u32,
    default_backoff_secs: u64,
) -> FailureDecision {
    let parsed = JobError::parse(err);
    for rule in job_discard_policies(job_name) {
        if rule.error == parsed.class {
            return FailureDecision::Discard { dlq: rule.dlq };
        }
    }
    for rule in job_retry_policies(job_name) {
        if rule.error == parsed.class {
            if attempts < rule.attempts {
                let wait_secs = if rule.polynomial {
                    compute_polynomial_wait_secs(attempts)
                } else {
                    rule.wait_secs as i64
                };
                return FailureDecision::Retry { wait_secs };
            } else {
                return FailureDecision::Dead;
            }
        }
    }
    if attempts < default_max_retries {
        FailureDecision::Retry { wait_secs: compute_backoff_secs(default_backoff_secs, attempts) }
    } else {
        FailureDecision::Dead
    }
}

#[allow(dead_code)]
pub fn extract_concurrency_key(env: &JobEnvelope, key_field: &str) -> String {
    if let Some(ref explicit) = env.concurrency_key {
        return explicit.clone();
    }
    if let Ok(v) = serde_json::from_str(&env.payload_json) {
        let v: serde_json::Value = v;
        if let Some(val) = v.get(key_field) {
            if let Some(s) = val.as_str() {
                return format!("{}:{s}", env.job_name);
            }
            let raw = serde_json::to_string(val).unwrap_or_default();
            if !raw.is_empty() && raw != "null" {
                return format!("{}:{raw}", env.job_name);
            }
        }
    }
    format!("{}:{key_field}", env.job_name)
}
"##;

const DLQ_SQLITE_METHODS: &str = r##"#[allow(dead_code)]
impl DurableJobStore {
    pub fn enqueue_with_options(
        &self,
        queue: &str,
        job_name: &str,
        payload_json: &str,
        max_retries: u32,
        delay_secs: i64,
        priority: i32,
        batch_id: Option<&str>,
        concurrency_key: Option<&str>,
        traceparent: Option<&str>,
    ) -> Result<u64, String> {
        let now = now_unix_secs();
        let run_at = now.saturating_add(delay_secs.max(0));
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO r2r_jobs (queue, job_name, payload_json, status, attempts, max_retries, traceparent, run_at, created_at, updated_at, priority, batch_id, concurrency_key) VALUES (?1, ?2, ?3, 'pending', 0, ?4, ?5, ?6, ?7, ?7, ?8, ?9, ?10)",
            ::rusqlite::params![queue, job_name, payload_json, max_retries as i64, traceparent, run_at, now, priority as i64, batch_id, concurrency_key],
        ).map_err(|e| format!("jobs enqueue: {e}"))?;
        Ok(conn.last_insert_rowid() as u64)
    }
    pub fn acquire_concurrency_lock(&self, key: &str, limit: u32, duration_secs: u64, job_id: u64, now_unix: i64) -> Result<bool, String> {
        let conn = self.lock()?;
        conn.execute_batch("BEGIN IMMEDIATE").map_err(|e| format!("lock begin: {e}"))?;
        let res = (|| -> Result<bool, String> {
            conn.execute("DELETE FROM r2r_job_concurrency_locks WHERE expires_at <= ?1", ::rusqlite::params![now_unix])
                .map_err(|e| format!("lock reap: {e}"))?;
            let held: i64 = conn.query_row(
                "SELECT COUNT(*) FROM r2r_job_concurrency_locks WHERE concurrency_key = ?1 AND job_id = ?2",
                ::rusqlite::params![key, job_id as i64],
                |r| r.get(0),
            ).map_err(|e| format!("lock check: {e}"))?;
            if held > 0 { return Ok(true); }
            let active: i64 = conn.query_row(
                "SELECT COUNT(*) FROM r2r_job_concurrency_locks WHERE concurrency_key = ?1",
                ::rusqlite::params![key],
                |r| r.get(0),
            ).map_err(|e| format!("lock count: {e}"))?;
            if (active as u32) < limit {
                let exp = now_unix.saturating_add(duration_secs.max(1) as i64);
                conn.execute(
                    "INSERT OR REPLACE INTO r2r_job_concurrency_locks (concurrency_key, job_id, expires_at) VALUES (?1, ?2, ?3)",
                    ::rusqlite::params![key, job_id as i64, exp],
                ).map_err(|e| format!("lock insert: {e}"))?;
                Ok(true)
            } else {
                Ok(false)
            }
        })();
        match res {
            Ok(v) => { conn.execute_batch("COMMIT").map_err(|e| format!("lock commit: {e}"))?; Ok(v) }
            Err(e) => { let _ = conn.execute_batch("ROLLBACK"); Err(e) }
        }
    }
    pub fn release_concurrency_lock(&self, key: &str, job_id: u64) -> Result<(), String> {
        self.lock()?.execute(
            "DELETE FROM r2r_job_concurrency_locks WHERE concurrency_key = ?1 AND job_id = ?2",
            ::rusqlite::params![key, job_id as i64],
        ).map_err(|e| format!("lock release: {e}"))?;
        Ok(())
    }
    pub fn requeue_deferred(&self, job_id: u64, next_run_at: i64) -> Result<(), String> {
        self.lock()?.execute(
            "UPDATE r2r_jobs SET status = 'pending', run_at = ?1, attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END, updated_at = ?2 WHERE id = ?3",
            ::rusqlite::params![next_run_at, now_unix_secs(), job_id as i64],
        ).map_err(|e| format!("jobs defer: {e}"))?;
        Ok(())
    }
    pub fn save_checkpoint(&self, job_id: u64, cont: &JobContinuation) -> Result<(), String> {
        let json = cont.to_checkpoint_json()?;
        self.lock()?.execute(
            "UPDATE r2r_jobs SET checkpoint_json = ?1, updated_at = ?2 WHERE id = ?3",
            ::rusqlite::params![json, now_unix_secs(), job_id as i64],
        ).map_err(|e| format!("save checkpoint: {e}"))?;
        Ok(())
    }
    pub fn load_checkpoint(&self, job_id: u64) -> Result<Option<JobContinuation>, String> {
        let raw: Option<String> = self.lock()?.query_row(
            "SELECT checkpoint_json FROM r2r_jobs WHERE id = ?1",
            ::rusqlite::params![job_id as i64],
            |r| r.get(0),
        ).map_err(|e| format!("load checkpoint: {e}"))?;
        match raw {
            None => Ok(None),
            Some(s) => Ok(Some(JobContinuation::from_checkpoint_json(&s)?)),
        }
    }
    pub fn create_batch(&self, id: &str, name: &str, total_jobs: u64, on_complete_job: Option<&str>, on_success_job: Option<&str>, payload_json: &str) -> Result<SokuryuBatch, String> {
        let now = now_unix_secs();
        self.lock()?.execute(
            "INSERT INTO r2r_job_batches (id, name, total_jobs, completed_jobs, failed_jobs, status, on_complete_job, on_success_job, payload_json, created_at) VALUES (?1, ?2, ?3, 0, 0, 'running', ?4, ?5, ?6, ?7)",
            ::rusqlite::params![id, name, total_jobs as i64, on_complete_job, on_success_job, payload_json, now],
        ).map_err(|e| format!("create batch: {e}"))?;
        Ok(SokuryuBatch {
            id: id.to_string(), name: name.to_string(), total_jobs, completed_jobs: 0, failed_jobs: 0,
            status: "running".to_string(), on_complete_job: on_complete_job.map(str::to_string),
            on_success_job: on_success_job.map(str::to_string), payload_json: payload_json.to_string(), created_at: now,
        })
    }
    pub fn enqueue_in_batch(&self, batch_id: &str, queue: &str, job_name: &str, payload_json: &str, max_retries: u32, delay_secs: i64) -> Result<u64, String> {
        self.enqueue_with_options(queue, job_name, payload_json, max_retries, delay_secs, job_priority(job_name), Some(batch_id), None, None)
    }
    pub fn get_batch(&self, batch_id: &str) -> Result<Option<SokuryuBatch>, String> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT id, name, total_jobs, completed_jobs, failed_jobs, status, on_complete_job, on_success_job, payload_json, created_at FROM r2r_job_batches WHERE id = ?1")
            .map_err(|e| format!("get batch: {e}"))?;
        let mut rows = stmt.query(::rusqlite::params![batch_id]).map_err(|e| format!("get batch query: {e}"))?;
        if let Some(r) = rows.next().map_err(|e| e.to_string())? {
            Ok(Some(SokuryuBatch {
                id: r.get(0).map_err(|e| e.to_string())?,
                name: r.get(1).map_err(|e| e.to_string())?,
                total_jobs: r.get::<_, i64>(2).map_err(|e| e.to_string())? as u64,
                completed_jobs: r.get::<_, i64>(3).map_err(|e| e.to_string())? as u64,
                failed_jobs: r.get::<_, i64>(4).map_err(|e| e.to_string())? as u64,
                status: r.get(5).map_err(|e| e.to_string())?,
                on_complete_job: r.get(6).map_err(|e| e.to_string())?,
                on_success_job: r.get(7).map_err(|e| e.to_string())?,
                payload_json: r.get(8).map_err(|e| e.to_string())?,
                created_at: r.get(9).map_err(|e| e.to_string())?,
            }))
        } else { Ok(None) }
    }
    pub fn record_batch_job_outcome(&self, batch_id: &str, succeeded: bool) -> Result<Option<SokuryuBatch>, String> {
        let (on_comp, on_succ, payload) = {
            let conn = self.lock()?;
            if succeeded {
                conn.execute("UPDATE r2r_job_batches SET completed_jobs = completed_jobs + 1 WHERE id = ?1", ::rusqlite::params![batch_id]).map_err(|e| e.to_string())?;
            } else {
                conn.execute("UPDATE r2r_job_batches SET failed_jobs = failed_jobs + 1 WHERE id = ?1", ::rusqlite::params![batch_id]).map_err(|e| e.to_string())?;
            }
            let (total, comp, fail, status, oc, os, pj): (i64, i64, i64, String, Option<String>, Option<String>, String) = conn.query_row(
                "SELECT total_jobs, completed_jobs, failed_jobs, status, on_complete_job, on_success_job, payload_json FROM r2r_job_batches WHERE id = ?1",
                ::rusqlite::params![batch_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
            ).map_err(|e| format!("batch lookup: {e}"))?;
            if status == "running" && comp + fail >= total {
                let next_status = if fail == 0 { "completed" } else { "completed_with_failures" };
                let changed = conn.execute(
                    "UPDATE r2r_job_batches SET status = ?1 WHERE id = ?2 AND status = 'running'",
                    ::rusqlite::params![next_status, batch_id],
                ).map_err(|e| e.to_string())?;
                if changed > 0 {
                    (oc, if fail == 0 { os } else { None }, pj)
                } else { (None, None, String::new()) }
            } else { (None, None, String::new()) }
        };
        if let Some(cb) = on_comp {
            self.enqueue(job_queue_name(&cb), &cb, &payload, job_max_retries(&cb), 0)?;
        }
        if let Some(cb) = on_succ {
            self.enqueue(job_queue_name(&cb), &cb, &payload, job_max_retries(&cb), 0)?;
        }
        self.get_batch(batch_id)
    }
    pub fn mark_discarded(&self, job_id: u64, err: &str, record_dlq: bool, now_unix: i64) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE r2r_jobs SET status = 'discarded', last_error = ?1, updated_at = ?2 WHERE id = ?3",
            ::rusqlite::params![err, now_unix, job_id as i64],
        ).map_err(|e| format!("jobs discard: {e}"))?;
        if record_dlq {
            let (q, jn, pj, att): (String, String, String, i64) = conn.query_row(
                "SELECT queue, job_name, payload_json, attempts FROM r2r_jobs WHERE id = ?1",
                ::rusqlite::params![job_id as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            ).map_err(|e| e.to_string())?;
            conn.execute(
                "INSERT INTO r2r_job_dead_letters (job_id, queue, job_name, payload_json, error, attempts, failed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                ::rusqlite::params![job_id as i64, q, jn, pj, err, att, now_unix],
            ).map_err(|e| format!("dlq insert: {e}"))?;
        }
        Ok(())
    }
    pub fn retry_with_delay(&self, job_id: u64, err: &str, wait_secs: i64, now_unix: i64) -> Result<(), String> {
        let next_run = now_unix.saturating_add(wait_secs.max(0));
        self.lock()?.execute(
            "UPDATE r2r_jobs SET status = 'pending', run_at = ?1, last_error = ?2, updated_at = ?3 WHERE id = ?4",
            ::rusqlite::params![next_run, err, now_unix, job_id as i64],
        ).map_err(|e| format!("jobs retry: {e}"))?;
        Ok(())
    }
    pub fn mark_dead_with_dlq(&self, job_id: u64, err: &str, now_unix: i64) -> Result<(), String> {
        let conn = self.lock()?;
        conn.execute(
            "UPDATE r2r_jobs SET status = 'dead', last_error = ?1, updated_at = ?2 WHERE id = ?3",
            ::rusqlite::params![err, now_unix, job_id as i64],
        ).map_err(|e| format!("jobs dead: {e}"))?;
        let (q, jn, pj, att): (String, String, String, i64) = conn.query_row(
            "SELECT queue, job_name, payload_json, attempts FROM r2r_jobs WHERE id = ?1",
            ::rusqlite::params![job_id as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ).map_err(|e| e.to_string())?;
        conn.execute(
            "INSERT INTO r2r_job_dead_letters (job_id, queue, job_name, payload_json, error, attempts, failed_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            ::rusqlite::params![job_id as i64, q, jn, pj, err, att, now_unix],
        ).map_err(|e| format!("dlq insert: {e}"))?;
        Ok(())
    }
    pub fn list_dead_letters(&self, limit: usize) -> Result<Vec<DeadLetterRecord>, String> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare("SELECT id, job_id, queue, job_name, payload_json, error, attempts, failed_at, requeued_at FROM r2r_job_dead_letters ORDER BY id DESC LIMIT ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = stmt.query(::rusqlite::params![limit as i64]).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(|e| e.to_string())? {
            out.push(DeadLetterRecord {
                id: r.get::<_, i64>(0).map_err(|e| e.to_string())? as u64,
                job_id: r.get::<_, i64>(1).map_err(|e| e.to_string())? as u64,
                queue: r.get(2).map_err(|e| e.to_string())?,
                job_name: r.get(3).map_err(|e| e.to_string())?,
                payload_json: r.get(4).map_err(|e| e.to_string())?,
                error: r.get(5).map_err(|e| e.to_string())?,
                attempts: r.get::<_, i64>(6).map_err(|e| e.to_string())? as u32,
                failed_at: r.get(7).map_err(|e| e.to_string())?,
                requeued_at: r.get(8).map_err(|e| e.to_string())?,
            });
        }
        Ok(out)
    }
    pub fn requeue_dead_letter(&self, dlq_id: u64) -> Result<Option<u64>, String> {
        let (q, jn, pj) = {
            let conn = self.lock()?;
            let mut stmt = conn.prepare("SELECT queue, job_name, payload_json FROM r2r_job_dead_letters WHERE id = ?1").map_err(|e| e.to_string())?;
            let mut rows = stmt.query(::rusqlite::params![dlq_id as i64]).map_err(|e| e.to_string())?;
            let Some(r) = rows.next().map_err(|e| e.to_string())? else { return Ok(None); };
            (r.get::<_, String>(0).map_err(|e| e.to_string())?, r.get::<_, String>(1).map_err(|e| e.to_string())?, r.get::<_, String>(2).map_err(|e| e.to_string())?)
        };
        let new_id = self.enqueue(&q, &jn, &pj, job_max_retries(&jn), 0)?;
        self.lock()?.execute("UPDATE r2r_job_dead_letters SET requeued_at = ?1 WHERE id = ?2", ::rusqlite::params![now_unix_secs(), dlq_id as i64]).map_err(|e| e.to_string())?;
        Ok(Some(new_id))
    }
    pub fn discard_dead_letter(&self, dlq_id: u64) -> Result<bool, String> {
        let n = self.lock()?.execute("DELETE FROM r2r_job_dead_letters WHERE id = ?1", ::rusqlite::params![dlq_id as i64]).map_err(|e| e.to_string())?;
        Ok(n > 0)
    }
    pub fn purge_dead_letters(&self) -> Result<u64, String> {
        let n = self.lock()?.execute("DELETE FROM r2r_job_dead_letters", []).map_err(|e| e.to_string())?;
        Ok(n as u64)
    }
}
"##;

const DLQ_SYNC_DISPATCH: &str = r##"#[allow(dead_code)]
impl DurableJobStore {
    pub fn dispatch_one(&self, queues: &[&str], handler: &dyn JobHandler, now_unix: i64) -> Result<Option<(u64, JobOutcome)>, String> {
        let Some(env) = self.claim_next(queues, now_unix)? else { return Ok(None); };
        let lock_key = job_concurrency_policy(&env.job_name)
            .map(|pol| (extract_concurrency_key(&env, pol.key), pol));
        if let Some((ref k, pol)) = lock_key {
            if !self.acquire_concurrency_lock(k, pol.limit, pol.duration_secs, env.id, now_unix)? {
                self.requeue_deferred(env.id, now_unix.saturating_add(1))?;
                return Ok(Some((env.id, JobOutcome::Deferred)));
            }
        }
        let res = handler.handle(&env);
        if let Some((ref k, _)) = lock_key {
            let _ = self.release_concurrency_lock(k, env.id);
        }
        match res {
            Ok(()) => {
                self.ack(env.id)?;
                if let Some(ref bid) = env.batch_id {
                    self.record_batch_job_outcome(bid, true)?;
                }
                Ok(Some((env.id, JobOutcome::Done)))
            }
            Err(err) => {
                let outcome = match evaluate_failure(&env.job_name, &err, env.attempts, env.max_retries, job_backoff_secs(&env.job_name)) {
                    FailureDecision::Discard { dlq } => {
                        self.mark_discarded(env.id, &err, dlq, now_unix)?;
                        if let Some(ref bid) = env.batch_id { self.record_batch_job_outcome(bid, false)?; }
                        JobOutcome::Discarded
                    }
                    FailureDecision::Retry { wait_secs } => {
                        self.retry_with_delay(env.id, &err, wait_secs, now_unix)?;
                        JobOutcome::Retried
                    }
                    FailureDecision::Dead => {
                        self.mark_dead_with_dlq(env.id, &err, now_unix)?;
                        if let Some(ref bid) = env.batch_id { self.record_batch_job_outcome(bid, false)?; }
                        JobOutcome::Dead
                    }
                };
                Ok(Some((env.id, outcome)))
            }
        }
    }
}

#[allow(dead_code)]
pub fn run_step<F>(store: &DurableJobStore, job_id: u64, step_name: &str, f: F) -> Result<(), String>
where
    F: FnOnce(&mut serde_json::Value) -> Result<(), String>,
{
    let mut cont = match store.load_checkpoint(job_id)? {
        Some(c) => c,
        None => JobContinuation::new()?,
    };
    if cont.completed_steps.iter().any(|s| s == step_name) {
        return Ok(());
    }
    cont.step = step_name.to_string();
    let res = f(&mut cont.cursor);
    if res.is_ok() {
        cont.completed_steps.push(step_name.to_string());
    }
    store.save_checkpoint(job_id, &cont)?;
    res
}
"##;

const DLQ_MEMORY_METHODS: &str = r##"#[allow(dead_code)]
impl DurableJobStore {
    pub fn enqueue_with_options(
        &self,
        queue: &str,
        job_name: &str,
        payload_json: &str,
        max_retries: u32,
        delay_secs: i64,
        priority: i32,
        batch_id: Option<&str>,
        concurrency_key: Option<&str>,
        traceparent: Option<&str>,
    ) -> Result<u64, String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        g.next_id += 1;
        let id = g.next_id;
        let run_at = now_unix_secs().saturating_add(delay_secs.max(0));
        g.rows.push((JobEnvelope {
            id, queue: queue.to_string(), job_name: job_name.to_string(),
            payload_json: payload_json.to_string(), status: JobStatus::Pending,
            attempts: 0, max_retries, last_error: None, traceparent: traceparent.map(str::to_string),
            priority, batch_id: batch_id.map(str::to_string), checkpoint_json: None,
            concurrency_key: concurrency_key.map(str::to_string),
        }, run_at));
        Ok(id)
    }
    pub fn acquire_concurrency_lock(&self, key: &str, limit: u32, duration_secs: u64, job_id: u64, now_unix: i64) -> Result<bool, String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        g.locks.retain(|_, exp| *exp > now_unix);
        if g.locks.contains_key(&(key.to_string(), job_id)) { return Ok(true); }
        let active = g.locks.keys().filter(|(k, _)| k == key).count();
        if (active as u32) < limit {
            g.locks.insert((key.to_string(), job_id), now_unix.saturating_add(duration_secs.max(1) as i64));
            Ok(true)
        } else { Ok(false) }
    }
    pub fn release_concurrency_lock(&self, key: &str, job_id: u64) -> Result<(), String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        g.locks.remove(&(key.to_string(), job_id));
        Ok(())
    }
    pub fn requeue_deferred(&self, job_id: u64, next_run_at: i64) -> Result<(), String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        if let Some((env, run_at)) = g.rows.iter_mut().find(|(e, _)| e.id == job_id) {
            env.status = JobStatus::Pending;
            env.attempts = env.attempts.saturating_sub(1);
            *run_at = next_run_at;
        }
        Ok(())
    }
    pub fn save_checkpoint(&self, job_id: u64, cont: &JobContinuation) -> Result<(), String> {
        let json = cont.to_checkpoint_json()?;
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        if let Some((env, _)) = g.rows.iter_mut().find(|(e, _)| e.id == job_id) {
            env.checkpoint_json = Some(json);
        }
        Ok(())
    }
    pub fn load_checkpoint(&self, job_id: u64) -> Result<Option<JobContinuation>, String> {
        let g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        let Some((env, _)) = g.rows.iter().find(|(e, _)| e.id == job_id) else { return Ok(None); };
        match env.checkpoint_json {
            None => Ok(None),
            Some(ref s) => Ok(Some(JobContinuation::from_checkpoint_json(s)?)),
        }
    }
    pub fn create_batch(&self, id: &str, name: &str, total_jobs: u64, on_complete_job: Option<&str>, on_success_job: Option<&str>, payload_json: &str) -> Result<SokuryuBatch, String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        let b = SokuryuBatch {
            id: id.to_string(), name: name.to_string(), total_jobs, completed_jobs: 0, failed_jobs: 0,
            status: "running".to_string(), on_complete_job: on_complete_job.map(str::to_string),
            on_success_job: on_success_job.map(str::to_string), payload_json: payload_json.to_string(),
            created_at: now_unix_secs(),
        };
        g.batches.insert(id.to_string(), b.clone());
        Ok(b)
    }
    pub fn enqueue_in_batch(&self, batch_id: &str, queue: &str, job_name: &str, payload_json: &str, max_retries: u32, delay_secs: i64) -> Result<u64, String> {
        self.enqueue_with_options(queue, job_name, payload_json, max_retries, delay_secs, job_priority(job_name), Some(batch_id), None, None)
    }
    pub fn get_batch(&self, batch_id: &str) -> Result<Option<SokuryuBatch>, String> {
        let g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        Ok(g.batches.get(batch_id).cloned())
    }
    pub fn record_batch_job_outcome(&self, batch_id: &str, succeeded: bool) -> Result<Option<SokuryuBatch>, String> {
        let (on_comp, on_succ, payload) = {
            let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
            let Some(b) = g.batches.get_mut(batch_id) else { return Ok(None); };
            if succeeded { b.completed_jobs += 1; } else { b.failed_jobs += 1; }
            if b.status == "running" && b.completed_jobs + b.failed_jobs >= b.total_jobs {
                b.status = if b.failed_jobs == 0 { "completed".to_string() } else { "completed_with_failures".to_string() };
                (b.on_complete_job.clone(), if b.failed_jobs == 0 { b.on_success_job.clone() } else { None }, b.payload_json.clone())
            } else { (None, None, String::new()) }
        };
        if let Some(cb) = on_comp { self.enqueue(job_queue_name(&cb), &cb, &payload, job_max_retries(&cb), 0)?; }
        if let Some(cb) = on_succ { self.enqueue(job_queue_name(&cb), &cb, &payload, job_max_retries(&cb), 0)?; }
        self.get_batch(batch_id)
    }
    pub fn mark_discarded(&self, job_id: u64, err: &str, record_dlq: bool, now_unix: i64) -> Result<(), String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        let mut dlq_item = None;
        if let Some((env, _)) = g.rows.iter_mut().find(|(e, _)| e.id == job_id) {
            env.status = JobStatus::Discarded;
            env.last_error = Some(err.to_string());
            if record_dlq {
                dlq_item = Some((env.queue.clone(), env.job_name.clone(), env.payload_json.clone(), env.attempts));
            }
        }
        if let Some((q, jn, pj, att)) = dlq_item {
            g.next_dlq_id += 1;
            let did = g.next_dlq_id;
            g.dead_letters.push(DeadLetterRecord { id: did, job_id, queue: q, job_name: jn, payload_json: pj, error: err.to_string(), attempts: att, failed_at: now_unix, requeued_at: None });
        }
        Ok(())
    }
    pub fn retry_with_delay(&self, job_id: u64, err: &str, wait_secs: i64, now_unix: i64) -> Result<(), String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        if let Some((env, run_at)) = g.rows.iter_mut().find(|(e, _)| e.id == job_id) {
            env.status = JobStatus::Pending;
            env.last_error = Some(err.to_string());
            *run_at = now_unix.saturating_add(wait_secs.max(0));
        }
        Ok(())
    }
    pub fn mark_dead_with_dlq(&self, job_id: u64, err: &str, now_unix: i64) -> Result<(), String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        let mut dlq_item = None;
        if let Some((env, _)) = g.rows.iter_mut().find(|(e, _)| e.id == job_id) {
            env.status = JobStatus::Dead;
            env.last_error = Some(err.to_string());
            dlq_item = Some((env.queue.clone(), env.job_name.clone(), env.payload_json.clone(), env.attempts));
        }
        if let Some((q, jn, pj, att)) = dlq_item {
            g.next_dlq_id += 1;
            let did = g.next_dlq_id;
            g.dead_letters.push(DeadLetterRecord { id: did, job_id, queue: q, job_name: jn, payload_json: pj, error: err.to_string(), attempts: att, failed_at: now_unix, requeued_at: None });
        }
        Ok(())
    }
    pub fn list_dead_letters(&self, limit: usize) -> Result<Vec<DeadLetterRecord>, String> {
        let g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        Ok(g.dead_letters.iter().rev().take(limit).cloned().collect())
    }
    pub fn requeue_dead_letter(&self, dlq_id: u64) -> Result<Option<u64>, String> {
        let info = {
            let g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
            g.dead_letters.iter().find(|d| d.id == dlq_id).map(|d| (d.queue.clone(), d.job_name.clone(), d.payload_json.clone()))
        };
        let Some((q, jn, pj)) = info else { return Ok(None); };
        let new_id = self.enqueue(&q, &jn, &pj, job_max_retries(&jn), 0)?;
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        if let Some(d) = g.dead_letters.iter_mut().find(|d| d.id == dlq_id) { d.requeued_at = Some(now_unix_secs()); }
        Ok(Some(new_id))
    }
    pub fn discard_dead_letter(&self, dlq_id: u64) -> Result<bool, String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        let before = g.dead_letters.len();
        g.dead_letters.retain(|d| d.id != dlq_id);
        Ok(g.dead_letters.len() < before)
    }
    pub fn purge_dead_letters(&self) -> Result<u64, String> {
        let mut g = self.inner.lock().map_err(|_| "jobs lock poisoned".to_string())?;
        let n = g.dead_letters.len() as u64;
        g.dead_letters.clear();
        Ok(n)
    }
}
"##;

/// Emit backend-specific continuation, batch, concurrency, and DLQ methods into \`src/jobs.rs\`.
pub(crate) fn emit_dlq_runtime(backend: JobsBackend, out: &mut String) {
    out.push_str(DLQ_SHARED_TYPES);
    match backend {
        JobsBackend::Memory => {
            out.push_str(DLQ_MEMORY_METHODS);
            out.push_str(DLQ_SYNC_DISPATCH);
        }
        JobsBackend::Sqlite => {
            out.push_str(DLQ_SQLITE_METHODS);
            out.push_str(DLQ_SYNC_DISPATCH);
        }
        JobsBackend::Mysql | JobsBackend::Postgres => {
            crate::emit_worker_postgres::emit_sqlx_dlq_methods(backend, out);
        }
    }
}
