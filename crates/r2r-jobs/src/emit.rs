use crate::emit_cron::emit_cron_runtime;
use crate::emit_mail::emit_mail_runtime;
use crate::emit_worker::{ddl_for_backend, emit_worker_runtime};
use crate::ir::{JobsBackend, JobsIr, MailTransport};
use r2r_core::emit_util::to_snake_case as to_snake;
use r2r_core::type_defs::{emit_newtype_rust, emit_tagged_enum_rust};
use std::collections::BTreeMap;
use std::fmt::Write as _;

pub(crate) fn to_pascal(s: &str) -> String {
    s.split('_')
        .filter(|p| !p.is_empty())
        .map(|part| {
            let mut c = part.chars();
            match c.next() {
                None => String::new(),
                Some(f) => f.to_ascii_uppercase().to_string() + c.as_str(),
            }
        })
        .collect()
}

fn sanitize_crate_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('_');
        }
    }
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) {
        format!("r2r_jobs_{out}")
    } else {
        out
    }
}

pub(crate) fn rust_str_lit(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| "\"\"".to_string())
}

/// Return external Cargo dependencies required by `emit_jobs_rs(ir)`.
pub fn cargo_jobs_deps(ir: &JobsIr) -> Vec<(&'static str, &'static str)> {
    let mut deps = vec![
        (
            "tokio",
            r#"{ version = "1", features = ["macros", "net", "rt-multi-thread", "signal", "sync", "time", "io-util"] }"#,
        ),
        ("zeroize", r#""1""#),
    ];
    match ir.backend {
        JobsBackend::Sqlite => deps.push((
            "rusqlite",
            r#"{ version = "0.42", features = ["bundled"] }"#,
        )),
        JobsBackend::Mysql => deps.push((
            "sqlx",
            r#"{ version = "0.9", default-features = false, features = ["mysql", "runtime-tokio", "tls-rustls-ring-webpki"] }"#,
        )),
        JobsBackend::Postgres => deps.push((
            "sqlx",
            r#"{ version = "0.9", default-features = false, features = ["postgres", "runtime-tokio", "tls-rustls-ring-webpki"] }"#,
        )),
        JobsBackend::Memory => {}
    }
    deps
}

const JOBS_CORE_TYPES: &str = r#"#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum JobStatus {
    Pending,
    Running,
    Done,
    Dead,
    Discarded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(dead_code)]
pub struct JobEnvelope {
    pub id: u64,
    pub queue: String,
    pub job_name: String,
    pub payload_json: String,
    pub status: JobStatus,
    pub attempts: u32,
    pub max_retries: u32,
    pub last_error: Option<String>,
    #[serde(default)]
    pub traceparent: Option<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub batch_id: Option<String>,
    #[serde(default)]
    pub checkpoint_json: Option<String>,
    #[serde(default)]
    pub concurrency_key: Option<String>,
}

#[derive(Debug, Default, Clone)]
#[allow(dead_code)]
pub struct JobQueue {
    next_id: u64,
    items: VecDeque<JobEnvelope>,
}

#[allow(dead_code)]
impl JobQueue {
    pub fn new() -> Self { Self::default() }
    pub fn enqueue(&mut self, queue: &str, job_name: &str, payload_json: String, max_retries: u32) -> u64 {
        self.enqueue_with_traceparent(queue, job_name, payload_json, max_retries, None)
    }
    pub fn enqueue_with_traceparent(&mut self, queue: &str, job_name: &str, payload_json: String, max_retries: u32, traceparent: Option<String>) -> u64 {
        self.enqueue_with_priority(queue, job_name, payload_json, max_retries, 0, traceparent)
    }
    pub fn enqueue_with_priority(&mut self, queue: &str, job_name: &str, payload_json: String, max_retries: u32, priority: i32, traceparent: Option<String>) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        self.items.push_back(JobEnvelope {
            id, queue: queue.to_string(), job_name: job_name.to_string(),
            payload_json, status: JobStatus::Pending, attempts: 0, max_retries, last_error: None,
            traceparent, priority, batch_id: None, checkpoint_json: None, concurrency_key: None,
        });
        id
    }
    pub fn dequeue(&mut self, queue: Option<&str>) -> Option<JobEnvelope> {
        let mut best: Option<usize> = None;
        for (i, e) in self.items.iter().enumerate() {
            if e.status == JobStatus::Pending && queue.map_or(true, |q| e.queue == q) {
                let better = match best {
                    None => true,
                    Some(b) => (e.priority, e.id) < (self.items[b].priority, self.items[b].id),
                };
                if better { best = Some(i); }
            }
        }
        let idx = best?;
        let mut env = self.items.remove(idx)?;
        env.status = JobStatus::Running;
        env.attempts += 1;
        Some(env)
    }
    pub fn dispatch_next<F>(&mut self, queue: Option<&str>, mut worker: F) -> Option<JobEnvelope>
    where F: FnMut(&JobEnvelope) -> Result<(), String> {
        let mut env = self.dequeue(queue)?;
        match worker(&env) {
            Ok(()) => { env.status = JobStatus::Done; }
            Err(err) => {
                env.last_error = Some(err);
                if env.attempts <= env.max_retries {
                    env.status = JobStatus::Pending;
                    self.items.push_back(env.clone());
                } else {
                    env.status = JobStatus::Dead;
                }
            }
        }
        Some(env)
    }
    pub fn counts(&self) -> (u64, u64, u64, u64) {
        let (mut p, mut r, mut d, mut x) = (0u64, 0u64, 0u64, 0u64);
        for env in &self.items {
            match env.status {
                JobStatus::Pending => p += 1,
                JobStatus::Running => r += 1,
                JobStatus::Done => d += 1,
                JobStatus::Dead | JobStatus::Discarded => x += 1,
            }
        }
        (p, r, d, x)
    }
    pub fn len(&self) -> usize { self.items.len() }
    pub fn is_empty(&self) -> bool { self.items.is_empty() }
}

"#;

/// Emit `src/jobs.rs` containing job payload structs, `JobEnvelope`, `R2R_JOBS_DDL`,
/// in-memory `JobQueue`, durable `DurableJobStore` + async worker loop, UTC 5-field
/// `CronExpr`/`CronRunner`, and mailer runtime (`DevMailInbox`, `SharedMailInbox`, SMTP).
pub fn emit_jobs_rs(ir: &JobsIr) -> String {
    emit_jobs_rs_with_otel(ir, false)
}

/// Emit `src/jobs.rs`, optionally propagating W3C `traceparent` across durable job
/// enqueue/dequeue boundaries and recording `job.process` CONSUMER spans via `crate::otel`.
pub fn emit_jobs_rs_with_otel(ir: &JobsIr, enable_otel: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-jobs for unit `{}`.", ir.name);
    let _ = writeln!(out, "use serde::{{Deserialize, Serialize}};");
    let _ = writeln!(out, "use std::collections::VecDeque;");
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub const JOBS_BACKEND: &str = {};", rust_str_lit(ir.backend.as_str()));
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub const MAIL_TRANSPORT: &str = {};", rust_str_lit(ir.mail_transport.as_str()));
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub const R2R_JOBS_DDL: &str = {};", rust_str_lit(ddl_for_backend(ir.backend)));
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "pub const DEV_INBOX_LIMIT: usize = 200;");
    let _ = writeln!(out);
    out.push_str(JOBS_CORE_TYPES);

    for job in &ir.jobs {
        let snake = to_snake(&job.name);
        let upper = snake.to_ascii_uppercase();
        let derive = if job.contains_f64() {
            "#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]"
        } else {
            "#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]"
        };
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub const JOB_{upper}_QUEUE: &str = {};", rust_str_lit(&job.queue));
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub const JOB_{upper}_MAX_RETRIES: u32 = {};", job.retries);
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub const JOB_{upper}_BACKOFF_SECS: u64 = {};", job.backoff_secs);
        let _ = writeln!(out, "{derive}");
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub struct JobArgs{} {{", job.name);
        for a in &job.args {
            let _ = writeln!(out, "    pub {}: {},", a.name, a.ty.as_rust());
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out, "#[allow(dead_code)]");
        let _ = writeln!(out, "pub fn r2r_job_enqueue_{snake}(queue: &mut JobQueue, args: &JobArgs{}) -> Result<u64, String> {{", job.name);
        let _ = writeln!(out, "    let payload = serde_json::to_string(args).map_err(|e| e.to_string())?;");
        let _ = writeln!(out, "    Ok(queue.enqueue(JOB_{upper}_QUEUE, {}, payload, JOB_{upper}_MAX_RETRIES))", rust_str_lit(&job.name));
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    emit_worker_runtime(ir, enable_otel, &mut out);
    emit_cron_runtime(ir, &mut out);
    emit_mail_runtime(ir, &mut out);

    out
}

/// Emit complete Cargo crate files (`Cargo.toml`, `src/lib.rs`, `src/jobs.rs`) for `ir`.
pub fn files(ir: &JobsIr) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let pkg_name = sanitize_crate_name(&ir.name);
    let mut cargo = format!(
        "[package]\nname = \"{pkg_name}\"\nversion = \"{}\"\nedition = \"2021\"\n\n[dependencies]\nserde = {{ version = \"1\", features = [\"derive\"] }}\nserde_json = \"1\"\n",
        ir.version
    );
    for (dep, spec) in cargo_jobs_deps(ir) {
        let _ = writeln!(cargo, "{dep} = {spec}");
    }
    if ir.mail_transport == MailTransport::Lettre {
        let _ = writeln!(cargo, "\n[features]\nlettre = []");
    }
    let mut lib_rs = String::new();
    let _ = writeln!(lib_rs, "// Generated by r2r-jobs for unit `{}`.", ir.name);
    let _ = writeln!(lib_rs, "pub mod jobs;");
    let _ = writeln!(lib_rs, "pub use jobs::*;");
    for te in &ir.tagged_enums {
        let _ = writeln!(lib_rs);
        let _ = writeln!(lib_rs, "{}", emit_tagged_enum_rust(te));
    }
    for nt in &ir.newtypes {
        let _ = writeln!(lib_rs);
        let _ = writeln!(lib_rs, "{}", emit_newtype_rust(nt));
    }
    map.insert("Cargo.toml".to_string(), cargo);
    map.insert("src/lib.rs".to_string(), lib_rs);
    map.insert("src/jobs.rs".to_string(), emit_jobs_rs(ir));
    map
}
