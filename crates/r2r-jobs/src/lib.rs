#![forbid(unsafe_code)]

pub mod emit;
pub mod emit_cron;
pub mod emit_mail;
mod emit_mail_mime;
mod emit_worker_async;
pub mod emit_worker;
mod emit_worker_dlq;
mod emit_worker_postgres;
pub mod ir;
mod reader_body;
mod reader_clauses;
pub mod reader;
pub mod reflect;

pub use emit::{cargo_jobs_deps, emit_jobs_rs, emit_jobs_rs_with_otel, files as emit_files};
pub use ir::{
    ConcurrencyLimit, CronSpec, DiscardRule, JobArgSpec, JobSpec, JobsBackend, JobsIr,
    MailAttachmentSpec, MailSpec, MailTransport, MailerPreviewSpec, MailerSpec, RetryRule,
    DEFAULT_BACKOFF_SECS, DEFAULT_QUEUE, DEFAULT_RETRIES, MAX_BACKOFF_SECS, MAX_RETRIES,
    MIN_BACKOFF_SECS,
};
pub use reader::{
    parse_cron_call, parse_job_call, parse_mailer_call, read, validate_cron_schedule,
    validate_jobs_ir,
};
pub use reflect::build_reflection;

use r2r_core::{CompileError, Domain, Profiler, ReflectionTable};
use std::collections::BTreeMap;

/// Parse and semantically validate a background jobs specification (`jobs "..." do ... end`).
pub fn compile(path: &str, source: &str) -> Result<JobsIr, CompileError> {
    reader::read(path, source)
}

/// Parse and validate a jobs specification while recording profiler phases.
pub fn compile_profiled(
    path: &str,
    source: &str,
    profiler: &mut Profiler,
) -> Result<JobsIr, CompileError> {
    profiler.time("parse_and_read", || reader::read(path, source))
}

/// Native Rust background jobs & mailers compiler domain (`jobs`).
#[derive(Debug, Default, Clone, Copy)]
pub struct JobsDomain;

impl Domain for JobsDomain {
    fn root_keyword(&self) -> &'static str {
        "jobs"
    }

    fn domain(&self) -> &'static str {
        "web"
    }

    fn name(&self) -> &'static str {
        "r2r-jobs"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        compile(path, source).map(|_| ())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let ir = compile(path, source)?;
        Ok(emit::files(&ir))
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let ir = compile_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || reflect::build_reflection(&ir));
        Ok(table)
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let ir = compile_profiled(path, source, profiler)?;
        let table = profiler.time("reflect", || reflect::build_reflection(&ir));
        let files = profiler.time("emit_code", || emit::files(&ir));
        Ok((table, files))
    }
}
