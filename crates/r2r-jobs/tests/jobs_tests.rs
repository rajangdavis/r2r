use r2r_core::{CompilePolicy, Domain, Effect, InvariantSuite, Profiler};
use r2r_jobs::{JobsBackend, JobsDomain};

const SQLITE_JOBS_DSL: &str = r##"jobs "notify", version: "0.1.0" do
  set :rust, :none
  set :fips, :strict
  set :pqc, :off
  set :backend, :sqlite

  job :SendWelcome, queue: :mailers, retries: 3, effects: %i[io db_write] do
    arg :user_id, :i64
    arg :email, :string
  end

  mailer :UserMailer, from: "noreply@example.com" do
    mail :welcome, subject: "Welcome!" do
      arg :to, :string
      arg :name, :string
    end
  end
end
"##;

#[test]
fn compiles_sqlite_jobs_and_mailers_with_trademark_clean_output() {
    let domain = JobsDomain;
    assert_eq!(domain.root_keyword(), "jobs");
    assert_eq!(domain.domain(), "web");
    assert_eq!(domain.name(), "r2r-jobs");

    let mut profiler = Profiler::new("notify.rbst", SQLITE_JOBS_DSL.len());
    let (table, files) = domain
        .compile_emit("notify.rbst", SQLITE_JOBS_DSL, &mut profiler)
        .expect("sqlite jobs dsl must compile");

    assert_eq!(table.compiler, "r2r-jobs");
    assert_eq!(table.domain, "web");
    assert_eq!(table.unit_name, "notify");
    assert!(table.pure_dsl);
    assert!(table.fips_strict);
    assert!(!table.schema_fp.is_empty());

    let job_ep = table.entrypoints.iter().find(|e| e.name == "SendWelcome").unwrap();
    assert_eq!(job_ep.kind, "job");
    assert!(job_ep.effects.contains(&Effect::Io));
    assert!(job_ep.effects.contains(&Effect::DbWrite));

    let mail_ep = table.entrypoints.iter().find(|e| e.name == "UserMailer::welcome").unwrap();
    assert_eq!(mail_ep.kind, "mail");
    assert_eq!(mail_ep.effects, vec![Effect::Io]);

    assert!(files.contains_key("Cargo.toml"));
    assert!(files.contains_key("src/lib.rs"));
    let jobs_rs = files.get("src/jobs.rs").expect("src/jobs.rs emitted");
    assert!(jobs_rs.contains("pub const R2R_JOBS_DDL"));
    assert!(jobs_rs.contains("CREATE TABLE IF NOT EXISTS r2r_jobs"));
    assert!(jobs_rs.contains("pub struct JobArgsSendWelcome"));
    assert!(jobs_rs.contains("pub struct JobEnvelope"));
    assert!(jobs_rs.contains("pub struct DevMailInbox"));
    assert!(jobs_rs.contains("pub struct UserMailerWelcomeArgs"));

    for (path, content) in &files {
        assert!(!content.to_ascii_lowercase().contains("rrails"), "emitted {path} must not contain legacy prefix");
    }

    InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .expect("universal invariants must pass");
}

#[test]
fn supports_mysql_and_memory_backends() {
    let mysql_src = r##"jobs "billing_jobs" do
  set :backend, :mysql
  job :ChargeCard, queue: :billing, retries: 5 do
    arg :amount, :f64
    arg :retryable, :bool
  end
end
"##;
    let ir = r2r_jobs::compile("billing.rbst", mysql_src).expect("mysql jobs compile");
    assert_eq!(ir.backend, JobsBackend::Mysql);
    let emitted = r2r_jobs::emit_jobs_rs(&ir);
    assert!(emitted.contains("BIGINT AUTO_INCREMENT PRIMARY KEY"));
    assert!(emitted.contains("JOBS_BACKEND: &str = \"mysql\""));
    assert!(!emitted.to_ascii_lowercase().contains("rrails"));

    let mem_src = r##"jobs "mem_jobs" do
  set :backend, :memory
  job :Ping do
    arg :label, :string
  end
end
"##;
    let mem_ir = r2r_jobs::compile("mem.rbst", mem_src).expect("memory jobs compile");
    assert_eq!(mem_ir.backend, JobsBackend::Memory);
}

#[test]
fn refuses_retry_ceiling_exceeded() {
    let bad = r##"jobs "bad_retry" do
  job :TooMany, retries: 51 do
    arg :id, :i64
  end
end
"##;
    let err = r2r_jobs::compile("bad_retry.rbst", bad).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-JOBS-RETRIES"));
}

#[test]
fn refuses_rust_keywords_and_unsupported_arg_types() {
    let kw_arg = r##"jobs "bad_kw" do
  job :GoodName do
    arg :match, :string
  end
end
"##;
    let err = r2r_jobs::compile("bad_kw.rbst", kw_arg).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-JOBS-ARG"));

    let bad_ty = r##"jobs "bad_ty" do
  job :GoodName do
    arg :count, :i32
  end
end
"##;
    let err2 = r2r_jobs::compile("bad_ty.rbst", bad_ty).unwrap_err();
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-JOBS-ARG-TYPE"));
}

#[test]
fn refuses_duplicate_jobs_and_duplicate_args() {
    let dup_job = r##"jobs "dup" do
  job :SendWelcome do
    arg :id, :i64
  end
  job :SendWelcome do
    arg :id, :i64
  end
end
"##;
    let err = r2r_jobs::compile("dup.rbst", dup_job).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-JOBS-DUP"));

    let dup_arg = r##"jobs "dup_arg" do
  job :SendWelcome do
    arg :id, :i64
    arg :id, :string
  end
end
"##;
    let err2 = r2r_jobs::compile("dup_arg.rbst", dup_arg).unwrap_err();
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-JOBS-DUP-ARG"));
}

#[test]
fn supports_lang2_enum_newtype_and_budget() {
    let src = r##"jobs "lang2_jobs", version: "0.2.0" do
  enum :Priority do
    variant :Low
    variant :Urgent, :i64
  end
  newtype :QueueTag, :string, non_empty: true, max_length: 32
  budget max_binary_kb: 4096, max_rss_mb: 64, max_p99_ms: 50
  job :ProcessBatch, queue: :batches, retries: 2 do
    arg :batch_id, :i64
  end
end
"##;
    let domain = JobsDomain;
    let mut profiler = Profiler::new("lang2_jobs.rbst", src.len());
    let (table, files) = domain.compile_emit("lang2_jobs.rbst", src, &mut profiler).unwrap();
    assert!(table.types.iter().any(|t| t.name == "Priority" && t.kind == "enum"));
    assert!(table.types.iter().any(|t| t.name == "QueueTag" && t.kind == "newtype"));
    assert!(table.resource_budget.is_some());
    let lib_rs = files.get("src/lib.rs").unwrap();
    assert!(lib_rs.contains("pub enum Priority"));
    assert!(lib_rs.contains("pub struct QueueTag"));
    InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .expect("lang2 jobs unit passes universal invariants");
}

#[test]
fn compiles_crons_backoff_body_and_durable_sqlite_runtime() {
    let src = r##"jobs "sokuryu_app", version: "0.3.0" do
  set :rust, :none
  set :backend, :sqlite
  set :mail_transport, :smtp

  job :CleanupJob, queue: :maintenance, retries: 5, backoff: 15 do
    arg :older_than_days, :i64
  end

  cron :NightlyCleanup, schedule: "0 3 * * *", job: :CleanupJob, payload: '{"older_than_days":30}'
  cron :FrequentCheck, schedule: "*/15 9-17 * * 1-5", job: :CleanupJob

  mailer :OpsMailer, from: "ops@example.com" do
    mail :digest, subject: "Nightly Digest", body: "<h1>Hello {name}</h1><p>Done: {count}</p>" do
      arg :to, :string
      arg :name, :string
      arg :count, :i64
    end
  end
end
"##;
    let domain = JobsDomain;
    let mut profiler = Profiler::new("sokuryu_app.rbst", src.len());
    let (table, files) = domain
        .compile_emit("sokuryu_app.rbst", src, &mut profiler)
        .expect("sokuryu jobs with cron + smtp + body must compile");

    // Reflection records crons and mail transport.
    let cron_ep = table.entrypoints.iter().find(|e| e.name == "NightlyCleanup").expect("cron reflected");
    assert_eq!(cron_ep.kind, "cron");
    assert!(cron_ep.return_type.contains("0 3 * * *"));
    assert!(cron_ep.return_type.contains("CleanupJob"));
    let mt_ty = table.types.iter().find(|t| t.kind == "mail_transport").expect("mail_transport reflected");
    assert_eq!(mt_ty.fields[0].dsl_type, "smtp");

    let jobs_rs = files.get("src/jobs.rs").expect("src/jobs.rs emitted");
    assert!(jobs_rs.contains("pub const MAIL_TRANSPORT: &str = \"smtp\";"));
    assert!(jobs_rs.contains("pub const JOB_CLEANUP_JOB_BACKOFF_SECS: u64 = 15;"));
    assert!(jobs_rs.contains("CREATE TABLE IF NOT EXISTS r2r_cron_runs"));
    assert!(jobs_rs.contains("pub struct DurableJobStore"));
    assert!(jobs_rs.contains("BEGIN IMMEDIATE"));
    assert!(jobs_rs.contains("pub fn spawn_worker_loop"));
    assert!(jobs_rs.contains("SOKURYU_JOB_POLL_MS"));
    assert!(jobs_rs.contains("pub const CRON_SCHEDULES"));
    assert!(jobs_rs.contains("NightlyCleanup"));
    assert!(jobs_rs.contains("pub struct CronExpr"));
    assert!(jobs_rs.contains("pub fn utc_parts_from_unix"));
    assert!(jobs_rs.contains("pub struct CronRunner"));
    assert!(jobs_rs.contains("pub fn spawn_cron_loop"));
    assert!(jobs_rs.contains("pub struct SharedMailInbox"));
    assert!(jobs_rs.contains("pub struct SmtpConfig"));
    assert!(jobs_rs.contains("pub async fn smtp_send_async"));
    assert!(jobs_rs.contains("pub fn r2r_base64_encode"));
    assert!(jobs_rs.contains("pub fn validate_smtp_header_value"));
    assert!(jobs_rs.contains("pub fn dot_stuff_smtp_body"));
    assert!(jobs_rs.contains("pub fn r2r_mail_deliver_shared_ops_mailer_digest"));
    assert!(jobs_rs.contains("<h1>Hello {name}</h1>"));
    assert!(!jobs_rs.contains("lettre"), "smtp transport must not emit lettre references");
    assert!(!jobs_rs.contains("unsafe"), "emitted jobs.rs must contain zero unsafe");
    assert!(!jobs_rs.to_ascii_lowercase().contains("rrails"), "emitted jobs.rs must not contain legacy prefix");

    let cargo = files.get("Cargo.toml").expect("Cargo.toml emitted");
    assert!(cargo.contains("rusqlite"));
    assert!(cargo.contains("tokio"));
    assert!(!cargo.contains("lettre"));

    InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .expect("sokuryu sqlite jobs unit passes universal invariants");
}

#[test]
fn emits_mysql_skip_locked_and_optional_lettre_shim() {
    let src = r##"jobs "mysql_mail" do
  set :backend, :mysql
  set :mail_transport, :lettre
  job :SyncInvoices, queue: :billing, retries: 4, backoff: 30 do
    arg :account_id, :i64
  end
  cron :HourlySync, schedule: "0 * * * *", job: :SyncInvoices
  mailer :BillingMailer, from: "billing@example.com" do
    mail :receipt, subject: "Receipt", body: "Thanks {name}" do
      arg :to, :string
      arg :name, :string
    end
  end
end
"##;
    let domain = JobsDomain;
    let mut profiler = Profiler::new("mysql_mail.rbst", src.len());
    let (table, files) = domain.compile_emit("mysql_mail.rbst", src, &mut profiler).unwrap();
    let jobs_rs = files.get("src/jobs.rs").unwrap();
    assert!(jobs_rs.contains("FOR UPDATE SKIP LOCKED"));
    assert!(jobs_rs.contains("INSERT IGNORE INTO r2r_cron_runs"));
    assert!(jobs_rs.contains("pub fn lettre_send"));
    assert!(jobs_rs.contains("MAIL_TRANSPORT: &str = \"lettre\""));
    assert!(!jobs_rs.contains("unsafe"));
    let cargo = files.get("Cargo.toml").unwrap();
    assert!(cargo.contains("sqlx"));
    assert!(cargo.contains("[features]"));
    InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .expect("mysql lettre jobs unit passes universal invariants");
}

#[test]
fn refuses_invalid_cron_schedules_and_unknown_job_refs() {
    // Wrong field count.
    let bad_fields = r##"jobs "bad_cron" do
  job :Cleanup do end
  cron :Bad, schedule: "0 3 * *", job: :Cleanup
end
"##;
    let err = r2r_jobs::compile("bad_cron.rbst", bad_fields).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-CRON-SCHEDULE"));
    assert_eq!(err.diagnostics[0].span.unwrap().line, 3);

    // Out-of-bounds hour & zero step.
    assert!(r2r_jobs::validate_cron_schedule("0 24 * * *").is_err());
    assert!(r2r_jobs::validate_cron_schedule("60 * * * *").is_err());
    assert!(r2r_jobs::validate_cron_schedule("* * 0 * *").is_err());
    assert!(r2r_jobs::validate_cron_schedule("* * * 13 *").is_err());
    assert!(r2r_jobs::validate_cron_schedule("* * * * 8").is_err());
    assert!(r2r_jobs::validate_cron_schedule("*/0 * * * *").is_err());
    assert!(r2r_jobs::validate_cron_schedule("10-5 * * * *").is_err());
    assert!(r2r_jobs::validate_cron_schedule("0 3 * * *").is_ok());
    assert!(r2r_jobs::validate_cron_schedule("*/15 9-17 1,15 1-12 0,7").is_ok());

    // Unknown job reference with line number.
    let unknown_job = r##"jobs "unknown_cron_job" do
  job :RealJob do end
  cron :GhostCron, schedule: "0 4 * * *", job: :MissingJob
end
"##;
    let err2 = r2r_jobs::compile("unknown_cron_job.rbst", unknown_job).unwrap_err();
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-CRON-UNKNOWN-JOB"));
    assert_eq!(err2.diagnostics[0].span.unwrap().line, 3);

    // Invalid JSON payload.
    let bad_payload = r##"jobs "bad_payload" do
  job :RealJob do end
  cron :BadJson, schedule: "0 4 * * *", job: :RealJob, payload: "{not json}"
end
"##;
    let err3 = r2r_jobs::compile("bad_payload.rbst", bad_payload).unwrap_err();
    assert_eq!(err3.diagnostics[0].code.as_deref(), Some("E-CRON-PAYLOAD"));
}

#[test]
fn refuses_invalid_backoff_and_mail_transport() {
    let bad_backoff = r##"jobs "bad_backoff" do
  job :TooFast, backoff: 0 do end
end
"##;
    let err = r2r_jobs::compile("bad_backoff.rbst", bad_backoff).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-JOBS-BACKOFF"));

    let bad_backoff_hi = r##"jobs "bad_backoff_hi" do
  job :TooSlow, backoff: 86401 do end
end
"##;
    let err2 = r2r_jobs::compile("bad_backoff_hi.rbst", bad_backoff_hi).unwrap_err();
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-JOBS-BACKOFF"));

    let bad_transport = r##"jobs "bad_transport" do
  set :mail_transport, :carrier_pigeon
end
"##;
    let err3 = r2r_jobs::compile("bad_transport.rbst", bad_transport).unwrap_err();
    assert_eq!(err3.diagnostics[0].code.as_deref(), Some("E-MAIL-TRANSPORT"));
}

#[test]
fn jobs_ir_new_helper_and_cargo_deps_work_across_backends() {
    let mut ir = r2r_jobs::JobsIr::new("demo", "demo.rbst");
    assert_eq!(ir.backend, JobsBackend::Memory);
    assert_eq!(ir.mail_transport, r2r_jobs::MailTransport::Dev);
    assert!(ir.crons.is_empty());
    let mem_deps = r2r_jobs::cargo_jobs_deps(&ir);
    assert_eq!(mem_deps.len(), 2);
    assert_eq!(mem_deps[0].0, "tokio");
    assert_eq!(mem_deps[1].0, "zeroize");

    ir.backend = JobsBackend::Sqlite;
    assert!(r2r_jobs::cargo_jobs_deps(&ir).iter().any(|(k, _)| *k == "rusqlite"));

    ir.backend = JobsBackend::Mysql;
    assert!(r2r_jobs::cargo_jobs_deps(&ir).iter().any(|(k, _)| *k == "sqlx"));
}

#[test]
fn emit_jobs_rs_with_otel_propagates_traceparent_and_records_consumer_spans() {
    for (backend, expected_col) in [
        (JobsBackend::Sqlite, "traceparent TEXT"),
        (JobsBackend::Mysql, "traceparent VARCHAR(128) NULL"),
        (JobsBackend::Memory, "traceparent TEXT"),
    ] {
        let mut ir = r2r_jobs::compile("notify_otel.rbst", SQLITE_JOBS_DSL).unwrap();
        ir.backend = backend;

        // Default emit_jobs_rs (enable_otel = false): has traceparent field/DDL, zero crate::otel:: calls.
        let plain = r2r_jobs::emit_jobs_rs(&ir);
        assert!(!plain.contains("unsafe"));
        assert!(!plain.contains("crate::otel::"), "{backend:?} plain emit must not call crate::otel");
        assert!(plain.contains("pub traceparent: Option<String>"));
        assert!(plain.contains("pub fn enqueue_with_traceparent(") || plain.contains("pub async fn enqueue_with_traceparent("));
        assert!(plain.contains(expected_col));

        // OTel-enabled emit_jobs_rs_with_otel(ir, true): propagates traceparent and emits CONSUMER spans.
        let otel = r2r_jobs::emit_jobs_rs_with_otel(&ir, true);
        assert!(!otel.contains("unsafe"));
        assert!(otel.contains("crate::otel::current_traceparent()"));
        assert!(otel.contains("crate::otel::parse_traceparent"));
        assert!(otel.contains("crate::otel::child_context("));
        assert!(otel.contains("crate::otel::new_root_context()"));
        assert!(otel.contains("crate::otel::with_trace_context("));
        assert!(otel.contains("crate::otel::record_span_with_context("));
        assert!(otel.contains(r#""job.process", 5"#));
        assert!(otel.contains(r#"("messaging.system", "r2r-jobs")"#));
        assert!(otel.contains(r#"("messaging.destination.name", &env.queue)"#));
        assert!(otel.contains(r#"("r2r.job.name", &env.job_name)"#));
        assert!(otel.contains(r#"("r2r.job.id", &__id_str)"#));
        assert!(otel.contains(r#"("r2r.job.attempt", &__att_str)"#));
    }
}

#[test]
fn emits_postgres_backend_ddl_deps_skip_locked_and_otel() {
    let src = r##"jobs "pg_jobs" do
  set :backend, :postgres

  job :SyncLedger, queue: :billing, retries: 4, backoff: 30 do
    arg :account_id, :i64
  end

  cron :HourlyLedger, schedule: "0 * * * *", job: :SyncLedger

  mailer :LedgerMailer, from: "ledger@example.com" do
    mail :note, subject: "Note" do
      arg :to, :string
    end
  end
end
"##;
    let ir = r2r_jobs::compile("pg_jobs.rbst", src).expect("postgres jobs compile");
    assert_eq!(ir.backend, JobsBackend::Postgres);
    assert_eq!(ir.backend.as_str(), "postgres");
    assert_eq!(JobsBackend::from_dsl("postgres"), Some(JobsBackend::Postgres));

    let deps = r2r_jobs::cargo_jobs_deps(&ir);
    let (_, sqlx) = deps.iter().find(|(k, _)| *k == "sqlx").expect("sqlx dep");
    assert!(sqlx.contains("postgres"));
    assert!(sqlx.contains("runtime-tokio"));
    assert!(!sqlx.contains("mysql"));

    let plain = r2r_jobs::emit_jobs_rs(&ir);
    assert!(!plain.contains("unsafe"));
    assert!(plain.contains("JOBS_BACKEND: &str = \"postgres\""));
    assert!(plain.contains("id BIGSERIAL PRIMARY KEY"));
    assert!(plain.contains("traceparent VARCHAR(128) NULL"));
    assert!(plain.contains("CREATE INDEX IF NOT EXISTS idx_r2r_jobs_claim"));
    assert!(plain.contains("FOR UPDATE SKIP LOCKED"));
    assert!(plain.contains("::sqlx::PgPool"));
    assert!(plain.contains("pub async fn claim_next("));
    assert!(plain.contains("RETURNING id"));
    assert!(!plain.contains("crate::otel::"));
    // Worker loop and cron runner are async for Postgres.
    assert!(plain.contains("store.claim_next(&q_refs, now_unix_secs()).await"));
    assert!(plain.contains("store.record_cron_run(&cron_name, bucket, now).await"));
    assert!(plain.contains(
        "store.enqueue(job_queue_name(&job_name), &job_name, &payload_json, job_max_retries(&job_name), 0).await"
    ));

    let otel = r2r_jobs::emit_jobs_rs_with_otel(&ir, true);
    assert!(otel.contains("crate::otel::current_traceparent()"));
    assert!(otel.contains("crate::otel::with_trace_context("));
    assert!(otel.contains("crate::otel::record_span_with_context("));
    assert!(otel.contains("pub traceparent: Option<String>"));

    let domain = JobsDomain;
    let mut profiler = Profiler::new("pg_jobs.rbst", src.len());
    let (table, files) = domain.compile_emit("pg_jobs.rbst", src, &mut profiler).unwrap();
    InvariantSuite::default_universal()
        .run(&table, &files, &CompilePolicy::default())
        .expect("postgres jobs unit passes universal invariants");
}
