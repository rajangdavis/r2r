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
