//! Executable-oracle Rails 8.1 conformance tests for Sokuryu Jobs & Sokuryu Mail.

use r2r_jobs::{emit_jobs_rs, JobsBackend};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

const SPEC_SRC: &str = r##"jobs "sokuryu_r4a_oracle" do
  set :backend, :sqlite
  set :mail_transport, :dev

  job :UrgentJob, priority: -5 do
    queue_as :urgent
    arg :id, :i64
  end

  job :NormalJob do
    priority 5
    arg :id, :i64
  end

  job :RetryJob, retries: 3, backoff: 2 do
    retry_on :TimeoutError, wait: 30, attempts: 3
    retry_on :RateLimitError, wait: :polynomially_longer, attempts: 4
    discard_on :RecordNotFound
    discard_on :CorruptPayload, dlq: true
    arg :id, :i64
  end

  job :TenantSyncJob do
    limits_concurrency to: 1, key: :account_id, duration: 10
    arg :account_id, :string
  end

  job :ImportJob do
    step :fetch_batch
    step :transform_batch
    step :finalize
    arg :batch, :i64
  end

  job :BatchWorkerJob do
    arg :n, :i64
  end

  job :BatchCompleteJob do
    arg :tag, :string
  end

  job :BatchSuccessJob do
    arg :tag, :string
  end

  mailer :UserMailer, from: "noreply@example.com" do
    mail :welcome, subject: "Welcome {name}", text: "Hello {name}", html: "<p>Hello {name}</p>" do
      arg :to, :string
      arg :name, :string
      attachment "guide.pdf", content_type: "application/pdf"
    end

    preview :welcome, to: "alice@example.com", name: "Alice"
  end
end"##;

fn error_code(source: &str) -> String {
    let err = r2r_jobs::compile("negative.rbst", source).expect_err("must be rejected");
    err.diagnostics[0].code.clone().unwrap_or_default()
}

fn find_rlibs(dep_dirs: &[PathBuf], crate_name: &str) -> Vec<PathBuf> {
    let prefix = format!("lib{crate_name}-");
    let mut matches: Vec<PathBuf> = Vec::new();
    for dir in dep_dirs {
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.filter_map(|e| e.ok()) {
                let p = entry.path();
                if p.extension().is_some_and(|e| e == "rlib")
                    && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with(&prefix))
                {
                    matches.push(p);
                }
            }
        }
    }
    matches.sort_by_key(|p| std::cmp::Reverse(fs::metadata(p).and_then(|m| m.modified()).ok()));
    matches
}

fn find_rlib_opt(dep_dirs: &[PathBuf], crate_name: &str) -> Option<PathBuf> {
    find_rlibs(dep_dirs, crate_name).into_iter().next()
}


fn run_emitted_oracle(tag: &str, backend: JobsBackend, main_rs: &str) {
    let mut ir = r2r_jobs::compile("oracle.rbst", SPEC_SRC).expect("oracle spec compiles");
    ir.backend = backend;
    let jobs_rs = emit_jobs_rs(&ir);

    let exe = std::env::current_exe().expect("current_exe");
    let mut dep_dirs: Vec<PathBuf> = Vec::new();
    if let Some(build_dir) = exe.ancestors().find(|a| a.file_name().is_some_and(|n| n == "build")) {
        if let Ok(crates) = fs::read_dir(build_dir) {
            for c in crates.filter_map(|e| e.ok()) {
                if let Ok(hashes) = fs::read_dir(c.path()) {
                    for h in hashes.filter_map(|e| e.ok()) {
                        let out = h.path().join("out");
                        if out.is_dir() {
                            dep_dirs.push(out);
                        }
                    }
                }
            }
        }
    }
    for a in exe.ancestors() {
        let d = a.join("deps");
        if d.is_dir() {
            dep_dirs.push(d);
        }
    }
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("r2r_r4a_oracle_{tag}_{}_{seq}", std::process::id()));
    let src = root.join("src");
    fs::create_dir_all(&src).expect("create src");
    fs::write(src.join("jobs.rs"), jobs_rs).expect("write jobs.rs");
    fs::write(src.join("otel.rs"), "#[allow(dead_code)] pub fn current_traceparent() -> Option<String> { None }\n").expect("write otel.rs");
    fs::write(src.join("main.rs"), main_rs).expect("write main.rs");

    let bin = root.join("oracle_bin");
    let mut cmd = Command::new("rustc");
    cmd.arg("--edition").arg("2021")
        .arg("-D").arg("warnings");
    for d in &dep_dirs {
        cmd.arg("-L").arg(format!("dependency={}", d.display()));
    }
    let tokio_stub = r#"pub struct Error;
impl std::fmt::Display for Error { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("io") } }
pub struct JoinHandle<T>(std::marker::PhantomData<T>);
pub fn spawn<F: std::future::Future<Output = ()>>(_f: F) -> JoinHandle<()> { JoinHandle(std::marker::PhantomData) }
pub mod task { pub use super::JoinHandle; }
pub mod time { pub async fn sleep(_d: std::time::Duration) {} }
pub mod sync { pub mod watch {
    pub struct Receiver<T>(T);
    impl<T> Receiver<T> {
        pub fn borrow(&mut self) -> &T { &self.0 }
        pub async fn changed(&mut self) -> Result<(), crate::Error> { Ok(()) }
    }
} }
pub mod io {
    use std::marker::PhantomData;
    pub trait AsyncBufRead {}
    impl<T: ?Sized> AsyncBufRead for T {}
    pub struct ReadLine<'a>(PhantomData<&'a mut String>);
    impl std::future::Future for ReadLine<'_> {
        type Output = Result<usize, crate::Error>;
        fn poll(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> { std::task::Poll::Ready(Ok(0)) }
    }
    pub trait AsyncBufReadExt { fn read_line<'a>(&'a mut self, buf: &'a mut String) -> ReadLine<'a>; }
    impl<T: ?Sized + AsyncBufRead> AsyncBufReadExt for T { fn read_line<'a>(&'a mut self, _b: &'a mut String) -> ReadLine<'a> { ReadLine(PhantomData) } }
    pub struct WriteAll<'a>(PhantomData<&'a [u8]>);
    impl std::future::Future for WriteAll<'_> {
        type Output = Result<(), crate::Error>;
        fn poll(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> { std::task::Poll::Ready(Ok(())) }
    }
    pub trait AsyncWriteExt { fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> WriteAll<'a>; }
    impl<T: ?Sized> AsyncWriteExt for T { fn write_all<'a>(&'a mut self, _b: &'a [u8]) -> WriteAll<'a> { WriteAll(PhantomData) } }
    pub struct BufReader<R>(R);
    impl<R> BufReader<R> { pub fn new(inner: R) -> Self { Self(inner) } }
}
pub mod net {
    pub struct TcpStream;
    pub struct ReadHalf;
    pub struct WriteHalf;
    impl TcpStream {
        pub async fn connect<A>(_a: A) -> Result<Self, crate::Error> { Ok(Self) }
        pub fn into_split(self) -> (ReadHalf, WriteHalf) { (ReadHalf, WriteHalf) }
    }
}
#[macro_export] macro_rules! select { ($($p:pat = $e:expr => $b:block)*) => {{ $( let _ = $e; )* }}; }"#;
    fs::write(src.join("tokio.rs"), tokio_stub).expect("write tokio stub");
    let tk = Command::new("rustc")
        .arg("--edition").arg("2021")
        .arg("--crate-type").arg("lib")
        .arg("--crate-name").arg("tokio")
        .arg("-A").arg("warnings")
        .arg("--out-dir").arg(&root)
        .arg(src.join("tokio.rs"))
        .output().expect("compile tokio stub");
    assert!(tk.status.success());
    cmd.arg("--extern").arg(format!("tokio={}", root.join("libtokio.rlib").display()));
    let zeroize_stub = r#"pub trait Zeroize { fn zeroize(&mut self); }
impl Zeroize for String { fn zeroize(&mut self) { self.clear(); } }
impl Zeroize for Vec<u8> { fn zeroize(&mut self) { self.clear(); } }
pub struct Zeroizing<T: Zeroize>(T);
impl<T: Zeroize> Zeroizing<T> { pub fn new(v: T) -> Self { Self(v) } }
impl<T: Zeroize> std::ops::Deref for Zeroizing<T> { type Target = T; fn deref(&self) -> &T { &self.0 } }
impl<T: Zeroize> std::ops::DerefMut for Zeroizing<T> { fn deref_mut(&mut self) -> &mut T { &mut self.0 } }
impl<T: Zeroize> Drop for Zeroizing<T> { fn drop(&mut self) { self.0.zeroize(); } }"#;
    fs::write(src.join("zeroize.rs"), zeroize_stub).expect("write zeroize stub");
    let zr = Command::new("rustc")
        .arg("--edition").arg("2021")
        .arg("--crate-type").arg("lib")
        .arg("--crate-name").arg("zeroize")
        .arg("-A").arg("warnings")
        .arg("--out-dir").arg(&root)
        .arg(src.join("zeroize.rs"))
        .output().expect("compile zeroize stub");
    assert!(zr.status.success());
    cmd.arg("--extern").arg(format!("zeroize={}", root.join("libzeroize.rlib").display()));
    let mut execute_bin = true;
    if backend == JobsBackend::Sqlite {
        if let Some(rsq) = find_rlib_opt(&dep_dirs, "rusqlite") {
            cmd.arg("--extern").arg(format!("rusqlite={}", rsq.display()));
        } else {
            execute_bin = false;
            let rsq_stub = r#"use std::fmt;
pub struct Error;
impl fmt::Display for Error { fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("e") } }
pub type Result<T> = std::result::Result<T, Error>;
#[macro_export] macro_rules! params { ($($e:expr),* $(,)?) => {{ $( let _ = &$e; )* }}; }
pub fn params_from_iter<I: IntoIterator<Item = T>, T>(iter: I) -> Vec<T> { iter.into_iter().collect() }
pub mod types { #[derive(Clone)] pub enum Value { Integer(i64), Real(f64), Text(String), Null } }
pub trait Params {}
impl Params for () {}
impl Params for Vec<types::Value> {}
impl Params for Vec<&types::Value> {}
impl<const N: usize> Params for [&str; N] {}
pub trait FromSql: Sized { fn stub() -> Self; }
impl FromSql for i64 { fn stub() -> Self { 0 } }
impl FromSql for String { fn stub() -> Self { String::new() } }
impl<T: FromSql> FromSql for Option<T> { fn stub() -> Self { None } }
pub trait RowIndex {}
impl RowIndex for usize {}
pub struct Row<'s>(std::marker::PhantomData<&'s ()>);
impl<'s> Row<'s> { pub fn get<I: RowIndex, T: FromSql>(&self, _i: I) -> Result<T> { Ok(T::stub()) } }
pub struct Rows<'s>(std::marker::PhantomData<&'s ()>);
impl<'s> Rows<'s> { pub fn next(&mut self) -> Result<Option<&'s Row<'s>>> { Ok(None) } }
pub struct Statement<'c>(std::marker::PhantomData<&'c ()>);
impl<'c> Statement<'c> { pub fn query<P: Params>(&mut self, _p: P) -> Result<Rows<'_>> { Ok(Rows(std::marker::PhantomData)) } }
pub struct Connection;
impl Connection {
    pub fn open_in_memory() -> Result<Self> { Ok(Self) }
    pub fn open<P: AsRef<std::path::Path>>(_p: P) -> Result<Self> { Ok(Self) }
    pub fn execute_batch(&self, _s: &str) -> Result<()> { Ok(()) }
    pub fn execute<P: Params>(&self, _s: &str, _p: P) -> Result<usize> { Ok(1) }
    pub fn last_insert_rowid(&self) -> i64 { 0 }
    pub fn prepare(&self, _s: &str) -> Result<Statement<'_>> { Ok(Statement(std::marker::PhantomData)) }
    pub fn query_row<T, P: Params, F: FnOnce(&Row<'_>) -> Result<T>>(&self, _s: &str, _p: P, f: F) -> Result<T> { f(&Row(std::marker::PhantomData)) }
}"#;
            fs::write(src.join("rusqlite.rs"), rsq_stub).expect("write rusqlite stub");
            let st = Command::new("rustc")
                .arg("--edition").arg("2021")
                .arg("--crate-type").arg("lib")
                .arg("--crate-name").arg("rusqlite")
                .arg("-A").arg("warnings")
                .arg("--out-dir").arg(&root)
                .arg(src.join("rusqlite.rs"))
                .output().expect("compile rusqlite stub");
            assert!(st.status.success());
            cmd.arg("--extern").arg(format!("rusqlite={}", root.join("librusqlite.rlib").display()));
        }
    }
    let serde_cands = find_rlibs(&dep_dirs, "serde");
    let serde_json_cands = find_rlibs(&dep_dirs, "serde_json");
    assert!(!serde_cands.is_empty() && !serde_json_cands.is_empty(), "missing serde/serde_json rlibs");
    let mut last_err = String::new();
    let mut ok = false;
    'cand: for s in &serde_cands {
        for sj in &serde_json_cands {
            let mut attempt = Command::new("rustc");
            attempt.args(cmd.get_args())
                .arg("--extern").arg(format!("serde={}", s.display()))
                .arg("--extern").arg(format!("serde_json={}", sj.display()))
                .arg("-o").arg(&bin).arg(src.join("main.rs"));
            let compiled = attempt.output().expect("run rustc");
            if compiled.status.success() { ok = true; break 'cand; }
            last_err = String::from_utf8_lossy(&compiled.stderr).into_owned();
        }
    }
    assert!(ok, "rustc failed for {tag}:\n{last_err}");

    if execute_bin {
        let ran = Command::new(&bin).output().expect("run oracle_bin");
        assert!(
            ran.status.success(),
            "oracle_bin failed for {tag}:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn parses_r4a_job_and_mailer_clauses_and_rejects_invalid() {
    let ir = r2r_jobs::compile("oracle.rbst", SPEC_SRC).expect("spec compiles");
    let urgent = ir.jobs.iter().find(|j| j.name == "UrgentJob").unwrap();
    assert_eq!(urgent.priority, -5);
    assert_eq!(urgent.queue, "urgent");

    let retry = ir.jobs.iter().find(|j| j.name == "RetryJob").unwrap();
    assert_eq!(retry.retry_on.len(), 2);
    assert_eq!(retry.retry_on[0].wait_secs, 30);
    assert!(!retry.retry_on[0].polynomial);
    assert!(retry.retry_on[1].polynomial);
    assert_eq!(retry.discard_on.len(), 2);
    assert!(retry.discard_on[1].dlq);

    let conc = ir.jobs.iter().find(|j| j.name == "TenantSyncJob").unwrap();
    let lim = conc.concurrency.as_ref().unwrap();
    assert_eq!((lim.limit, lim.key.as_str(), lim.duration_secs), (1, "account_id", 10));

    let imp = ir.jobs.iter().find(|j| j.name == "ImportJob").unwrap();
    assert_eq!(imp.steps, vec!["fetch_batch", "transform_batch", "finalize"]);

    let mailer = &ir.mailers[0];
    assert_eq!(mailer.mails[0].body, "Hello {name}");
    assert_eq!(mailer.mails[0].html_body.as_deref(), Some("<p>Hello {name}</p>"));
    assert_eq!(mailer.mails[0].attachments.len(), 1);
    assert_eq!(mailer.previews.len(), 1);

    assert_eq!(error_code(r##"jobs "bad" do
  job :BadConc do
    limits_concurrency to: 0, key: :account_id
  end
end"##), "E-JOBS-CONCURRENCY");

    assert_eq!(error_code(r##"jobs "bad" do
  job :BadStep do
    step :fetch
    step :fetch
  end
end"##), "E-JOBS-STEP");

    assert_eq!(error_code(r##"jobs "bad" do
  mailer :M, from: "a@b.com" do
    mail :hi, subject: "Hi"
    preview :missing, to: "x@y.com"
  end
end"##), "E-MAIL-PREVIEW");
}

#[test]
fn executes_rails_8_1_jobs_and_mail_oracle_on_memory_and_sqlite() {
    let main_rs = r##"mod jobs;
mod otel;
use jobs::*;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

fn b64_decode(input: &str) -> Vec<u8> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::new();
    for chunk in clean.chunks(4) {
        if chunk.len() < 4 { break; }
        let a = val(chunk[0]).unwrap();
        let b = val(chunk[1]).unwrap();
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2]).unwrap();
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3]).unwrap();
                out.push((c << 6) | d);
            }
        }
    }
    out
}

fn new_store() -> DurableJobStore {
    let _ = std::any::TypeId::of::<DurableJobStore>();
    #[allow(unused_variables)]
    let s = init_oracle_store();
    s
}

fn main() {
    let store = new_store();
    store.init_schema().unwrap();
    let now = now_unix_secs();

    let id_low = store.enqueue("default", "NormalJob", r#"{"id":1}"#, 3, 0).unwrap();
    let id_def = store.enqueue_with_options("default", "BatchWorkerJob", r#"{"n":2}"#, 3, 0, 0, None, None, None).unwrap();
    let id_high = store.enqueue("urgent", "UrgentJob", r#"{"id":3}"#, 3, 0).unwrap();
    let c1 = store.claim_next(&[], now).unwrap().unwrap();
    let c2 = store.claim_next(&[], now).unwrap().unwrap();
    let c3 = store.claim_next(&[], now).unwrap().unwrap();
    assert_eq!((c1.id, c2.id, c3.id), (id_high, id_def, id_low));
    store.ack(c1.id).unwrap();
    store.ack(c2.id).unwrap();
    store.ack(c3.id).unwrap();

    let id_delayed = store.enqueue("default", "NormalJob", r#"{"id":9}"#, 3, 60).unwrap();
    assert!(store.claim_next(&[], now).unwrap().is_none());
    let cd = store.claim_next(&[], now + 61).unwrap().unwrap();
    assert_eq!(cd.id, id_delayed);
    store.ack(cd.id).unwrap();

    assert_eq!(compute_polynomial_wait_secs(1), 3);
    assert_eq!(compute_polynomial_wait_secs(2), 18);
    assert_eq!(compute_polynomial_wait_secs(3), 83);

    let r_id = store.enqueue("default", "RetryJob", r#"{"id":4}"#, 3, 0).unwrap();
    let h_timeout = FnJobHandler(|_: &JobEnvelope| Err("TimeoutError: slow".to_string()));
    let (_, o1) = store.dispatch_one(&[], &h_timeout, now).unwrap().unwrap();
    assert_eq!(o1, JobOutcome::Retried);
    assert!(store.claim_next(&[], now + 10).unwrap().is_none());
    let (_, o2) = store.dispatch_one(&[], &h_timeout, now + 31).unwrap().unwrap();
    assert_eq!(o2, JobOutcome::Retried);
    let (_, o3) = store.dispatch_one(&[], &h_timeout, now + 62).unwrap().unwrap();
    assert_eq!(o3, JobOutcome::Dead);

    let d_id = store.enqueue("default", "RetryJob", r#"{"id":5}"#, 3, 0).unwrap();
    let h_disc = FnJobHandler(|_: &JobEnvelope| Err("RecordNotFound: gone".to_string()));
    let (did, od) = store.dispatch_one(&[], &h_disc, now + 100).unwrap().unwrap();
    assert_eq!((did, od), (d_id, JobOutcome::Discarded));

    let _dlq_disc_id = store.enqueue("default", "RetryJob", r#"{"id":6}"#, 3, 0).unwrap();
    let h_dlq_disc = FnJobHandler(|_: &JobEnvelope| Err("CorruptPayload: bad".to_string()));
    let (_, od2) = store.dispatch_one(&[], &h_dlq_disc, now + 100).unwrap().unwrap();
    assert_eq!(od2, JobOutcome::Discarded);

    let dlqs = store.list_dead_letters(10).unwrap();
    assert_eq!(dlqs.len(), 2);
    let req_id = store.requeue_dead_letter(dlqs[1].id).unwrap().unwrap();
    assert_ne!(req_id, r_id);
    let h_ok = FnJobHandler(|_: &JobEnvelope| Ok(()));
    let (done_id, odone) = store.dispatch_one(&[], &h_ok, now + 200).unwrap().unwrap();
    assert_eq!((done_id, odone), (req_id, JobOutcome::Done));
    assert!(store.discard_dead_letter(dlqs[0].id).unwrap());
    assert_eq!(store.purge_dead_letters().unwrap(), 1);

    let cj1 = store.enqueue("default", "TenantSyncJob", r#"{"account_id":"acc_1"}"#, 3, 0).unwrap();
    let cj2 = store.enqueue("default", "TenantSyncJob", r#"{"account_id":"acc_1"}"#, 3, 0).unwrap();
    let cj3 = store.enqueue("default", "TenantSyncJob", r#"{"account_id":"acc_2"}"#, 3, 0).unwrap();
    assert!(store.acquire_concurrency_lock("TenantSyncJob:acc_1", 1, 10, cj1, now).unwrap());
    assert!(!store.acquire_concurrency_lock("TenantSyncJob:acc_1", 1, 10, cj2, now).unwrap());
    assert!(store.acquire_concurrency_lock("TenantSyncJob:acc_2", 1, 10, cj3, now).unwrap());
    assert!(store.acquire_concurrency_lock("TenantSyncJob:acc_1", 1, 10, cj2, now + 11).unwrap());
    store.release_concurrency_lock("TenantSyncJob:acc_1", cj2).unwrap();
    store.release_concurrency_lock("TenantSyncJob:acc_2", cj3).unwrap();
    let _ = store.claim_next(&[], now).unwrap();
    let _ = store.claim_next(&[], now).unwrap();
    let _ = store.claim_next(&[], now).unwrap();
    store.ack(cj1).unwrap();
    store.ack(cj2).unwrap();
    store.ack(cj3).unwrap();

    let step1_runs = Arc::new(AtomicUsize::new(0));
    let cont_id = store.enqueue("default", "ImportJob", r#"{"batch":1}"#, 3, 0).unwrap();
    let s1 = step1_runs.clone();
    let st_crash = store.clone();
    let h_crash = FnJobHandler(move |env: &JobEnvelope| {
        let s1_inner = s1.clone();
        run_step(&st_crash, env.id, "fetch_batch", |cur| {
            s1_inner.fetch_add(1, Ordering::SeqCst);
            *cur = serde_json::json!({"idx": 10});
            Ok(())
        })?;
        run_step(&st_crash, env.id, "transform_batch", |cur| {
            *cur = serde_json::json!({"idx": 25});
            Err("TransientCrash: interrupted".to_string())
        })
    });
    let (_, co1) = store.dispatch_one(&[], &h_crash, now + 300).unwrap().unwrap();
    assert_eq!(co1, JobOutcome::Retried);
    let s1_b = step1_runs.clone();
    let seen_cursor = Arc::new(AtomicUsize::new(0));
    let sc_b = seen_cursor.clone();
    let st_resume = store.clone();
    let h_resume = FnJobHandler(move |env: &JobEnvelope| {
        let s1_inner = s1_b.clone();
        let sc_inner = sc_b.clone();
        run_step(&st_resume, env.id, "fetch_batch", |_| {
            s1_inner.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })?;
        run_step(&st_resume, env.id, "transform_batch", |cur| {
            sc_inner.store(cur.get("idx").and_then(|v| v.as_u64()).unwrap_or(0) as usize, Ordering::SeqCst);
            *cur = serde_json::json!({"idx": 50});
            Ok(())
        })?;
        run_step(&st_resume, env.id, "finalize", |_| Ok(()))
    });
    let (cid2, co2) = store.dispatch_one(&[], &h_resume, now + 400).unwrap().unwrap();
    assert_eq!((cid2, co2), (cont_id, JobOutcome::Done));
    assert_eq!(step1_runs.load(Ordering::SeqCst), 1);
    assert_eq!(seen_cursor.load(Ordering::SeqCst), 25);

    store.create_batch("b_ok", "AllPass", 2, Some("BatchCompleteJob"), Some("BatchSuccessJob"), r#"{"tag":"ok"}"#).unwrap();
    store.enqueue_in_batch("b_ok", "default", "BatchWorkerJob", r#"{"n":1}"#, 1, 0).unwrap();
    store.enqueue_in_batch("b_ok", "default", "BatchWorkerJob", r#"{"n":2}"#, 1, 0).unwrap();
    store.dispatch_one(&[], &h_ok, now + 500).unwrap();
    store.dispatch_one(&[], &h_ok, now + 500).unwrap();
    assert_eq!(store.get_batch("b_ok").unwrap().unwrap().status, "completed");
    let cb1 = store.claim_next(&[], now + 500).unwrap().unwrap();
    let cb2 = store.claim_next(&[], now + 500).unwrap().unwrap();
    assert_eq!((cb1.job_name.as_str(), cb2.job_name.as_str()), ("BatchCompleteJob", "BatchSuccessJob"));
    store.ack(cb1.id).unwrap();
    store.ack(cb2.id).unwrap();

    store.create_batch("b_fail", "PartialFail", 2, Some("BatchCompleteJob"), Some("BatchSuccessJob"), r#"{"tag":"fail"}"#).unwrap();
    store.enqueue_in_batch("b_fail", "default", "BatchWorkerJob", r#"{"n":1}"#, 1, 0).unwrap();
    store.enqueue_in_batch("b_fail", "default", "BatchWorkerJob", r#"{"n":2}"#, 0, 0).unwrap();
    store.dispatch_one(&[], &h_ok, now + 600).unwrap();
    let h_fail = FnJobHandler(|_: &JobEnvelope| Err("Boom: nope".to_string()));
    store.dispatch_one(&[], &h_fail, now + 600).unwrap();
    assert_eq!(store.get_batch("b_fail").unwrap().unwrap().status, "completed_with_failures");
    let cbf = store.claim_next(&[], now + 600).unwrap().unwrap();
    assert_eq!(cbf.job_name, "BatchCompleteJob");
    assert!(store.claim_next(&[], now + 600).unwrap().is_none());
    store.ack(cbf.id).unwrap();

    assert_eq!(registered_mail_previews().len(), 1);
    let mut mail = render_mail_preview("UserMailer", "welcome").unwrap();
    assert_eq!(mail.text_body, "Hello Alice");
    assert_eq!(mail.html_body, "<p>Hello Alice</p>");
    let payload_bytes: Vec<u8> = (0..120u8).collect();
    mail.attachments.push(MailAttachment {
        filename: "report.bin".to_string(),
        content_type: "application/octet-stream".to_string(),
        data: payload_bytes.clone(),
    });
    let mime = build_raw_mime(&mail).unwrap();
    let alt_pos = mime.find("multipart/alternative").unwrap();
    let txt_pos = mime.find("Content-Type: text/plain").unwrap();
    let html_pos = mime.find("Content-Type: text/html").unwrap();
    assert!(alt_pos < txt_pos && txt_pos < html_pos);
    let b64_marker = "Content-Transfer-Encoding: base64\r\n\r\n";
    let b64_start = mime.find(b64_marker).unwrap() + b64_marker.len();
    let b64_end = mime[b64_start..].find("\r\n--").unwrap() + b64_start;
    let b64_chunk = &mime[b64_start..b64_end];
    assert!(b64_chunk.split("\r\n").all(|line| line.len() <= 76));
    assert_eq!(b64_decode(b64_chunk), payload_bytes);

    let mut bad_mail = mail.clone();
    bad_mail.subject = "Evil\r\nBcc: attacker@evil.com".to_string();
    assert!(build_raw_mime(&bad_mail).is_err());
}
"##;

    let mem_main = format!(
        "{main_rs}\nfn init_oracle_store() -> DurableJobStore {{ DurableJobStore::new() }}\n"
    );
    run_emitted_oracle("memory", JobsBackend::Memory, &mem_main);

    let sq_main = format!(
        "{main_rs}\nfn init_oracle_store() -> DurableJobStore {{ DurableJobStore::open(\":memory:\").unwrap() }}\n"
    );
    run_emitted_oracle("sqlite", JobsBackend::Sqlite, &sq_main);
}
