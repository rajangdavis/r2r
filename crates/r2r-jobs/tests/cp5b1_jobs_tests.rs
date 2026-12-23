//! Job body parsing and async worker emission tests for the CP5b-1 wave.

use r2r_core::types::ScalarType;
use r2r_jobs::{emit_jobs_rs_with_otel, JobArgSpec, JobsBackend};
use std::fs;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

const BODYLESS: &str = r##"jobs "bodyless" do
  job :SendWelcome, queue: :mailers, retries: 3 do
    arg :user_id, :i64
  end
end"##;

const PERFORM: &str = r##"jobs "perform" do
  job :DeliverReceipt, queue: :mailers do
    arg :order_id, :i64
    perform do
      deliver(order_id)
    end
  end
end"##;

const RAILS: &str = r##"jobs "rails" do
  job :SendWelcome, queue: :mailers, args: { user_id: :i64, email: :string } do |user_id, email|
    deliver(user_id, email)
  end
end"##;

const ZERO_ARG: &str = r##"jobs "zero_arg" do
  job :Ping, args: {} do
    sweep_stale_rows
  end
end"##;

const RAW_BODY: &str = r##"jobs "raw_body" do
  job :Cleanup do
    cleanup_stale_rows
  end
end"##;

fn names(args: &[JobArgSpec]) -> Vec<String> {
    args.iter().map(|a| a.name.clone()).collect()
}

fn error_code(source: &str) -> String {
    let err = r2r_jobs::compile("negative.rbst", source).expect_err("must be rejected");
    err.diagnostics[0].code.clone().unwrap_or_default()
}

#[test]
fn parses_bodyless_arg_declarations_unchanged() {
    let ir = r2r_jobs::compile("bodyless.rbst", BODYLESS).expect("bodyless job compiles");
    let job = &ir.jobs[0];
    assert_eq!(names(&job.args), vec!["user_id"]);
    assert_eq!(job.args[0].ty, ScalarType::I64);
    assert_eq!(job.body_source, None);
    assert!(job.body_params.is_empty());
}

#[test]
fn parses_arg_declarations_with_perform_block() {
    let ir = r2r_jobs::compile("perform.rbst", PERFORM).expect("perform job compiles");
    let job = &ir.jobs[0];
    assert_eq!(names(&job.args), vec!["order_id"]);
    let body = job.body_source.as_deref().expect("perform body");
    assert!(body.contains("deliver(order_id)"), "body was {body:?}");
    assert!(!body.contains("arg "), "body must exclude arg declarations");
    assert_eq!(job.body_params, vec!["order_id"]);
}

#[test]
fn parses_rails_args_hash_with_block_parameters() {
    let ir = r2r_jobs::compile("rails.rbst", RAILS).expect("rails job compiles");
    let job = &ir.jobs[0];
    assert_eq!(names(&job.args), vec!["user_id", "email"]);
    assert_eq!(job.args[0].ty, ScalarType::I64);
    assert_eq!(job.args[1].ty, ScalarType::String);
    let body = job.body_source.as_deref().expect("rails body");
    assert!(body.contains("deliver(user_id, email)"), "body was {body:?}");
    assert!(!body.contains("args:"), "body must exclude the args hash");
    assert_eq!(job.body_params, vec!["user_id", "email"]);
}

#[test]
fn parses_zero_arg_executable_bodies() {
    let hash_ir = r2r_jobs::compile("zero_arg.rbst", ZERO_ARG).expect("empty args hash compiles");
    let hash_job = &hash_ir.jobs[0];
    assert!(hash_job.args.is_empty());
    assert_eq!(hash_job.body_source.as_deref(), Some("sweep_stale_rows"));
    assert!(hash_job.body_params.is_empty());

    let raw_ir = r2r_jobs::compile("raw_body.rbst", RAW_BODY).expect("raw body compiles");
    let raw_job = &raw_ir.jobs[0];
    assert!(raw_job.args.is_empty());
    assert_eq!(raw_job.body_source.as_deref(), Some("cleanup_stale_rows"));
}

#[test]
fn rejects_undeclared_and_duplicate_args_and_mixed_forms() {
    let undeclared = r##"jobs "undeclared" do
  job :SendWelcome, args: { user_id: :i64 } do |other_id|
    deliver(other_id)
  end
end"##;
    assert_eq!(error_code(undeclared), "E-JOBS-ARGS");

    let duplicate = r##"jobs "duplicate" do
  job :SendWelcome, args: { user_id: :i64, user_id: :string } do
    deliver(user_id)
  end
end"##;
    assert_eq!(error_code(duplicate), "E-JOBS-ARGS");

    let mixed = r##"jobs "mixed" do
  job :SendWelcome, args: { user_id: :i64 } do
    arg :other_id, :i64
  end
end"##;
    assert_eq!(error_code(mixed), "E-JOBS-ARGS");

    let params_without_args = r##"jobs "params_without_args" do
  job :SendWelcome do |user_id|
    deliver(user_id)
  end
end"##;
    assert_eq!(error_code(params_without_args), "E-JOBS-ARGS");
}

#[test]
fn rejects_duplicate_perform_and_bad_args_types() {
    let duplicate_perform = r##"jobs "duplicate_perform" do
  job :SendWelcome do
    perform do
      first
    end
    perform do
      second
    end
  end
end"##;
    assert_eq!(error_code(duplicate_perform), "E-JOBS-BODY");

    let bad_type = r##"jobs "bad_type" do
  job :SendWelcome, args: { user_id: :blob } do
    deliver(user_id)
  end
end"##;
    assert_eq!(error_code(bad_type), "E-JOBS-ARG-TYPE");

    let not_a_hash = r##"jobs "not_a_hash" do
  job :SendWelcome, args: :user_id do
    deliver(user_id)
  end
end"##;
    assert_eq!(error_code(not_a_hash), "E-JOBS-ARGS");
}

#[test]
fn emits_async_handler_and_worker_loop_for_both_otel_modes() {
    let ir = r2r_jobs::compile("emit.rbst", RAILS).expect("emit job compiles");
    for enable_otel in [false, true] {
        let jobs_rs = emit_jobs_rs_with_otel(&ir, enable_otel);
        assert!(jobs_rs.contains("pub fn spawn_worker_loop("));
        assert!(jobs_rs.contains("pub type BoxJobFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>>;"));
        assert!(jobs_rs.contains("pub trait AsyncJobHandler: Send + Sync {"));
        assert!(jobs_rs.contains("pub fn spawn_async_worker_loop("));
        assert!(jobs_rs.contains("pub async fn run_job_once_async("));
        assert!(jobs_rs.contains("handler.handle(&env)"));
        assert!(!jobs_rs.contains("unsafe"));
    }
}

#[test]
fn emitted_jobs_rs_compiles_clean_for_memory_and_sqlite() {
    let ir = r2r_jobs::compile("oracle.rbst", RAILS).expect("oracle job compiles");
    for backend in [JobsBackend::Memory, JobsBackend::Sqlite] {
        for enable_otel in [false, true] {
            let mut variant = ir.clone();
            variant.backend = backend;
            let jobs_rs = emit_jobs_rs_with_otel(&variant, enable_otel);
            let mode = if enable_otel { "otel" } else { "plain" };
            let tag = format!("jobs_{}_{mode}", backend.as_str());
            check_jobs_rs_compiles(&tag, &jobs_rs, backend == JobsBackend::Sqlite);
        }
    }
}

static SEQ: AtomicU64 = AtomicU64::new(0);

fn rustc(args: &[String]) -> std::process::Output {
    let output = Command::new("rustc").args(args).output().expect("rustc must run");
    output
}

fn stub_lib(out: &str, root: &std::path::Path, name: &str) -> String {
    let args = vec![
        "--edition".to_string(), "2021".to_string(),
        "--crate-type".to_string(), "lib".to_string(),
        "--crate-name".to_string(), name.to_string(),
        "-A".to_string(), "warnings".to_string(),
        "--out-dir".to_string(), out.to_string(),
        root.join(format!("{name}.rs")).to_string_lossy().into_owned(),
    ];
    let res = rustc(&args);
    assert!(res.status.success(), "{name} stub failed: {}", String::from_utf8_lossy(&res.stderr));
    std::path::Path::new(out).join(format!("lib{name}.rlib")).to_string_lossy().into_owned()
}

fn check_jobs_rs_compiles(tag: &str, jobs_rs: &str, sqlite: bool) {
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let root = std::env::temp_dir().join(format!("r2r_jobs_check_{tag}_{}_{seq}", std::process::id()));
    let out = root.join("out");
    let src = root.join("src");
    fs::create_dir_all(&out).expect("out dir");
    fs::create_dir_all(&src).expect("src dir");
    fs::write(root.join("serde.rs"), SERDE_STUB).expect("serde stub");
    fs::write(root.join("serde_json.rs"), SERDE_JSON_STUB).expect("serde_json stub");
    fs::write(root.join("tokio.rs"), TOKIO_STUB).expect("tokio stub");
    fs::write(root.join("rusqlite.rs"), RUSQLITE_STUB).expect("rusqlite stub");
    fs::write(root.join("zeroize.rs"), ZEROIZE_STUB).expect("zeroize stub");
    fs::write(src.join("lib.rs"), "pub mod jobs;\npub mod otel;\n").expect("lib.rs");
    fs::write(src.join("jobs.rs"), jobs_rs).expect("jobs.rs");
    fs::write(src.join("otel.rs"), OTEL_STUB).expect("otel.rs");
    let stubs = src.parent().unwrap();
    let out_str = out.to_string_lossy().into_owned();

    let serde_args = vec![
        "--edition".to_string(), "2021".to_string(),
        "--crate-type".to_string(), "proc-macro".to_string(),
        "--crate-name".to_string(), "serde".to_string(),
        "-A".to_string(), "warnings".to_string(),
        "--out-dir".to_string(), out_str.clone(),
        stubs.join("serde.rs").to_string_lossy().into_owned(),
    ];
    let serde_res = rustc(&serde_args);
    assert!(serde_res.status.success(), "serde stub failed: {}", String::from_utf8_lossy(&serde_res.stderr));

    let serde_json_rlib = stub_lib(&out_str, stubs, "serde_json");
    let tokio_rlib = stub_lib(&out_str, stubs, "tokio");
    let rusqlite_rlib = stub_lib(&out_str, stubs, "rusqlite");
    let zeroize_rlib = stub_lib(&out_str, stubs, "zeroize");
    let serde_lib = fs::read_dir(&out)
        .expect("out dir readable")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .find(|p| p.file_name().unwrap().to_string_lossy().starts_with("libserde") && p.extension().is_some_and(|ext| ext != "rlib"))
        .expect("serde proc-macro artifact");

    let mut args = vec![
        "--edition".to_string(), "2021".to_string(),
        "--crate-type".to_string(), "lib".to_string(),
        "--crate-name".to_string(), tag.to_string(),
        "-D".to_string(), "warnings".to_string(),
        "--out-dir".to_string(), out_str.clone(),
        "-L".to_string(), format!("dependency={out_str}"),
        "--extern".to_string(), format!("serde={}", serde_lib.display()),
        "--extern".to_string(), format!("serde_json={serde_json_rlib}"),
        "--extern".to_string(), format!("tokio={tokio_rlib}"),
        "--extern".to_string(), format!("zeroize={zeroize_rlib}"),
    ];
    if sqlite {
        args.push("--extern".to_string());
        args.push(format!("rusqlite={rusqlite_rlib}"));
    }
    args.push(src.join("lib.rs").to_string_lossy().into_owned());
    let res = rustc(&args);
    let stderr = String::from_utf8_lossy(&res.stderr).into_owned();
    let _ = fs::remove_dir_all(&root);
    assert!(res.status.success(), "emitted jobs.rs ({tag}) failed rustc -D warnings:\n{stderr}");
}

const ZEROIZE_STUB: &str = r#"pub trait Zeroize { fn zeroize(&mut self); }
impl Zeroize for String { fn zeroize(&mut self) { self.clear(); } }
impl Zeroize for Vec<u8> { fn zeroize(&mut self) { self.clear(); } }
pub struct Zeroizing<T: Zeroize>(T);
impl<T: Zeroize> Zeroizing<T> { pub fn new(v: T) -> Self { Self(v) } }
impl<T: Zeroize> std::ops::Deref for Zeroizing<T> { type Target = T; fn deref(&self) -> &T { &self.0 } }
impl<T: Zeroize> std::ops::DerefMut for Zeroizing<T> { fn deref_mut(&mut self) -> &mut T { &mut self.0 } }
impl<T: Zeroize> Drop for Zeroizing<T> { fn drop(&mut self) { self.0.zeroize(); } }
"#;

const SERDE_STUB: &str = r#"extern crate proc_macro;
use proc_macro::TokenStream;
#[proc_macro_derive(Serialize, attributes(serde))]
pub fn derive_serialize(_input: TokenStream) -> TokenStream { TokenStream::new() }
#[proc_macro_derive(Deserialize, attributes(serde))]
pub fn derive_deserialize(_input: TokenStream) -> TokenStream { TokenStream::new() }
"#;

const SERDE_JSON_STUB: &str = r#"pub struct Error;
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("json error") }
}
pub struct Value;
impl Value {
    pub fn get(&self, _key: &str) -> Option<&Value> { None }
    pub fn as_str(&self) -> Option<&str> { None }
}
pub fn from_str(_s: &str) -> Result<Value, Error> { Ok(Value) }
pub fn to_string<T: ?Sized>(_v: &T) -> Result<String, Error> { Ok(String::from("null")) }
"#;

const TOKIO_STUB: &str = r#"pub struct Error;
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("io error") }
}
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
    pub trait AsyncBufReadExt {
        fn read_line<'a>(&'a mut self, buf: &'a mut String) -> ReadLine<'a>;
    }
    impl<T: ?Sized + AsyncBufRead> AsyncBufReadExt for T {
        fn read_line<'a>(&'a mut self, _buf: &'a mut String) -> ReadLine<'a> { ReadLine(PhantomData) }
    }
    pub struct WriteAll<'a>(PhantomData<&'a [u8]>);
    impl std::future::Future for WriteAll<'_> {
        type Output = Result<(), crate::Error>;
        fn poll(self: std::pin::Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> std::task::Poll<Self::Output> { std::task::Poll::Ready(Ok(())) }
    }
    pub trait AsyncWriteExt {
        fn write_all<'a>(&'a mut self, buf: &'a [u8]) -> WriteAll<'a>;
    }
    impl<T: ?Sized> AsyncWriteExt for T {
        fn write_all<'a>(&'a mut self, _buf: &'a [u8]) -> WriteAll<'a> { WriteAll(PhantomData) }
    }
    pub struct BufReader<R>(R);
    impl<R> BufReader<R> { pub fn new(inner: R) -> Self { Self(inner) } }
}
pub mod net {
    pub struct TcpStream;
    pub struct ReadHalf;
    pub struct WriteHalf;
    impl TcpStream {
        pub async fn connect<A>(_addr: A) -> Result<Self, crate::Error> { Ok(Self) }
        pub fn into_split(self) -> (ReadHalf, WriteHalf) { (ReadHalf, WriteHalf) }
    }
}
#[macro_export]
macro_rules! select { ($($p:pat = $e:expr => $b:block)*) => {{ $( let _ = $e; )* }}; }
"#;

const RUSQLITE_STUB: &str = r#"use std::fmt;
pub struct Error;
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("sqlite error") }
}
pub type Result<T> = std::result::Result<T, Error>;
#[macro_export]
macro_rules! params { ($($e:expr),* $(,)?) => {{ $( let _ = &$e; )* }}; }
pub fn params_from_iter<I: IntoIterator<Item = T>, T>(iter: I) -> Vec<T> { iter.into_iter().collect() }
pub mod types {
    #[derive(Clone)]
    pub enum Value { Integer(i64), Real(f64), Text(String), Null }
}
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
pub struct Row<'stmt>(std::marker::PhantomData<&'stmt ()>);
impl<'stmt> Row<'stmt> {
    pub fn get<I: RowIndex, T: FromSql>(&self, _idx: I) -> Result<T> { Ok(T::stub()) }
}
pub struct Rows<'stmt>(std::marker::PhantomData<&'stmt ()>);
impl<'stmt> Rows<'stmt> {
    pub fn next(&mut self) -> Result<Option<&'stmt Row<'stmt>>> { Ok(None) }
}
pub struct Statement<'conn>(std::marker::PhantomData<&'conn ()>);
impl<'conn> Statement<'conn> {
    pub fn query<P: Params>(&mut self, _p: P) -> Result<Rows<'_>> { Ok(Rows(std::marker::PhantomData)) }
}
pub struct Connection;
impl Connection {
    pub fn open_in_memory() -> Result<Self> { Ok(Self) }
    pub fn open<P: AsRef<std::path::Path>>(_p: P) -> Result<Self> { Ok(Self) }
    pub fn execute_batch(&self, _sql: &str) -> Result<()> { Ok(()) }
    pub fn execute<P: Params>(&self, _sql: &str, _p: P) -> Result<usize> { Ok(1) }
    pub fn last_insert_rowid(&self) -> i64 { 0 }
    pub fn prepare(&self, _sql: &str) -> Result<Statement<'_>> { Ok(Statement(std::marker::PhantomData)) }
    pub fn query_row<T, P: Params, F: FnOnce(&Row<'_>) -> Result<T>>(&self, _sql: &str, _p: P, f: F) -> Result<T> {
        let row = Row(std::marker::PhantomData);
        f(&row)
    }
}
"#;

const OTEL_STUB: &str = r#"#[derive(Debug, Clone)]
pub struct TraceContext {
    pub trace_id: u128,
    pub span_id: u64,
    pub parent_span_id: Option<u64>,
    pub trace_flags: u8,
}
pub fn current_traceparent() -> Option<String> { None }
pub fn parse_traceparent(_value: &str) -> Option<(u128, u64, u8)> { None }
pub fn child_context(_parent: &TraceContext) -> TraceContext { new_root_context() }
pub fn new_root_context() -> TraceContext { TraceContext { trace_id: 0, span_id: 0, parent_span_id: None, trace_flags: 0 } }
pub fn unix_time_nanos() -> i64 { 0 }
pub async fn with_trace_context<F: std::future::Future>(_ctx: TraceContext, fut: F) -> F::Output { fut.await }
pub fn record_span_with_context(
    _ctx: &TraceContext, _name: &str, _kind: u8, _t0: i64, _t1: i64,
    _ok: bool, _err: Option<&str>, _attrs: &[(&str, &str)],
) {}
"#;
