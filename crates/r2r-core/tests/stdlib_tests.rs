use r2r_core::body::{emit_stdlib_runtime, BodyCompiler, BodyConfig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::embed::{
    emit_embedded_file_consts, embedded_file_const, load_embedded_files, parse_embed_file_call,
};
use r2r_core::invariants::{parse_rust_policy_value, RustEscapePolicy};
use r2r_core::prism_util::{DslCall, ParsedFile};
use r2r_core::reflect::Effect;
use r2r_core::sandbox::generate_sandbox;
use r2r_core::types::Type;
use r2r_zero::EffectMask;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-stdlib-test-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn compile(src: &str, params: Vec<(&str, Type)>, embeds: BTreeMap<String, String>) -> LoweredBody {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
        .with_embedded_files(embeds);
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for `{src}`: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>) -> String {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
    BodyCompiler::compile_source(cfg).expect_err("expected compile error").to_string()
}

#[test]
fn rust_policy_parser_and_effect_inference_for_all_stdlib_namespaces() {
    assert_eq!(parse_rust_policy_value("none"), Some(RustEscapePolicy::None));
    assert_eq!(parse_rust_policy_value("allow"), Some(RustEscapePolicy::Allow));
    assert_eq!(parse_rust_policy_value("strict"), None);
    assert_eq!(parse_rust_policy_value(""), None);

    // Pure Path & Json must infer EMPTY effects
    let pure_path = compile(r#"Path.join("a", "b")"#, vec![], BTreeMap::new());
    assert_eq!(pure_path.inferred_effects, EffectMask::EMPTY);
    assert!(pure_path.stdlib_runtime.is_empty());

    let pure_json = compile(r#"Json.object([Json.kv("k", Json.str("v"))])"#, vec![], BTreeMap::new());
    assert_eq!(pure_json.inferred_effects, EffectMask::EMPTY);
    assert!(pure_json.stdlib_runtime.contains("json_helpers"));
    assert!(!pure_json.stdlib_runtime.contains("crypto_sha256"));

    // Path.contained_join! infers IO | FALLIBLE
    let cj = compile(r#"Path.contained_join!(root, rel)"#, vec![("root", Type::string()), ("rel", Type::string())], BTreeMap::new());
    assert!(cj.inferred_effects.contains(EffectMask::IO));
    assert!(cj.inferred_effects.contains(EffectMask::FALLIBLE));
    assert!(cj.fallible);
    assert!(cj.stdlib_runtime.contains("path_contained"));

    // Crypto, Time, Env, Proc, Sqlite effects + tags
    let c = compile(r#"Crypto.sha256_hex("abc")"#, vec![], BTreeMap::new());
    assert_eq!(c.inferred_effects, EffectMask::CRYPTO);
    assert!(c.stdlib_runtime.contains("crypto_sha256"));

    let t = compile("s = Time.now_ms
Time.elapsed_ms(s)", vec![], BTreeMap::new());
    assert_eq!(t.inferred_effects, EffectMask::CLOCK);
    assert!(t.stdlib_runtime.contains("time_helpers"));

    let e = compile(r#"Env.get_or("HOME", "/tmp")"#, vec![], BTreeMap::new());
    assert_eq!(e.inferred_effects, EffectMask::IO);

    let p = compile(r#"Proc.run!("echo", ["hi"]).stdout"#, vec![], BTreeMap::new());
    assert_eq!(p.inferred_effects, EffectMask::PROC.union(EffectMask::FALLIBLE));
    assert!(p.stdlib_runtime.contains("proc_output"));

    let sq_r = compile(r#"Sqlite.query_rows!("a.sqlite", "SELECT 1", [])"#, vec![], BTreeMap::new());
    assert_eq!(sq_r.inferred_effects, EffectMask::DB_READ.union(EffectMask::FALLIBLE));
    assert!(sq_r.uses_sqlite_runtime);
    assert!(sq_r.stdlib_runtime.contains("sqlite_runtime"));

    let sq_w = compile(r#"Sqlite.exec_batch("a.db", "CREATE TABLE t(x INT)")"#, vec![], BTreeMap::new());
    assert_eq!(sq_w.inferred_effects, EffectMask::DB_WRITE);
    assert!(!sq_w.fallible);
    assert!(sq_w.uses_sqlite_runtime);
}

#[test]
fn sandbox_denies_proc_syscalls_for_io_and_extern_and_allows_only_for_proc() {
    let proc_syscalls = ["clone", "clone3", "fork", "vfork", "execve", "execveat", "wait4", "waitid"];

    for (label, effs) in [
        ("pure", vec![Effect::Pure]),
        ("io", vec![Effect::Io]),
        ("extern", vec![Effect::Extern, Effect::Io]),
    ] {
        let sb = generate_sandbox(label, &effs);
        let sc: serde_json::Value = serde_json::from_str(&sb.seccomp_json).unwrap();
        let rules = sc["syscalls"].as_array().unwrap();
        for name in proc_syscalls {
            let allowed = rules.iter().any(|r| {
                r["action"] == "SCMP_ACT_ALLOW"
                    && r["names"].as_array().unwrap().iter().any(|n| n == name)
            });
            let denied = rules.iter().any(|r| {
                r["action"] == "SCMP_ACT_ERRNO"
                    && r["names"].as_array().unwrap().iter().any(|n| n == name)
            });
            assert!(!allowed, "{label}: {name} must NOT be allowed without Effect::Proc");
            assert!(denied, "{label}: {name} must be explicitly SCMP_ACT_ERRNO without Effect::Proc");
        }
        let wasi: serde_json::Value = serde_json::from_str(&sb.wasi_capabilities_json).unwrap();
        let wasi_allowed = wasi["allowed_imports"].as_array().unwrap();
        assert!(!wasi_allowed.iter().any(|v| v == "proc:spawn"), "{label}: WASI must not allow proc:spawn");
        assert!(!sb.wasi_capabilities_json.contains("proc:spawn"));
    }

    let proc_sb = generate_sandbox("runner", &[Effect::Proc]);
    let sc: serde_json::Value = serde_json::from_str(&proc_sb.seccomp_json).unwrap();
    let rules = sc["syscalls"].as_array().unwrap();
    for name in proc_syscalls {
        let allowed = rules.iter().any(|r| {
            r["action"] == "SCMP_ACT_ALLOW"
                && r["names"].as_array().unwrap().iter().any(|n| n == name)
        });
        assert!(allowed, "Effect::Proc must allow {name}");
    }
    let wasi: serde_json::Value = serde_json::from_str(&proc_sb.wasi_capabilities_json).unwrap();
    assert!(wasi["allowed_imports"].as_array().unwrap().iter().any(|v| v == "proc:spawn"));
}

#[test]
fn embed_file_parsing_loading_and_adversarial_rejections() {
    let parse_one = |src: &str| {
        let parsed = ParsedFile::parse("app.rbst", src).unwrap();
        let stmt = parsed.result().node().as_program_node().unwrap().statements().body().iter().next().unwrap();
        let call = stmt.as_call_node().unwrap();
        let dsl = DslCall::from_call(&call, &parsed.index, "app.rbst", src).unwrap();
        parse_embed_file_call("app.rbst", src, &dsl, &parsed.index)
    };

    let mut spec = parse_one(r#"embed_file "sql/schema.sql", as: :schema_sql"#).unwrap();
    assert_eq!(spec.path, "sql/schema.sql");
    assert_eq!(spec.as_name, "schema_sql");
    assert_eq!(embedded_file_const(&spec.as_name), "EMBEDDED_SCHEMA_SQL");

    for bad in [
        r#"embed_file "../etc/passwd", as: :bad"#,
        r#"embed_file "/etc/passwd", as: :bad"#,
        r#"embed_file "", as: :bad"#,
        r#"embed_file "a.txt", as: :fn"#,
        r#"embed_file "a.txt", as: :NotSnake"#,
        r#"embed_file "a.txt""#,
    ] {
        let err = parse_one(bad).expect_err(&format!("must reject {bad}"));
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-EMBED"), "src={bad}");
    }

    let root = fresh_dir("embed");
    let outside = fresh_dir("embed-out");
    fs::create_dir_all(root.join("sql")).unwrap();
    fs::write(root.join("sql/schema.sql"), "CREATE TABLE k(id INT);
").unwrap();
    fs::write(outside.join("secret.txt"), "topsecret").unwrap();
    let mut specs = vec![spec.clone()];
    load_embedded_files(&root, &mut specs, "app.rbst").unwrap();
    assert_eq!(specs[0].content.as_deref(), Some("CREATE TABLE k(id INT);
"));
    let consts = emit_embedded_file_consts(&specs);
    assert!(consts.contains("pub(crate) const EMBEDDED_SCHEMA_SQL: &str ="));

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.join("secret.txt"), root.join("escape.txt")).unwrap();
        spec.path = "escape.txt".to_string();
        let err = load_embedded_files(&root, &mut [spec], "app.rbst").unwrap_err();
        assert!(err.to_string().contains("symlink"), "got: {err}");
    }
    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&outside);
}

#[test]
fn negative_type_and_arity_errors_for_stdlib_and_collections() {
    assert!(compile_err(r#"Fs.bogus("x")"#, vec![]).contains("unknown method `bogus` on `Fs`"));
    assert!(compile_err(r#"Fs.read(42)"#, vec![]).contains("expects a string argument"));
    assert!(compile_err(r#"Proc.run("echo")"#, vec![]).contains("expects 2 argument(s)"));
    assert!(compile_err(r#"Json.int("nope")"#, vec![]).contains("expects an integer"));
    assert!(compile_err(r#"embed("not_a_sym")"#, vec![]).contains("symbol literal"));
    assert!(compile_err(r#"xs.sort"#, vec![("xs", Type::list(Type::f64()))]).contains("list of strings or integers"));
    assert!(compile_err(r#"xs.dedup"#, vec![("xs", Type::list(Type::f64()))]).contains("list of strings or integers"));
}

#[test]
fn executable_oracle_compiles_and_runs_lowered_stdlib_with_rustc() {
    let mut embeds = BTreeMap::new();
    embeds.insert("banner".to_string(), "EMBEDDED_BANNER".to_string());

    let b_sha = compile(r#"Crypto.sha256_hex(s)"#, vec![("s", Type::string())], embeds.clone());
    let b_json = compile(
        r#"Json.object([Json.kv("msg", Json.str(s)), Json.kv("n", Json.int(42)), Json.kv("ok", Json.bool(true)), Json.kv("opt", Json.opt_str(o)), Json.kv("arr", Json.array([Json.str("a"), Json.str("b")]))])"#,
        vec![("s", Type::string()), ("o", Type::opt(Type::string()))],
        embeds.clone(),
    );
    let b_fs_flow = compile(
        r##"sub = Path.join(root, "sub")
Fs.mkdir_p!(sub)
p = Path.contained_join!(root, "sub/hello.txt")
Fs.write!(p, "line1
line2
")
body = Fs.read!(p)
lines = body.lines
names = Fs.read_dir!(sub)
walked = Fs.walk_files!(root, 2, 1024, ["skip_me"])
joined = walked.concat(["z", "a", "a"]).append("b").sort.dedup
first = joined.at(0).unwrap_or("")
ok_flags = Fs.exists?(p) && Fs.is_file?(p) && Fs.is_dir?(sub) && Path.starts_with?(p, root)
if ok_flags && lines.length == 2 && names.length == 1
  "#{first}|#{Path.file_name(p).unwrap_or("")}|#{Path.extension(p).unwrap_or("")}|#{embed(:banner)}|#{banner}"
else
  "FAIL"
end"##,
        vec![("root", Type::string())],
        embeds.clone(),
    );
    let b_contained = compile(r#"Path.contained_join(root, rel)"#, vec![("root", Type::string()), ("rel", Type::string())], embeds.clone());
    let b_proc = compile(
        r#"out = Proc.run!("sh", ["-c", "printf hello"])
st = Proc.status!("sh", ["-c", "exit 0"])
in_dir = Proc.run_in!(dir, "sh", ["-c", "pwd"])
if out.ok? && out.status == 0 && st == 0 && in_dir.ok? && !in_dir.stdout.empty?
  out.stdout
else
  "FAIL"
end"#,
        vec![("dir", Type::string())],
        embeds.clone(),
    );
    let b_proc_env = compile(
        r#"Proc.run_with_env(cmd, args, pairs)"#,
        vec![("cmd", Type::string()), ("args", Type::list(Type::string())), ("pairs", Type::list(Type::string()))],
        embeds.clone(),
    );
    let b_proc_clean_env = compile(
        r#"Proc.run_with_clean_env(cmd, args, pairs)"#,
        vec![("cmd", Type::string()), ("args", Type::list(Type::string())), ("pairs", Type::list(Type::string()))],
        embeds.clone(),
    );
    let b_env_time = compile(
        r#"t0 = Time.now_ms
td = Env.temp_dir
cd = Env.current_dir!
v = Env.get_or("R2R_DEFINITELY_UNSET_999", "fallback")
el = Time.elapsed_ms(t0)
if !td.empty? && !cd.empty? && v == "fallback" && el >= 0
  "OK"
else
  "FAIL"
end"#,
        vec![],
        embeds.clone(),
    );

    let mut tags = BTreeSet::new();
    for b in [&b_sha, &b_json, &b_fs_flow, &b_contained, &b_proc, &b_proc_env, &b_proc_clean_env, &b_env_time] {
        tags.extend(b.stdlib_runtime.iter().cloned());
    }
    tags.insert("crypto_hex".to_string());
    let runtime = emit_stdlib_runtime(&tags);
    let program = format!(
        r#"pub(crate) const EMBEDDED_BANNER: &str = "HI";
{runtime}
#[allow(unused_parens)] fn t_sha(s: &str) -> String {{ {sha} }}
#[allow(unused_parens)] fn t_json(s: &str, o: Option<String>) -> String {{ {json} }}
#[allow(unused_parens)] fn t_fs_flow(root: &str) -> Result<String, String> {{ Ok({fs_flow}) }}
#[allow(unused_parens)] fn t_contained(root: &str, rel: &str) -> Result<String, String> {{ {contained} }}
#[allow(unused_parens)] fn t_proc(dir: &str) -> Result<String, String> {{ Ok({proc}) }}
#[allow(unused_parens)] fn t_proc_env(cmd: &str, args: &[String], pairs: &[String]) -> Result<R2rProcOutput, String> {{ {proc_env} }}
#[allow(unused_parens)] fn t_proc_clean_env(cmd: &str, args: &[String], pairs: &[String]) -> Result<R2rProcOutput, String> {{ {proc_clean_env} }}
#[allow(unused_parens)] fn t_env_time() -> Result<String, String> {{ Ok({env_time}) }}

fn main() {{
    assert_eq!(t_sha(""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    assert_eq!(t_sha("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let j = t_json("a\nb\"c\x00d", None);
    assert_eq!(j, "{{\"msg\":\"a\\nb\\\"c\\u0000d\",\"n\":42,\"ok\":true,\"opt\":null,\"arr\":[\"a\",\"b\"]}}");
    assert_eq!(t_env_time().unwrap(), "OK");

    let work = std::env::args().nth(1).expect("work dir arg");
    let out_dir = std::env::args().nth(2).expect("outside dir arg");
    let res = t_fs_flow(&work).unwrap();
    assert_eq!(res, "a|hello.txt|txt|HI|HI");
    assert!(r2r_fs_file_size(&work).unwrap() > 0);
    assert!(r2r_fs_file_size("/r2r_missing_stage1a").is_err());
    assert_eq!(r2r_crypto_hex_encode("fA"), "6641");
    assert_eq!(r2r_crypto_hex_encode(&char::from(15u8).to_string()), "0f");
    let ls: String = [0x2028u32, 0x2029u32].iter().map(|c| char::from_u32(*c).unwrap()).collect();
    assert_eq!(r2r_json_escape(&ls), "\\u2028\\u2029");
    assert_eq!(r2r_proc_status_with_env("/bin/sh", &["-c".to_string(), "exit 7".to_string()], &[]).unwrap(), 7);
    assert_eq!(r2r_proc_status_with_env("/bin/sh", &["-c".to_string(), "test -n \"$R2R_INHERITED_SECRET\"".to_string()], &[]).unwrap(), 0);
    assert!(r2r_proc_status_with_env("/bin/sh", &[], &["NOEQUALS".to_string()]).is_err());
    // Traversal & symlink escape rejections
    assert!(t_contained(&work, "../escape").is_err());
    assert!(t_contained(&work, "/etc/passwd").is_err());
    assert!(t_contained(&work, "bad\0name").is_err());
    assert!(t_contained(&work, "sym_escape").is_err());
    // walk_files respects skip_dirs, max_files=2, and skips symlinks
    let w = r2r_fs_walk_files(&work, 2, 1024, &["skip_me".to_string()]).unwrap();
    assert!(w.len() <= 2);
    assert!(!w.iter().any(|p| p.contains("skip_me") || p.contains("sym_escape")));
    // Proc tests + clean env isolation + bad env pair rejection
    assert_eq!(t_proc(&work).unwrap(), "hello");
    assert!(t_proc_env("/bin/sh", &["-c".to_string(), "true".to_string()], &["NOEQUALS".to_string()]).is_err());
    assert!(t_proc_env("/bin/sh", &["-c".to_string(), "true".to_string()], &["=emptykey".to_string()]).is_err());
    let env_out = t_proc_env(
        "/bin/sh",
        &["-c".to_string(), "printf %s:%s \"$R2R_ONLY\" \"$R2R_INHERITED_SECRET\"".to_string()],
        &["R2R_ONLY=clean".to_string()],
    ).unwrap();
    assert_eq!(env_out.stdout, "clean:leaked");
    assert!(t_proc_clean_env("/bin/sh", &["-c".to_string(), "true".to_string()], &["NOEQUALS".to_string()]).is_err());
    assert!(t_proc_clean_env("/bin/sh", &["-c".to_string(), "true".to_string()], &["=emptykey".to_string()]).is_err());
    let clean_out = t_proc_clean_env(
        "/bin/sh",
        &["-c".to_string(), "printf %s:%s \"$R2R_ONLY\" \"$R2R_INHERITED_SECRET\"".to_string()],
        &["R2R_ONLY=clean".to_string()],
    ).unwrap();
    assert_eq!(clean_out.stdout, "clean:");
    let _ = out_dir;
}}"#,
        sha = b_sha.code,
        json = b_json.code,
        fs_flow = b_fs_flow.code,
        contained = b_contained.code,
        proc = b_proc.code,
        proc_env = b_proc_env.code,
        proc_clean_env = b_proc_clean_env.code,
        env_time = b_env_time.code,
    );

    let tmp = fresh_dir("oracle");
    let work = tmp.join("work");
    let outside = tmp.join("outside");
    fs::create_dir_all(work.join("skip_me")).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(work.join("skip_me/ignored.txt"), "skip").unwrap();
    fs::write(work.join("extra1.txt"), "1").unwrap();
    fs::write(work.join("extra2.txt"), "2").unwrap();
    fs::write(outside.join("secret.txt"), "secret").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.join("secret.txt"), work.join("sym_escape")).unwrap();

    let src_path = tmp.join("oracle.rs");
    let bin_path = tmp.join("oracle_bin");
    fs::write(&src_path, &program).unwrap();
    let compile_out = Command::new("rustc")
        .args(["--edition=2021", "-D", "warnings"])
        .arg(&src_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke rustc");
    assert!(
        compile_out.status.success(),
        "rustc failed:\n{}\n--- SOURCE ---\n{program}",
        String::from_utf8_lossy(&compile_out.stderr)
    );

    let run_out = Command::new(&bin_path)
        .env("R2R_INHERITED_SECRET", "leaked")
        .arg(&work)
        .arg(&outside)
        .output()
        .expect("run oracle binary");
    assert!(
        run_out.status.success(),
        "oracle binary failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );

    // Also type-check emitted sqlite_runtime with rustc -D warnings against a minimal stub
    let mut sq_tags = BTreeSet::new();
    sq_tags.insert("sqlite_runtime".to_string());
    let sq_rt = emit_stdlib_runtime(&sq_tags);
    let sq_src = format!(
        r#"mod rusqlite {{
    pub mod types {{ #[allow(dead_code)] pub enum ValueRef<'a> {{ Null, Integer(i64), Real(f64), Text(&'a [u8]), Blob(&'a [u8]) }} }}
    #[derive(Clone, Copy)] pub struct OpenFlags(u32);
    impl OpenFlags {{ pub const SQLITE_OPEN_READ_ONLY: Self = Self(1); pub const SQLITE_OPEN_NO_MUTEX: Self = Self(2); }}
    impl std::ops::BitOr for OpenFlags {{ type Output = Self; fn bitor(self, r: Self) -> Self {{ Self(self.0 | r.0) }} }}
    pub struct Connection; pub struct Statement; pub struct Rows; pub struct Row;
    pub fn params_from_iter<I>(_: I) -> () {{}}
    impl Connection {{
        pub fn open(_: &str) -> Result<Self, String> {{ Ok(Self) }}
        pub fn open_with_flags(_: &str, _: OpenFlags) -> Result<Self, String> {{ Ok(Self) }}
        pub fn prepare(&self, _: &str) -> Result<Statement, String> {{ Ok(Statement) }}
        pub fn execute(&self, _: &str, _: ()) -> Result<usize, String> {{ Ok(0) }}
        pub fn execute_batch(&self, _: &str) -> Result<(), String> {{ Ok(()) }}
    }}
    impl Statement {{
        pub fn column_count(&self) -> usize {{ 1 }}
        pub fn query(&mut self, _: ()) -> Result<Rows, String> {{ Ok(Rows) }}
    }}
    impl Rows {{ pub fn next(&mut self) -> Result<Option<Row>, String> {{ Ok(None) }} }}
    impl Row {{ pub fn get_ref(&self, _: usize) -> Result<types::ValueRef<'static>, String> {{ Ok(types::ValueRef::Null) }} }}
}}
{sq_rt}"#,
    );
    let sq_path = tmp.join("sqlite_check.rs");
    let sq_out = tmp.join("libsqlite_check.rlib");
    fs::write(&sq_path, &sq_src).unwrap();
    let sq_res = Command::new("rustc")
        .args(["--edition=2021", "--crate-type=lib", "-D", "warnings"])
        .arg(&sq_path)
        .arg("-o")
        .arg(&sq_out)
        .output()
        .expect("invoke rustc on sqlite runtime");
    assert!(
        sq_res.status.success(),
        "sqlite runtime rustc failed:\n{}",
        String::from_utf8_lossy(&sq_res.stderr)
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn regression_case_or_and_early_return_compile_and_execute_with_rustc() {
    let b_case_local = compile(
        r##"case s
when "a"
  "hit:#{s}"
else
  s
end"##,
        vec![("s", Type::string())],
        BTreeMap::new(),
    );
    let b_case_temp = compile(
        r##"case s.strip
when "ok"
  "trimmed:#{s}"
else
  "other"
end"##,
        vec![("s", Type::string())],
        BTreeMap::new(),
    );
    let b_or_local = compile(
        r##"picked = opt || fallback
"#{picked}|#{fallback}""##,
        vec![("opt", Type::opt(Type::string())), ("fallback", Type::string())],
        BTreeMap::new(),
    );
    let b_ret_fallible = compile(
        r#"if flag
  return "early"
end
Fs.read!(path)"#,
        vec![("flag", Type::bool()), ("path", Type::string())],
        BTreeMap::new(),
    );
    assert!(b_ret_fallible.fallible);
    let ext = NoopExtension;
    let b_ret_cmd = BodyCompiler::compile_source(
        BodyConfig::new("cmd.rbst", "if flag\n  return \"fast\"\nend\n\"slow\"", &ext)
            .with_params(vec![("flag".to_string(), Type::bool())])
            .with_wrap_return_ok(true),
    ).expect("compile wrap_return_ok");
    assert!(!b_ret_cmd.fallible);
    let b_ret_pure = compile(
        r#"if flag
  return "fast"
end
"slow""#,
        vec![("flag", Type::bool())],
        BTreeMap::new(),
    );
    assert!(!b_ret_pure.fallible);

    let program = format!(
        r#"#[allow(unused_parens)] fn f_case_local(s: String) -> String {{ {cl} }}
#[allow(unused_parens)] fn f_case_temp(s: String) -> String {{ {ct} }}
#[allow(unused_parens)] fn f_or_local(opt: Option<String>, fallback: String) -> String {{ {ol} }}
#[allow(unused_parens)] fn f_ret_fallible(flag: bool, path: String) -> Result<String, String> {{ Ok({rf}) }}
#[allow(unused_parens)] fn f_ret_cmd(flag: bool) -> Result<String, String> {{ Ok({rc}) }}
#[allow(unused_parens)] fn f_ret_pure(flag: bool) -> String {{ {rp} }}
fn main() {{
    assert_eq!(f_case_local("a".to_string()), "hit:a");
    assert_eq!(f_case_local("b".to_string()), "b");
    assert_eq!(f_case_temp("  ok  ".to_string()), "trimmed:  ok  ");
    assert_eq!(f_case_temp("nope".to_string()), "other");
    assert_eq!(f_or_local(None, "def".to_string()), "def|def");
    assert_eq!(f_or_local(Some("v".to_string()), "def".to_string()), "v|def");
    assert_eq!(f_ret_fallible(true, "/nonexistent".to_string()).unwrap(), "early");
    assert!(f_ret_fallible(false, "/nonexistent/r2r_missing".to_string()).is_err());
    assert_eq!(f_ret_cmd(true).unwrap(), "fast");
    assert_eq!(f_ret_cmd(false).unwrap(), "slow");
    assert_eq!(f_ret_pure(true), "fast");
    assert_eq!(f_ret_pure(false), "slow");
}}"#,
        cl = b_case_local.code,
        ct = b_case_temp.code,
        ol = b_or_local.code,
        rf = b_ret_fallible.code,
        rc = b_ret_cmd.code,
        rp = b_ret_pure.code,
    );
    let tmp = fresh_dir("reg-soundness");
    let src = tmp.join("reg.rs");
    let bin = tmp.join("reg_bin");
    fs::write(&src, &program).unwrap();
    let out = Command::new("rustc").args(["--edition=2021", "-D", "warnings"]).arg(&src).arg("-o").arg(&bin).output().expect("rustc");
    assert!(out.status.success(), "rustc failed:\n{}\n{program}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(&bin).output().expect("run");
    assert!(run.status.success(), "run failed:\n{}", String::from_utf8_lossy(&run.stderr));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn stage1a_stdlib_lowerings_types_tags_and_effects() {
    let p = || vec![("p", Type::string())];
    let can = compile("Fs.canonicalize(p)", p(), BTreeMap::new());
    assert_eq!((can.ty, can.inferred_effects, can.fallible), (Type::result(Type::string(), Type::string()), EffectMask::IO, false));
    let canb = compile("Fs.canonicalize!(p)", p(), BTreeMap::new());
    assert_eq!((canb.ty, canb.inferred_effects, canb.fallible), (Type::string(), EffectMask::IO.union(EffectMask::FALLIBLE), true));
    let size = compile("Fs.file_size!(p)", p(), BTreeMap::new());
    assert_eq!((size.ty, size.fallible), (Type::i64(), true));
    assert!(size.inferred_effects.contains(EffectMask::IO) && size.stdlib_runtime.contains("fs_helpers"));
    let plain = compile("Fs.file_size(p)", p(), BTreeMap::new());
    assert_eq!((plain.ty, plain.fallible), (Type::result(Type::i64(), Type::string()), false));
    let sym = compile("Fs.is_symlink?(p)", p(), BTreeMap::new());
    assert_eq!((sym.ty, sym.inferred_effects, sym.stdlib_runtime.len()), (Type::bool(), EffectMask::IO, 0));
    let pid = compile("Env.pid", vec![], BTreeMap::new());
    assert_eq!((pid.ty, pid.inferred_effects), (Type::i64(), EffectMask::IO));
    let hex = compile("Crypto.hex_encode(s)", vec![("s", Type::string())], BTreeMap::new());
    assert_eq!((hex.ty, hex.inferred_effects), (Type::string(), EffectMask::EMPTY));
    assert!(hex.stdlib_runtime.contains("crypto_hex"));
    let pa = || vec![("cmd", Type::string()), ("args", Type::list(Type::string())), ("pairs", Type::list(Type::string()))];
    let st = compile("Proc.status_with_env(cmd, args, pairs)", pa(), BTreeMap::new());
    assert_eq!((st.ty, st.fallible), (Type::result(Type::i32(), Type::string()), false));
    assert!(st.inferred_effects.contains(EffectMask::PROC) && st.stdlib_runtime.contains("proc_output"));
    let stb = compile("Proc.status_with_env!(cmd, args, pairs)", pa(), BTreeMap::new());
    assert_eq!((stb.ty, stb.fallible), (Type::i32(), true));
    assert!(stb.inferred_effects.contains(EffectMask::FALLIBLE));
    assert!(compile_err("Fs.canonicalize()", vec![]).contains("expects 1 argument(s)"));
    assert!(compile_err("Fs.canonicalize(42)", vec![]).contains("expects a string argument"));
    assert!(compile_err("Fs.is_symlink!(p)", p()).contains("unknown method `is_symlink!` on `Fs`"));
    assert!(compile_err("Env.pid(1)", vec![]).contains("expects 0 argument(s)"));
    assert!(compile_err("Crypto.hex_encode()", vec![]).contains("expects 1 argument(s)"));
    assert!(compile_err("Proc.status_with_env(\"ls\", [])", vec![]).contains("expects 3 argument(s)"));
    let mut tags = hex.stdlib_runtime.clone();
    tags.extend(size.stdlib_runtime.iter().cloned());
    tags.extend(st.stdlib_runtime.iter().cloned());
    tags.insert("json_helpers".to_string());
    let rt = emit_stdlib_runtime(&tags);
    assert!(rt.contains("fn r2r_crypto_hex_encode") && rt.contains("fn r2r_fs_file_size"));
    assert!(rt.contains("fn r2r_proc_status_with_env") && rt.contains("\\u2028") && rt.contains("\\u2029"));
}

#[test]
fn d1_json_read_base64_sleep_and_list_lowerings_and_errors() {
    let raw_p = || vec![("raw", Type::string())];

    // Both JSON.* and Json.* aliases work for builders + valid? + parse
    let j_upper = compile(r#"JSON.object([JSON.kv("k", JSON.str("v"))])"#, vec![], BTreeMap::new());
    let j_lower = compile(r#"Json.object([Json.kv("k", Json.str("v"))])"#, vec![], BTreeMap::new());
    assert_eq!(j_upper.code, j_lower.code);
    assert_eq!(j_upper.inferred_effects, EffectMask::EMPTY);
    assert!(j_upper.stdlib_runtime.contains("json_helpers"));

    let v_up = compile("JSON.valid?(raw)", raw_p(), BTreeMap::new());
    let v_lo = compile("Json.valid?(raw)", raw_p(), BTreeMap::new());
    assert_eq!(v_up.ty, Type::bool());
    assert_eq!(v_up.code, v_lo.code);
    assert_eq!(v_up.inferred_effects, EffectMask::EMPTY);
    assert!(v_up.stdlib_runtime.contains("json_read"));

    let p_up = compile("JSON.parse(raw)", raw_p(), BTreeMap::new());
    let p_lo = compile("Json.parse(raw)", raw_p(), BTreeMap::new());
    assert_eq!(p_up.ty, Type::Opaque("R2rJson".to_string()));
    assert_eq!(p_up.code, p_lo.code);
    assert_eq!(p_up.inferred_effects, EffectMask::EMPTY);
    assert!(p_up.stdlib_runtime.contains("json_read"));

    // Base64.encode is pure and requires base64_helpers
    let b64 = compile("Base64.encode(s)", vec![("s", Type::string())], BTreeMap::new());
    assert_eq!(b64.ty, Type::string());
    assert_eq!(b64.inferred_effects, EffectMask::EMPTY);
    assert!(b64.stdlib_runtime.contains("base64_helpers"));

    // Time.sleep_ms accepts i32, i64, and int literals; marks CLOCK; returns Unit
    let sl_lit = compile("Time.sleep_ms(0)", vec![], BTreeMap::new());
    assert_eq!((sl_lit.ty, sl_lit.inferred_effects), (Type::Unit, EffectMask::CLOCK));
    assert!(sl_lit.stdlib_runtime.contains("time_helpers"));
    let sl_i32 = compile("Time.sleep_ms(ms)", vec![("ms", Type::i32())], BTreeMap::new());
    assert_eq!((sl_i32.ty, sl_i32.inferred_effects), (Type::Unit, EffectMask::CLOCK));
    let sl_i64 = compile("Time.sleep_ms(ms)", vec![("ms", Type::i64())], BTreeMap::new());
    assert_eq!((sl_i64.ty, sl_i64.inferred_effects), (Type::Unit, EffectMask::CLOCK));

    // Negative / adversarial compile-time error checks
    assert!(compile_err("JSON.parse()", vec![]).contains("expects 1 argument(s)"));
    assert!(compile_err("JSON.valid?(42)", vec![]).contains("expects a string argument"));
    assert!(compile_err("JSON.parse(raw)[true]", raw_p()).contains("expects a string key or integer index"));
    assert!(compile_err("JSON.parse(raw).at(\"x\")", raw_p()).contains("expects an integer argument"));
    assert!(compile_err("JSON.parse(raw).bogus", raw_p()).contains("unknown method `bogus` on `R2rJson`"));
    assert!(compile_err("Base64.encode()", vec![]).contains("expects 1 argument(s)"));
    assert!(compile_err("Base64.encode(42)", vec![]).contains("expects a string argument"));
    assert!(compile_err("Base64.decode(\"Zg==\")", vec![]).contains("unknown method `decode` on `Base64`"));
    assert!(compile_err("Time.sleep_ms()", vec![]).contains("expects 1 argument(s)"));
    assert!(compile_err("Time.sleep_ms(\"10\")", vec![]).contains("expects an integer argument"));
}

#[test]
fn d1_json_read_base64_sleep_and_list_executable_rustc_oracle() {
    let raw_p = || vec![("raw", Type::string())];
    let b_valid = compile("JSON.valid?(raw)", raw_p(), BTreeMap::new());
    let b_json_inspect = compile(
        r##"doc = JSON.parse(raw)
if !doc.valid?
  "INVALID"
else
  name = doc.str("name")
  age = doc.int("age")
  active = doc.bool("active")
  city = doc["meta"]["city"].as_str
  first = doc.get("tags").at(0).as_str
  second = doc["tags"][1].as_str
  neg_tag = doc["tags"][-1].valid?
  oob_tag = doc["tags"].at(99).present?
  null_v = doc.get("nothing").valid?
  null_p = doc.get("nothing").present?
  null_e = doc.get("nothing").empty?
  miss_v = doc.get("missing").valid?
  miss_p = doc.get("missing").present?
  wrong_i = doc.int("name")
  wrong_s = doc.str("age")
  wrong_b = doc.bool("age")
  arr_taken = doc["tags"].array.take(2).map { |x| x.as_str }.join(",")
  ks = doc.keys.join(",")
  raw_str_s = doc["name"].to_s
  raw_num_s = doc["age"].to_s
  "#{name}|#{age}|#{active}|#{city}|#{first}|#{second}|#{neg_tag}|#{oob_tag}|#{null_v}|#{null_p}|#{null_e}|#{miss_v}|#{miss_p}|#{wrong_i}|#{wrong_s}|#{wrong_b}|#{arr_taken}|#{ks}|#{raw_str_s}|#{raw_num_s}"
end"##,
        raw_p(),
        BTreeMap::new(),
    );
    let b_json_scalars = compile(
        r##"doc = Json.parse(raw)
"#{doc.valid?}|#{doc.present?}|#{doc.empty?}|#{doc.as_str}|#{doc.as_i64}|#{doc.as_bool}|#{doc.to_s}""##,
        raw_p(),
        BTreeMap::new(),
    );
    let b_b64 = compile("Base64.encode(s)", vec![("s", Type::string())], BTreeMap::new());
    let b_sleep = compile(
        r#"Time.sleep_ms(ms32)
Time.sleep_ms(ms64)
Time.sleep_ms(-1)
"ok""#,
        vec![("ms32", Type::i32()), ("ms64", Type::i64())],
        BTreeMap::new(),
    );
    let b_lists = compile(
        r##"a = xs.take(n)
b = xs.drop(n)
c = a.concat(b)
"#{a.join(",")}|#{b.join(",")}|#{c.join(",")}""##,
        vec![("xs", Type::list(Type::string())), ("n", Type::i64())],
        BTreeMap::new(),
    );

    let mut tags = BTreeSet::new();
    for b in [&b_valid, &b_json_inspect, &b_json_scalars, &b_b64, &b_sleep, &b_lists] {
        tags.extend(b.stdlib_runtime.iter().cloned());
    }
    let runtime = emit_stdlib_runtime(&tags);
    assert!(!runtime.contains("serde_json"), "JSON_READ_RUNTIME must be pure-std with zero serde_json");
    assert!(!runtime.contains("unsafe"), "emitted stdlib runtime must contain zero unsafe");

    let program = format!(
        r##"{runtime}
#[allow(unused_parens)] fn t_valid(raw: &str) -> bool {{ {valid} }}
#[allow(unused_parens)] fn t_inspect(raw: &str) -> String {{ {inspect} }}
#[allow(unused_parens)] fn t_scalars(raw: &str) -> String {{ {scalars} }}
#[allow(unused_parens)] fn t_b64(s: &str) -> String {{ {b64} }}
#[allow(unused_parens)] fn t_sleep(ms32: i32, ms64: i64) -> String {{ {sleep} }}
#[allow(unused_parens)] fn t_lists(xs: &[String], n: i64) -> String {{ {lists} }}

fn main() {{
    let sample = r#"{{"name":"Alice","age":30,"active":true,"nothing":null,"meta":{{"city":"東京"}},"tags":["a","b","c"],"name":"Bob"}}"#;
    assert!(t_valid(sample));
    assert_eq!(
        t_inspect(sample),
        "Bob|30|true|東京|a|b|false|false|true|false|true|false|false|0||false|a,b|name,age,active,nothing,meta,tags|Bob|30"
    );
    assert_eq!(t_inspect("{{bad"), "INVALID");

    assert_eq!(t_scalars(r#""\u0041\uD83D\uDE00\n\t\"\\\/""#), "true|true|false|A😀\n\t\"\\/|0|false|A😀\n\t\"\\/");
    assert_eq!(t_scalars(r#""""#), "true|true|true||0|false|");
    assert_eq!(t_scalars("null"), "true|false|true||0|false|null");
    assert_eq!(t_scalars("[]"), "true|true|true||0|false|[]");
    assert_eq!(t_scalars("{{}}"), "true|true|true||0|false|{{}}");
    assert_eq!(t_scalars("-9223372036854775808"), "true|true|false||-9223372036854775808|false|-9223372036854775808");
    assert_eq!(t_scalars("true"), "true|true|false||0|true|true");
    assert_eq!(t_scalars("3.5"), "true|true|false||0|false|3.5");
    assert_eq!(t_scalars("not json"), "false|false|true||0|false|null");

    let bad_inputs = [
        "",
        "   ",
        "\"unclosed",
        "\"line\nbreak\"",
        "\"ctrl\x01char\"",
        "\"\\a\"",
        "\"\\uD800\"",
        "\"\\uDC00\"",
        "\"\\uD800\\u0041\"",
        "\"\\u123\"",
        "[1,]",
        "{{\"a\":1,}}",
        "[1 2]",
        "{{1:2}}",
        "01",
        "-01",
        "00",
        "+1",
        "1.",
        ".5",
        "-",
        "1e",
        "1e+",
        "1e400",
        "NaN",
        "Infinity",
        "-Infinity",
        "123 456",
        "{{}}x",
        "truefalse",
        "\x0c123",
    ];
    for bad in bad_inputs {{
        assert!(!t_valid(bad), "expected invalid JSON: {{bad:?}}");
        assert!(!R2rJson::parse(bad).is_valid(), "expected parse invalid: {{bad:?}}");
    }}

    let arr_128 = format!("{{}}{{}}", "[".repeat(128), "]".repeat(128));
    let arr_129 = format!("{{}}{{}}", "[".repeat(129), "]".repeat(129));
    assert!(t_valid(&arr_128), "depth 128 array should parse");
    assert!(!t_valid(&arr_129), "depth 129 array must fail closed");
    let obj_129 = format!("{{}}1{{}}", "{{\"a\":".repeat(129), "}}".repeat(129));
    assert!(!t_valid(&obj_129), "depth 129 object must fail closed");

    assert_eq!(t_b64(""), "");
    assert_eq!(t_b64("f"), "Zg==");
    assert_eq!(t_b64("fo"), "Zm8=");
    assert_eq!(t_b64("foo"), "Zm9v");
    assert_eq!(t_b64("foob"), "Zm9vYg==");
    assert_eq!(t_b64("fooba"), "Zm9vYmE=");
    assert_eq!(t_b64("foobar"), "Zm9vYmFy");
    assert_eq!(t_b64("✓"), "4pyT");

    assert_eq!(t_sleep(0, -10), "ok");
    assert_eq!(t_sleep(-5, 0), "ok");

    let xs: Vec<String> = vec!["a".into(), "b".into(), "c".into()];
    assert_eq!(t_lists(&xs, 2), "a,b|c|a,b,c");
    assert_eq!(t_lists(&xs, -5), "|a,b,c|a,b,c");
    assert_eq!(t_lists(&xs, 99), "a,b,c||a,b,c");
    assert_eq!(t_lists(&[], 2), "||");
}}"##,
        valid = b_valid.code,
        inspect = b_json_inspect.code,
        scalars = b_json_scalars.code,
        b64 = b_b64.code,
        sleep = b_sleep.code,
        lists = b_lists.code,
    );

    let tmp = fresh_dir("d1-oracle");
    let src = tmp.join("d1.rs");
    let bin = tmp.join("d1_bin");
    fs::write(&src, &program).unwrap();
    let out = Command::new("rustc")
        .args(["--edition=2021", "-D", "warnings"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc");
    assert!(out.status.success(), "rustc failed:\n{}\n{program}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(&bin).output().expect("run");
    assert!(run.status.success(), "run failed:\n{}", String::from_utf8_lossy(&run.stderr));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn string_chomp_borrows_local_string_without_move() {
    let b = compile(
        r##"local = raw + "!"
a = local.chomp("!")
b = local.chomp
"#{a}|#{b}|#{local}""##,
        vec![("raw", Type::string())],
        BTreeMap::new(),
    );
    let program = format!(
        r##"#[allow(unused_parens)]
fn t_chomp(raw: &str) -> String {{ {code} }}

fn main() {{
    assert_eq!(t_chomp("hello\n"), "hello\n|hello\n!|hello\n!");
    assert_eq!(t_chomp("hi"), "hi|hi!|hi!");
}}
"##,
        code = b.code
    );
    let tmp = fresh_dir("d1-chomp-borrow");
    let src = tmp.join("chomp.rs");
    let bin = tmp.join("chomp_bin");
    fs::write(&src, &program).unwrap();
    let out = Command::new("rustc")
        .args(["--edition=2021", "-D", "warnings"])
        .arg(&src)
        .arg("-o")
        .arg(&bin)
        .output()
        .expect("rustc");
    assert!(out.status.success(), "rustc failed:\n{}\n{program}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(&bin).output().expect("run");
    assert!(run.status.success(), "run failed:\n{}", String::from_utf8_lossy(&run.stderr));
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn d3_stdin_and_io_lowering_effects_and_errors() {
    let r_res = compile("Stdin.read_all", vec![], BTreeMap::new());
    assert_eq!(r_res.ty, Type::result(Type::string(), Type::string()));
    assert_eq!(r_res.inferred_effects, EffectMask::IO);
    assert!(!r_res.fallible);
    assert!(r_res.stdlib_runtime.contains("stdin_helpers"));
    assert!(r_res.code.contains("r2r_stdin_read_all()"));
    assert!(!r_res.code.contains("r2r_stdin_read_all()?"));

    let r_bang = compile("Stdin.read_all!", vec![], BTreeMap::new());
    assert_eq!(r_bang.ty, Type::string());
    assert_eq!(r_bang.inferred_effects, EffectMask::IO.union(EffectMask::FALLIBLE));
    assert!(r_bang.fallible);
    assert!(r_bang.stdlib_runtime.contains("stdin_helpers"));
    assert!(r_bang.code.contains("r2r_stdin_read_all()?"));

    for (src, helper) in [
        ("Io.print(s)", "r2r_io_print"),
        ("Io.puts(s)", "r2r_io_puts"),
        ("Io.eprintln(s)", "r2r_io_eprintln"),
    ] {
        let b = compile(src, vec![("s", Type::string())], BTreeMap::new());
        assert_eq!(b.ty, Type::Unit, "unit return for {src}");
        assert_eq!(b.inferred_effects, EffectMask::IO, "IO effect for {src}");
        assert!(b.stdlib_runtime.contains("io_helpers"), "io_helpers for {src}");
        assert!(b.code.contains(helper), "expected {helper} in {}", b.code);
    }

    let tags: BTreeSet<String> = ["stdin_helpers", "io_helpers"].into_iter().map(str::to_string).collect();
    let rt = emit_stdlib_runtime(&tags);
    assert!(rt.contains("fn r2r_stdin_read_all() -> Result<String, String>"));
    assert!(rt.contains("fn r2r_io_print(s: &str)"));
    assert!(rt.contains("fn r2r_io_puts(s: &str)"));
    assert!(rt.contains("fn r2r_io_eprintln(s: &str)"));

    assert!(compile_err("Stdin.read_all(\"x\")", vec![]).contains("expects 0 argument(s)"));
    assert!(compile_err("Stdin.read_all!(\"x\")", vec![]).contains("expects 0 argument(s)"));
    assert!(compile_err("Stdin.bogus", vec![]).contains("unknown method `bogus` on `Stdin`"));
    assert!(compile_err("Io.print()", vec![]).contains("expects 1 argument(s)"));
    assert!(compile_err("Io.puts(\"a\", \"b\")", vec![]).contains("expects 1 argument(s)"));
    assert!(compile_err("Io.eprintln(42)", vec![]).contains("expects a string argument"));
    assert!(compile_err("Io.write(\"hi\")", vec![]).contains("unknown method `write` on `Io`"));
}
