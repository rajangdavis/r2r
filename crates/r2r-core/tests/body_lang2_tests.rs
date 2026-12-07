use r2r_core::{
    emit_newtype_rust, emit_tagged_enum_rust, BodyCompiler, BodyConfig, EnumVariantSpec, HelperSig,
    NewtypeSpec, NoopExtension, ScalarType, TaggedEnumSpec, Type,
};
use std::collections::BTreeMap;

fn msg_enum() -> TaggedEnumSpec {
    TaggedEnumSpec::new(
        "Msg",
        vec![
            EnumVariantSpec::unit("Quit"),
            EnumVariantSpec::tuple("Tick", vec![Type::i64()]),
            EnumVariantSpec::struct_variant(
                "Resize",
                vec![("w".into(), Type::i64()), ("h".into(), Type::i64())],
            ),
            EnumVariantSpec::tuple("Note", vec![Type::string()]),
        ],
    )
}

fn app_err_enum() -> TaggedEnumSpec {
    TaggedEnumSpec::new(
        "AppErr",
        vec![
            EnumVariantSpec::unit("Empty"),
            EnumVariantSpec::tuple("Neg", vec![Type::i64()]),
        ],
    )
}

fn port_newtype() -> NewtypeSpec {
    NewtypeSpec::new("Port", ScalarType::I64)
        .with_min_i64(1)
        .with_max_i64(65535)
}

fn username_newtype() -> NewtypeSpec {
    NewtypeSpec::new("Username", ScalarType::String)
        .with_non_empty(true)
        .with_min_length(3)
}

fn std_enums() -> BTreeMap<String, TaggedEnumSpec> {
    BTreeMap::from([
        ("Msg".into(), msg_enum()),
        ("AppErr".into(), app_err_enum()),
    ])
}

fn std_newtypes() -> BTreeMap<String, NewtypeSpec> {
    BTreeMap::from([
        ("Port".into(), port_newtype()),
        ("Username".into(), username_newtype()),
    ])
}

#[test]
fn result_constructors_unification_fail_and_try() {
    let ext = NoopExtension;
    // Unify ok(1) and err("bad") without expected return type
    let b = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "if flag\n  ok(1)\nelse\n  err(\"bad\")\nend", &ext)
            .with_params(vec![("flag".into(), Type::bool())]),
    )
    .expect("compile if ok/err");
    assert_eq!(b.ty, Type::result(Type::i64(), Type::string()));
    assert!(!b.fallible);

    // Typed fail + try! inside Result<i64, AppErr> does not mark legacy fallible
    let b_typed = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            "if x < 0\n  fail(AppErr::Neg(x))\nend\nv = try!(r)\nok(v + x)",
            &ext,
        )
        .with_params(vec![
            ("x".into(), Type::i64()),
            ("r".into(), Type::result(Type::i64(), Type::tagged_enum("AppErr"))),
        ])
        .with_expected_return(Type::result(Type::i64(), Type::tagged_enum("AppErr")))
        .with_tagged_enums(std_enums()),
    )
    .expect("compile typed fail + try!");
    assert!(b_typed.code.contains("return Err(AppErr::Neg(x))"));
    assert!(b_typed.code.contains("r.clone()?"));

    // Legacy fallible body: fail("boom") sets fallible = true
    let b_legacy = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "if x < 0\n  fail(\"neg\")\nend\nx", &ext)
            .with_params(vec![("x".into(), Type::i64())])
            .with_expected_return(Type::i64()),
    )
    .expect("compile legacy fail");
    assert!(b_legacy.fallible);

    // Refusal: fail(AppErr::Empty) in non-Result body
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "if x < 0\n  fail(AppErr::Empty)\nend\nx", &ext)
            .with_params(vec![("x".into(), Type::i64())])
            .with_expected_return(Type::i64())
            .with_tagged_enums(std_enums()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("non-string error type"), "{err}");

    // Refusal: try! error type mismatch
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "v = r.try!\nok(v)", &ext)
            .with_params(vec![("r".into(), Type::result(Type::i64(), Type::string()))])
            .with_expected_return(Type::result(Type::i64(), Type::tagged_enum("AppErr")))
            .with_tagged_enums(std_enums()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("does not match enclosing return error type"), "{err}");

    // Refusal: try! on non-Result
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "try!(x)", &ext).with_params(vec![("x".into(), Type::i64())]),
    )
    .unwrap_err();
    assert!(err.to_string().contains("requires a `Result<T, E>`"), "{err}");

    // try! inside iterator pipeline safely falls back to loop (no ? inside closure)
    let b_pipe = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "xs.map { |x| Port.new(x).try! }", &ext)
            .with_params(vec![("xs".into(), Type::list(Type::i64()))])
            .with_newtypes(std_newtypes()),
    )
    .expect("compile try! in map");
    assert!(b_pipe.fallible);
    assert!(b_pipe.code.contains("for "), "expected loop fallback: {}", b_pipe.code);
    assert!(b_pipe.code.contains("Port::new(x)?"), "{}", b_pipe.code);
}

#[test]
fn result_combinators_and_refusals() {
    let ext = NoopExtension;
    let res_ty = Type::result(Type::i64(), Type::string());
    let b = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            "a = r.ok?\nb = r.err?\nc = r.ok\nd = r.err\ne = r.unwrap_or(0)\nf = r.unwrap_or_else { |msg| msg.length }\ng = r.map { |v| v + 1 }\nh = g.map_err { |msg| msg.upcase }\nh.and_then { |v| ok(v.to_s) }",
            &ext,
        )
        .with_params(vec![("r".into(), res_ty.clone())]),
    )
    .expect("compile all result methods");
    assert_eq!(b.ty, Type::result(Type::string(), Type::string()));
    assert!(b.code.contains(".is_ok()"));
    assert!(b.code.contains(".is_err()"));
    assert!(b.code.contains(".ok()"));
    assert!(b.code.contains(".err()"));
    assert!(b.code.contains(".unwrap_or(0)"));
    assert!(b.code.contains(".unwrap_or_else("));
    assert!(b.code.contains(".map_err("));
    assert!(b.code.contains(".and_then("));

    // Refusal: and_then error type mismatch
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "r.and_then { |v| err(v) }", &ext)
            .with_params(vec![("r".into(), res_ty)]),
    )
    .unwrap_err();
    assert!(err.to_string().contains("does not match receiver error type"), "{err}");
}

#[test]
fn tagged_enum_construction_and_refusals() {
    let ext = NoopExtension;
    let enums = std_enums();
    for (src, needle) in [
        ("Msg::Quit", "Msg::Quit"),
        ("Msg::Tick(42)", "Msg::Tick(42)"),
        ("Msg::Resize(w: 80, h: 24)", "Msg::Resize { w: 80, h: 24 }"),
    ] {
        let b = BodyCompiler::compile_source(
            BodyConfig::new("t.rb", src, &ext).with_tagged_enums(enums.clone()),
        )
        .unwrap_or_else(|e| panic!("failed `{src}`: {e}"));
        assert_eq!(b.ty, Type::tagged_enum("Msg"));
        assert_eq!(b.code, needle);
    }

    // Typo suggestion on variant
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "Msg::Quitt", &ext).with_tagged_enums(enums.clone()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("Quit"), "{err}");

    // Wrong arity on tuple variant
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "Msg::Tick(1, 2)", &ext).with_tagged_enums(enums.clone()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("expects 1 argument"), "{err}");

    // Missing field on struct variant
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "Msg::Resize(w: 80)", &ext).with_tagged_enums(enums.clone()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("missing required field"), "{err}");

    // Unknown field with typo suggestion
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "Msg::Resize(w: 80, hh: 24)", &ext).with_tagged_enums(enums.clone()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("unknown field `hh`"), "{err}");

    // Payload variant used as unit
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "Msg::Tick", &ext).with_tagged_enums(enums),
    )
    .unwrap_err();
    assert!(err.to_string().contains("requires 1 tuple argument"), "{err}");
}

#[test]
fn case_in_result_and_tagged_enum_exhaustiveness() {
    let ext = NoopExtension;
    let enums = std_enums();

    // Exhaustive Result match emits no unreachable!()
    let b = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            "case r\nin Ok(v)\n  v\nin Err(_)\n  0\nend",
            &ext,
        )
        .with_params(vec![("r".into(), Type::result(Type::i64(), Type::string()))]),
    )
    .expect("compile exhaustive Result match");
    assert!(!b.code.contains("unreachable!()"), "{}", b.code);

    // Non-exhaustive Result match reports missing Err(_)
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "case r\nin Ok(v)\n  v\nend", &ext)
            .with_params(vec![("r".into(), Type::result(Type::i64(), Type::string()))]),
    )
    .unwrap_err();
    assert!(err.to_string().contains("in Err(_)"), "{err}");

    // Exhaustive TaggedEnum match emits no unreachable!()
    let b_enum = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            "case m\nin Msg::Quit\n  0\nin Msg::Tick(n)\n  n\nin Msg::Resize(w:, h:)\n  w + h\nin Msg::Note(s)\n  s.length\nend",
            &ext,
        )
        .with_params(vec![("m".into(), Type::tagged_enum("Msg"))])
        .with_tagged_enums(enums.clone()),
    )
    .expect("compile exhaustive TaggedEnum match");
    assert!(!b_enum.code.contains("unreachable!()"), "{}", b_enum.code);

    // Non-exhaustive TaggedEnum match (missing Resize and Note; Tick only guarded)
    let err = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            "case m\nin Msg::Quit\n  0\nin Msg::Tick(n) if n > 0\n  n\nend",
            &ext,
        )
        .with_params(vec![("m".into(), Type::tagged_enum("Msg"))])
        .with_tagged_enums(enums.clone()),
    )
    .unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("Msg::Tick") && msg.contains("Msg::Resize") && msg.contains("Msg::Note"), "{msg}");

    // Unreachable else after exhaustive TaggedEnum
    let err = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            "case m\nin Msg::Quit\n  0\nin Msg::Tick(_)\n  1\nin Msg::Resize(w:)\n  w\nin Msg::Note(_)\n  2\nelse\n  9\nend",
            &ext,
        )
        .with_params(vec![("m".into(), Type::tagged_enum("Msg"))])
        .with_tagged_enums(enums),
    )
    .unwrap_err();
    assert!(err.to_string().contains("unreachable `else`"), "{err}");
}

#[test]
fn newtype_methods_nominal_safety_and_helper_passing() {
    let ext = NoopExtension;
    let helpers = BTreeMap::from([(
        "fmt_conn".into(),
        HelperSig::new(
            vec![port_newtype().ty(), username_newtype().ty()],
            Type::string(),
        ),
    )]);
    let b = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "p = Port.new(raw).try!\nfmt_conn(p, u)", &ext)
            .with_params(vec![
                ("raw".into(), Type::i64()),
                ("u".into(), username_newtype().ty()),
            ])
            .with_helpers(helpers)
            .with_newtypes(std_newtypes()),
    )
    .expect("compile newtype helper call");
    assert!(b.code.contains("Port::new(raw)?"), "{}", b.code);
    // Port is Copy (passed by value), Username is String-backed (passed by &u)
    assert!(b.code.contains("helper_fmt_conn(p, &u)"), "{}", b.code);

    // Nominal safety: Port cannot compare directly with i64
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "p < 100", &ext)
            .with_params(vec![("p".into(), port_newtype().ty())])
            .with_newtypes(std_newtypes()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("cannot combine `Port` and `i64`"), "{err}");

    // Refusal: as_str on numeric newtype
    let err = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "p.as_str", &ext)
            .with_params(vec![("p".into(), port_newtype().ty())])
            .with_newtypes(std_newtypes()),
    )
    .unwrap_err();
    assert!(err.to_string().contains("string newtypes"), "{err}");
}

#[test]
fn live_rustc_deny_warnings_and_execute_lang2() {
    let ext = NoopExtension;
    let enums = std_enums();
    let newtypes = std_newtypes();

    let b_describe = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            concat!(
                "case msg\n",
                "in Msg::Quit\n",
                "  \"quit\"\n",
                "in Msg::Tick(0)\n",
                "  \"zero\"\n",
                "in Msg::Tick(n) if n > 10\n",
                "  \"big:#{n}\"\n",
                "in Msg::Tick(n)\n",
                "  \"tick:#{n}\"\n",
                "in Msg::Resize(w:, h:)\n",
                "  \"resize:#{w}x#{h}\"\n",
                "in Msg::Note(\"ping\")\n",
                "  \"pong\"\n",
                "in Msg::Note(s)\n",
                "  \"note:#{s}\"\n",
                "end"
            ),
            &ext,
        )
        .with_params(vec![("msg".into(), Type::tagged_enum("Msg"))])
        .with_expected_return(Type::string())
        .with_tagged_enums(enums.clone()),
    )
    .expect("compile describe_msg");

    let b_build = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            concat!(
                "case kind\n",
                "in 0\n",
                "  Msg::Quit\n",
                "in 1\n",
                "  Msg::Tick(n)\n",
                "in 2\n",
                "  Msg::Resize(w: n, h: 24)\n",
                "else\n",
                "  Msg::Note(\"ping\")\n",
                "end"
            ),
            &ext,
        )
        .with_params(vec![("kind".into(), Type::i64()), ("n".into(), Type::i64())])
        .with_expected_return(Type::tagged_enum("Msg"))
        .with_tagged_enums(enums.clone()),
    )
    .expect("compile build_msg");

    let b_port = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            "p = Port.new(raw).try!\nif p.get == 13\n  fail(\"unlucky\")\nend\nok(p.value * 2)",
            &ext,
        )
        .with_params(vec![("raw".into(), Type::i64())])
        .with_expected_return(Type::result(Type::i64(), Type::string()))
        .with_newtypes(newtypes.clone()),
    )
    .expect("compile parse_and_double_port");

    let b_ports = BodyCompiler::compile_source(
        BodyConfig::new("t.rb", "ok(xs.map { |x| Port.new(x).try! })", &ext)
            .with_params(vec![("xs".into(), Type::list(Type::i64()))])
            .with_expected_return(Type::result(Type::list(port_newtype().ty()), Type::string()))
            .with_newtypes(newtypes.clone()),
    )
    .expect("compile parse_ports");

    let b_comb = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            concat!(
                "base = r.unwrap_or(5)\n",
                "alt = r.unwrap_or_else { |e| e.length }\n",
                "mapped = r.map { |v| v + 10 }.map_err { |e| e.upcase }.and_then { |v| ok(v + base + alt) }\n",
                "case mapped\n",
                "in Ok(n)\n",
                "  ok(\"ok:#{n}\")\n",
                "in Err(\"BOOM\")\n",
                "  err(\"caught-boom\")\n",
                "in Err(e)\n",
                "  err(e)\n",
                "end"
            ),
            &ext,
        )
        .with_params(vec![("r".into(), Type::result(Type::i64(), Type::string()))])
        .with_expected_return(Type::result(Type::string(), Type::string())),
    )
    .expect("compile result_combinators_exec");

    let b_typed_err = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            concat!(
                "if x == 0\n",
                "  fail(AppErr::Empty)\n",
                "end\n",
                "if x < 0\n",
                "  fail(AppErr::Neg(x))\n",
                "end\n",
                "v = try!(r)\n",
                "ok(v)"
            ),
            &ext,
        )
        .with_params(vec![
            ("x".into(), Type::i64()),
            ("r".into(), Type::result(Type::i64(), Type::tagged_enum("AppErr"))),
        ])
        .with_expected_return(Type::result(Type::i64(), Type::tagged_enum("AppErr")))
        .with_tagged_enums(enums.clone()),
    )
    .expect("compile typed_err_flow");

    let helpers = BTreeMap::from([(
        "fmt_conn".into(),
        HelperSig::new(vec![port_newtype().ty(), username_newtype().ty()], Type::string()),
    )]);
    let b_nt_helper = BodyCompiler::compile_source(
        BodyConfig::new(
            "t.rb",
            "p2 = Port.new(443).try!\nhi = p > p2\n\"#{fmt_conn(p, u)}:#{hi}:#{u.as_str}\"",
            &ext,
        )
        .with_params(vec![
            ("p".into(), port_newtype().ty()),
            ("u".into(), username_newtype().ty()),
        ])
        .with_helpers(helpers)
        .with_newtypes(newtypes),
    )
    .expect("compile newtype_helper_pass");

    let mut src = String::new();
    src.push_str("fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| \"overflow\".to_string()) }\n");
    src.push_str("fn checked_mul_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_mul(b).ok_or_else(|| \"overflow\".to_string()) }\n\n");
    src.push_str(&emit_tagged_enum_rust(&msg_enum()));
    src.push_str("\n\n");
    src.push_str(&emit_tagged_enum_rust(&app_err_enum()));
    src.push_str("\n\n");
    src.push_str(&emit_newtype_rust(&port_newtype()));
    src.push_str("\n\n");
    src.push_str(&emit_newtype_rust(&username_newtype()));
    src.push_str("\n\n");
    src.push_str("fn helper_fmt_conn(p: Port, u: &Username) -> String { format!(\"{}@{}\", u, p) }\n\n");
    src.push_str(&format!("fn describe_msg(msg: &Msg) -> String {{\n    {}\n}}\n\n", b_describe.code));
    src.push_str(&format!("fn build_msg(kind: i64, n: i64) -> Msg {{\n    {}\n}}\n\n", b_build.code));
    src.push_str(&format!("#[allow(unused_parens)]\nfn parse_and_double_port(raw: i64) -> Result<i64, String> {{\n    {}\n}}\n\n", b_port.code));
    src.push_str(&format!("fn parse_ports(xs: Vec<i64>) -> Result<Vec<Port>, String> {{\n    {}\n}}\n\n", b_ports.code));
    src.push_str(&format!("fn result_combinators_exec(r: &Result<i64, String>) -> Result<String, String> {{\n    {}\n}}\n\n", b_comb.code));
    src.push_str(&format!("#[allow(unused_parens)]\nfn typed_err_flow(x: i64, r: &Result<i64, AppErr>) -> Result<i64, AppErr> {{\n    {}\n}}\n\n", b_typed_err.code));
    src.push_str(&format!("#[allow(unused_parens)]\nfn newtype_helper_pass(p: Port, u: &Username) -> Result<String, String> {{\n    Ok({})\n}}\n\n", b_nt_helper.code));

    // Live runtime tests inside the generated crate
    src.push_str(r#"
#[test]
fn runtime_niche_and_newtypes() {
    assert_eq!(std::mem::size_of::<Option<Port>>(), std::mem::size_of::<Port>());
    assert_eq!(std::mem::size_of::<Port>(), 8);
    assert!(Port::new(0).is_err());
    assert!(Port::new(70000).is_err());
    let p = Port::new(8080).unwrap();
    assert_eq!(p.get(), 8080);
    assert!(Username::new("".to_string()).is_err());
    assert!(Username::new("ab".to_string()).is_err());
    let u = Username::new("alice".to_string()).unwrap();
    assert_eq!(u.as_str(), "alice");
    assert_eq!(newtype_helper_pass(p, &u).unwrap(), "alice@8080:true:alice");
}

#[test]
fn runtime_tagged_enum_construct_and_match() {
    assert_eq!(describe_msg(&build_msg(0, 0)), "quit");
    assert_eq!(describe_msg(&build_msg(1, 0)), "zero");
    assert_eq!(describe_msg(&build_msg(1, 5)), "tick:5");
    assert_eq!(describe_msg(&build_msg(1, 42)), "big:42");
    assert_eq!(describe_msg(&build_msg(2, 80)), "resize:80x24");
    assert_eq!(describe_msg(&build_msg(9, 0)), "pong");
    assert_eq!(describe_msg(&Msg::Note("hello".to_string())), "note:hello");
}

#[test]
fn runtime_result_propagation_and_combinators() {
    assert_eq!(parse_and_double_port(8080).unwrap(), 16160);
    assert!(parse_and_double_port(0).is_err());
    assert_eq!(parse_and_double_port(13).unwrap_err(), "unlucky");
    let ok_ports = parse_ports(vec![80, 443]).unwrap();
    assert_eq!(ok_ports.iter().map(|p| p.get()).collect::<Vec<_>>(), vec![80, 443]);
    assert!(parse_ports(vec![80, 0, 443]).is_err());
    assert_eq!(result_combinators_exec(&Ok(7)).unwrap(), "ok:31");
    assert_eq!(result_combinators_exec(&Err("boom".to_string())).unwrap_err(), "caught-boom");
    assert_eq!(result_combinators_exec(&Err("oops".to_string())).unwrap_err(), "OOPS");
    assert_eq!(typed_err_flow(0, &Ok(10)), Err(AppErr::Empty));
    assert_eq!(typed_err_flow(-3, &Ok(10)), Err(AppErr::Neg(-3)));
    assert_eq!(typed_err_flow(9, &Err(AppErr::Empty)), Err(AppErr::Empty));
    assert_eq!(typed_err_flow(9, &Ok(42)), Ok(42));
}
"#);

    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let rs_path = dir.join(format!("r2r_lang2_live_{pid}.rs"));
    let bin_path = dir.join(format!("r2r_lang2_live_{pid}_bin"));
    std::fs::write(&rs_path, &src).expect("write temp rs file");

    let compile = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke rustc");
    let _ = std::fs::remove_file(&rs_path);
    let compile_stderr = String::from_utf8_lossy(&compile.stderr);
    assert!(
        compile.status.success() && compile_stderr.is_empty(),
        "rustc --test -D warnings failed (status={}):\n{compile_stderr}\n--- generated source ---\n{src}",
        compile.status
    );

    let run = std::process::Command::new(&bin_path)
        .output()
        .expect("execute compiled lang2 test binary");
    let _ = std::fs::remove_file(&bin_path);
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success() && stdout.contains("3 passed; 0 failed"),
        "live binary execution failed (status={}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        run.status
    );
}
