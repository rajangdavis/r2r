use r2r_core::body::{BodyCompiler, BodyConfig, ExternSig, HelperSig, KwParam};
use r2r_core::domain::{BodyExtCtx, BodyExtension, ExtCall, NoopExtension};
use r2r_core::prism_util::{self, DslCall, ParsedFile};
use r2r_core::regex_translate::{self, RegexFlags};
use r2r_core::types::{ScalarType, Type};
use r2r_core::CompileError;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

struct MockClapExt;

impl BodyExtension for MockClapExt {
    fn handles_stmt(&self, name: &str) -> bool {
        name == "emit_note"
    }

    fn handles_bare_call(&self, name: &str) -> bool {
        name == "env_var"
    }

    fn handles_receiver_call(&self, name: &str) -> bool {
        name == "year"
    }

    fn refused_builtin(&self, name: &str) -> Option<&'static str> {
        match name {
            "elicit" | "roots" | "sample" | "progress" | "log" => {
                Some("MCP-only built-in is not allowed in a CLI body")
            }
            _ => None,
        }
    }

    fn lower_stmt(
        &self,
        ctx: &mut BodyExtCtx<'_>,
        call: &ExtCall<'_>,
    ) -> Result<Option<String>, CompileError> {
        if call.name == "emit_note" {
            ctx.mark_context();
            let msg = call
                .args
                .first()
                .map(|(c, _)| c.as_str())
                .unwrap_or("\"\"");
            return Ok(Some(format!("eprintln!(\"{{}}\", {msg});")));
        }
        Ok(None)
    }

    fn lower_bare_call(
        &self,
        ctx: &mut BodyExtCtx<'_>,
        call: &ExtCall<'_>,
    ) -> Result<Option<(String, Type)>, CompileError> {
        if call.name == "env_var" {
            ctx.mark_fallible();
            ctx.mark_async("reads environment asynchronously");
            let key = call
                .args
                .first()
                .map(|(c, _)| c.as_str())
                .unwrap_or("\"\"");
            return Ok(Some((format!("read_env({key}).await?"), Type::string())));
        }
        Ok(None)
    }

    fn lower_receiver_call(
        &self,
        _ctx: &mut BodyExtCtx<'_>,
        recv_code: &str,
        recv_ty: &Type,
        call: &ExtCall<'_>,
    ) -> Result<Option<(String, Type)>, CompileError> {
        if matches!(recv_ty, Type::Opaque(ref n) if n == "Jiff::Zoned") && call.name == "year" {
            return Ok(Some((format!("{recv_code}.year() as i64"), Type::i64())));
        }
        Ok(None)
    }
}

#[test]
fn checked_integer_ops_and_float_arithmetic() {
    let cfg = BodyConfig::new("arith.rbst", "x = a + b\ny = x * 3 - (a / b) % 2\n-y", &NoopExtension)
        .with_params(vec![("a".into(), Type::i64()), ("b".into(), Type::i64())])
        .with_expected_return(Type::i64());
    let lowered = BodyCompiler::compile_source(cfg).unwrap();
    assert_eq!(lowered.ty, Type::i64());
    assert!(lowered.fallible);
    assert_eq!(
        lowered.checked_ops,
        set(&["add:i64", "sub:i64", "mul:i64", "div:i64", "rem:i64", "neg:i64"])
    );
    assert!(lowered.code.contains("checked_add_i64(a, b)?"));
    assert!(lowered.code.contains("checked_neg_i64(y)?"));
    assert!(lowered.unused_locals.is_empty());

    let cfg32 = BodyConfig::new("i32.rbst", "-(n + 1)", &NoopExtension)
        .with_params(vec![("n".into(), Type::i32())])
        .with_expected_return(Type::i32());
    let l32 = BodyCompiler::compile_source(cfg32).unwrap();
    assert_eq!(l32.ty, Type::i32());
    assert_eq!(l32.checked_ops, set(&["add:i32", "neg:i32"]));
    assert!(l32.code.contains("checked_add_i32(n, 1)?"));
    assert!(l32.code.contains("checked_neg_i32("));

    let cfg_f = BodyConfig::new("float.rbst", "(value * 100.0 + 1) / 2.0", &NoopExtension)
        .with_params(vec![("value".into(), Type::f64())])
        .with_expected_return(Type::f64());
    let lf = BodyCompiler::compile_source(cfg_f).unwrap();
    assert_eq!(lf.ty, Type::f64());
    assert!(!lf.fallible);
    assert!(lf.checked_ops.is_empty());
}

#[test]
fn string_interpolation_and_methods() {
    let cfg = BodyConfig::new(
        "str.rbst",
        "s = name.strip.upcase\n\"{#{s}}:#{s.length}\"",
        &NoopExtension,
    )
    .with_params(vec![("name".into(), Type::string())])
    .with_expected_return(Type::string());
    let lowered = BodyCompiler::compile_source(cfg).unwrap();
    assert_eq!(lowered.ty, Type::string());
    assert!(lowered.code.contains("format!(\"{{{}}}:{}\""));
    assert!(lowered.code.contains("to_uppercase()"));
    assert!(lowered.code.contains("chars().count() as i64"));

    // Direct interpolation of Option is refused cleanly.
    let bad_opt = BodyConfig::new("bad_opt.rbst", "\"hi #{prefix}\"", &NoopExtension)
        .with_params(vec![("prefix".into(), Type::opt(Type::string()))]);
    let err = BodyCompiler::compile_source(bad_opt).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-BODY"));
    assert!(err.diagnostics[0].message.contains("optional"));

    // Regex gsub registers translated pattern.
    let re_cfg = BodyConfig::new(
        "re.rbst",
        "s.gsub(/\\d+/, \"#\")",
        &NoopExtension,
    )
    .with_params(vec![("s".into(), Type::string())]);
    let re_res = BodyCompiler::compile_source(re_cfg).unwrap();
    assert_eq!(re_res.regexes.len(), 1);
    assert_eq!(re_res.regexes[0].0, "RE_0");
    assert_eq!(re_res.regexes[0].1, "(?m)[0-9]+");
    assert!(re_res.code.contains("RE_0.replace_all("));
}

#[test]
fn control_flow_case_if_unless_and_guard_return() {
    let src = r#"
return "zero" if n == 0
unless flag
  case mode
  when "a", "b" then "ab"
  when /\A\d+\z/ then "digits"
  else "other"
  end
else
  if n > 10
    "big"
  elsif n > 0
    "pos"
  else
    "neg"
  end
end
"#;
    let cfg = BodyConfig::new("ctrl.rbst", src, &NoopExtension)
        .with_params(vec![
            ("n".into(), Type::i64()),
            ("flag".into(), Type::bool()),
            ("mode".into(), Type::string()),
        ])
        .with_expected_return(Type::string());
    let lowered = BodyCompiler::compile_source(cfg).unwrap();
    assert_eq!(lowered.ty, Type::string());
    assert!(lowered.code.contains("if (n == 0) { return \"zero\".to_string(); }"));
    assert!(lowered.code.contains("if !(flag)"));
    assert!(lowered.code.contains("RE_0.is_match(__k)"));
    assert_eq!(lowered.regexes.len(), 1);
    assert_eq!(lowered.regexes[0].1, r"(?m)\A[0-9]+\z");
}

#[test]
fn option_fallback_and_list_blocks() {
    let cfg = BodyConfig::new(
        "opt_list.rbst",
        r#"
first_w = words.first || ""
upper = words.map { |w| w.upcase }
non_empty = upper.select { |w| !w.empty? }
has_hi = non_empty.any? { |w| w == "HI" }
all_ok = non_empty.all? { |w| w.length > 0 }
words.each do |w|
  w.upcase
end
has_hi && all_ok && !first_w.empty?
"#,
        &NoopExtension,
    )
    .with_params(vec![("words".into(), Type::list(Type::string()))])
    .with_expected_return(Type::bool());
    let lowered = BodyCompiler::compile_source(cfg).unwrap();
    assert_eq!(lowered.ty, Type::bool());
    assert!(lowered.code.contains("words.first().cloned().unwrap_or(\"\".to_string())"));
    assert!(lowered.code.contains("for w in words.iter().cloned()"));
}

#[test]
fn helpers_externs_structs_and_mock_clap_extension() {
    let mut helpers = BTreeMap::new();
    helpers.insert(
        "greet".to_string(),
        HelperSig::new(vec![Type::string()], Type::string())
            .with_fallible(true)
            .with_kw(vec![KwParam {
                name: "prefix".into(),
                ty: Type::string(),
                default_rust: Some("\"Hello\"".into()),
            }]),
    );
    let mut externs = BTreeMap::new();
    externs.insert(
        "rust_hash".to_string(),
        ExternSig::new(vec![Type::string()], Type::string()),
    );
    let mut structs = BTreeMap::new();
    structs.insert(
        "User".to_string(),
        vec![("name".into(), Type::string()), ("age".into(), Type::i64())],
    );

    let src = r#"
emit_note("starting")
val = env_var("APP_MODE")
yr = ts.year
rust_hash(greet(user.name, prefix: val)) + yr.to_s
"#;
    let cfg = BodyConfig::new("ext.rbst", src, &MockClapExt)
        .with_params(vec![
            ("user".into(), Type::Struct("User".into())),
            ("ts".into(), Type::Opaque("Jiff::Zoned".into())),
        ])
        .with_helpers(helpers)
        .with_externs(externs)
        .with_structs(structs)
        .with_expected_return(Type::string());

    let lowered = BodyCompiler::compile_source(cfg).unwrap();
    assert_eq!(lowered.ty, Type::string());
    assert!(lowered.fallible);
    assert!(lowered.uses_async);
    assert!(lowered.uses_context);
    assert_eq!(lowered.used_helpers, set(&["greet"]));
    assert_eq!(lowered.used_externs, set(&["rust_hash"]));
    assert!(lowered.code.contains("helper_greet(&*user.name, &*val)?"));
    assert!(lowered.code.contains("ts.year() as i64"));
    assert!(lowered.code.contains("read_env(\"APP_MODE\".to_string()).await?"));

    // Refused MCP builtin triggers E-BODY immediately with exact reason.
    let refused_cfg = BodyConfig::new("refused.rbst", "elicit(\"ask\")", &MockClapExt);
    let err = BodyCompiler::compile_source(refused_cfg).unwrap_err();
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-BODY"));
    assert!(err.diagnostics[0].message.contains("MCP-only built-in"));
}

#[test]
fn diagnostics_include_did_you_mean_and_fixes() {
    let mut helpers = BTreeMap::new();
    helpers.insert(
        "add".to_string(),
        HelperSig::new(vec![Type::i64(), Type::i64()], Type::i64()),
    );

    // Typo in helper name
    let cfg1 = BodyConfig::new("typo1.rbst", "ad(a, b)", &NoopExtension)
        .with_params(vec![("a".into(), Type::i64()), ("b".into(), Type::i64())])
        .with_helpers(helpers);
    let err1 = BodyCompiler::compile_source(cfg1).unwrap_err();
    assert_eq!(err1.diagnostics[0].code.as_deref(), Some("E-BODY"));
    assert!(err1.diagnostics[0].message.contains("did you mean `add`?"));
    assert!(!err1.diagnostics[0].fixes.is_empty());

    // Typo in method name
    let cfg2 = BodyConfig::new("typo2.rbst", "name.upcas", &NoopExtension)
        .with_params(vec![("name".into(), Type::string())]);
    let err2 = BodyCompiler::compile_source(cfg2).unwrap_err();
    assert_eq!(err2.diagnostics[0].code.as_deref(), Some("E-BODY"));
    assert!(err2.diagnostics[0].message.contains("did you mean `upcase`?"));
    assert!(!err2.diagnostics[0].fixes.is_empty());

    // Regex translation error propagation
    let bad_re = regex_translate::translate("foo(?=bar)", RegexFlags::default());
    assert!(bad_re.is_err());
}

/// Minimal schema extractor for real `clap_dsl/examples/*.rbst` fixtures:
/// collects `args`, `helper`, `command -> run`, and `law` blocks and compiles every body.
struct CompiledFixture {
    helpers: BTreeMap<String, r2r_core::body::LoweredBody>,
    commands: BTreeMap<String, r2r_core::body::LoweredBody>,
    laws: BTreeMap<String, r2r_core::body::LoweredBody>,
}

fn compile_clap_fixture(rel_path: &str) -> CompiledFixture {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let source = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    let path_str = path.to_string_lossy().into_owned();
    let parsed = ParsedFile::parse(&path_str, &source).expect("fixture should parse cleanly");
    let top = parsed.top_level_calls().expect("top-level calls");
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].name, "cli");

    let cli_block = top[0].block.as_ref().expect("cli block");
    let decls = prism_util::block_children(cli_block, &parsed.index, &parsed.path, parsed.source)
        .expect("cli children");

    let mut args_schemas: BTreeMap<String, Vec<(String, Type)>> = BTreeMap::new();
    let mut helper_sigs: BTreeMap<String, HelperSig> = BTreeMap::new();
    let mut compiled_helpers = BTreeMap::new();
    let mut compiled_commands = BTreeMap::new();
    let mut compiled_laws = BTreeMap::new();

    for decl in &decls {
        match decl.name.as_str() {
            "args" => {
                let name = prism_util::as_symbol_or_string(&decl.pos[0]).expect("args name");
                let blk = decl.block.as_ref().expect("args block");
                let fields =
                    prism_util::block_children(blk, &parsed.index, &parsed.path, parsed.source)
                        .expect("args fields");
                let mut schema = Vec::new();
                for f in &fields {
                    let fname = prism_util::as_symbol_or_string(&f.pos[0]).expect("field name");
                    let fty = if f.name == "flag" {
                        Type::bool()
                    } else {
                        let raw_ty = prism_util::as_symbol_or_string(&f.pos[1]).expect("field type");
                        let base = Type::from_dsl(&raw_ty)
                            .unwrap_or_else(|| panic!("unknown type {raw_ty}"));
                        let is_opt = f
                            .kw_get("optional")
                            .and_then(prism_util::as_bool)
                            .unwrap_or(false);
                        let ty_with_enum = if let Some(enum_vals) =
                            f.kw_get("enum").and_then(prism_util::as_string_array)
                        {
                            let sc = base.scalar_of().unwrap_or(ScalarType::String);
                            Type::Enum {
                                scalar: sc,
                                name: fname.clone(),
                                values: enum_vals,
                            }
                        } else {
                            base
                        };
                        if is_opt {
                            Type::opt(ty_with_enum)
                        } else {
                            ty_with_enum
                        }
                    };
                    schema.push((fname, fty));
                }
                args_schemas.insert(name, schema);
            }
            "helper" => {
                let hname = prism_util::as_symbol_or_string(&decl.pos[0]).expect("helper name");
                let arg_type_names = decl
                    .kw_get("args")
                    .and_then(prism_util::as_string_array)
                    .unwrap_or_default();
                let arg_types: Vec<Type> = arg_type_names
                    .iter()
                    .map(|t| Type::from_dsl(t).unwrap_or_else(|| panic!("unknown type {t}")))
                    .collect();
                let ret_name = decl
                    .kw_get("returns")
                    .and_then(prism_util::as_symbol_or_string)
                    .expect("helper returns");
                let ret_ty = Type::from_dsl(&ret_name).expect("valid return type");
                let blk = decl.block.as_ref().expect("helper block");
                let param_names = extract_block_param_names(blk);
                assert_eq!(param_names.len(), arg_types.len());
                let params: Vec<(String, Type)> =
                    param_names.into_iter().zip(arg_types.iter().cloned()).collect();

                let cfg = BodyConfig::new(&parsed.path, parsed.source, &MockClapExt)
                    .with_params(params)
                    .with_expected_return(ret_ty.clone())
                    .with_helpers(helper_sigs.clone());
                let mut compiler = BodyCompiler::new(cfg);
                let lowered = compiler
                    .compile_block(blk)
                    .unwrap_or_else(|e| panic!("helper {hname} failed: {}", e.render(Some(parsed.source))));
                assert_eq!(lowered.ty, ret_ty);
                helper_sigs.insert(
                    hname.clone(),
                    HelperSig::new(arg_types, ret_ty).with_fallible(lowered.fallible),
                );
                compiled_helpers.insert(hname, lowered);
            }
            "command" => {
                let cname = prism_util::as_symbol_or_string(&decl.pos[0]).expect("command name");
                let params = decl
                    .kw_get("args")
                    .and_then(prism_util::as_symbol_or_string)
                    .map(|aname| {
                        args_schemas
                            .get(&aname)
                            .unwrap_or_else(|| panic!("missing args {aname}"))
                            .clone()
                    })
                    .unwrap_or_default();
                let blk = decl.block.as_ref().expect("command block");
                let children =
                    prism_util::block_children(blk, &parsed.index, &parsed.path, parsed.source)
                        .expect("command children");
                let run_call: &DslCall<'_> = children
                    .iter()
                    .find(|c| c.name == "run")
                    .expect("command run block");
                let run_blk = run_call.block.as_ref().expect("run block");
                let cfg = BodyConfig::new(&parsed.path, parsed.source, &MockClapExt)
                    .with_params(params)
                    .with_expected_return(Type::string())
                    .with_helpers(helper_sigs.clone());
                let mut compiler = BodyCompiler::new(cfg);
                let lowered = compiler
                    .compile_block(run_blk)
                    .unwrap_or_else(|e| panic!("command {cname} failed: {}", e.render(Some(parsed.source))));
                assert_eq!(lowered.ty, Type::string());
                compiled_commands.insert(cname, lowered);
            }
            "law" => {
                let lname = prism_util::as_symbol_or_string(&decl.pos[0]).expect("law name");
                let params = decl
                    .kw_get("forall")
                    .and_then(prism_util::as_symbol_or_string)
                    .map(|aname| {
                        args_schemas
                            .get(&aname)
                            .unwrap_or_else(|| panic!("missing forall args {aname}"))
                            .clone()
                    })
                    .unwrap_or_default();
                let blk = decl.block.as_ref().expect("law block");
                let cfg = BodyConfig::new(&parsed.path, parsed.source, &MockClapExt)
                    .with_params(params)
                    .with_expected_return(Type::bool())
                    .with_helpers(helper_sigs.clone());
                let mut compiler = BodyCompiler::new(cfg);
                let lowered = compiler
                    .compile_block(blk)
                    .unwrap_or_else(|e| panic!("law {lname} failed: {}", e.render(Some(parsed.source))));
                assert_eq!(lowered.ty, Type::bool());
                compiled_laws.insert(lname, lowered);
            }
            other => panic!("unexpected cli child decl: {other}"),
        }
    }

    CompiledFixture {
        helpers: compiled_helpers,
        commands: compiled_commands,
        laws: compiled_laws,
    }
}

fn extract_block_param_names(blk: &ruby_prism::BlockNode<'_>) -> Vec<String> {
    let Some(params) = blk.parameters().and_then(|p| p.as_block_parameters_node()) else {
        return Vec::new();
    };
    let Some(plist) = params.parameters() else {
        return Vec::new();
    };
    plist
        .requireds()
        .iter()
        .map(|n| {
            let req = n.as_required_parameter_node().expect("required param");
            String::from_utf8_lossy(req.name().as_slice()).into_owned()
        })
        .collect()
}

#[test]
fn real_fixture_calc_rbst_compiles_every_body() {
    let f = compile_clap_fixture("../../test/fixtures/clap_dsl/examples/calc.rbst");
    assert_eq!(f.helpers.len(), 3);
    assert_eq!(f.commands.len(), 4);
    assert_eq!(f.laws.len(), 4);

    assert_eq!(f.helpers["add"].checked_ops, set(&["add:i64"]));
    assert!(f.helpers["add"].fallible);
    assert_eq!(f.helpers["sub"].checked_ops, set(&["sub:i64"]));
    assert_eq!(f.helpers["scale"].checked_ops, set(&["mul:i64", "neg:i64"]));

    assert_eq!(f.commands["add"].used_helpers, set(&["add"]));
    assert!(f.commands["add"].fallible);
    assert_eq!(f.commands["scale"].used_helpers, set(&["scale"]));
    assert!(!f.commands["about"].fallible);

    assert_eq!(f.laws["add_commutes"].used_helpers, set(&["add"]));
    assert_eq!(f.laws["sub_inverts_add"].used_helpers, set(&["add", "sub"]));
    assert_eq!(f.laws["negate_flips_sign"].used_helpers, set(&["scale"]));
    assert_eq!(f.laws["negate_flips_sign"].checked_ops, set(&["neg:i64"]));
    assert_eq!(f.laws["zero_identity"].used_helpers, set(&["add", "sub"]));
}

#[test]
fn real_fixture_text_rbst_compiles_every_body() {
    let f = compile_clap_fixture("../../test/fixtures/clap_dsl/examples/text.rbst");
    assert_eq!(f.helpers.len(), 3);
    assert_eq!(f.commands.len(), 3);
    assert_eq!(f.laws.len(), 4);

    assert_eq!(f.helpers["join_words"].used_helpers, set(&["apply_case"]));
    assert!(f.helpers["apply_case"].code.contains("to_uppercase()"));
    assert!(f.helpers["apply_case"].code.contains("to_lowercase()"));
    assert!(f.helpers["tag"].code.contains("prefix.is_none()"));

    assert_eq!(f.commands["join"].used_helpers, set(&["join_words"]));
    assert_eq!(f.commands["tag"].used_helpers, set(&["tag"]));
    assert!(!f.commands["percent"].fallible);

    assert_eq!(
        f.laws["upper_is_idempotent"].used_helpers,
        set(&["apply_case", "join_words"])
    );
    assert_eq!(f.laws["join_keeps_first_word"].used_helpers, set(&["join_words"]));
    assert!(f.laws["join_keeps_first_word"].code.contains("unwrap_or"));
    assert_eq!(f.laws["tag_ends_with_name"].used_helpers, set(&["tag"]));
    assert_eq!(f.laws["hash_adds_one_char"].used_helpers, set(&["tag"]));
    assert_eq!(f.laws["hash_adds_one_char"].checked_ops, set(&["add:i64"]));
    assert!(f.laws["hash_adds_one_char"].fallible);
}

#[test]
fn review_regression_fixes_borrow_elsif_opt_and_numeric_lit() {
    // 1. Computed receiver chomp & case bind owned temp before &str deref (no E0716)
    let chomp_res = BodyCompiler::compile_source(
        BodyConfig::new("chomp.rbst", "s.upcase.chomp + s.strip.chomp(\"!\")", &NoopExtension)
            .with_params(vec![("s".into(), Type::string())])
            .with_expected_return(Type::string()),
    )
    .unwrap();
    assert!(chomp_res.code.contains("let __owned ="));
    assert!(chomp_res.code.contains("let __s: &str = &*__owned;"));

    let case_res = BodyCompiler::compile_source(
        BodyConfig::new(
            "case_tmp.rbst",
            "case s.upcase\nwhen \"HI\" then \"yes\"\nelse \"no\"\nend",
            &NoopExtension,
        )
        .with_params(vec![("s".into(), Type::string())])
        .with_expected_return(Type::string()),
    )
    .unwrap();
    assert!(case_res.code.contains("let __k_owned ="));
    assert!(case_res.code.contains("let __k: &str = &*__k_owned;"));

    // 2. Coerced elsif branch is braced cleanly (never else Some(if ...))
    let elsif_res = BodyCompiler::compile_source(
        BodyConfig::new(
            "elsif_opt.rbst",
            "if a\n  nil\nelsif b\n  \"x\"\nelse\n  \"y\"\nend",
            &NoopExtension,
        )
        .with_params(vec![("a".into(), Type::bool()), ("b".into(), Type::bool())]),
    )
    .unwrap();
    assert_eq!(elsif_res.ty, Type::opt(Type::string()));
    assert!(!elsif_res.code.contains("else Some("));
    assert!(elsif_res.code.contains("else { Some("));

    // 3. Opt(i32) unified with Opt(IntLit) stays Opt(i32) (never Opt(Opt(i32)))
    let opt_res = BodyCompiler::compile_source(
        BodyConfig::new(
            "opt_unify.rbst",
            "if flag\n  x\nelse\n  flag ? 7 : nil\nend",
            &NoopExtension,
        )
        .with_params(vec![
            ("flag".into(), Type::bool()),
            ("x".into(), Type::opt(Type::i32())),
        ]),
    )
    .unwrap();
    assert_eq!(opt_res.ty, Type::opt(Type::i32()));

    // 4. IntLit receiver on abs/min/clamp gets explicit type annotation (no E0689)
    let num_res = BodyCompiler::compile_source(
        BodyConfig::new("num_lit.rbst", "(-5).abs + 5.abs + 5.min(10) + 5.clamp(0, 10)", &NoopExtension),
    )
    .unwrap();
    assert!(num_res.code.contains("as i64).abs()"), "got: {}", num_res.code);
    assert!(num_res.code.contains("(5 as i64).abs()"), "got: {}", num_res.code);
    assert!(num_res.code.contains("(5 as i64).min(10)"));
    assert!(num_res.code.contains("(5 as i64).clamp(0, 10)"));

    // 5. Overflowing float literal rejected cleanly instead of emitting inf.0
    let inf_err = BodyCompiler::compile_source(BodyConfig::new("inf.rbst", "1e999", &NoopExtension))
        .unwrap_err();
    assert!(inf_err.diagnostics[0].message.contains("overflows f64"));
}

#[test]
fn body_extension_handles_fast_path_skips_unhandled_calls() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountingExt {
        stmt_calls: AtomicUsize,
        bare_calls: AtomicUsize,
        recv_calls: AtomicUsize,
        enable: bool,
    }

    impl BodyExtension for CountingExt {
        fn handles_stmt(&self, name: &str) -> bool {
            self.enable && name == "ping_stmt"
        }
        fn handles_bare_call(&self, name: &str) -> bool {
            self.enable && name == "ping_bare"
        }
        fn handles_receiver_call(&self, name: &str) -> bool {
            self.enable && name == "ping_recv"
        }
        fn lower_stmt(
            &self,
            _ctx: &mut BodyExtCtx<'_>,
            _call: &ExtCall<'_>,
        ) -> Result<Option<String>, CompileError> {
            self.stmt_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some("/* ping */".to_string()))
        }
        fn lower_bare_call(
            &self,
            _ctx: &mut BodyExtCtx<'_>,
            _call: &ExtCall<'_>,
        ) -> Result<Option<(String, Type)>, CompileError> {
            self.bare_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some(("\"ok\".to_string()".to_string(), Type::string())))
        }
        fn lower_receiver_call(
            &self,
            _ctx: &mut BodyExtCtx<'_>,
            recv_code: &str,
            _recv_ty: &Type,
            _call: &ExtCall<'_>,
        ) -> Result<Option<(String, Type)>, CompileError> {
            self.recv_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Some((format!("{recv_code}.len() as i64"), Type::i64())))
        }
    }

    // With handles_* returning false, lower_* hooks are never invoked even for normal calls.
    let disabled = CountingExt {
        stmt_calls: AtomicUsize::new(0),
        bare_calls: AtomicUsize::new(0),
        recv_calls: AtomicUsize::new(0),
        enable: false,
    };
    let cfg = BodyConfig::new("fastpath_off.rbst", "x = s.upcase\nx.strip + \"!\"", &disabled)
        .with_params(vec![("s".into(), Type::string())]);
    BodyCompiler::compile_source(cfg).unwrap();
    assert_eq!(disabled.stmt_calls.load(Ordering::SeqCst), 0);
    assert_eq!(disabled.bare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(disabled.recv_calls.load(Ordering::SeqCst), 0);

    // With handles_* enabled only for ping_*, only those names reach lower_*.
    let enabled = CountingExt {
        stmt_calls: AtomicUsize::new(0),
        bare_calls: AtomicUsize::new(0),
        recv_calls: AtomicUsize::new(0),
        enable: true,
    };
    let cfg2 = BodyConfig::new(
        "fastpath_on.rbst",
        "ping_stmt(s)\na = ping_bare()\nn = a.ping_recv\na.upcase + n.to_s",
        &enabled,
    )
    .with_params(vec![("s".into(), Type::string())]);
    let lowered = BodyCompiler::compile_source(cfg2).unwrap();
    assert_eq!(lowered.ty, Type::string());
    assert_eq!(enabled.stmt_calls.load(Ordering::SeqCst), 1);
    assert_eq!(enabled.bare_calls.load(Ordering::SeqCst), 1);
    assert_eq!(enabled.recv_calls.load(Ordering::SeqCst), 1);
}

#[test]
fn raise_statement_modifier_case_branch_and_errors() {
    // Statement modifier form (if + unless) + dynamic string & variable
    let mod_src = r#"
raise "unknown interval" if pair.empty?
raise "missing #{pair}" unless ok
raise msg if pair == "bad"
pair
"#;
    let mod_res = BodyCompiler::compile_source(
        BodyConfig::new("raise_mod.rbst", mod_src, &NoopExtension)
            .with_params(vec![
                ("pair".into(), Type::string()),
                ("ok".into(), Type::bool()),
                ("msg".into(), Type::string()),
            ])
            .with_expected_return(Type::string()),
    )
    .unwrap();
    assert!(mod_res.fallible);
    assert_eq!(mod_res.ty, Type::string());
    assert!(mod_res.code.contains("if pair.is_empty() { return Err(\"unknown interval\".to_string()); }"));
    assert!(mod_res.code.contains("if !(ok) { return Err(format!(\"missing {}\", pair)); }"));
    assert!(mod_res.code.contains("return Err(msg.to_string());"));

    // Expression branch form in case + if
    let case_src = r#"
case quality
when "major" then "C, E, G"
when "minor" then "C, Eb, G"
else raise "unknown chord"
end
"#;
    let case_res = BodyCompiler::compile_source(
        BodyConfig::new("raise_case.rbst", case_src, &NoopExtension)
            .with_params(vec![("quality".into(), Type::string())])
            .with_expected_return(Type::string()),
    )
    .unwrap();
    assert!(case_res.fallible);
    assert_eq!(case_res.ty, Type::string());
    assert!(case_res.code.contains("else { return Err(\"unknown chord\".to_string()) }"));

    // Refusal on non-string arg
    let err_ty = BodyCompiler::compile_source(BodyConfig::new("r1.rbst", "raise 42", &NoopExtension))
        .unwrap_err();
    assert_eq!(err_ty.diagnostics[0].code.as_deref(), Some("E-BODY"));

    // Refusal on wrong arity (0 and 2 args)
    let err_zero = BodyCompiler::compile_source(BodyConfig::new("r0.rbst", "raise", &NoopExtension))
        .unwrap_err();
    assert_eq!(err_zero.diagnostics[0].code.as_deref(), Some("E-BODY"));
    assert!(err_zero.diagnostics[0].message.contains("expects 1 string argument"));

    let err_two = BodyCompiler::compile_source(BodyConfig::new(
        "r2.rbst",
        "raise \"a\", \"b\"",
        &NoopExtension,
    ))
    .unwrap_err();
    assert_eq!(err_two.diagnostics[0].code.as_deref(), Some("E-BODY"));
    assert!(err_two.diagnostics[0].message.contains("expects 1 string argument"));

    // Refusal on keyword arg and block
    let err_kw = BodyCompiler::compile_source(BodyConfig::new(
        "rkw.rbst",
        "raise \"a\", code: 1",
        &NoopExtension,
    ))
    .unwrap_err();
    assert_eq!(err_kw.diagnostics[0].code.as_deref(), Some("E-BODY"));

    let err_blk = BodyCompiler::compile_source(BodyConfig::new(
        "rblk.rbst",
        "raise(\"a\") { |x| x }",
        &NoopExtension,
    ))
    .unwrap_err();
    assert_eq!(err_blk.diagnostics[0].code.as_deref(), Some("E-BODY"));
}

#[test]
fn string_index_slice_and_list_find_methods() {
    // 1-arg string [], 2-arg string [], string index, list [] with i64 & IntLit, pure list find
    let src = r##"
c0 = s[0] || ""
rest = s[1, s.length] || ""
c_i32 = s[n32] || ""
pos = s.index(" #{c0} ") || -1
lit_pos = s.index("ab") || -1
head = s[0, pos] || ""
found = words.find { |w| w.start_with?(c0) } || ""
first_w = words[0] || ""
at_i = s.split[pos] || ""
"#{c0}:#{rest}:#{c_i32}:#{lit_pos}:#{head}:#{found}:#{first_w}:#{at_i}"
"##;
    let res = BodyCompiler::compile_source(
        BodyConfig::new("str_list.rbst", src, &NoopExtension)
            .with_params(vec![
                ("s".into(), Type::string()),
                ("n32".into(), Type::i32()),
                ("words".into(), Type::list(Type::string())),
            ])
            .with_expected_return(Type::string()),
    )
    .unwrap();
    assert!(!res.fallible);
    assert_eq!(res.ty, Type::string());
    assert!(res.code.contains("chars().nth(__u)"));
    assert!(res.code.contains("chars().skip(__u_st).take(__u_ln)"));
    assert!(res.code.contains("let __i: i64 = (n32 as i64);"));
    assert!(res.code.contains("__s.find(__n).map(|__b| __s[..__b].chars().count() as i64)"));
    assert!(res.code.contains("let mut __found = None;"));
    assert!(res.code.contains("usize::try_from(0 as i64)"));

    // Fallible list find (checked arithmetic + raise inside block)
    let fallible_find = BodyCompiler::compile_source(
        BodyConfig::new(
            "find_fallible.rbst",
            "nums.find { |x| raise \"neg\" if x < 0\nx + 1 == 5 }",
            &NoopExtension,
        )
        .with_params(vec![("nums".into(), Type::list(Type::i64()))]),
    )
    .unwrap();
    assert_eq!(fallible_find.ty, Type::opt(Type::i64()));
    assert!(fallible_find.fallible);
    assert_eq!(fallible_find.checked_ops, set(&["add:i64"]));

    // Error cases
    let bad_s_idx = BodyCompiler::compile_source(
        BodyConfig::new("bad_idx.rbst", "s[\"x\"]", &NoopExtension)
            .with_params(vec![("s".into(), Type::string())]),
    )
    .unwrap_err();
    assert_eq!(bad_s_idx.diagnostics[0].code.as_deref(), Some("E-BODY"));

    let bad_s_arity = BodyCompiler::compile_source(
        BodyConfig::new("bad_arity.rbst", "s[0, 1, 2]", &NoopExtension)
            .with_params(vec![("s".into(), Type::string())]),
    )
    .unwrap_err();
    assert_eq!(bad_s_arity.diagnostics[0].code.as_deref(), Some("E-BODY"));

    let bad_index_arg = BodyCompiler::compile_source(
        BodyConfig::new("bad_index.rbst", "s.index(42)", &NoopExtension)
            .with_params(vec![("s".into(), Type::string())]),
    )
    .unwrap_err();
    assert_eq!(bad_index_arg.diagnostics[0].code.as_deref(), Some("E-BODY"));

    let bad_find_ret = BodyCompiler::compile_source(
        BodyConfig::new("bad_find.rbst", "words.find { |w| w.length }", &NoopExtension)
            .with_params(vec![("words".into(), Type::list(Type::string()))]),
    )
    .unwrap_err();
    assert_eq!(bad_find_ret.diagnostics[0].code.as_deref(), Some("E-BODY"));
    assert!(bad_find_ret.diagnostics[0].message.contains("must return bool"));

    // Prove emitted Rust borrow/temp-lifetime patterns compile and match UTF-8 boundary semantics
    let owned_s = String::from("c#");
    let ref_s: &str = " F𝄫 C♯ ";
    let ch0 = { let __s_ref = &owned_s; let __s: &str = __s_ref; let __i: i64 = 0; usize::try_from(__i).ok().and_then(|__u| __s.chars().nth(__u)).map(|__c| __c.to_string()) };
    let rest = { let __s_ref = &owned_s; let __s: &str = __s_ref; let __st: i64 = 1; let __ln: i64 = owned_s.chars().count() as i64; match (usize::try_from(__st), usize::try_from(__ln)) { (Ok(__u_st), Ok(__u_ln)) if __u_st <= __s.chars().count() => Some(__s.chars().skip(__u_st).take(__u_ln).collect::<String>()), _ => None } };
    let empty_past = { let __s_ref = &String::new(); let __s: &str = __s_ref; let __st: i64 = 1; let __ln: i64 = 0; match (usize::try_from(__st), usize::try_from(__ln)) { (Ok(__u_st), Ok(__u_ln)) if __u_st <= __s.chars().count() => Some(__s.chars().skip(__u_st).take(__u_ln).collect::<String>()), _ => None } };
    let end_edge = { let __s_ref = &String::from("c"); let __s: &str = __s_ref; let __st: i64 = 1; let __ln: i64 = 1; match (usize::try_from(__st), usize::try_from(__ln)) { (Ok(__u_st), Ok(__u_ln)) if __u_st <= __s.chars().count() => Some(__s.chars().skip(__u_st).take(__u_ln).collect::<String>()), _ => None } };
    let idx = { let __s_ref = &ref_s; let __s: &str = __s_ref; let __n_ref = &format!(" {} ", "C♯"); let __n: &str = __n_ref; __s.find(__n).map(|__b| __s[..__b].chars().count() as i64) };
    let prefix = { let __s_ref = &ref_s; let __s: &str = __s_ref; let __st: i64 = 0; let __ln: i64 = idx.unwrap(); match (usize::try_from(__st), usize::try_from(__ln)) { (Ok(__u_st), Ok(__u_ln)) if __u_st <= __s.chars().count() => Some(__s.chars().skip(__u_st).take(__u_ln).collect::<String>()), _ => None } };
    let found = { let mut __found = None; for __item in vec!["a=1".to_string(), "b=2".to_string()].iter() { let kv = __item.clone(); if kv.starts_with("b=") { __found = Some(__item.clone()); break; } } __found };
    assert_eq!(ch0.as_deref(), Some("c"));
    assert_eq!(rest.as_deref(), Some("#"));
    assert_eq!(empty_past, None);
    assert_eq!(end_edge.as_deref(), Some(""));
    assert_eq!(idx, Some(3));
    assert_eq!(prefix.as_deref(), Some(" F𝄫"));
    assert_eq!(found.as_deref(), Some("b=2"));
}

#[test]
fn real_fixture_goldcrest_rbst_compiles_every_body() {
    let f = compile_clap_fixture("../../test/fixtures/clap_dsl/examples/goldcrest.rbst");
    assert_eq!(f.helpers.len(), 10);
    assert_eq!(f.commands.len(), 3);
    assert_eq!(f.laws.len(), 5);

    // Pure helpers
    assert!(!f.helpers["parse_note"].fallible);
    assert!(f.helpers["parse_note"].code.contains("chars().nth(__u)"));
    assert!(f.helpers["parse_note"].code.contains("chars().skip(__u_st).take(__u_ln)"));
    assert!(!f.helpers["notes"].fallible);
    assert!(!f.helpers["intervals"].fallible);
    assert!(!f.helpers["note_index"].fallible);
    assert_eq!(f.helpers["note_index"].used_helpers, set(&["notes"]));
    assert!(f.helpers["note_index"].code.contains("__s.find(__n)"));
    assert!(!f.helpers["note_at"].fallible);
    assert_eq!(f.helpers["note_at"].used_helpers, set(&["notes"]));

    // Fallible helpers
    assert!(f.helpers["interval_shift"].fallible);
    assert_eq!(f.helpers["interval_shift"].used_helpers, set(&["intervals"]));
    assert!(f.helpers["interval_shift"].code.contains("let mut __found = None;"));
    assert!(f.helpers["interval_shift"].code.contains("return Err(\"unknown interval\".to_string());"));

    assert!(f.helpers["interval_up"].fallible);
    assert_eq!(f.helpers["interval_up"].checked_ops, set(&["add:i64"]));
    assert_eq!(
        f.helpers["interval_up"].used_helpers,
        set(&["note_index", "interval_shift", "note_at"])
    );
    assert!(f.helpers["triad"].fallible);
    assert!(f.helpers["seventh"].fallible);
    assert!(f.helpers["chord_notes"].fallible);
    assert!(f.helpers["chord_notes"].code.contains("return Err(\"unknown chord\".to_string())"));

    // Commands
    assert!(!f.commands["note"].fallible);
    assert_eq!(f.commands["note"].used_helpers, set(&["parse_note"]));
    assert!(f.commands["interval"].fallible);
    assert_eq!(f.commands["interval"].used_helpers, set(&["parse_note", "interval_up"]));
    assert!(f.commands["chord"].fallible);
    assert_eq!(f.commands["chord"].used_helpers, set(&["parse_note", "chord_notes"]));

    // Laws
    assert!(!f.laws["parse_note_is_idempotent"].fallible);
    assert!(f.laws["inversion_completes_the_octave"].fallible);
    assert!(f.laws["chord_starts_with_its_root"].fallible);
    assert!(f.laws["seventh_extends_its_triad"].fallible);
    assert!(f.laws["goldcrest_spellings"].fallible);
}
