use r2r_clap::{read, ClapDomain};
use r2r_core::{CompilePolicy, DomainRegistry, InvariantSuite};
use r2r_core::type_defs::EnumPayload;
use r2r_core::types::Type;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).unwrap();
    reg
}

fn compile_and_run_rustc_test(label: &str, src: &str) {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = std::env::temp_dir().join(format!("r2r_clap_e1b_{label}_{}_{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create tmp dir");
    let rs_path = tmp.join("check.rs");
    std::fs::write(&rs_path, src).expect("write check.rs");
    let test_bin = tmp.join("check_test");
    let out = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings", "-o"])
        .arg(&test_bin)
        .arg(&rs_path)
        .output()
        .expect("run rustc --test");
    assert!(
        out.status.success(),
        "rustc -D warnings failed:\n{}\n--- src ---\n{src}",
        String::from_utf8_lossy(&out.stderr)
    );
    let run_out = Command::new(&test_bin).output().expect("run compiled test binary");
    assert!(
        run_out.status.success(),
        "compiled test binary failed:\n{}",
        String::from_utf8_lossy(&run_out.stderr)
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn enum_nested_and_forward_refs_plus_case_in_compile_and_run() {
    let spec = r##"
cli "expr_cli", version: "0.1.0" do
  enum :PrefixOp do
    variant :Plus
    variant :Minus
  end

  enum :Expr do
    variant :Lit, :i64
    variant :Pre, :PrefixOp, :i64
    variant :Un, :UnaryOp, :i64
    variant :NamedUn, op: :UnaryOp, val: :i64
    variant :OptUn, :"UnaryOp?"
    variant :Many, [:UnaryOp]
  end

  enum :UnaryOp do
    variant :Neg
    variant :Not
  end

  args :DummyArgs do
    arg :x, :i64
  end

  helper :eval_unary, args: [:UnaryOp, :i64], returns: :i64 do |op, n|
    case op
    in UnaryOp::Neg
      0 - n
    in UnaryOp::Not
      if n == 0
        1
      else
        0
      end
    end
  end

  helper :eval_expr, args: [:Expr], returns: :i64 do |e|
    case e
    in Expr::Lit(n)
      n
    in Expr::Pre(p, n)
      case p
      in PrefixOp::Plus
        n
      in PrefixOp::Minus
        0 - n
      end
    in Expr::Un(op, n)
      eval_unary(op, n)
    in Expr::NamedUn(op:, val:)
      eval_unary(op, val)
    in Expr::OptUn(_)
      7
    in Expr::Many(ops)
      ops.length
    end
  end

  helper :eval_opt_un, args: [:Expr], returns: :i64 do |e|
    case e
    in Expr::OptUn(nil)
      0
    in Expr::OptUn(op)
      eval_unary(op, 1)
    else
      99
    end
  end

  command :run_expr, args: :DummyArgs do
    run do |x|
      a = eval_expr(Expr::Un(UnaryOp::Neg, x))
      b = eval_expr(Expr::NamedUn(op: UnaryOp::Not, val: 0))
      c = eval_opt_un(Expr::OptUn(nil))
      "#{a}|#{b}|#{c}"
    end
  end
end
"##;
    let ir = read("expr_cli.rbst", spec).expect("read expr_cli");
    let expr = ir.tagged_enums.iter().find(|e| e.name == "Expr").unwrap();
    assert_eq!(expr.variants[1].payload, EnumPayload::Tuple(vec![Type::tagged_enum("PrefixOp"), Type::i64()]));
    assert_eq!(expr.variants[2].payload, EnumPayload::Tuple(vec![Type::tagged_enum("UnaryOp"), Type::i64()]));
    assert_eq!(
        expr.variants[3].payload,
        EnumPayload::Struct(vec![("op".into(), Type::tagged_enum("UnaryOp")), ("val".into(), Type::i64())])
    );
    assert_eq!(expr.variants[4].payload, EnumPayload::Tuple(vec![Type::opt(Type::tagged_enum("UnaryOp"))]));
    assert_eq!(expr.variants[5].payload, EnumPayload::Tuple(vec![Type::list(Type::tagged_enum("UnaryOp"))]));

    let reg = clap_registry();
    let unit = reg.emit_unit("expr_cli.rbst", spec, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("emit expr_cli");
    let main_rs = unit.files.get("src/main.rs").unwrap();
    let start = main_rs.find("#[derive(Debug, Clone, PartialEq, Eq)]\npub enum PrefixOp").unwrap();
    let stop = main_rs.find("#[derive(Args").unwrap();
    let emitted = &main_rs[start..stop];
    let test_src = format!(
        "#![allow(clippy::needless_return, unused_parens)]\n{emitted}\n#[test]\nfn works() {{\n    assert_eq!(helper_eval_expr(&Expr::Lit(5)), Ok(5));\n    assert_eq!(helper_eval_expr(&Expr::Pre(PrefixOp::Minus, 4)), Ok(-4));\n    assert_eq!(helper_eval_expr(&Expr::Un(UnaryOp::Neg, 9)), Ok(-9));\n    assert_eq!(helper_eval_expr(&Expr::NamedUn {{ op: UnaryOp::Not, val: 0 }}), Ok(1));\n    assert_eq!(helper_eval_expr(&Expr::OptUn(None)), Ok(7));\n    assert_eq!(helper_eval_opt_un(&Expr::OptUn(None)), Ok(0));\n    assert_eq!(helper_eval_opt_un(&Expr::OptUn(Some(UnaryOp::Neg))), Ok(-1));\n    assert_eq!(helper_eval_expr(&Expr::Many(vec![UnaryOp::Neg, UnaryOp::Not])), Ok(2));\n}}\n"
    );
    compile_and_run_rustc_test("nested_enum", &test_src);
}

#[test]
fn struct_optional_field_and_conditional_transitive_default() {
    let spec = r##"
cli "struct_cli", version: "0.1.0" do
  struct :OptHolder do
    field :op, :UnaryOp, optional: true
    field :label, :string, optional: false
  end

  struct :BareInner do
    field :op, :UnaryOp
  end

  struct :OuterDefaultHolder do
    field :opt_inner, :BareInner, optional: true
    field :items, [:BareInner]
  end

  struct :OuterBareHolder do
    field :inner, :BareInner
  end

  enum :UnaryOp do
    variant :Neg
    variant :Not
  end

  args :DummyArgs do
    arg :x, :i64
  end

  helper :make_opt_holder, args: [:string], returns: :OptHolder do |lbl|
    OptHolder.new(op: UnaryOp::Neg, label: lbl)
  end

  helper :make_bare_inner, args: [], returns: :BareInner do
    BareInner.new(op: UnaryOp::Neg)
  end

  command :demo, args: :DummyArgs do
    run do |x|
      h = make_opt_holder("ok")
      b = make_bare_inner()
      "#{h.label}:#{x}:#{b.op == UnaryOp::Neg}"
    end
  end
end
"##;
    let ir = read("struct_cli.rbst", spec).expect("read struct_cli");
    let opt_holder = ir.structs.iter().find(|s| s.name == "OptHolder").unwrap();
    assert_eq!(opt_holder.fields[0].1, Type::opt(Type::tagged_enum("UnaryOp")));
    assert_eq!(opt_holder.fields[1].1, Type::string());

    let reg = clap_registry();
    let unit = reg.emit_unit("struct_cli.rbst", spec, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("emit struct_cli");
    let main_rs = unit.files.get("src/main.rs").unwrap();
    assert!(main_rs.contains("#[derive(Clone, Debug, Default, PartialEq)]\npub struct OptHolder"));
    assert!(main_rs.contains("pub op: Option<UnaryOp>,"));
    assert!(main_rs.contains("#[derive(Clone, Debug, Default, PartialEq)]\npub struct OuterDefaultHolder"));
    assert!(main_rs.contains("#[derive(Clone, Debug, PartialEq)]\npub struct BareInner"));
    assert!(main_rs.contains("#[derive(Clone, Debug, PartialEq)]\npub struct OuterBareHolder"));

    let start = main_rs.find("#[derive(Debug, Clone, PartialEq, Eq)]\npub enum UnaryOp").unwrap();
    let stop = main_rs.find("#[derive(Args").unwrap();
    let emitted = &main_rs[start..stop];
    let test_src = format!(
        "#![allow(clippy::needless_return, unused_parens)]\n{emitted}\n#[test]\nfn structs_work() {{\n    let d = OptHolder::default();\n    assert_eq!(d.op, None);\n    let h = helper_make_opt_holder(\"hi\");\n    assert_eq!(h.op, Some(UnaryOp::Neg));\n    assert_eq!(h.label, \"hi\");\n    let bi = helper_make_bare_inner();\n    assert_eq!(bi.op, UnaryOp::Neg);\n    let od = OuterDefaultHolder::default();\n    assert!(od.opt_inner.is_none());\n    let ob = OuterBareHolder {{ inner: BareInner {{ op: UnaryOp::Not }} }};\n    assert_eq!(ob.inner.op, UnaryOp::Not);\n}}\n"
    );
    compile_and_run_rustc_test("conditional_default", &test_src);
}

#[test]
fn legacy_enum_prefix_and_negative_field_kw_errors() {
    let legacy_spec = r##"
cli "legacy_cli", version: "0.1.0" do
  enum :UnaryOp do
    variant :Neg
  end
  enum :Wrap do
    variant :One, "enum:UnaryOp"
    variant :Maybe, "opt<enum:UnaryOp>"
  end
  struct :LegacyHolder do
    field :op, "opt<enum:UnaryOp>"
  end
  args :DummyArgs do
    arg :x, :i64
  end
  command :c, args: :DummyArgs do
    run do |x|
      "#{x}"
    end
  end
end
"##;
    let reg = clap_registry();
    let unit = reg.emit_unit("legacy_cli.rbst", legacy_spec, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("legacy enum:T and opt<enum:T> emit");
    let main_rs = unit.files.get("src/main.rs").unwrap();
    let start = main_rs.find("#[derive(Debug, Clone, PartialEq, Eq)]\npub enum UnaryOp").unwrap();
    let stop = main_rs.find("#[derive(Args").unwrap();
    let emitted = &main_rs[start..stop];
    let test_src = format!(
        "{emitted}\n#[test]\nfn legacy_ok() {{\n    let w1 = Wrap::One(UnaryOp::Neg);\n    let w2 = Wrap::Maybe(Some(UnaryOp::Neg));\n    let lh = LegacyHolder::default();\n    assert_eq!(lh.op, None);\n    assert!(matches!(w1, Wrap::One(UnaryOp::Neg)));\n    assert!(matches!(w2, Wrap::Maybe(Some(UnaryOp::Neg))));\n}}\n"
    );
    compile_and_run_rustc_test("legacy_compat", &test_src);

    for bad in [
        "cli \"b\", version: \"0.1.0\" do\n  struct :S do\n    field :x, :i64, bogus: true\n  end\n  command :c do\n    run do\n      \"ok\"\n    end\n  end\nend\n",
        "cli \"b\", version: \"0.1.0\" do\n  struct :S do\n    field :x, :i64, optional: \"yes\"\n  end\n  command :c do\n    run do\n      \"ok\"\n    end\n  end\nend\n",
        "cli \"b\", version: \"0.1.0\" do\n  struct :S do\n    field :x, :\"UnaryOp??\"\n  end\n  command :c do\n    run do\n      \"ok\"\n    end\n  end\nend\n",
    ] {
        let err = read("bad.rbst", bad).unwrap_err();
        assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-TYPEDEF"), "{err}");
    }
}

#[test]
fn struct_method_sig_normalizes_forward_referenced_enum() {
    let spec = r##"
cli "fwd_method_cli", version: "0.1.0" do
  struct :Calc do
    field :base, :i64
    #: (UnaryOp) -> i64
    def eval_op(op)
      case op
      in UnaryOp::Neg
        0 - self.base
      in UnaryOp::Keep
        self.base
      end
    end
    #: (UnaryOp) -> UnaryOp
    def flip_op(op)
      case op
      in UnaryOp::Neg
        UnaryOp::Keep
      in UnaryOp::Keep
        UnaryOp::Neg
      end
    end
  end

  enum :UnaryOp do
    variant :Neg
    variant :Keep
  end

  args :A do
    arg :x, :i64
  end

  command :go, args: :A do
    run do |x|
      c = Calc.new(base: x)
      n = c.eval_op(c.flip_op(UnaryOp::Keep))
      "#{n}"
    end
  end
end
"##;
    let reg = clap_registry();
    let unit = reg.emit_unit("fwd_method_cli.rbst", spec, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect("emit fwd_method_cli");
    let main_rs = unit.files.get("src/main.rs").unwrap();
    let start = main_rs.find("#[derive(Debug, Clone, PartialEq, Eq)]\npub enum UnaryOp").unwrap();
    let stop = main_rs.find("#[derive(Args").unwrap();
    let emitted = &main_rs[start..stop];
    let test_src = format!(
        "#![allow(clippy::needless_return, unused_parens)]\n{emitted}\n#[test]\nfn fwd_method_runs() {{\n    let c = Calc {{ base: 9 }};\n    assert_eq!(c.eval_op(&c.flip_op(&UnaryOp::Keep)), Ok(-9));\n    assert_eq!(c.eval_op(&c.flip_op(&UnaryOp::Neg)), Ok(9));\n}}\n"
    );
    compile_and_run_rustc_test("fwd_method_sig", &test_src);
}
