use r2r_core::body::{BodyCompiler, BodyConfig, MAX_EXACT_F64_INT};
use r2r_core::domain::NoopExtension;
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

fn set(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn compile_ok(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>) -> r2r_core::body::LoweredBody {
    let mut cfg = BodyConfig::new("lang.rbst", src, &NoopExtension)
        .with_params(params.into_iter().map(|(n, t)| (n.to_string(), t)).collect());
    if let Some(ty) = expected {
        cfg = cfg.with_expected_return(ty);
    }
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("expected ok for `{src}`, got: {e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>) -> String {
    let mut cfg = BodyConfig::new("lang.rbst", src, &NoopExtension)
        .with_params(params.into_iter().map(|(n, t)| (n.to_string(), t)).collect());
    if let Some(ty) = expected {
        cfg = cfg.with_expected_return(ty);
    }
    let err = BodyCompiler::compile_source(cfg)
        .expect_err(&format!("expected error for `{src}`"));
    assert_eq!(err.diagnostics[0].code.as_deref(), Some("E-BODY"));
    err.diagnostics[0].message.clone()
}

#[test]
fn exact_int_literal_to_f64_coercion_and_mixed_array_refusal() {
    assert_eq!(MAX_EXACT_F64_INT, 9_007_199_254_740_992);

    // Exact literals within |n| <= 2^53 coerce cleanly to f64.
    let ok1 = compile_ok("value + 1", vec![("value", Type::f64())], Some(Type::f64()));
    assert_eq!(ok1.ty, Type::f64());
    assert!(!ok1.fallible);

    let ok_big_to_f = compile_ok("9_007_199_254_740_993.to_f", vec![], Some(Type::f64()));
    assert!(ok_big_to_f.code.contains("(9007199254740993_i64 as f64)"), "got: {}", ok_big_to_f.code);

    let ok_neg_to_f = compile_ok("(-1).to_f", vec![], Some(Type::f64()));
    assert!(ok_neg_to_f.code.contains("(-1_i64 as f64)"), "got: {}", ok_neg_to_f.code);

    let ok_max = compile_ok(
        "value + 9_007_199_254_740_992",
        vec![("value", Type::f64())],
        Some(Type::f64()),
    );
    assert_eq!(ok_max.ty, Type::f64());

    let ok_neg_max = compile_ok(
        "value + -9_007_199_254_740_992 + -(9_007_199_254_740_992)",
        vec![("value", Type::f64())],
        Some(Type::f64()),
    );
    assert_eq!(ok_neg_max.ty, Type::f64());
    assert!(
        ok_neg_max.code.contains("(-9007199254740992_i64 as f64)"),
        "got: {}",
        ok_neg_max.code
    );
    assert!(
        !ok_neg_max.code.contains("((-9007199254740992) as f64)"),
        "double parens trigger unused_parens: {}",
        ok_neg_max.code
    );

    let ok_or = compile_ok(
        "opt_f || 9_007_199_254_740_992",
        vec![("opt_f", Type::opt(Type::f64()))],
        Some(Type::f64()),
    );
    assert_eq!(ok_or.ty, Type::f64());
    assert!(
        ok_or.code.contains("opt_f.unwrap_or(9007199254740992_i64 as f64)"),
        "got: {}",
        ok_or.code
    );

    let ok_unwrap_neg = compile_ok(
        "opt_f.unwrap_or(-1)",
        vec![("opt_f", Type::opt(Type::f64()))],
        Some(Type::f64()),
    );
    assert_eq!(ok_unwrap_neg.ty, Type::f64());
    assert!(
        ok_unwrap_neg.code.contains("opt_f.unwrap_or(-1_i64 as f64)"),
        "got: {}",
        ok_unwrap_neg.code
    );
    assert!(
        !ok_unwrap_neg.code.contains("unwrap_or(("),
        "double parens in unwrap_or: {}",
        ok_unwrap_neg.code
    );

    // Literals with |n| > 2^53 are refused with precision-loss explanation + .to_f hint.
    let err_pos = compile_err(
        "value + 9_007_199_254_740_993",
        vec![("value", Type::f64())],
        Some(Type::f64()),
    );
    assert!(err_pos.contains("2^53") && err_pos.contains(".to_f"), "got: {err_pos}");

    let err_neg = compile_err(
        "value + -9_007_199_254_740_993",
        vec![("value", Type::f64())],
        Some(Type::f64()),
    );
    assert!(err_neg.contains("2^53"), "got: {err_neg}");

    let err_paren_neg = compile_err(
        "value + -(9_007_199_254_740_993)",
        vec![("value", Type::f64())],
        Some(Type::f64()),
    );
    assert!(err_paren_neg.contains("2^53"), "got: {err_paren_neg}");

    let err_or = compile_err(
        "opt_f || 9_007_199_254_740_993",
        vec![("opt_f", Type::opt(Type::f64()))],
        Some(Type::f64()),
    );
    assert!(err_or.contains("2^53"), "got: {err_or}");

    // Variable-to-variable i64/i32 + f64 stays strictly refused with .to_f/.to_i hint.
    let err_var_add = compile_err(
        "i_var + f_var",
        vec![("i_var", Type::i64()), ("f_var", Type::f64())],
        None,
    );
    assert!(err_var_add.contains(".to_f"), "got: {err_var_add}");

    let err_i32_add = compile_err(
        "f_var + n32",
        vec![("n32", Type::i32()), ("f_var", Type::f64())],
        None,
    );
    assert!(err_i32_add.contains(".to_f"), "got: {err_i32_add}");

    let err_ret = compile_err("i_var", vec![("i_var", Type::i64())], Some(Type::f64()));
    assert!(err_ret.contains(".to_f"), "got: {err_ret}");

    // Mixed int/float array literals are refused instead of silently widening.
    let err_mix1 = compile_err("[1, 2.5]", vec![], None);
    assert!(err_mix1.contains("mixed") && err_mix1.contains(".to_f"), "got: {err_mix1}");

    let err_mix2 = compile_err("[2.5, 1]", vec![], None);
    assert!(err_mix2.contains("mixed"), "got: {err_mix2}");

    let err_mix3 = compile_err("[i_var, 2.5]", vec![("i_var", Type::i64())], None);
    assert!(err_mix3.contains("mixed"), "got: {err_mix3}");

    // Homogeneous arrays keep their types.
    let ints = compile_ok("[1, 2, 3]", vec![], None);
    assert_eq!(ints.ty, Type::list(Type::i64()));
    let floats = compile_ok("[1.0, 2.5]", vec![], None);
    assert_eq!(floats.ty, Type::list(Type::f64()));
}

#[test]
fn bounded_ranges_zero_alloc_and_refusals() {
    // Exclusive range .map does NOT allocate intermediate Vec<i64>.
    let r_map = compile_ok("(0...5).map { |i| i.to_s }", vec![], None);
    assert_eq!(r_map.ty, Type::list(Type::string()));
    assert!(!r_map.fallible);
    assert!(r_map.code.contains("(0_i64..5_i64).map("), "got: {}", r_map.code);
    assert!(!r_map.code.contains("collect::<Vec<i64>>"), "got: {}", r_map.code);
    assert!(!r_map.code.contains("Vec::new()"), "got: {}", r_map.code);

    // Inclusive range .reduce with checked arithmetic uses fused loop (no Vec::new, no ? in closure).
    let r_red_checked = compile_ok("(0..5).reduce(0) { |acc, i| acc + i }", vec![], None);
    assert_eq!(r_red_checked.ty, Type::i64());
    assert!(r_red_checked.fallible);
    assert_eq!(r_red_checked.checked_ops, set(&["add:i64"]));
    assert!(!r_red_checked.code.contains("Vec::new()"), "got: {}", r_red_checked.code);
    assert!(!r_red_checked.code.contains(".fold("), "got: {}", r_red_checked.code);
    assert!(r_red_checked.code.contains("0_i64..=5_i64"), "got: {}", r_red_checked.code);

    // Pure range .reduce emits .fold directly.
    let r_red_pure = compile_ok("(0..5).reduce(0.0) { |acc, i| acc + i.to_f }", vec![], None);
    assert_eq!(r_red_pure.ty, Type::f64());
    assert!(!r_red_pure.fallible);
    assert!(r_red_pure.code.contains("(0_i64..=5_i64).fold(0.0,"), "got: {}", r_red_pure.code);

    // .any?, .all?, .find, .count, .to_a, .each directly on ranges.
    let r_any = compile_ok("(0...n).any? { |i| i > 10 }", vec![("n", Type::i64())], None);
    assert_eq!(r_any.ty, Type::bool());
    assert!(r_any.code.contains("(0_i64..n).any(|i|"), "got: {}", r_any.code);

    let r_all = compile_ok("(0..n).all? { |i| i >= 0 }", vec![("n", Type::i64())], None);
    assert!(r_all.code.contains("(0_i64..=n).all(|i|"), "got: {}", r_all.code);

    let r_find = compile_ok("(0...n).find { |i| i > 3 }", vec![("n", Type::i64())], None);
    assert_eq!(r_find.ty, Type::opt(Type::i64()));
    assert!(r_find.code.contains("(0_i64..n).find("), "got: {}", r_find.code);

    let r_cnt = compile_ok("(0...n).count { |i| i > 1 }", vec![("n", Type::i64())], None);
    assert_eq!(r_cnt.ty, Type::i64());
    assert!(r_cnt.code.contains(".count() as i64"), "got: {}", r_cnt.code);

    let r_to_a = compile_ok("(0..n).to_a", vec![("n", Type::i64())], None);
    assert_eq!(r_to_a.ty, Type::list(Type::i64()));
    assert!(r_to_a.code.contains("(0_i64..=n).collect::<Vec<i64>>()"), "got: {}", r_to_a.code);

    let r_each = compile_ok("(0...n).each { |i| i.abs }
n", vec![("n", Type::i64())], None);
    assert!(r_each.code.contains("for i in 0_i64..n {"), "got: {}", r_each.code);

    // Direct value materialization.
    let r_val = compile_ok("xs = (0...5)
xs", vec![], None);
    assert_eq!(r_val.ty, Type::list(Type::i64()));
    assert!(r_val.code.contains("(0_i64..5_i64).collect::<Vec<i64>>()"), "got: {}", r_val.code);

    // Refusals: endless, beginless, non-integer bounds.
    let err_endless = compile_err("0..", vec![], None);
    assert!(err_endless.contains("endless"), "got: {err_endless}");

    let err_beginless = compile_err("..5", vec![], None);
    assert!(err_beginless.contains("beginless"), "got: {err_beginless}");

    let err_str = compile_err("\"a\"..\"z\"", vec![], None);
    assert!(err_str.contains("integer"), "got: {err_str}");

    let err_flt = compile_err("0.0..1.0", vec![], None);
    assert!(err_flt.contains("integer"), "got: {err_flt}");
}

#[test]
fn fused_iterator_pipelines_pure_and_fallible_escape() {
    // Pure chained pipeline -> ONE fused iterator chain with ZERO Vec::new()!
    let pure_chain = compile_ok(
        "xs.select { |x| x > 0 }.reject { |x| x > 100 }.map { |x| x.to_s }.any? { |s| s == \"42\" }",
        vec![("xs", Type::list(Type::i64()))],
        Some(Type::bool()),
    );
    assert_eq!(pure_chain.ty, Type::bool());
    assert!(!pure_chain.fallible);
    assert!(!pure_chain.code.contains("Vec::new()"), "got: {}", pure_chain.code);
    assert!(!pure_chain.code.contains("collect::<"), "got: {}", pure_chain.code);
    assert!(pure_chain.code.contains(".iter().cloned().filter("), "got: {}", pure_chain.code);
    assert!(pure_chain.code.contains(".map(|x|"), "got: {}", pure_chain.code);
    assert!(pure_chain.code.contains(".any(|s|"), "got: {}", pure_chain.code);

    // Single-stage pure .map/.select/.reject/.any?/.all?/.reduce/.count emit fused iterators (no Vec::new).
    for src in [
        "xs.map { |x| x.abs }",
        "xs.select { |x| x > 0 }",
        "xs.filter { |x| x > 0 }",
        "xs.reject { |x| x < 0 }",
        "xs.any? { |x| x > 0 }",
        "xs.all? { |x| x > 0 }",
        "xs.reduce(0.0) { |acc, x| acc + x.to_f }",
        "xs.count { |x| x > 0 }",
    ] {
        let res = compile_ok(src, vec![("xs", Type::list(Type::i64()))], None);
        assert!(!res.code.contains("Vec::new()"), "{src} emitted Vec::new(): {}", res.code);
        assert!(!res.fallible, "{src} should be pure");
    }

    // Multi-stage ending in .find fuses with ZERO intermediate Vec.
    let chain_find = compile_ok(
        "xs.select { |x| x > 0 }.reject { |x| x == 2 }.find { |x| x > 1 }",
        vec![("xs", Type::list(Type::i64()))],
        None,
    );
    assert_eq!(chain_find.ty, Type::opt(Type::i64()));
    assert!(!chain_find.code.contains("Vec::new()"));
    assert!(chain_find.code.contains(".find(|__x|"), "got: {}", chain_find.code);

    // Fallible stage (checked arithmetic `*`) lowers to a fused loop: NO `?` inside a closure, NO intermediate Vec!
    let fallible_chain = compile_ok(
        "xs.select { |x| x > 0 }.map { |x| x * 2 }.any? { |x| x > 10 }",
        vec![("xs", Type::list(Type::i64()))],
        Some(Type::bool()),
    );
    assert_eq!(fallible_chain.ty, Type::bool());
    assert!(fallible_chain.fallible);
    assert_eq!(fallible_chain.checked_ops, set(&["mul:i64"]));
    assert!(!fallible_chain.code.contains("Vec::new()"), "got: {}", fallible_chain.code);
    assert!(!fallible_chain.code.contains(".map(|"), "got: {}", fallible_chain.code);
    assert!(fallible_chain.code.contains("checked_mul_i64(x, 2)?"), "got: {}", fallible_chain.code);

    // Early `return` inside a `.map` block is NOT trapped inside a closure.
    let early_ret = compile_ok(
        "out = xs.map do |x|
  return 0 if x < 0
  x.abs
end
out.length",
        vec![("xs", Type::list(Type::i64()))],
        Some(Type::i64()),
    );
    assert!(!early_ret.code.contains(".map(|"), "got: {}", early_ret.code);
    assert!(early_ret.code.contains("return 0;"), "got: {}", early_ret.code);

    // `raise` inside `.reduce` escapes the enclosing function cleanly.
    let raise_red = compile_ok(
        "xs.reduce(0) do |acc, x|
  raise \"neg\" if x < 0
  acc + x
end",
        vec![("xs", Type::list(Type::i64()))],
        Some(Type::i64()),
    );
    assert!(raise_red.fallible);
    assert!(!raise_red.code.contains(".fold("), "got: {}", raise_red.code);
    assert!(raise_red.code.contains("return Err("), "got: {}", raise_red.code);

    // Nested pipelines & shadowed locals.
    let nested = compile_ok(
        "(0...3).map { |i| (0...3).reject { |j| j == i }.count }",
        vec![],
        None,
    );
    assert_eq!(nested.ty, Type::list(Type::i64()));
    assert!(!nested.code.contains("Vec::new()"));

    // Refusal paths for .reduce and .reject.
    let err_red_arity = compile_err("xs.reduce { |a, b| a + b }", vec![("xs", Type::list(Type::i64()))], None);
    assert!(err_red_arity.contains("reduce"), "got: {err_red_arity}");

    let err_red_params = compile_err("xs.reduce(0) { |x| x }", vec![("xs", Type::list(Type::i64()))], None);
    assert!(err_red_params.contains("2 parameter"), "got: {err_red_params}");

    // Ruby Prism rejects duplicate block params at parse time (E-SYNTAX).
    let dup_cfg = BodyConfig::new("dup_param.rbst", "xs.reduce(0) { |a, a| a }", &NoopExtension)
        .with_params(vec![("xs".into(), Type::list(Type::i64()))]);
    let err_red_dup = BodyCompiler::compile_source(dup_cfg).unwrap_err();
    assert!(
        matches!(err_red_dup.diagnostics[0].code.as_deref(), Some("E-SYNTAX" | "E-BODY")),
        "got: {err_red_dup}"
    );

    let err_red_ty = compile_err("xs.reduce(0) { |acc, x| x.to_s }", vec![("xs", Type::list(Type::i64()))], None);
    assert!(err_red_ty.contains("type mismatch"), "got: {err_red_ty}");

    let err_rej_ty = compile_err("xs.reject { |x| x.abs }", vec![("xs", Type::list(Type::i64()))], None);
    assert!(err_rej_ty.contains("must return bool"), "got: {err_rej_ty}");

    // Postfix bool expression in reject emits !s.is_empty() without unused_parens.
    let rej_postfix = compile_ok(
        "xs.reject { |s| s.empty? }",
        vec![("xs", Type::list(Type::string()))],
        None,
    );
    assert!(rej_postfix.code.contains("!s.is_empty()"), "got: {}", rej_postfix.code);
    assert!(!rej_postfix.code.contains("!(s.is_empty())"), "got: {}", rej_postfix.code);

    // Fallible map followed by .count explicitly discards __s0 to avoid unused_variables under -Dwarnings.
    let fallible_map_count = compile_ok(
        "xs.map { |x| x + 1 }.count",
        vec![("xs", Type::list(Type::i64()))],
        Some(Type::i64()),
    );
    assert!(fallible_map_count.fallible);
    assert!(
        fallible_map_count.code.contains("let _ = __s0; __count += 1;"),
        "got: {}",
        fallible_map_count.code
    );

    // List#map returning bare nil without a concrete optional type is refused.
    let err_map_nil = compile_err(
        "xs.map { |x| nil }",
        vec![("xs", Type::list(Type::i64()))],
        None,
    );
    assert!(err_map_nil.contains("nil"), "got: {err_map_nil}");
}

#[test]
fn option_combinators_map_and_and_then() {
    // Pure Option#map + chained Option#map.
    let o_map = compile_ok(
        "opt.map { |s| s.strip }.map { |s| s.length }",
        vec![("opt", Type::opt(Type::string()))],
        Some(Type::opt(Type::i64())),
    );
    assert_eq!(o_map.ty, Type::opt(Type::i64()));
    assert!(!o_map.fallible);
    assert!(o_map.code.contains(".as_ref().map(|__v|"), "got: {}", o_map.code);

    // Pure Option#and_then.
    let o_then = compile_ok(
        "opt.and_then { |s| s[0] }",
        vec![("opt", Type::opt(Type::string()))],
        Some(Type::opt(Type::string())),
    );
    assert_eq!(o_then.ty, Type::opt(Type::string()));
    assert!(!o_then.fallible);
    assert!(o_then.code.contains(".as_ref().and_then(|__v|"), "got: {}", o_then.code);

    // Fallible Option#map emits match (no ? inside closure).
    let o_map_fallible = compile_ok(
        "opt.map { |n| n + 1 }",
        vec![("opt", Type::opt(Type::i64()))],
        Some(Type::opt(Type::i64())),
    );
    assert!(o_map_fallible.fallible);
    assert!(o_map_fallible.code.contains("match opt.as_ref()"), "got: {}", o_map_fallible.code);
    assert!(!o_map_fallible.code.contains(".map(|"), "got: {}", o_map_fallible.code);

    // Fallible Option#and_then with raise emits match.
    let o_then_raise = compile_ok(
        "opt.and_then do |n|
  raise \"neg\" if n < 0
  n > 0 ? n + 1 : nil
end",
        vec![("opt", Type::opt(Type::i64()))],
        Some(Type::opt(Type::i64())),
    );
    assert!(o_then_raise.fallible);
    assert!(o_then_raise.code.contains("match opt.as_ref()"), "got: {}", o_then_raise.code);
    assert!(!o_then_raise.code.contains(".and_then(|"), "got: {}", o_then_raise.code);

    // Composing iterator pipeline .find with Option#map.
    let composed = compile_ok(
        "xs.select { |x| x > 0 }.find { |x| x > 5 }.map { |x| x.to_s }",
        vec![("xs", Type::list(Type::i64()))],
        Some(Type::opt(Type::string())),
    );
    assert_eq!(composed.ty, Type::opt(Type::string()));
    assert!(!composed.code.contains("Vec::new()"));
    assert!(composed.code.contains(".find(") && composed.code.contains(".as_ref().map("));

    // Refusals: non-Option return from .and_then, direct nil from .map.
    let err_non_opt = compile_err(
        "opt.and_then { |s| s.upcase }",
        vec![("opt", Type::opt(Type::string()))],
        None,
    );
    assert!(err_non_opt.contains("optional"), "got: {err_non_opt}");

    let err_nil_map = compile_err(
        "opt.map { |s| nil }",
        vec![("opt", Type::opt(Type::string()))],
        None,
    );
    assert!(err_nil_map.contains("and_then"), "got: {err_nil_map}");

    // Nested Option<Option<T>> from Option#map is refused with and_then hint.
    let err_nested_opt = compile_err(
        "opt.map { |s| s[0] }",
        vec![("opt", Type::opt(Type::string()))],
        None,
    );
    assert!(
        err_nested_opt.contains("and_then") && err_nested_opt.contains("optional"),
        "got: {err_nested_opt}"
    );
}

#[test]
fn case_in_pattern_matching_exhaustiveness_and_destructuring() {
    // 1. Option<String> exhaustive & non-exhaustive refusals.
    let opt_ok = compile_ok(
        "case opt
in nil
  \"empty\"
in v
  v.upcase
end",
        vec![("opt", Type::opt(Type::string()))],
        Some(Type::string()),
    );
    assert_eq!(opt_ok.ty, Type::string());
    assert!(opt_ok.code.contains("None =>"), "got: {}", opt_ok.code);
    assert!(opt_ok.code.contains("Some(v) =>"), "got: {}", opt_ok.code);

    let opt_missing_nil = compile_err(
        "case opt
in v
  v.upcase
end",
        vec![("opt", Type::opt(Type::string()))],
        None,
    );
    assert!(opt_missing_nil.contains("in nil"), "got: {opt_missing_nil}");

    let opt_missing_some = compile_err(
        "case opt
in nil
  \"empty\"
end",
        vec![("opt", Type::opt(Type::string()))],
        None,
    );
    assert!(opt_missing_some.contains("Some"), "got: {opt_missing_some}");

    // Option<bool> exhaustive with nil, true, false.
    let opt_bool = compile_ok(
        "case flag
in nil
  0
in true
  1
in false
  2
end",
        vec![("flag", Type::opt(Type::bool()))],
        Some(Type::i64()),
    );
    assert!(opt_bool.code.contains("None => 0") && opt_bool.code.contains("Some(true) => 1"));

    // 2. Bool exhaustive & non-exhaustive refusal.
    let bool_ok = compile_ok(
        "case flag
in true
  1
in false
  0
end",
        vec![("flag", Type::bool())],
        Some(Type::i64()),
    );
    assert!(bool_ok.code.contains("match flag { true => 1, false => 0 }"), "got: {}", bool_ok.code);

    let bool_err = compile_err(
        "case flag
in true
  1
end",
        vec![("flag", Type::bool())],
        None,
    );
    assert!(bool_err.contains("in false"), "got: {bool_err}");

    // 3. Enum exhaustive (with alternation), missing variant refusal, unknown variant typo suggestion.
    let color_ty = Type::Enum {
        scalar: ScalarType::String,
        name: "Color".to_string(),
        values: vec!["red".into(), "green".into(), "blue".into()],
    };
    let enum_ok = compile_ok(
        "case color
in :red | :green
  \"warm-ish\"
in :blue
  \"cool\"
end",
        vec![("color", color_ty.clone())],
        Some(Type::string()),
    );
    assert!(enum_ok.code.contains("\"red\" | \"green\" =>"), "got: {}", enum_ok.code);
    assert!(enum_ok.code.contains("_ => unreachable!()"), "got: {}", enum_ok.code);

    let enum_missing = compile_err(
        "case color
in :red
  1
in :green
  2
end",
        vec![("color", color_ty.clone())],
        None,
    );
    assert!(enum_missing.contains(":blue"), "got: {enum_missing}");

    let enum_typo_cfg = BodyConfig::new(
        "typo.rbst",
        "case color
in :reed
  1
else
  0
end",
        &NoopExtension,
    )
    .with_params(vec![("color".into(), color_ty)]);
    let enum_typo = BodyCompiler::compile_source(enum_typo_cfg).unwrap_err();
    assert!(enum_typo.diagnostics[0].message.contains("unknown enum variant"));
    assert!(enum_typo.diagnostics[0].message.contains("did you mean `red`?"));
    assert!(!enum_typo.diagnostics[0].fixes.is_empty());

    // 4. Int + alternation + guard + diverging arm.
    let int_match = compile_ok(
        "case n
in -1 | 0
  \"non-pos\"
in x if x > 10
  \"big:#{x}\"
in x unless x == 5
  \"mid:#{x}\"
else
  \"five\"
end",
        vec![("n", Type::i64())],
        Some(Type::string()),
    );
    assert!(int_match.code.contains("-1 | 0 =>"), "got: {}", int_match.code);
    assert!(int_match.code.contains("x if x > 10 =>"), "got: {}", int_match.code);
    assert!(int_match.code.contains("x if !(x == 5) =>"), "got: {}", int_match.code);

    // Guarded-only arm does NOT satisfy exhaustiveness.
    let guard_non_exh = compile_err(
        "case n
in x if x > 0
  x
end",
        vec![("n", Type::i64())],
        None,
    );
    assert!(guard_non_exh.contains("non-exhaustive"), "got: {guard_non_exh}");

    // Variable binding inside alternation is refused (by Prism E-SYNTAX or body E-BODY).
    let alt_bind_cfg = BodyConfig::new(
        "alt_bind.rbst",
        "case n
in 1 | x
  x
else
  0
end",
        &NoopExtension,
    )
    .with_params(vec![("n".into(), Type::i64())]);
    let alt_bind_err = BodyCompiler::compile_source(alt_bind_cfg).unwrap_err();
    assert!(
        matches!(alt_bind_err.diagnostics[0].code.as_deref(), Some("E-SYNTAX" | "E-BODY")),
        "got: {alt_bind_err}"
    );

    // Diverging `in nil` arm unifies cleanly with value arm.
    let div_opt = compile_ok(
        "case opt
in nil
  raise \"missing\"
in v
  v
end",
        vec![("opt", Type::opt(Type::i64()))],
        Some(Type::i64()),
    );
    assert_eq!(div_opt.ty, Type::i64());
    assert!(div_opt.fallible);

    // 5. Struct destructuring (shorthand, literal fields, string field guard, Option<Struct>, unknown field).
    let mut structs = BTreeMap::new();
    structs.insert(
        "Item".to_string(),
        vec![
            ("kind".to_string(), Type::string()),
            ("name".to_string(), Type::string()),
            ("count".to_string(), Type::i64()),
        ],
    );
    let struct_cfg = BodyConfig::new(
        "struct_match.rbst",
        "case item
in { kind: \"ok\", name:, count: 0 }
  \"zero:#{name}\"
in { kind: \"ok\" | \"warn\", count: c } if c > 0
  \"pos:#{c}\"
else
  \"other\"
end",
        &NoopExtension,
    )
    .with_params(vec![("item".into(), Type::Struct("Item".into()))])
    .with_structs(structs.clone())
    .with_expected_return(Type::string());
    let struct_res = BodyCompiler::compile_source(struct_cfg).unwrap();
    assert!(struct_res.code.contains("Item { kind: ref __f0, name, count: 0 }"), "got: {}", struct_res.code);
    assert!(struct_res.code.contains("__f0.as_str() == \"ok\""), "got: {}", struct_res.code);
    assert!(struct_res.code.contains("matches!(__f0.as_str(), \"ok\" | \"warn\")"), "got: {}", struct_res.code);

    // Option<Struct> exhaustive with nil + irrefutable struct destructuring.
    let opt_struct_cfg = BodyConfig::new(
        "opt_struct.rbst",
        "case maybe_item
in nil
  \"none\"
in { name: }
  name
end",
        &NoopExtension,
    )
    .with_params(vec![("maybe_item".into(), Type::opt(Type::Struct("Item".into())))])
    .with_structs(structs.clone())
    .with_expected_return(Type::string());
    let opt_struct_res = BodyCompiler::compile_source(opt_struct_cfg).unwrap();
    assert!(opt_struct_res.code.contains("Some(Item { name, .. }) => name"), "got: {}", opt_struct_res.code);

    // Unknown struct field refused with typo suggestion.
    let bad_field_cfg = BodyConfig::new(
        "bad_field.rbst",
        "case item
in { nam: n }
  n
else
  \"\"
end",
        &NoopExtension,
    )
    .with_params(vec![("item".into(), Type::Struct("Item".into()))])
    .with_structs(structs.clone());
    let bad_field_err = BodyCompiler::compile_source(bad_field_cfg).unwrap_err();
    assert!(bad_field_err.diagnostics[0].message.contains("unknown field `nam`"));
    assert!(bad_field_err.diagnostics[0].message.contains("did you mean `name`?"));
    assert!(!bad_field_err.diagnostics[0].fixes.is_empty());

    // Duplicate binding in struct pattern refused.
    let dup_bind_cfg = BodyConfig::new(
        "dup_bind.rbst",
        "case item
in { kind: x, name: x }
  x
else
  \"\"
end",
        &NoopExtension,
    )
    .with_params(vec![("item".into(), Type::Struct("Item".into()))])
    .with_structs(structs.clone());
    let dup_bind_err = BodyCompiler::compile_source(dup_bind_cfg).unwrap_err();
    assert!(
        matches!(dup_bind_err.diagnostics[0].code.as_deref(), Some("E-SYNTAX" | "E-BODY")),
        "got: {dup_bind_err}"
    );

    // Parenthesized string alternation in struct field pattern works cleanly.
    let paren_alt_cfg = BodyConfig::new(
        "paren_alt.rbst",
        "case item
in { kind: (\"ok\" | \"warn\") | \"info\" }
  \"known\"
else
  \"other\"
end",
        &NoopExtension,
    )
    .with_params(vec![("item".into(), Type::Struct("Item".into()))])
    .with_structs(structs)
    .with_expected_return(Type::string());
    let paren_alt_res = BodyCompiler::compile_source(paren_alt_cfg).unwrap();
    assert!(
        paren_alt_res.code.contains("matches!(__f0.as_str(), \"ok\" | \"warn\" | \"info\")"),
        "got: {}",
        paren_alt_res.code
    );

    // Guard on String / Option<String> binding converts &str binding to owned String inside guard.
    let opt_str_guard = compile_ok(
        "case opt
in v if allowed.include?(v)
  v.upcase
else
  \"denied\"
end",
        vec![
            ("opt", Type::opt(Type::string())),
            ("allowed", Type::list(Type::string())),
        ],
        Some(Type::string()),
    );
    assert!(
        opt_str_guard.code.contains("Some(v) if { let v = v.to_string(); allowed.contains(&(v)) } =>"),
        "got: {}",
        opt_str_guard.code
    );

    // Simple ident `unless flag` emits `!flag` (no unused parens).
    let unless_flag = compile_ok(
        "case n
in x unless flag
  x
else
  0
end",
        vec![("n", Type::i64()), ("flag", Type::bool())],
        Some(Type::i64()),
    );
    assert!(unless_flag.code.contains("x if !flag =>"), "got: {}", unless_flag.code);

    // Redundant `else` after exhaustive bool, wildcard, or Option is refused (prevents unreachable_patterns).
    let err_bool_else = compile_err(
        "case flag
in true
  1
in false
  2
else
  3
end",
        vec![("flag", Type::bool())],
        None,
    );
    assert!(err_bool_else.contains("unreachable `else`"), "got: {err_bool_else}");

    let err_wild_else = compile_err(
        "case n
in 1
  1
in _
  2
else
  3
end",
        vec![("n", Type::i64())],
        None,
    );
    assert!(err_wild_else.contains("unreachable `else`"), "got: {err_wild_else}");

    let err_opt_else = compile_err(
        "case opt
in nil
  0
in v
  v
else
  1
end",
        vec![("opt", Type::opt(Type::i64()))],
        None,
    );
    assert!(err_opt_else.contains("unreachable `else`"), "got: {err_opt_else}");
}

#[test]
#[deny(warnings)]
fn emitted_rust_patterns_compile_warning_free_and_run_correctly() {
    fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> {
        a.checked_add(b).ok_or_else(|| "overflow".to_string())
    }
    fn checked_mul_i64(a: i64, b: i64) -> Result<i64, String> {
        a.checked_mul(b).ok_or_else(|| "overflow".to_string())
    }

    #[derive(Clone)]
    struct Item {
        kind: String,
        name: String,
        count: i64,
    }

    // 1. Pure fused pipeline on list & bounded range.
    let xs = vec![-2_i64, 0, 5, 42, 200];
    let has_42 = xs
        .iter()
        .cloned()
        .filter(|__x| { let x = __x.clone(); x > 0 })
        .filter(|__x| { let x = __x.clone(); !(x > 100) })
        .map(|x| x.to_string())
        .any(|s| &*s == "42");
    assert!(has_42);

    let range_sum_f = (0_i64..=5_i64).fold(0.0, |acc, i| acc + (i as f64));
    assert_eq!(range_sum_f, 15.0);

    // 2. Fallible fused loop (zero intermediate Vec, ? escapes enclosing Result fn).
    let fallible_res = (|| -> Result<bool, String> {
        Ok({
            let mut __found = false;
            for __item in xs.iter().cloned() {
                if !{ let x = __item.clone(); x > 0 } { continue; }
                let __s0 = { let x = __item; checked_mul_i64(x, 2)? };
                let x = __s0;
                if x > 10 { __found = true; break; }
            }
            __found
        })
    })();
    assert_eq!(fallible_res, Ok(true));

    // 3. Option combinators (pure + fallible match).
    let opt_s = Some(" hi ".to_string());
    let opt_len = opt_s
        .as_ref()
        .map(|__v| { let s = __v.clone(); s.trim().to_string() })
        .as_ref()
        .map(|__v| { let s = __v.clone(); s.chars().count() as i64 });
    assert_eq!(opt_len, Some(2));

    let opt_inc = (|| -> Result<Option<i64>, String> {
        let opt_i = Some(41_i64);
        Ok(match opt_i.as_ref() {
            Some(__v) => { let n = __v.clone(); Some(checked_add_i64(n, 1)?) }
            None => None,
        })
    })();
    assert_eq!(opt_inc, Ok(Some(42)));

    // 4. case/in on Option<String>, Enum(&str), and Struct with string field guard.
    let matched_opt = {
        let __m_ref = &opt_s;
        match __m_ref.as_deref() {
            None => "empty".to_string(),
            Some(v) => { let v = v.to_string(); v.trim().to_uppercase() }
        }
    };
    assert_eq!(matched_opt, "HI");

    let color = "blue".to_string();
    let matched_enum = {
        let __m_ref = &color;
        let __m: &str = __m_ref;
        match __m {
            "red" | "green" => "warm-ish".to_string(),
            "blue" => "cool".to_string(),
            _ => unreachable!(),
        }
    };
    assert_eq!(matched_enum, "cool");

    let item = Item { kind: "ok".to_string(), name: "widget".to_string(), count: 0 };
    let matched_struct = match item.clone() {
        Item { kind: ref __f0, name, count: 0 } if __f0.as_str() == "ok" => format!("zero:{name}"),
        Item { kind: ref __f0, count: c, .. } if matches!(__f0.as_str(), "ok" | "warn") && c > 0 => format!("pos:{c}"),
        _ => "other".to_string(),
    };
    assert_eq!(matched_struct, "zero:widget");
    // Ensure item was not moved by match item.clone().
    assert_eq!(item.name, "widget");

    // 5. Audit-fix patterns verified directly under #[deny(warnings)]:
    let f_val = 1.0_f64;
    let f_neg = f_val + (-9007199254740992_i64 as f64);
    assert!(f_neg < 0.0);
    let f_big_to_f = (9007199254740993_i64 as f64) + (-1_i64 as f64);
    assert!(f_big_to_f > 0.0);

    let opt_f: Option<f64> = None;
    assert_eq!(opt_f.unwrap_or(-1_i64 as f64), -1.0);

    let words = vec!["a".to_string(), String::new(), "b".to_string()];
    let non_empty = words
        .iter()
        .cloned()
        .filter(|__x| { let s = __x.clone(); !s.is_empty() })
        .collect::<Vec<String>>();
    assert_eq!(non_empty.len(), 2);

    let counted = (|| -> Result<i64, String> {
        Ok({
            let mut __count: i64 = 0;
            for __item in xs.iter().cloned() {
                let __s0 = { let x = __item; checked_add_i64(x, 1)? };
                let _ = __s0;
                __count += 1;
            }
            __count
        })
    })();
    assert_eq!(counted, Ok(5));

    let allowed = vec![" hi ".to_string()];
    let guarded_opt_str = {
        let __m_ref = &opt_s;
        match __m_ref.as_deref() {
            Some(v) if { let v = v.to_string(); allowed.contains(&v) } => {
                let v = v.to_string();
                v.trim().to_uppercase()
            }
            _ => "denied".to_string(),
        }
    };
    assert_eq!(guarded_opt_str, "HI");

    let flag = false;
    let n_val = 7_i64;
    let unless_res = match n_val {
        x if !flag => x,
        _ => 0,
    };
    assert_eq!(unless_res, 7);
}

#[test]
fn emitted_lang1_bodies_compile_cleanly_under_deny_warnings() {
    fn wrap_fn(sig: &str, ret: &str, body: &r2r_core::body::LoweredBody) -> String {
        if body.fallible {
            format!("pub fn {sig} -> Result<{ret}, String> {{\n    Ok({})\n}}\n", body.code)
        } else if body.code.starts_with('{') && body.code.ends_with('}') {
            format!("pub fn {sig} -> {ret} {}\n", body.code)
        } else {
            format!("pub fn {sig} -> {ret} {{\n    {}\n}}\n", body.code)
        }
    }

    // 1. case/in on bool + Option<String> with string literal & guard.
    let b1 = compile_ok(
        "label = case flag\nin true\n  \"yes\"\nin false\n  \"no\"\nend\ncase opt\nin nil\n  label\nin \"admin\"\n  \"root\"\nin s if s.length > 2\n  s.upcase\nin _\n  \"short\"\nend",
        vec![("opt", Type::opt(Type::string())), ("flag", Type::bool())],
        Some(Type::string()),
    );

    // 2. case/in struct destructuring + string field guard.
    let mut structs = BTreeMap::new();
    structs.insert(
        "Item".to_string(),
        vec![
            ("kind".to_string(), Type::string()),
            ("name".to_string(), Type::string()),
            ("count".to_string(), Type::i64()),
        ],
    );
    let cfg2 = BodyConfig::new(
        "lang.rbst",
        "case item\nin { kind: \"ok\" | \"warn\", count: c } if c > 0\n  \"pos:#{c}\"\nin { kind: \"ok\", name: n, count: 0 }\n  \"zero:#{n}\"\nin _\n  \"other\"\nend",
        &NoopExtension,
    )
    .with_params(vec![("item".to_string(), Type::Struct("Item".to_string()))])
    .with_structs(structs)
    .with_expected_return(Type::string());
    let b2 = BodyCompiler::compile_source(cfg2).expect("struct match should compile");

    // 3. Bounded ranges 0...n and 0..n with to_a and reduce.
    let b3 = compile_ok(
        "a = (0...n).to_a\nb = (0..n).reduce(0) { |acc, i| acc + i }\na.length + b",
        vec![("n", Type::i64())],
        Some(Type::i64()),
    );

    // 4. Fused iterator pipelines (.filter / .map / .reduce / .count / .to_a).
    let b4 = compile_ok(
        "doubled = xs.filter { |x| x > 0 }.map { |x| x * 2 }.to_a\nkept = doubled.filter { |x| x > 4 }.count { |x| x < 100 }\ntotal = xs.filter { |x| x > 0 }.reduce(0) { |acc, x| acc + x }\nkept + total",
        vec![("xs", Type::list(Type::i64()))],
        Some(Type::i64()),
    );

    // 5. Option#map and Option#and_then.
    let b5 = compile_ok(
        "opt.map { |s| s.strip }.and_then { |s| if s.empty?; nil; else s.length; end }",
        vec![("opt", Type::opt(Type::string()))],
        Some(Type::opt(Type::i64())),
    );

    // 6. Exact IntLit -> f64 coercion (negative unwrap_or + MAX_EXACT_F64_INT).
    let b6 = compile_ok(
        "base = opt.unwrap_or(-1)\nx + base + 9_007_199_254_740_992",
        vec![("x", Type::f64()), ("opt", Type::opt(Type::f64()))],
        Some(Type::f64()),
    );

    let mut src = String::new();
    // Match r2r emitted crate prelude (defensive arithmetic/cast parens).
    src.push_str("#![allow(unused_parens)]\n");
    src.push_str("fn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| \"overflow\".to_string()) }\n");
    src.push_str("fn checked_mul_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_mul(b).ok_or_else(|| \"overflow\".to_string()) }\n");
    src.push_str("#[derive(Clone)]\npub struct Item { pub kind: String, pub name: String, pub count: i64 }\n\n");
    src.push_str(&wrap_fn("case_in_opt_bool(opt: Option<String>, flag: bool)", "String", &b1));
    src.push_str(&wrap_fn("case_in_struct(item: Item)", "String", &b2));
    src.push_str(&wrap_fn("bounded_ranges(n: i64)", "i64", &b3));
    src.push_str(&wrap_fn("fused_pipelines(xs: Vec<i64>)", "i64", &b4));
    src.push_str(&wrap_fn("opt_combinators(opt: Option<String>)", "Option<i64>", &b5));
    src.push_str(&wrap_fn("exact_int_f64(x: f64, opt: Option<f64>)", "f64", &b6));

    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let rs_path = dir.join(format!("r2r_lang1_deny_warnings_{pid}.rs"));
    let rlib_path = dir.join(format!("libr2r_lang1_deny_warnings_{pid}.rlib"));
    std::fs::write(&rs_path, &src).expect("write temp rs file");

    let out = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "-D", "warnings"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .expect("invoke rustc");

    let _ = std::fs::remove_file(&rs_path);
    let _ = std::fs::remove_file(&rlib_path);

    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stderr.is_empty(),
        "rustc -D warnings failed (status={}):\n{stderr}\n--- generated source ---\n{src}",
        out.status
    );
}
