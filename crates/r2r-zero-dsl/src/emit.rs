use crate::body::strip_outer_parens;
use crate::emit_crypto::{emit_crypto_module, emit_secret_bytes_type};
use crate::emit_math::emit_math_module;
use crate::emit_verify::{emit_kani_module, emit_laws_test};
use crate::ir::{
    crate_ident, format_typed_int, to_pascal_case, to_screaming_snake_case, ZeroBitflags,
    ZeroCoreIr, ZeroState, ZeroStep, ZeroType, ZeroValue,
};
use r2r_core::CompileError;
use r2r_ir::{
    emit_rust_module, ir_digest, optimize_and_analyze, EmitOptions, IrDigest, IrExpr, IrModule,
    IrPerfNotice, IrStmt,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Emit a complete standalone, zero-dependency, `#![no_std]`, `#![forbid(unsafe_code)]` Rust crate.
pub fn files(ir: &ZeroCoreIr) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    out.insert("Cargo.toml".to_string(), emit_cargo_toml(ir));
    out.insert("src/lib.rs".to_string(), emit_lib_rs(ir));
    out.insert("tests/laws.rs".to_string(), emit_laws_test(ir));
    out
}

/// Returns `true` when `ir` uses only pure narrow-waist `r2r-ir` constructs
/// (no specialized `Math` / `Crypto` intrinsics or `bitflags` helpers).
pub fn is_pure_ir_compatible(ir: &ZeroCoreIr) -> bool {
    !ir.uses_math && !ir.uses_crypto && !ir.uses_secret && ir.bitflags.is_empty() && ir.frames.is_empty()
}

/// Converged Tier-1 IR-backed emission path for Zero-Core specs.
///
/// Lowers the spec into `r2r-ir`, runs deterministic optimization and static
/// performance analysis, computes the canonical `IrDigest`, and emits `src/lib.rs`
/// directly via `r2r_ir::emit_rust_module` for pure-IR-compatible specs while
/// preserving the specialized `emit_crypto`/`emit_math`/`emit_bitflags` emitter
/// whenever domain-specific intrinsics are used.
pub fn emit_via_ir(
    path: &str,
    source: &str,
) -> Result<(BTreeMap<String, String>, IrDigest, Vec<IrPerfNotice>), CompileError> {
    let ir = crate::compile(path, source)?;
    emit_via_ir_parts(&ir, path, source)
}

/// Converged Tier-1 IR-backed emission path from an already-compiled `ZeroCoreIr`
/// and its original source text.
pub fn emit_via_ir_parts(
    ir: &ZeroCoreIr,
    path: &str,
    source: &str,
) -> Result<(BTreeMap<String, String>, IrDigest, Vec<IrPerfNotice>), CompileError> {
    let mut ir_mod = crate::lower_ir::lower_ir_from_parts(ir, path, source)?;
    let (_opt_stats, perf_notices) = optimize_and_analyze(&mut ir_mod);
    let digest = ir_digest(&ir_mod);

    if is_pure_ir_compatible(ir) {
        let emit_mod = prepare_ir_for_rust_emit(&ir_mod);
        let mut lib_rs = emit_rust_module(&emit_mod, &EmitOptions::default());
        if !ir.states.is_empty() {
            append_ir_state_adapters(&mut lib_rs, ir);
        }
        let mut out = BTreeMap::new();
        out.insert("Cargo.toml".to_string(), emit_cargo_toml(ir));
        out.insert("src/lib.rs".to_string(), lib_rs);
        out.insert("tests/laws.rs".to_string(), emit_laws_test(ir));
        Ok((out, digest, perf_notices))
    } else {
        Ok((files(ir), digest, perf_notices))
    }
}

fn prepare_ir_for_rust_emit(module: &IrModule) -> IrModule {
    let mut cloned = module.clone();
    for func in &mut cloned.functions {
        if let Some(st_name) = func.name.strip_suffix("__check_invariants") {
            func.name = format!("{}_check_invariants", crate::ir::to_snake_case(st_name));
        }
        if func.mut_self_state.is_some() {
            if let Some(first) = func.params.first_mut() {
                if first.name != "self" {
                    let old_name = std::mem::replace(&mut first.name, "self".to_string());
                    rename_var_in_stmts(&mut func.body, &old_name, "self");
                }
            }
        }
        trim_unused_mut_in_stmts(&mut func.body);
    }
    for law in &mut cloned.laws {
        trim_unused_mut_in_stmts(&mut law.body);
        if let Some(IrStmt::Expr(expr)) = law.body.last().cloned() {
            let last_idx = law.body.len() - 1;
            law.body[last_idx] = IrStmt::Return(Some(expr));
        }
    }
    cloned
}

fn append_ir_state_adapters(out: &mut String, ir: &ZeroCoreIr) {
    if !out.ends_with("\n\n") {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    for st in &ir.states {
        let _ = writeln!(out, "impl Default for {} {{", st.name);
        let _ = writeln!(out, "    fn default() -> Self {{");
        let _ = writeln!(out, "        Self::new()");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
        let _ = writeln!(out, "impl {} {{", st.name);
        let _ = writeln!(out, "    pub fn new() -> Self {{");
        let _ = writeln!(out, "        Self {{");
        for f in &st.fields {
            let val = match &f.default {
                Some(v) => format_value_rust(ir, v, &f.ty),
                None => f.ty.default_rust_expr_with(&ir.enums, &ir.bitflags),
            };
            let _ = writeln!(out, "            {}: {val},", f.name);
        }
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out);
        let _ = writeln!(out, "    pub fn check_invariants(&self) -> bool {{");
        let _ = writeln!(out, "        {}_check_invariants(self.clone())", crate::ir::to_snake_case(&st.name));
        let _ = writeln!(out, "    }}");
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }
}

fn visit_stmts_mut<C>(stmts: &mut [IrStmt], ctx: &mut C, on_stmt: &mut impl FnMut(&mut IrStmt, &mut C), on_expr: &mut impl FnMut(&mut IrExpr, &mut C)) {
    for stmt in stmts {
        on_stmt(stmt, ctx);
        match stmt {
            IrStmt::Let { value, .. } | IrStmt::Assign { value, .. } | IrStmt::AssignField { value, .. } | IrStmt::Expr(value) => visit_expr_mut(value, ctx, on_stmt, on_expr),
            IrStmt::AssignIndex { index, value, .. } => { visit_expr_mut(index, ctx, on_stmt, on_expr); visit_expr_mut(value, ctx, on_stmt, on_expr); }
            IrStmt::If { cond, then_body, else_body } => { visit_expr_mut(cond, ctx, on_stmt, on_expr); visit_stmts_mut(then_body, ctx, on_stmt, on_expr); visit_stmts_mut(else_body, ctx, on_stmt, on_expr); }
            IrStmt::Match { scrutinee, arms } => { visit_expr_mut(scrutinee, ctx, on_stmt, on_expr); for arm in arms { visit_stmts_mut(&mut arm.body, ctx, on_stmt, on_expr); } }
            IrStmt::ForBounded { body, .. } => visit_stmts_mut(body, ctx, on_stmt, on_expr),
            IrStmt::Return(Some(e)) => visit_expr_mut(e, ctx, on_stmt, on_expr),
            IrStmt::Return(None) => {}
        }
    }
}

fn visit_expr_mut<C>(expr: &mut IrExpr, ctx: &mut C, on_stmt: &mut impl FnMut(&mut IrStmt, &mut C), on_expr: &mut impl FnMut(&mut IrExpr, &mut C)) {
    on_expr(expr, ctx);
    match expr {
        IrExpr::Unary { expr, .. } | IrExpr::Try(expr) | IrExpr::Cast { expr, .. } | IrExpr::Field { base: expr, .. } | IrExpr::OptionLit(Some(expr)) | IrExpr::ArrayRepeat { value: expr, .. } => visit_expr_mut(expr, ctx, on_stmt, on_expr),
        IrExpr::Binary { lhs, rhs, .. } | IrExpr::Index { base: lhs, index: rhs } => { visit_expr_mut(lhs, ctx, on_stmt, on_expr); visit_expr_mut(rhs, ctx, on_stmt, on_expr); }
        IrExpr::Call { args, .. } | IrExpr::CapCall { args, .. } | IrExpr::EnumLit { args, .. } | IrExpr::ArrayLit(args) => { for a in args { visit_expr_mut(a, ctx, on_stmt, on_expr); } }
        IrExpr::StructLit { fields, .. } => { for (_, v) in fields { visit_expr_mut(v, ctx, on_stmt, on_expr); } }
        IrExpr::IfExpr { cond, then_expr, else_expr } => { visit_expr_mut(cond, ctx, on_stmt, on_expr); visit_expr_mut(then_expr, ctx, on_stmt, on_expr); visit_expr_mut(else_expr, ctx, on_stmt, on_expr); }
        IrExpr::MethodCall { receiver, args, .. } => { visit_expr_mut(receiver, ctx, on_stmt, on_expr); for a in args { visit_expr_mut(a, ctx, on_stmt, on_expr); } }
        IrExpr::Fold { start, end, init, body, .. } => { visit_expr_mut(start, ctx, on_stmt, on_expr); visit_expr_mut(end, ctx, on_stmt, on_expr); visit_expr_mut(init, ctx, on_stmt, on_expr); visit_stmts_mut(body, ctx, on_stmt, on_expr); }
        IrExpr::Block(stmts) => visit_stmts_mut(stmts, ctx, on_stmt, on_expr),
        IrExpr::Lit(_) | IrExpr::Var(_) | IrExpr::OptionLit(None) => {}
    }
}

fn rename_var_in_stmts(stmts: &mut [IrStmt], from: &str, to: &str) {
    let mut noop = ();
    visit_stmts_mut(
        stmts,
        &mut noop,
        &mut |s, _| match s {
            IrStmt::Assign { target, .. } | IrStmt::AssignField { target, .. } | IrStmt::AssignIndex { target, .. } if target == from => *target = to.to_string(),
            _ => {}
        },
        &mut |e, _| { if let IrExpr::Var(n) = e { if n == from { *n = to.to_string(); } } },
    );
}

fn trim_unused_mut_in_stmts(stmts: &mut [IrStmt]) {
    let mut mutated = BTreeSet::new();
    visit_stmts_mut(
        stmts,
        &mut mutated,
        &mut |s, m| match s {
            IrStmt::Assign { target, .. } | IrStmt::AssignField { target, .. } | IrStmt::AssignIndex { target, .. } => { m.insert(target.clone()); }
            _ => {}
        },
        &mut |e, m| {
            if let IrExpr::MethodCall { receiver, method, .. } = e {
                if let IrExpr::Var(name) = receiver.as_ref() {
                    if !matches!(method.as_str(), "check_invariants" | "len" | "is_empty" | "is_some" | "is_none" | "unwrap_or" | "checked_add" | "checked_sub" | "checked_mul" | "checked_div" | "checked_rem" | "min" | "max" | "clamp" | "abs" | "count_ones" | "leading_zeros" | "trailing_zeros" | "is_finite" | "is_nan") {
                        m.insert(name.clone());
                    }
                }
            }
        },
    );
    visit_stmts_mut(
        stmts,
        &mut mutated,
        &mut |s, m| { if let IrStmt::Let { name, mutable, .. } = s { if *mutable && !m.contains(name) { *mutable = false; } } },
        &mut |_, _| {},
    );
}

fn emit_cargo_toml(ir: &ZeroCoreIr) -> String {
    let pkg_name = crate_ident(&ir.name);
    let crypto_section = if ir.uses_crypto || ir.uses_secret {
        concat!(
            "[features]\n",
            "default = [\"ct-barriers\"]\n",
            "ct-barriers = [\"dep:subtle\", \"dep:zeroize\"]\n\n",
            "[dependencies]\n",
            "subtle = { version = \"2\", default-features = false, optional = true }\n",
            "zeroize = { version = \"1\", default-features = false, optional = true }\n\n",
        )
    } else {
        "[dependencies]\n\n"
    };
    let check_cfg = if ir.uses_crypto || ir.uses_secret {
        r#"['cfg(kani)', 'cfg(feature, values("ct-barriers"))']"#
    } else {
        "['cfg(kani)']"
    };
    format!(
        "[package]\n\
         name = \"{pkg_name}\"\n\
         version = \"{}\"\n\
         edition = \"2021\"\n\n\
         {crypto_section}\
         [profile.release]\n\
         overflow-checks = true\n\
         lto = true\n\
         panic = \"abort\"\n\n\
         [lints.rust]\n\
         unexpected_cfgs = {{ level = \"warn\", check-cfg = {check_cfg} }}\n",
        ir.version
    )
}

fn emit_lib_rs(ir: &ZeroCoreIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-zero-dsl — do not edit manually.");
    let _ = writeln!(out, "#![no_std]");
    let _ = writeln!(out, "#![forbid(unsafe_code)]");
    let _ = writeln!(out);

    if ir.uses_math {
        out.push_str(emit_math_module());
    }
    if ir.uses_crypto || ir.uses_secret {
        out.push_str(emit_crypto_module());
    }
    if ir.uses_secret {
        out.push_str(emit_secret_bytes_type());
    }

    for c in &ir.consts {
        let _ = writeln!(
            out,
            "pub const {}: {} = {};",
            c.name,
            c.ty.rust_type(),
            format_value_rust(ir, &c.value, &c.ty)
        );
    }
    if !ir.consts.is_empty() {
        let _ = writeln!(out);
    }

    for en in &ir.enums {
        let _ = writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]");
        let _ = writeln!(out, "pub enum {} {{", en.name);
        for v in &en.variants {
            let _ = writeln!(out, "    {},", to_pascal_case(v));
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    for bf in &ir.bitflags {
        emit_bitflags(&mut out, bf);
    }

    for st in &ir.states {
        emit_state(&mut out, ir, st);
    }

    if !ir.frames.is_empty() {
        crate::emit_frame::emit_frames(ir, &mut out);
    }

    for func in &ir.fns {
        let params = func
            .params
            .iter()
            .map(|p| format!("{}: {}", p.name, p.ty.rust_type()))
            .collect::<Vec<_>>()
            .join(", ");
        let ret_sig = match &func.returns {
            Some(ty) => format!(" -> {}", ty.rust_type()),
            None => String::new(),
        };
        let _ = writeln!(out, "pub fn {}({params}){ret_sig} {{", func.name);
        for p in &func.params {
            emit_bound_assert(&mut out, "    ", &p.name, &p.ty, p.min, p.max);
        }
        for line in func.body_rust.lines() {
            let _ = writeln!(out, "    {line}");
        }
        let _ = writeln!(out, "}}");
        let _ = writeln!(out);
    }

    if !ir.steps.is_empty() || !ir.laws.is_empty() {
        out.push_str(&emit_kani_module(ir));
    }

    out
}

fn state_contains_secret<'a>(ir: &'a ZeroCoreIr, st: &'a ZeroState, seen: &mut BTreeSet<&'a str>) -> bool {
    if !seen.insert(st.name.as_str()) {
        return false;
    }
    for f in &st.fields {
        if f.ty.contains_secret() {
            return true;
        }
        if let ZeroType::Named(ref n) = f.ty {
            if let Some(sub) = ir.states.iter().find(|s| s.name == *n) {
                if state_contains_secret(ir, sub, seen) {
                    return true;
                }
            }
        }
    }
    false
}

fn state_contains_float<'a>(ir: &'a ZeroCoreIr, st: &'a ZeroState, seen: &mut BTreeSet<&'a str>) -> bool {
    if !seen.insert(st.name.as_str()) {
        return false;
    }
    for f in &st.fields {
        if f.ty.contains_float() {
            return true;
        }
        if let ZeroType::Named(ref n) = f.ty {
            if let Some(sub) = ir.states.iter().find(|s| s.name == *n) {
                if state_contains_float(ir, sub, seen) {
                    return true;
                }
            }
        }
    }
    false
}

fn emit_state(out: &mut String, ir: &ZeroCoreIr, st: &ZeroState) {
    let mut seen_sec = BTreeSet::new();
    let mut seen = BTreeSet::new();
    let derive = if state_contains_secret(ir, st, &mut seen_sec) {
        "#[derive(Debug, Clone)]"
    } else if state_contains_float(ir, st, &mut seen) {
        "#[derive(Debug, Clone, Copy, PartialEq)]"
    } else {
        "#[derive(Debug, Clone, Copy, PartialEq, Eq)]"
    };
    let _ = writeln!(out, "{derive}");
    let _ = writeln!(out, "pub struct {} {{", st.name);
    for f in &st.fields {
        let _ = writeln!(out, "    pub {}: {},", f.name, f.ty.rust_type());
    }
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "impl Default for {} {{", st.name);
    let _ = writeln!(out, "    fn default() -> Self {{");
    let _ = writeln!(out, "        Self::new()");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);

    let _ = writeln!(out, "impl {} {{", st.name);
    let _ = writeln!(out, "    pub const fn new() -> Self {{");
    let _ = writeln!(out, "        Self {{");
    for f in &st.fields {
        let val = match &f.default {
            Some(v) => format_value_rust(ir, v, &f.ty),
            None => f.ty.default_rust_expr_with(&ir.enums, &ir.bitflags),
        };
        let _ = writeln!(out, "            {}: {val},", f.name);
    }
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);

    emit_check_invariants(out, st);

    for step in ir.steps.iter().filter(|s| s.state == st.name) {
        emit_step(out, step);
    }

    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}

fn emit_check_invariants(out: &mut String, st: &ZeroState) {
    let mut conds = Vec::new();
    for f in &st.fields {
        if let Some(lo) = f.min {
            if f.ty.min_i128().map_or(true, |tlo| lo > tlo) {
                conds.push(format!("(self.{} >= {})", f.name, format_typed_int(lo, &f.ty)));
            }
        }
        if let Some(hi) = f.max {
            if f.ty.max_i128().map_or(true, |thi| hi < thi) {
                conds.push(format!("(self.{} <= {})", f.name, format_typed_int(hi, &f.ty)));
            }
        }
    }
    for inv in &st.invariants {
        conds.push(format!("({})", strip_outer_parens(inv.body_rust.trim())));
    }

    let non_const = st
        .invariants
        .iter()
        .any(|inv| inv.body_rust.contains("__r2r_math::") || inv.body_rust.contains("__r2r_crypto::"));
    let fn_hdr = if non_const {
        "    pub fn check_invariants(&self) -> bool {"
    } else {
        "    pub const fn check_invariants(&self) -> bool {"
    };
    let _ = writeln!(out, "{fn_hdr}");
    if conds.is_empty() {
        let _ = writeln!(out, "        true");
    } else {
        if conds.len() == 1 {
            let _ = writeln!(out, "        {}", strip_outer_parens(&conds[0]));
        } else {
            let _ = writeln!(out, "        {}", conds.join(" && "));
        }
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
}

fn emit_step(out: &mut String, step: &ZeroStep) {
    let mut sig_params = vec!["&mut self".to_string()];
    for p in &step.params {
        sig_params.push(format!("{}: {}", p.name, p.ty.rust_type()));
    }
    let ret_sig = match &step.returns {
        Some(ty) => format!(" -> {}", ty.rust_type()),
        None => String::new(),
    };
    let _ = writeln!(out, "    pub fn {}({}){ret_sig} {{", step.name, sig_params.join(", "));
    for p in &step.params {
        emit_bound_assert(out, "        ", &p.name, &p.ty, p.min, p.max);
    }
    let blk_open = if step.body_rust.contains("'__zero_body") { "'__zero_body: {" } else { "{" };
    if step.returns.is_some() {
        let _ = writeln!(out, "        let __result = {blk_open}");
        for line in step.body_rust.lines() {
            let _ = writeln!(out, "            {line}");
        }
        let _ = writeln!(out, "        }};");
        let _ = writeln!(
            out,
            "        assert!(self.check_invariants(), \"post-step invariant violated in `{}::{}`\");",
            step.state, step.name
        );
        let _ = writeln!(out, "        __result");
    } else {
        let _ = writeln!(out, "        {blk_open}");
        for line in step.body_rust.lines() {
            let _ = writeln!(out, "            {line}");
        }
        let _ = writeln!(out, "        }}");
        let _ = writeln!(
            out,
            "        assert!(self.check_invariants(), \"post-step invariant violated in `{}::{}`\");",
            step.state, step.name
        );
    }
    let _ = writeln!(out, "    }}");
    let _ = writeln!(out);
}

fn emit_bound_assert(
    out: &mut String,
    indent: &str,
    name: &str,
    ty: &ZeroType,
    min: Option<i128>,
    max: Option<i128>,
) {
    let mut checks = Vec::new();
    if let Some(lo) = min {
        if ty.min_i128().map_or(true, |tlo| lo > tlo) {
            checks.push(format!("{name} >= {}", format_typed_int(lo, ty)));
        }
    }
    if let Some(hi) = max {
        if ty.max_i128().map_or(true, |thi| hi < thi) {
            checks.push(format!("{name} <= {}", format_typed_int(hi, ty)));
        }
    }
    if !checks.is_empty() {
        let _ = writeln!(
            out,
            "{indent}assert!({}, \"param `{name}` out of bounds\");",
            checks.join(" && ")
        );
    }
}

fn format_value_rust(ir: &ZeroCoreIr, val: &ZeroValue, ty: &ZeroType) -> String {
    if let ZeroValue::EnumVariant { enum_name, variant } = val {
        if ir.bitflags.iter().any(|b| b.name == *enum_name) {
            return format!("{enum_name}::{}", to_screaming_snake_case(variant));
        }
    }
    val.to_rust(ty)
}

fn emit_bitflags(out: &mut String, bf: &ZeroBitflags) {
    let all_mask = bf.flags.iter().fold(0u64, |acc, f| acc | (1u64 << f.bit));
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "#[derive(Debug, Clone, Copy, PartialEq, Eq)]");
    let _ = writeln!(out, "pub struct {}(pub u64);", bf.name);
    let _ = writeln!(out);
    let _ = writeln!(out, "#[allow(dead_code)]");
    let _ = writeln!(out, "impl {} {{", bf.name);
    let _ = writeln!(out, "    pub const EMPTY: Self = Self(0);");
    let _ = writeln!(out, "    pub const ALL: Self = Self(0x{all_mask:x}u64);");
    for fl in &bf.flags {
        let _ = writeln!(out, "    pub const {}: Self = Self(1u64 << {});", to_screaming_snake_case(&fl.name), fl.bit);
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "    pub const fn bits(self) -> u64 {{ self.0 }}");
    let _ = writeln!(out, "    pub const fn from_bits(bits: u64) -> Self {{ Self(bits) }}");
    let _ = writeln!(out, "    pub const fn union(self, other: Self) -> Self {{ Self(self.0 | other.0) }}");
    let _ = writeln!(out, "    pub const fn intersect(self, other: Self) -> Self {{ Self(self.0 & other.0) }}");
    let _ = writeln!(out, "    pub const fn contains(self, other: Self) -> bool {{ (self.0 & other.0) == other.0 }}");
    let _ = writeln!(out, "    pub const fn intersects(self, other: Self) -> bool {{ (self.0 & other.0) != 0 }}");
    let _ = writeln!(out, "}}");
    let _ = writeln!(out);
}
