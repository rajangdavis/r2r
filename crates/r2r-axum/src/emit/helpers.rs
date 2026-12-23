//! Emission of `src/helpers.rs`, helper call lowering, and record member lowering.

use crate::emit::body::split_call_args;
use crate::emit::body_sql_expr::{coerce_to_scalar, lower_expr, Expr, SqlLowerCtx, VarType};
use crate::emit::body_web::{lower_value_expr, WType, WebCtx};
use crate::ir::AxumIr;
use crate::ir_cp5c::HelperSpec;
use crate::reader::helpers::{build_helper_sigs, compile_helper_body, helper_param_type, helper_return_type};
use r2r_core::body::{emit_stdlib_runtime, rust_string_literal};
use r2r_core::type_defs::methods::method_rust_ident;
use r2r_core::types::{helper_rust_ident, ScalarType, SecretKind, Type};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

fn replace_ident_tokens(code: &str, mapping: &BTreeMap<String, String>) -> String {
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escape = false;
    while i < bytes.len() {
        if in_str {
            let b = bytes[i];
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            let ch = code[i..].chars().next().expect("valid utf8");
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &code[start..i];
            match mapping.get(tok) {
                Some(repl) => out.push_str(repl),
                None => out.push_str(tok),
            }
            continue;
        }
        let ch = code[i..].chars().next().expect("valid utf8");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn intern_regex(global: &mut Vec<(String, String)>, pat: &str) -> String {
    if let Some((id, _)) = global.iter().find(|(_, p)| p == pat) {
        return id.clone();
    }
    let id = format!("RE_{}", global.len());
    global.push((id.clone(), pat.to_string()));
    id
}

/// Return `true` when any declared helper compiles regex literals and needs `regex = "1"`.
pub(crate) fn helpers_need_regex(ir: &AxumIr) -> bool {
    if ir.cp5c.helpers.is_empty() {
        return false;
    }
    let sigs = build_helper_sigs(&ir.cp5c.helpers);
    ir.cp5c.helpers.iter().any(|h| {
        compile_helper_body("<helpers>", h, &sigs)
            .map(|b| !b.regexes.is_empty())
            .unwrap_or(false)
    })
}

/// Emit cgroup-aware Tokio worker thread sizing helpers into `src/main.rs`.
pub(crate) fn emit_tokio_runtime_helpers(out: &mut String) {
    out.push_str(
        r#"#[allow(dead_code)]
fn parse_cgroup_v2_cpu_max(raw: &str) -> Option<usize> {
    let mut parts = raw.split_whitespace();
    let quota = parts.next()?;
    let period = parts.next()?;
    if quota == "max" {
        return None;
    }
    let quota: u64 = quota.parse().ok()?;
    let period: u64 = period.parse().ok()?;
    if quota > 0 && period > 0 {
        Some(quota.div_ceil(period).max(1) as usize)
    } else {
        None
    }
}

#[allow(dead_code)]
fn parse_cgroup_v1_quota(quota_raw: &str, period_raw: &str) -> Option<usize> {
    let quota: i64 = quota_raw.trim().parse().ok()?;
    let period: i64 = period_raw.trim().parse().ok()?;
    if quota > 0 && period > 0 {
        Some((quota as u64).div_ceil(period as u64).max(1) as usize)
    } else {
        None
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
fn cgroup_cpu_quota_threads() -> Option<usize> {
    if let Ok(cg) = std::fs::read_to_string("/proc/self/cgroup") {
        for line in cg.lines() {
            if let Some(rel) = line.strip_prefix("0::") {
                let rel = rel.trim();
                if !rel.is_empty() && rel != "/" {
                    let path = format!("/sys/fs/cgroup{rel}/cpu.max");
                    if let Ok(raw) = std::fs::read_to_string(&path) {
                        if let Some(n) = parse_cgroup_v2_cpu_max(&raw) {
                            return Some(n);
                        }
                    }
                }
            }
        }
    }
    if let Ok(raw) = std::fs::read_to_string("/sys/fs/cgroup/cpu.max") {
        if let Some(n) = parse_cgroup_v2_cpu_max(&raw) {
            return Some(n);
        }
    }
    for (q_path, p_path) in [
        ("/sys/fs/cgroup/cpu/cpu.cfs_quota_us", "/sys/fs/cgroup/cpu/cpu.cfs_period_us"),
        ("/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_quota_us", "/sys/fs/cgroup/cpu,cpuacct/cpu.cfs_period_us"),
    ] {
        if let (Ok(q), Ok(p)) = (std::fs::read_to_string(q_path), std::fs::read_to_string(p_path)) {
            if let Some(n) = parse_cgroup_v1_quota(&q, &p) {
                return Some(n);
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
fn cgroup_cpu_quota_threads() -> Option<usize> {
    None
}

#[allow(dead_code)]
fn resolve_tokio_worker_threads_from(
    env_override: Option<&str>,
    cgroup_quota: Option<usize>,
    host_parallelism: usize,
) -> usize {
    if let Some(raw) = env_override {
        if let Ok(n) = raw.trim().parse::<usize>() {
            if n >= 1 {
                return n;
            }
        }
    }
    let host = host_parallelism.max(1);
    match cgroup_quota {
        Some(cg) => cg.clamp(1, host),
        None => host,
    }
}

#[allow(dead_code)]
fn resolve_tokio_worker_threads() -> usize {
    let env_override = std::env::var("TOKIO_WORKER_THREADS").ok();
    let host = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    resolve_tokio_worker_threads_from(env_override.as_deref(), cgroup_cpu_quota_threads(), host)
}

"#,
    );
}

/// Emit composed `pub async fn run()` and standalone cgroup-aware `fn main()` entrypoints.
pub(crate) fn emit_tokio_main_entry(out: &mut String) {
    out.push_str(
        r#"#[allow(dead_code)]
pub async fn run() -> std::process::ExitCode {
    match run_inner().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[allow(dead_code)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(resolve_tokio_worker_threads())
        .enable_all()
        .build()?
        .block_on(run_inner())
}
"#,
    );
}

/// Emit `src/helpers.rs` containing all compiled pure Ruby* helpers.
pub(crate) fn emit_helpers_rs(ir: &AxumIr) -> String {
    let sigs = build_helper_sigs(&ir.cp5c.helpers);
    let mut global_regexes: Vec<(String, String)> = Vec::new();
    let mut used_stdlib: BTreeSet<String> = BTreeSet::new();
    let mut used_helpers: BTreeSet<String> = BTreeSet::new();
    let mut compiled: Vec<(&HelperSpec, String, BTreeSet<String>)> = Vec::with_capacity(ir.cp5c.helpers.len());

    for h in &ir.cp5c.helpers {
        let Ok(lowered) = compile_helper_body("<helpers>", h, &sigs) else { continue };
        let code = if lowered.regexes.is_empty() {
            lowered.code
        } else {
            let mut remap = BTreeMap::new();
            for (local_id, pat) in &lowered.regexes {
                remap.insert(local_id.clone(), intern_regex(&mut global_regexes, pat));
            }
            replace_ident_tokens(&lowered.code, &remap)
        };
        used_stdlib.extend(lowered.stdlib_runtime);
        used_helpers.extend(lowered.used_helpers);
        compiled.push((h, code, lowered.mutated_params));
    }

    let mut out = String::new();
    let _ = writeln!(out, "// Generated by r2r-axum: pure typed Ruby* helpers.");
    let _ = writeln!(out, "#![allow(dead_code, unused_parens, unused_variables, unused_mut)]\n");
    if !global_regexes.is_empty() {
        let _ = writeln!(out, "use regex::Regex;");
        let _ = writeln!(out, "use std::sync::LazyLock;\n");
        for (id, pat) in &global_regexes {
            let _ = writeln!(
                out,
                "static {id}: LazyLock<Regex> = LazyLock::new(|| Regex::new({}).expect(\"valid compiled regex\"));",
                rust_string_literal(pat)
            );
        }
        out.push('\n');
    }
    let uses_ct_eq = crate::emit::secret_rt::ir_uses_ct_eq(ir);
    let uses_secret = crate::emit::secret_rt::ir_uses_secret_types(ir);
    let uses_sha256_hex = crate::emit::secret_rt::ir_uses_sha256_hex(ir);
    if uses_ct_eq || uses_secret || uses_sha256_hex {
        used_stdlib.remove("secret_types");
        used_stdlib.remove("crypto_ct_eq");
        used_stdlib.remove("crypto_sha256");
        if uses_ct_eq {
            let _ = writeln!(out, "#[allow(unused_imports)]\nuse crate::secret_rt::ct_eq as r2r_crypto_ct_eq;");
        }
        if uses_sha256_hex {
            let _ = writeln!(out, "#[allow(dead_code)]\nfn r2r_crypto_sha256_hex(input: &str) -> String {{ crate::secret_rt::sha256_hex(input.as_bytes()) }}");
            let _ = writeln!(out, "#[allow(dead_code)]\nfn r2r_crypto_sha256_bytes(input: &[u8]) -> String {{ crate::secret_rt::sha256_hex(input) }}");
        }
        if uses_secret {
            let _ = writeln!(out, "#[allow(unused_imports)]\nuse crate::secret_rt::{{R2rSecretBytes, R2rSecretString}};");
        }
        out.push('\n');
    }
    if !used_stdlib.is_empty() {
        out.push_str(&emit_stdlib_runtime(&used_stdlib));
        out.push('\n');
    }
    for (h, code, mutated) in &compiled {
        let rust_name = helper_rust_ident(&h.name);
        let sig_params: Vec<String> = h
            .params
            .iter()
            .map(|p| format!("{}: {}", p.name, helper_param_type(p).rust_param_type()))
            .collect();
        let ret_ty = helper_return_type(h).rust_type();
        let _ = writeln!(out, "pub fn {rust_name}({}) -> {ret_ty} {{", sig_params.join(", "));
        for p in &h.params {
            let mk = if mutated.contains(&p.name) { "mut " } else { "" };
            match (p.secret, p.ty, p.optional) {
                (Some(_), _, false) => {
                    let _ = writeln!(out, "    let {mk}{} = {}.clone();", p.name, p.name);
                }
                (Some(_), _, true) => {
                    let _ = writeln!(out, "    let {mk}{} = {}.cloned();", p.name, p.name);
                }
                (None, ScalarType::String, false) => {
                    let _ = writeln!(out, "    let {mk}{} = {}.to_string();", p.name, p.name);
                }
                (None, ScalarType::String, true) => {
                    let _ = writeln!(out, "    let {mk}{} = {}.map(|__v| __v.to_string());", p.name, p.name);
                }
                _ if !mk.is_empty() => {
                    let _ = writeln!(out, "    let mut {} = {};", p.name, p.name);
                }
                _ => {}
            }
        }
        let _ = writeln!(out, "    {code}");
        let _ = writeln!(out, "}}\n");
        if used_helpers.contains(&h.name) {
            let arg_names: Vec<&str> = h.params.iter().map(|p| p.name.as_str()).collect();
            let _ = writeln!(
                out,
                "#[inline]\nfn helper_{rust_name}({}) -> {ret_ty} {{ {rust_name}({}) }}\n",
                sig_params.join(", "),
                arg_names.join(", ")
            );
        }
    }
    out
}

fn format_sql_helper_arg(arg: &Expr, target: ScalarType, optional: bool) -> Option<String> {
    match (target, optional) {
        (ScalarType::String, false) => {
            if arg.is_str_lit {
                Some(arg.code.clone())
            } else if matches!(arg.ty, VarType::Scalar(ScalarType::String)) {
                Some(format!("AsRef::<str>::as_ref(&({}))", arg.code))
            } else if matches!(arg.ty, VarType::OptScalar(ScalarType::String)) {
                Some(format!("({}).as_deref().unwrap_or(\"\")", arg.code))
            } else {
                Some(format!("&({}).to_string()", arg.code))
            }
        }
        (ScalarType::String, true) => {
            if arg.ty == VarType::Nil {
                Some("None".to_string())
            } else if arg.is_str_lit {
                Some(format!("Some({})", arg.code))
            } else if matches!(arg.ty, VarType::Scalar(ScalarType::String)) {
                Some(format!("Some(AsRef::<str>::as_ref(&({})))", arg.code))
            } else if matches!(arg.ty, VarType::OptScalar(ScalarType::String)) {
                Some(format!("({}).as_deref()", arg.code))
            } else {
                None
            }
        }
        (sc, false) => Some(coerce_to_scalar(arg, sc)),
        (sc, true) => {
            if arg.ty == VarType::Nil {
                Some("None".to_string())
            } else if arg.ty == VarType::OptScalar(sc) {
                Some(arg.code.clone())
            } else if matches!(arg.ty, VarType::Scalar(_) | VarType::U64) {
                Some(format!("Some({})", coerce_to_scalar(arg, sc)))
            } else {
                None
            }
        }
    }
}

/// Lower a bare `my_helper(a, b)` call inside the SQL/typed expression lowerer.
pub(crate) fn try_lower_helper_call(
    ctx: &mut SqlLowerCtx<'_>,
    call: &ruby_prism::CallNode<'_>,
    env: &BTreeMap<String, VarType>,
) -> Option<Expr> {
    if call.receiver().is_some() || call.block().is_some() {
        return None;
    }
    let cname = std::str::from_utf8(call.name().as_slice()).ok()?;
    let h = ctx.ir.cp5c.helpers.iter().find(|h| h.name == cname)?.clone();
    let (pos, kw) = split_call_args(call)?;
    if !kw.is_empty() || pos.len() != h.params.len() {
        return None;
    }
    let mut args = Vec::with_capacity(h.params.len());
    for (node, param) in pos.iter().zip(h.params.iter()) {
        let lowered = lower_expr(ctx, node, env)?;
        let formatted = match (param.secret, param.optional, &lowered.ty) {
            (Some(k), false, VarType::Secret(lk)) if *lk == k => format!("&({})", lowered.code),
            (Some(k), true, VarType::Secret(lk)) if *lk == k => format!("Some(&({}))", lowered.code),
            (Some(k), true, VarType::OptSecret(lk)) if *lk == k => format!("({}).as_ref()", lowered.code),
            (Some(_), true, VarType::Nil) => "None".to_string(),
            (Some(_), _, _) => return None,
            (None, _, _) => format_sql_helper_arg(&lowered, param.ty, param.optional)?,
        };
        args.push(formatted);
    }
    let fn_name = helper_rust_ident(&h.name);
    let ty = match (h.return_secret, h.return_optional) {
        (Some(k), false) => VarType::Secret(k),
        (Some(k), true) => VarType::OptSecret(k),
        (None, true) => VarType::OptScalar(h.return_ty),
        (None, false) => VarType::Scalar(h.return_ty),
    };
    Some(Expr {
        code: format!("crate::helpers::{fn_name}({})", args.join(", ")),
        ty,
        is_str_lit: false,
    })
}

/// Lower a bare `my_helper(a, b)` call inside the full-stack web lowerer.
pub(crate) fn try_lower_web_helper_call(
    ctx: &mut WebCtx<'_>,
    cname: &str,
    pos: &[ruby_prism::Node<'_>],
) -> Option<(String, WType)> {
    let h = ctx.ir.cp5c.helpers.iter().find(|h| h.name == cname)?.clone();
    if pos.len() != h.params.len() {
        return None;
    }
    let mut args = Vec::with_capacity(h.params.len());
    for (node, param) in pos.iter().zip(h.params.iter()) {
        let (expr, wty) = lower_value_expr(ctx, node)?;
        let arg_code = match (param.secret, param.ty, param.optional, wty) {
            (Some(SecretKind::String), _, false, WType::SecretStr) => format!("&({expr})"),
            (Some(SecretKind::Bytes), _, false, WType::SecretBytes) => format!("&({expr})"),
            (Some(SecretKind::String), _, true, WType::SecretStr) => format!("Some(&({expr}))"),
            (Some(SecretKind::Bytes), _, true, WType::SecretBytes) => format!("Some(&({expr}))"),
            (Some(_), _, _, _) => return None,
            (None, ScalarType::String, false, WType::Str) => format!("AsRef::<str>::as_ref(&({expr}))"),
            (None, ScalarType::String, false, WType::OptStr) => format!("({expr}).as_deref().unwrap_or(\"\")"),
            (None, ScalarType::String, false, WType::Int | WType::Bool) => format!("&({expr}).to_string()"),
            (None, ScalarType::String, false, WType::OptInt) => format!("&({expr}).map(|v| v.to_string()).unwrap_or_default()"),
            (None, ScalarType::String, true, WType::OptStr) => format!("({expr}).as_deref()"),
            (None, ScalarType::String, true, WType::Str) => format!("Some(AsRef::<str>::as_ref(&({expr})))"),
            (None, ScalarType::I64, false, WType::Int) => expr,
            (None, ScalarType::I64, false, WType::OptInt) => format!("({expr}).unwrap_or(0_i64)"),
            (None, ScalarType::I32, false, WType::Int) => format!("({expr}) as i32"),
            (None, ScalarType::I32, false, WType::OptInt) => format!("({expr}).unwrap_or(0_i64) as i32"),
            (None, ScalarType::Bool, false, WType::Bool) => expr,
            (None, ScalarType::I64, true, WType::OptInt) => expr,
            (None, ScalarType::I64, true, WType::Int) => format!("Some({expr})"),
            (None, ScalarType::I32, true, WType::OptInt) => format!("({expr}).map(|v| v as i32)"),
            (None, ScalarType::I32, true, WType::Int) => format!("Some(({expr}) as i32)"),
            _ => return None,
        };
        args.push(arg_code);
    }
    let call = format!("crate::helpers::{}({})", helper_rust_ident(&h.name), args.join(", "));
    match (h.return_secret, h.return_ty, h.return_optional) {
        (Some(SecretKind::String), _, false) => Some((call, WType::SecretStr)),
        (Some(SecretKind::Bytes), _, false) => Some((call, WType::SecretBytes)),
        (None, ScalarType::String, false) => Some((call, WType::Str)),
        (None, ScalarType::String, true) => Some((call, WType::OptStr)),
        (None, ScalarType::I64, false) => Some((call, WType::Int)),
        (None, ScalarType::I32, false) => Some((format!("({call}) as i64"), WType::Int)),
        (None, ScalarType::I64, true) => Some((call, WType::OptInt)),
        (None, ScalarType::I32, true) => Some((format!("({call}).map(|v| v as i64)"), WType::OptInt)),
        (None, ScalarType::Bool, false) => Some((call, WType::Bool)),
        _ => None,
    }
}

fn type_to_var_type(ty: Type) -> VarType {
    match ty {
        Type::Scalar(s) => VarType::Scalar(s),
        Type::Opt(inner) => match *inner {
            Type::Scalar(s) => VarType::OptScalar(s),
            Type::Struct(r) => VarType::OptRecord(r),
            _ => VarType::JsonValue,
        },
        Type::List(inner) => match *inner {
            Type::Scalar(s) => VarType::ListScalar(s),
            Type::Struct(r) => VarType::ListRecord(r),
            _ => VarType::JsonValue,
        },
        Type::Struct(r) => VarType::Record(r),
        Type::Secret(k) => VarType::Secret(k),
        _ => VarType::JsonValue,
    }
}

/// Lower scalar field, hydrated list field, or zero-arg `def` method access on a `Record`.
pub(crate) fn try_lower_record_member(ctx: &SqlLowerCtx<'_>, recv: &Expr, member: &str) -> Option<Expr> {
    let VarType::Record(ref rec_name) = recv.ty else { return None };
    let rec = ctx.ir.sql.records.iter().find(|r| r.name == *rec_name)?;
    if let Some(f) = rec.fields.iter().find(|f| f.name == member) {
        let ty = if f.optional { VarType::OptScalar(f.ty) } else { VarType::Scalar(f.ty) };
        return Some(Expr { code: format!("{}.{member}", recv.code), ty, is_str_lit: false });
    }
    if let Some(h) = rec.hydrated_fields.iter().find(|h| h.name == member) {
        return Some(Expr {
            code: format!("{}.{member}", recv.code),
            ty: VarType::ListRecord(h.item_record.clone()),
            is_str_lit: false,
        });
    }
    let m = rec
        .methods
        .iter()
        .find(|m| m.params.is_empty() && (m.name == member || method_rust_ident(&m.name) == member))?;
    let ret_ty = r2r_sql::record_method_return_type(rec, &m.name)?;
    Some(Expr {
        code: format!("{}.{}()", recv.code, method_rust_ident(&m.name)),
        ty: type_to_var_type(ret_ty),
        is_str_lit: false,
    })
}
