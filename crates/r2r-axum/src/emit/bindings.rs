use crate::ir::AxumIr;
use r2r_core::bindings::{BindingFn, BindingLiteral, BindingSpec, BindingTy};
use r2r_core::body::rust_string_literal;
use r2r_core::emit_rust::strip_inner_crate_attrs;
use r2r_core::types::camel_to_snake;
use std::fmt::Write as _;

/// True when any declared binding defines boot-time `state` handles.
pub(crate) fn has_binding_states(ir: &AxumIr) -> bool {
    ir.cp5c.bindings.iter().any(|b| !b.states.is_empty())
}

fn state_const_name(mod_snake: &str, state_name: &str) -> String {
    format!("STATE_{}_{}", mod_snake.to_ascii_uppercase(), state_name.to_ascii_uppercase())
}

fn state_init_fn_name(mod_snake: &str, state_name: &str) -> String {
    format!("init_{mod_snake}_{state_name}")
}

fn state_getter_fn_name(mod_snake: &str, state_name: &str) -> String {
    format!("state_{mod_snake}_{state_name}")
}

fn emit_rust_file_mod(rf_mod: &str, source: &str, out: &mut String) {
    let cleaned = strip_inner_crate_attrs(source);
    let _ = writeln!(out, "#[allow(dead_code, unused_imports)]");
    let _ = writeln!(out, "pub mod {rf_mod} {{");
    let _ = writeln!(out, "    #[allow(unused_imports)]");
    let _ = writeln!(out, "    use super::*;");
    for line in cleaned.lines() {
        let _ = writeln!(out, "    {line}");
    }
    let _ = writeln!(out, "}}\n");
}

fn emit_binding_fn(spec: &BindingSpec, mod_snake: &str, bfn: &BindingFn, out: &mut String) {
    let fn_name = spec.wrapper_name(&bfn.name);
    let params: Vec<String> = bfn
        .params
        .iter()
        .map(|p| format!("{}: {}", p.name, p.ty.rust_param_type()))
        .collect();
    let base_ret = bfn
        .returns
        .as_ref()
        .map_or_else(|| "()".to_string(), BindingTy::rust_type);
    let ret = if bfn.fallible {
        format!("Result<{base_ret}, String>")
    } else {
        base_ret
    };
    let async_kw = if bfn.is_async { "async " } else { "" };
    let _ = writeln!(out, "pub {async_kw}fn {fn_name}({}) -> {ret} {{", params.join(", "));
    for rf in &spec.rust_files {
        let _ = writeln!(out, "    #[allow(unused_imports)]");
        let _ = writeln!(out, "    use self::{};", rf.mod_name);
    }
    for st in &spec.states {
        let getter = state_getter_fn_name(mod_snake, &st.name);
        let _ = writeln!(out, "    let {}: &{} = {getter}();", st.name, st.rust_type);
        let _ = writeln!(out, "    let _ = {};", st.name);
    }
    for p in &bfn.params {
        let _ = writeln!(out, "    let _ = &{};", p.name);
    }
    let _ = writeln!(out, "    {}", bfn.rust);
    let _ = writeln!(out, "}}\n");
}

fn render_example_arg(lit: &BindingLiteral, ty: &BindingTy) -> String {
    match (lit, ty) {
        (BindingLiteral::String(s), BindingTy::String) => rust_string_literal(s),
        (BindingLiteral::String(s), BindingTy::Bytes) => format!("{}.as_bytes()", rust_string_literal(s)),
        (BindingLiteral::I64(v), BindingTy::I64) => format!("{v}_i64"),
        (BindingLiteral::I64(v), BindingTy::F64) => format!("{v}.0_f64"),
        (BindingLiteral::F64(s), BindingTy::F64) => format!("{s}_f64"),
        (BindingLiteral::Bool(b), BindingTy::Bool) => b.to_string(),
        (BindingLiteral::Nil, BindingTy::Opt(_)) => "None".to_string(),
        (other, BindingTy::Opt(inner)) => format!("Some({})", render_example_arg(other, inner)),
        _ => "Default::default()".to_string(),
    }
}

fn render_example_expect(lit: &BindingLiteral, ty: &BindingTy) -> String {
    match (lit, ty) {
        (BindingLiteral::String(s), BindingTy::String) => format!("String::from({})", rust_string_literal(s)),
        (BindingLiteral::String(s), BindingTy::Bytes) => format!("{}.as_bytes().to_vec()", rust_string_literal(s)),
        (BindingLiteral::I64(v), BindingTy::I64) => format!("{v}_i64"),
        (BindingLiteral::I64(v), BindingTy::F64) => format!("{v}.0_f64"),
        (BindingLiteral::F64(s), BindingTy::F64) => format!("{s}_f64"),
        (BindingLiteral::Bool(b), BindingTy::Bool) => b.to_string(),
        (BindingLiteral::Nil, BindingTy::Opt(_)) => "None".to_string(),
        (other, BindingTy::Opt(inner)) => format!("Some({})", render_example_expect(other, inner)),
        _ => "Default::default()".to_string(),
    }
}

/// Emit `src/bindings.rs` containing typed records, opaques, boot states, rust helpers, wrappers, and example tests.
pub fn emit_bindings_rs(ir: &AxumIr) -> String {
    let mut out = String::new();
    out.push_str("#![allow(dead_code)]\n\n");

    for spec in &ir.cp5c.bindings {
        for op in &spec.opaques {
            let _ = writeln!(out, "pub type {} = {};", op.name, op.rust_type);
        }
        if !spec.opaques.is_empty() {
            out.push('\n');
        }
        for rec in &spec.records {
            let _ = writeln!(out, "#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]");
            let _ = writeln!(out, "pub struct {} {{", rec.name);
            for f in &rec.fields {
                let _ = writeln!(out, "    pub {}: {},", f.name, f.ty.rust_type());
            }
            let _ = writeln!(out, "}}\n");
        }
    }

    for spec in &ir.cp5c.bindings {
        for rf in &spec.rust_files {
            emit_rust_file_mod(&rf.mod_name, &rf.source, &mut out);
        }
    }

    for spec in &ir.cp5c.bindings {
        let mod_snake = camel_to_snake(&spec.module_name);
        for st in &spec.states {
            let cname = state_const_name(&mod_snake, &st.name);
            let init_fn = state_init_fn_name(&mod_snake, &st.name);
            let getter = state_getter_fn_name(&mod_snake, &st.name);
            let _ = writeln!(out, "static {cname}: ::std::sync::OnceLock<{}> = ::std::sync::OnceLock::new();", st.rust_type);
            let _ = writeln!(out, "fn {init_fn}() -> Result<{}, String> {{", st.rust_type);
            let _ = writeln!(out, "    Ok({})", st.init);
            let _ = writeln!(out, "}}");
            let _ = writeln!(out, "pub fn {getter}() -> &'static {} {{", st.rust_type);
            let _ = writeln!(out, "    {cname}.get_or_init(|| {init_fn}().expect(\"binding state `{}.{}` init failed\"))", spec.module_name, st.name);
            let _ = writeln!(out, "}}\n");
        }
    }

    if has_binding_states(ir) {
        out.push_str("pub fn init_bindings() -> Result<(), String> {\n");
        for spec in &ir.cp5c.bindings {
            let mod_snake = camel_to_snake(&spec.module_name);
            for st in &spec.states {
                let cname = state_const_name(&mod_snake, &st.name);
                let init_fn = state_init_fn_name(&mod_snake, &st.name);
                let _ = writeln!(out, "    if {cname}.get().is_none() {{ let val = {init_fn}()?; let _ = {cname}.set(val); }}");
            }
        }
        out.push_str("    Ok(())\n}\n\n");
    }

    for spec in &ir.cp5c.bindings {
        let mod_snake = camel_to_snake(&spec.module_name);
        for bfn in spec.fns.values() {
            emit_binding_fn(spec, &mod_snake, bfn, &mut out);
        }
    }

    let mut tests = Vec::new();
    for spec in &ir.cp5c.bindings {
        let mod_snake = camel_to_snake(&spec.module_name);
        for (idx, ex) in spec.examples.iter().enumerate() {
            let Some(bfn) = spec.fns.get(&ex.method) else { continue };
            let Some(ref ret_ty) = bfn.returns else { continue };
            let fn_name = spec.wrapper_name(&bfn.name);
            let args: Vec<String> = ex
                .args
                .iter()
                .zip(bfn.params.iter())
                .map(|(lit, p)| render_example_arg(lit, &p.ty))
                .collect();
            let expect = render_example_expect(&ex.expect, ret_ty);
            let call_expr = if bfn.fallible {
                format!("{fn_name}({}).expect(\"binding example ok\")", args.join(", "))
            } else {
                format!("{fn_name}({})", args.join(", "))
            };
            tests.push(format!(
                "    #[test]\n    fn binding_{mod_snake}_{}_example_{}() {{\n        assert_eq!({call_expr}, {expect});\n    }}",
                bfn.name,
                idx + 1,
            ));
        }
    }
    if !tests.is_empty() {
        out.push_str("#[cfg(test)]\nmod binding_examples {\n    use super::*;\n\n");
        out.push_str(&tests.join("\n\n"));
        out.push_str("\n}\n");
    }
    out
}
