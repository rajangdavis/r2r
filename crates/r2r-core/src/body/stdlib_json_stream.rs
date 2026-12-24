//! Streaming `JSON.each_element!` and direct-to-`Io.buffered` JSON writers (`json_stream`).

use crate::body::borrow_params::find_borrow_only_params;
use crate::body::calls::split_call_args;
use crate::body::narrow::unwrap_parens;
use crate::body::ruby_ergonomics::scan_written_names;
use crate::body::{BodyCompiler, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::types::{rust_local_ident, ScalarType, Type};
use r2r_zero::EffectMask;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const JSON_STREAM_RUNTIME: &str = r#"
#[allow(dead_code)]
struct R2rJsonArrayIter<'a> {
    scanner: R2rJsonFastScanner<'a>,
    first: bool,
    done: bool,
}

#[allow(dead_code)]
impl<'a> R2rJsonArrayIter<'a> {
    fn new(raw: &'a str) -> Result<Self, String> {
        let mut scanner = R2rJsonFastScanner::new(raw);
        scanner.skip_ws();
        if scanner.peek() != Some(b'[') {
            return Err("expected JSON array".to_string());
        }
        scanner.pos += 1;
        scanner.skip_ws();
        let done = if scanner.peek() == Some(b']') {
            scanner.pos += 1;
            scanner.skip_ws();
            if scanner.pos != scanner.bytes.len() {
                return Err("invalid JSON".to_string());
            }
            true
        } else {
            false
        };
        Ok(Self { scanner, first: true, done })
    }

    fn next_elem(&mut self) -> Result<Option<&'a str>, String> {
        if self.done { return Ok(None); }
        if !self.first {
            self.scanner.skip_ws();
            match self.scanner.peek() {
                Some(b',') => { self.scanner.pos += 1; self.scanner.skip_ws(); }
                Some(b']') => {
                    self.scanner.pos += 1;
                    self.scanner.skip_ws();
                    if self.scanner.pos != self.scanner.bytes.len() {
                        return Err("invalid JSON".to_string());
                    }
                    self.done = true;
                    return Ok(None);
                }
                _ => return Err("invalid JSON".to_string()),
            }
        }
        self.first = false;
        let start = self.scanner.pos;
        self.scanner.skip_value(1).map_err(|()| "invalid JSON".to_string())?;
        let end = self.scanner.pos;
        Ok(Some(&self.scanner.src[start..end]))
    }
}

#[allow(dead_code)]
fn r2r_json_push_indent_bytes(out: &mut Vec<u8>, depth: usize) {
    for _ in 0..depth { out.extend_from_slice(b"  "); }
}

#[allow(dead_code)]
fn r2r_json_val_write_bytes(v: &R2rJsonVal, out: &mut Vec<u8>, sort_keys: bool) {
    match v {
        R2rJsonVal::Null => out.extend_from_slice(b"null"),
        R2rJsonVal::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        R2rJsonVal::Int(n) => r2r_json_push_i64_bytes(*n, out),
        R2rJsonVal::Float(f) => r2r_json_push_f64_bytes(*f, out),
        R2rJsonVal::Str(s) => r2r_json_write_escaped_bytes(s, out),
        R2rJsonVal::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 { out.push(b','); }
                r2r_json_val_write_bytes(item, out, sort_keys);
            }
            out.push(b']');
        }
        R2rJsonVal::Object(pairs) => {
            out.push(b'{');
            if sort_keys {
                let mut idx: Vec<usize> = (0..pairs.len()).collect();
                idx.sort_by(|&a, &b| pairs[a].0.cmp(&pairs[b].0));
                for (i, k_idx) in idx.into_iter().enumerate() {
                    if i > 0 { out.push(b','); }
                    r2r_json_write_escaped_bytes(&pairs[k_idx].0, out);
                    out.push(b':');
                    r2r_json_val_write_bytes(&pairs[k_idx].1, out, true);
                }
            } else {
                for (i, (k, val)) in pairs.iter().enumerate() {
                    if i > 0 { out.push(b','); }
                    r2r_json_write_escaped_bytes(k, out);
                    out.push(b':');
                    r2r_json_val_write_bytes(val, out, false);
                }
            }
            out.push(b'}');
        }
    }
}

#[allow(dead_code)]
fn r2r_json_val_write_pretty_bytes(v: &R2rJsonVal, out: &mut Vec<u8>, indent: usize, sort_keys: bool) {
    match v {
        R2rJsonVal::Array(items) if !items.is_empty() => {
            out.extend_from_slice(b"[\n");
            for (i, item) in items.iter().enumerate() {
                if i > 0 { out.extend_from_slice(b",\n"); }
                r2r_json_push_indent_bytes(out, indent + 1);
                r2r_json_val_write_pretty_bytes(item, out, indent + 1, sort_keys);
            }
            out.push(b'\n');
            r2r_json_push_indent_bytes(out, indent);
            out.push(b']');
        }
        R2rJsonVal::Object(pairs) if !pairs.is_empty() => {
            out.extend_from_slice(b"{\n");
            let mut idx: Vec<usize> = (0..pairs.len()).collect();
            if sort_keys { idx.sort_by(|&a, &b| pairs[a].0.cmp(&pairs[b].0)); }
            for (i, k_idx) in idx.into_iter().enumerate() {
                if i > 0 { out.extend_from_slice(b",\n"); }
                r2r_json_push_indent_bytes(out, indent + 1);
                r2r_json_write_escaped_bytes(&pairs[k_idx].0, out);
                out.extend_from_slice(b": ");
                r2r_json_val_write_pretty_bytes(&pairs[k_idx].1, out, indent + 1, sort_keys);
            }
            out.push(b'\n');
            r2r_json_push_indent_bytes(out, indent);
            out.push(b'}');
        }
        other => r2r_json_val_write_bytes(other, out, sort_keys),
    }
}

#[allow(dead_code)]
fn r2r_json_write_compact(val: &R2rJson, sort_keys: bool, newline: bool) {
    R2R_JSON_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        r2r_json_val_write_bytes(&val.value, &mut buf, sort_keys);
        if newline { buf.push(b'\n'); }
        r2r_io_with_out(|w| w.write_all(&buf));
    });
}

#[allow(dead_code)]
fn r2r_json_write_pretty(val: &R2rJson, sort_keys: bool, newline: bool) {
    R2R_JSON_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        r2r_json_val_write_pretty_bytes(&val.value, &mut buf, 0, sort_keys);
        if newline { buf.push(b'\n'); }
        r2r_io_with_out(|w| w.write_all(&buf));
    });
}

#[allow(dead_code)]
fn r2r_json_write_compact_raw(raw: &str, newline: bool) -> Result<(), String> {
    R2R_JSON_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        r2r_json_compact_into(raw, &mut buf)?;
        if newline { buf.push(b'\n'); }
        r2r_io_with_out(|w| w.write_all(&buf));
        Ok(())
    })
}

#[allow(dead_code)]
fn r2r_json_write_escaped(s: &str) {
    R2R_JSON_SCRATCH.with(|cell| {
        let mut buf = cell.borrow_mut();
        buf.clear();
        r2r_json_write_escaped_bytes(s, &mut buf);
        r2r_io_with_out(|w| w.write_all(&buf));
    });
}
"#;

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    fn lower_bool_kw(&mut self, node: &ruby_prism::Node<'a>, env: &BTreeMap<String, Type>, label: &str, kw_name: &str) -> Result<String, CompileError> {
        let expr = self.lower_expr(node, env, Some(&Type::bool()))?;
        if expr.ty != Type::bool() {
            return Err(self.bad(&node.location(), format!("`{label}` expects `bool` for `{kw_name}:`, got `{}`", expr.ty.rust_type())));
        }
        Ok(expr.wrap())
    }

    pub(super) fn lower_json_each_element(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() {
            return Err(self.bad(&loc, "`JSON.each_element!` does not accept keyword arguments"));
        }
        if pos.len() != 1 {
            return Err(self.bad(&loc, format!("`JSON.each_element!` expects 1 argument(s), got {}", pos.len())));
        }
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, "`JSON.each_element!` requires a block, e.g. `|elem|`"));
        };
        let param = self.extract_single_block_param(&blk, "JSON.each_element!")?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), "empty `JSON.each_element!` block"));
        };
        let raw_expr = self.lower_expr(&pos[0], env, Some(&Type::string()))?;
        if raw_expr.ty != Type::string() && !matches!(raw_expr.ty, Type::Enum { scalar: ScalarType::String, .. }) {
            return Err(self.bad(&pos[0].location(), format!("`JSON.each_element!` expects a string argument, got `{}`", raw_expr.ty.rust_type())));
        }
        let unwrapped0 = unwrap_parens(&pos[0]);
        let n0 = unwrapped0.as_ref().unwrap_or(&pos[0]);
        let raw_bind = if n0.as_local_variable_read_node().is_some() || raw_expr.str_lit.is_some() {
            format!("let __r2r_arr_raw: &str = {};", raw_expr.as_str_ref())
        } else {
            format!("let __r2r_arr_owner = {}; let __r2r_arr_raw: &str = &*__r2r_arr_owner;", raw_expr.wrap())
        };
        let written = scan_written_names(&stmts);
        let borrow_only = if param == "_" {
            false
        } else {
            let borrow_set = find_borrow_only_params(
                &stmts,
                &[(param.clone(), Type::string())],
                &written,
                &BTreeSet::new(),
                &self.config.helpers,
                &self.config.externs,
                &self.config.structs,
                &self.config.method_ctx,
            );
            borrow_set.contains(&param)
        };
        let mut inner_env = env.clone();
        if param != "_" {
            inner_env.insert(param.clone(), Type::string());
        }
        self.mark_effect(EffectMask::FALLIBLE);
        self.fallible = true;
        self.escape_count += 1;
        self.require_runtime("json_read");
        self.require_runtime("json_fast");
        self.require_runtime("json_stream");
        self.loop_depth += 1;
        let body_res = self.lower_void_block_stmts(&stmts, &mut inner_env);
        self.loop_depth -= 1;
        let body_code = body_res?;
        let (elem_pat, bind_code) = if param == "_" {
            ("_", String::new())
        } else {
            let ident = rust_local_ident(&param);
            if borrow_only {
                ("__r2r_elem", format!("let {ident}: &str = __r2r_elem; "))
            } else {
                let mut_kw = if written.contains(&param) { "mut " } else { "" };
                ("__r2r_elem", format!("let {mut_kw}{ident} = __r2r_elem.to_string(); "))
            }
        };
        let code = format!(
            "{{ {raw_bind} let mut __r2r_arr_it = R2rJsonArrayIter::new(__r2r_arr_raw)?; loop {{ let Some({elem_pat}) = __r2r_arr_it.next_elem()? else {{ break; }}; {bind_code}{body_code} }} }}"
        );
        Ok(LoweredExpr::new(code, Type::Unit, true))
    }

    pub(super) fn lower_json_write_val(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
        pretty: bool,
    ) -> Result<LoweredExpr, CompileError> {
        let label = if pretty { "JSON.write_pretty!" } else { "JSON.write_compact!" };
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), format!("`{label}` does not accept a block")));
        }
        let (pos, kw) = split_call_args(self, call)?;
        if pos.len() != 1 {
            return Err(self.bad(&loc, format!("`{label}` expects 1 positional argument, got {}", pos.len())));
        }
        let json_ty = Type::Opaque("R2rJson".to_string());
        let val_expr = self.lower_expr(&pos[0], env, Some(&json_ty))?;
        if val_expr.ty != json_ty {
            return Err(self.bad(&pos[0].location(), format!("`{label}` expects `R2rJson`, got `{}`", val_expr.ty.rust_type())));
        }
        let mut sort_keys = "false".to_string();
        let mut newline = "true".to_string();
        for (kname, kloc, knode) in kw {
            match kname.as_str() {
                "sort_keys" => sort_keys = self.lower_bool_kw(&knode, env, label, "sort_keys")?,
                "newline" => newline = self.lower_bool_kw(&knode, env, label, "newline")?,
                _ => return Err(self.bad(&kloc, format!("unknown keyword argument `{kname}:` for `{label}`"))),
            }
        }
        self.mark_effect(EffectMask::IO);
        self.require_runtime("json_read");
        self.require_runtime("json_fast");
        self.require_runtime("json_stream");
        self.require_runtime("io_buffered");
        let fn_name = if pretty { "r2r_json_write_pretty" } else { "r2r_json_write_compact" };
        Ok(LoweredExpr::new(format!("{fn_name}(&{}, {sort_keys}, {newline})", val_expr.wrap()), Type::Unit, true))
    }

    pub(super) fn lower_json_write_compact_raw(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = "JSON.write_compact_raw!";
        let loc = call.location();
        if let Some(blk) = call.block() {
            return Err(self.bad(&blk.location(), format!("`{label}` does not accept a block")));
        }
        let (pos, kw) = split_call_args(self, call)?;
        if pos.len() != 1 {
            return Err(self.bad(&loc, format!("`{label}` expects 1 positional argument, got {}", pos.len())));
        }
        let raw = self.lower_str_arg(&pos[0], env, label)?;
        let mut newline = "false".to_string();
        for (kname, kloc, knode) in kw {
            match kname.as_str() {
                "newline" => newline = self.lower_bool_kw(&knode, env, label, "newline")?,
                _ => return Err(self.bad(&kloc, format!("unknown keyword argument `{kname}:` for `{label}`"))),
            }
        }
        self.mark_effect(EffectMask::IO);
        self.require_runtime("json_read");
        self.require_runtime("json_fast");
        self.require_runtime("json_stream");
        self.require_runtime("io_buffered");
        Ok(self.finish_stdlib_fallible(true, format!("r2r_json_write_compact_raw({raw}, {newline})"), Type::Unit))
    }

    pub(super) fn lower_json_write_escaped(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = "JSON.write_escaped!";
        let args = self.stdlib_pos_args(call, label, 1)?;
        let s = self.lower_str_arg(&args[0], env, label)?;
        self.mark_effect(EffectMask::IO);
        self.require_runtime("json_read");
        self.require_runtime("json_fast");
        self.require_runtime("json_stream");
        self.require_runtime("io_buffered");
        Ok(LoweredExpr::new(format!("r2r_json_write_escaped({s})"), Type::Unit, true))
    }
}
