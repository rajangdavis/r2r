//! Streaming I/O lowering (`File.each_line!`, `Stdin.each_line!`, `Io.buffered`) and buffered stdout runtime.

use crate::body::calls::split_call_args;
use crate::body::{BodyCompiler, HelperSig, LoweredExpr};
use crate::diagnostic::CompileError;
use crate::domain::BodyExtension;
use crate::body::control::strip_single_outer_parens;
use crate::types::{rust_local_ident, ScalarType, Type};
use r2r_zero::EffectMask;
use std::collections::{BTreeMap, BTreeSet};

const FILE_METHODS: &[&str] = &["each_line!", "read_bytes", "read_bytes!", "each_chunk!"];

pub(super) const IO_BUFFERED_RUNTIME: &str = r#"
#[allow(dead_code)]
enum R2rOutSink {
    Stdout(std::io::BufWriter<std::io::Stdout>),
    Capture(Vec<u8>),
}

thread_local! {
    #[allow(dead_code)]
    static R2R_IO_SINK: std::cell::RefCell<Option<R2rOutSink>> =
        const { std::cell::RefCell::new(None) };
}

#[allow(dead_code)]
fn r2r_io_with_out<R>(f: impl FnOnce(&mut dyn std::io::Write) -> std::io::Result<R>) -> R {
    let res = R2R_IO_SINK.with(|cell| {
        let mut guard = cell.borrow_mut();
        match guard.as_mut() {
            Some(R2rOutSink::Stdout(w)) => f(w),
            Some(R2rOutSink::Capture(buf)) => f(buf),
            None => {
                let mut out = std::io::stdout().lock();
                f(&mut out)
            }
        }
    });
    match res {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => std::process::exit(0),
        Err(e) => panic!("stdout write failed: {e}"),
    }
}

#[allow(dead_code)]
struct R2rIoBufGuard { owns: bool }

#[allow(dead_code)]
impl R2rIoBufGuard {
    fn enter() -> Self {
        let owns = R2R_IO_SINK.with(|cell| {
            let mut guard = cell.borrow_mut();
            if guard.is_none() {
                *guard = Some(R2rOutSink::Stdout(std::io::BufWriter::with_capacity(256 * 1024, std::io::stdout())));
                true
            } else {
                false
            }
        });
        Self { owns }
    }
}

impl Drop for R2rIoBufGuard {
    fn drop(&mut self) {
        if self.owns {
            let sink = R2R_IO_SINK.with(|cell| cell.borrow_mut().take());
            if let Some(R2rOutSink::Stdout(mut w)) = sink {
                use std::io::Write as _;
                if let Err(e) = w.flush() {
                    if e.kind() == std::io::ErrorKind::BrokenPipe { std::process::exit(0); }
                }
            }
        }
    }
}

#[allow(dead_code)]
struct R2rIoCaptureGuard { prev: Option<R2rOutSink>, active: bool }

#[allow(dead_code)]
impl R2rIoCaptureGuard {
    fn enter(cap: usize) -> Self {
        let prev = R2R_IO_SINK.with(|cell| {
            cell.borrow_mut().replace(R2rOutSink::Capture(Vec::with_capacity(cap)))
        });
        Self { prev, active: true }
    }
    fn finish(mut self) -> Vec<u8> {
        self.active = false;
        let cur = R2R_IO_SINK.with(|cell| std::mem::replace(&mut *cell.borrow_mut(), self.prev.take()));
        match cur { Some(R2rOutSink::Capture(buf)) => buf, _ => Vec::new() }
    }
}

impl Drop for R2rIoCaptureGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = R2R_IO_SINK.with(|cell| std::mem::replace(&mut *cell.borrow_mut(), self.prev.take()));
        }
    }
}

#[allow(dead_code)]
fn r2r_io_write_stdout(s: &str, newline: bool, flush_unbuffered: bool) {
    let is_buffered = R2R_IO_SINK.with(|c| c.borrow().is_some());
    r2r_io_with_out(|w| {
        w.write_all(s.as_bytes())?;
        if newline { w.write_all(b"\n")?; }
        if flush_unbuffered && !is_buffered { w.flush()?; }
        Ok(())
    });
}

#[allow(dead_code)]
fn r2r_io_print(s: &str) { r2r_io_write_stdout(s, false, true); }

#[allow(dead_code)]
fn r2r_io_puts(s: &str) { r2r_io_write_stdout(s, true, false); }

#[allow(dead_code)]
fn r2r_io_puts_i64(n: i64) {
    let mut buf = [0u8; 24];
    let mut i = buf.len() - 1;
    buf[i] = b'\n';
    if n == 0 {
        i -= 1;
        buf[i] = b'0';
    } else {
        let neg = n < 0;
        let mut u: u64 = if neg { n.wrapping_neg() as u64 } else { n as u64 };
        while u > 0 { i -= 1; buf[i] = b'0' + (u % 10) as u8; u /= 10; }
        if neg { i -= 1; buf[i] = b'-'; }
    }
    r2r_io_with_out(|w| w.write_all(&buf[i..]));
}

#[allow(dead_code)]
fn r2r_io_eprintln(s: &str) { eprintln!("{s}"); }

#[allow(dead_code)]
fn r2r_io_flush() { r2r_io_with_out(|w| w.flush()); }
"#;

/// Sound, conservative check: returns `true` iff `param` can be bound as `&str` without
/// breaking any usage in `stmts` (never mutated, never returned/stored/passed where owned `String` is required).
pub(super) fn is_borrow_only_str_param(
    stmts: &ruby_prism::StatementsNode<'_>,
    param: &str,
    written: &BTreeSet<String>,
    helpers: &BTreeMap<String, HelperSig>,
) -> bool {
    if param == "_" || written.contains(param) {
        return false;
    }
    let mut scan = BorrowScan { param, helpers, escapes: false };
    scan.visit_stmts(stmts);
    !scan.escapes
}

struct BorrowScan<'a> {
    param: &'a str,
    helpers: &'a BTreeMap<String, HelperSig>,
    escapes: bool,
}

impl<'a> BorrowScan<'a> {
    fn visit_stmts(&mut self, stmts: &ruby_prism::StatementsNode<'_>) {
        for node in stmts.body().iter() {
            self.visit(&node, false);
            if self.escapes { return; }
        }
    }

    fn is_param_read(&self, node: &ruby_prism::Node<'_>) -> bool {
        if let Some(lv) = node.as_local_variable_read_node() {
            return lv.name().as_slice() == self.param.as_bytes();
        }
        if let Some(c) = node.as_call_node() {
            if c.receiver().is_none() && c.arguments().is_none() && c.block().is_none() {
                return c.name().as_slice() == self.param.as_bytes();
            }
        }
        false
    }

    fn block_shadows_param(&self, blk: &ruby_prism::BlockNode<'_>) -> bool {
        let Some(bp) = blk.parameters().and_then(|p| p.as_block_parameters_node()) else { return false; };
        let Some(params) = bp.parameters() else { return false; };
        for p in params.requireds().iter() {
            if let Some(rp) = p.as_required_parameter_node() {
                if rp.name().as_slice() == self.param.as_bytes() { return true; }
            }
        }
        false
    }

    fn visit(&mut self, node: &ruby_prism::Node<'_>, borrow_ok: bool) {
        if self.escapes { return; }
        if self.is_param_read(node) {
            if !borrow_ok { self.escapes = true; }
            return;
        }
        if let Some(s) = node.as_statements_node() { self.visit_stmts(&s); return; }
        if let Some(p) = node.as_parentheses_node() {
            if let Some(b) = p.body() { self.visit(&b, borrow_ok); }
            return;
        }
        if let Some(c) = node.as_call_node() {
            let mname = String::from_utf8_lossy(c.name().as_slice());
            let recv_const = c.receiver().and_then(|r| r.as_constant_read_node())
                .map(|cr| String::from_utf8_lossy(cr.name().as_slice()).into_owned());
            let recv_ok = matches!(
                mname.as_ref(),
                "empty?" | "start_with?" | "end_with?" | "include?" | "bytesize"
                    | "length" | "size" | "strip" | "lstrip" | "rstrip"
                    | "upcase" | "downcase" | "chomp" | "==" | "!="
            );
            let args_ok = matches!(
                recv_const.as_deref(),
                Some("JSON" | "Json" | "Io" | "Fs" | "File" | "Path" | "Env" | "Crypto" | "Base64" | "Par")
            ) || (c.receiver().is_none() && self.helpers.contains_key(mname.as_ref()))
                || matches!(mname.as_ref(), "==" | "!=" | "start_with?" | "end_with?" | "include?" | "str_eq?" | "str_cmp");
            if let Some(r) = c.receiver() { self.visit(&r, recv_ok); }
            if let Some(args) = c.arguments() {
                for a in args.arguments().iter() { self.visit(&a, args_ok); }
            }
            if let Some(blk) = c.block().and_then(|b| b.as_block_node()) {
                if !self.block_shadows_param(&blk) {
                    if let Some(b) = blk.body() { self.visit(&b, false); }
                }
            }
            return;
        }
        if let Some(n) = node.as_if_node() {
            self.visit(&n.predicate(), false);
            if let Some(s) = n.statements() { self.visit_stmts(&s); }
            if let Some(sub) = n.subsequent() { self.visit(&sub, false); }
            return;
        }
        if let Some(n) = node.as_unless_node() {
            self.visit(&n.predicate(), false);
            if let Some(s) = n.statements() { self.visit_stmts(&s); }
            if let Some(el) = n.else_clause() {
                if let Some(s) = el.statements() { self.visit_stmts(&s); }
            }
            return;
        }
        if let Some(n) = node.as_else_node() {
            if let Some(s) = n.statements() { self.visit_stmts(&s); }
            return;
        }
        if let Some(n) = node.as_and_node() { self.visit(&n.left(), false); self.visit(&n.right(), false); return; }
        if let Some(n) = node.as_or_node() { self.visit(&n.left(), false); self.visit(&n.right(), false); return; }
        if let Some(n) = node.as_while_node() {
            self.visit(&n.predicate(), false);
            if let Some(s) = n.statements() { self.visit_stmts(&s); }
            return;
        }
        if let Some(n) = node.as_until_node() {
            self.visit(&n.predicate(), false);
            if let Some(s) = n.statements() { self.visit_stmts(&s); }
            return;
        }
        if let Some(n) = node.as_local_variable_write_node() { self.visit(&n.value(), false); return; }
        if let Some(n) = node.as_local_variable_operator_write_node() { self.visit(&n.value(), false); return; }
        if let Some(n) = node.as_local_variable_or_write_node() { self.visit(&n.value(), false); return; }
        if let Some(n) = node.as_local_variable_and_write_node() { self.visit(&n.value(), false); return; }
        if let Some(n) = node.as_index_operator_write_node() {
            if let Some(r) = n.receiver() { self.visit(&r, false); }
            if let Some(args) = n.arguments() { for a in args.arguments().iter() { self.visit(&a, false); } }
            self.visit(&n.value(), false);
            return;
        }
        if let Some(n) = node.as_interpolated_string_node() {
            for part in n.parts().iter() {
                if let Some(emb) = part.as_embedded_statements_node() {
                    if let Some(s) = emb.statements() {
                        for st in s.body().iter() { self.visit(&st, true); }
                    }
                }
            }
            return;
        }
        if let Some(n) = node.as_array_node() {
            for e in n.elements().iter() { self.visit(&e, false); }
            return;
        }
        if node.as_string_node().is_some() || node.as_integer_node().is_some() || node.as_float_node().is_some()
            || node.as_true_node().is_some() || node.as_false_node().is_some() || node.as_nil_node().is_some()
            || node.as_symbol_node().is_some() || node.as_constant_read_node().is_some()
            || node.as_next_node().is_some() || node.as_break_node().is_some() || node.as_regular_expression_node().is_some()
        {
            return;
        }
        // Any unhandled node (return, hash, case, etc.): conservatively assume param may escape.
        self.escapes = true;
    }
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(super) fn lower_file_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        match name {
            "each_line!" => self.lower_file_each_line(call, env),
            "read_bytes" | "read_bytes!" => self.lower_file_read_bytes(call, name, env),
            "each_chunk!" => self.lower_file_each_chunk(call, env),
            _ => Err(self.bad_suggest(
                &call.location(),
                format!("unknown method `{name}` on `File`"),
                name,
                FILE_METHODS.iter().copied(),
            )),
        }
    }

    fn lower_file_read_bytes(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let label = format!("File.{name}");
        let args = self.stdlib_pos_args(call, &label, 1)?;
        let path_code = self.lower_str_arg(&args[0], env, &label)?;
        self.mark_effect(EffectMask::IO);
        let code = format!("std::fs::read({path_code}).map_err(|__e| __e.to_string())");
        Ok(self.finish_stdlib_fallible(name.ends_with('!'), code, crate::body::stdlib_bytes::r2r_bytes_ty()))
    }

    fn lower_file_each_chunk(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() {
            return Err(self.bad(&loc, "`File.each_chunk!` does not accept keyword arguments"));
        }
        if pos.len() != 1 && pos.len() != 2 {
            return Err(self.bad(&loc, format!("`File.each_chunk!` expects 1 or 2 arguments, got {}", pos.len())));
        }
        let path_code = self.lower_str_arg(&pos[0], env, "File.each_chunk!")?;
        let chunk_sz_code = if pos.len() == 2 {
            self.lower_i64_arg(&pos[1], env, "File.each_chunk!")?
        } else {
            "65536".to_string()
        };
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, "`File.each_chunk!` requires a block, e.g. `|chunk|`"));
        };
        let param = self.extract_single_block_param(&blk, "File.each_chunk!")?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), "empty `File.each_chunk!` block"));
        };
        let bytes_ty = crate::body::stdlib_bytes::r2r_bytes_ty();
        let written = crate::body::ruby_ergonomics::scan_written_names(&stmts);
        let borrow_only = if param == "_" {
            true
        } else {
            let p_list = vec![(param.clone(), bytes_ty.clone())];
            let bo = crate::body::borrow_params::find_borrow_only_params(
                &stmts, &p_list, &written, &BTreeSet::new(),
                &self.config.helpers, &self.config.externs, &self.config.structs, &self.config.method_ctx,
            );
            bo.contains(&param)
        };
        let mut inner_env = env.clone();
        if param != "_" { inner_env.insert(param.clone(), bytes_ty); }
        self.mark_effect(EffectMask::IO);
        self.mark_effect(EffectMask::FALLIBLE);
        self.fallible = true;
        self.escape_count += 1;
        self.loop_depth += 1;
        let body_res = self.lower_void_block_stmts(&stmts, &mut inner_env);
        self.loop_depth -= 1;
        let body_code = body_res?;
        let bind_code = if param == "_" {
            String::new()
        } else {
            let ident = rust_local_ident(&param);
            if borrow_only {
                format!("let {ident}: &[u8] = __r2r_chunk; ")
            } else {
                let mut_kw = if written.contains(&param) { "mut " } else { "" };
                format!("let {mut_kw}{ident} = __r2r_chunk.to_vec(); ")
            }
        };
        let code = format!(
            "{{ let mut __r2r_file = std::fs::File::open({path_code}).map_err(|__e| __e.to_string())?; let __r2r_cs_i64: i64 = {chunk_sz_code}; if __r2r_cs_i64 <= 0 {{ return Err(\"File.each_chunk! chunk_size must be > 0\".to_string()); }} let __r2r_cs = usize::try_from(__r2r_cs_i64).unwrap_or(usize::MAX); let mut __r2r_buf: Vec<u8> = vec![0u8; __r2r_cs]; loop {{ let __r2r_n = match std::io::Read::read(&mut __r2r_file, &mut __r2r_buf) {{ Ok(0) => break, Ok(__n) => __n, Err(ref __e) if __e.kind() == std::io::ErrorKind::Interrupted => continue, Err(__e) => return Err(__e.to_string()), }}; let __r2r_chunk: &[u8] = &__r2r_buf[..__r2r_n]; {bind_code}{body_code} }} }}"
        );
        Ok(LoweredExpr::new(code, Type::Unit, true))
    }

    fn lower_file_each_line(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() {
            return Err(self.bad(&loc, "`File.each_line!` does not accept keyword arguments"));
        }
        if pos.len() != 1 {
            return Err(self.bad(
                &loc,
                format!("`File.each_line!` expects 1 argument(s), got {}", pos.len()),
            ));
        }
        let path_code = self.lower_str_arg(&pos[0], env, "File.each_line!")?;
        let reader_init = format!(
            "let mut __r2r_reader = std::fs::File::open({path_code}).map_err(|__e| __e.to_string())?;"
        );
        self.lower_each_line_block(call, "File.each_line!", &reader_init, env)
    }

    pub(super) fn lower_stdin_each_line(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() {
            return Err(self.bad(&loc, "`Stdin.each_line!` does not accept keyword arguments"));
        }
        if !pos.is_empty() {
            return Err(self.bad(
                &loc,
                format!("`Stdin.each_line!` expects 0 argument(s), got {}", pos.len()),
            ));
        }
        let reader_init = "let __r2r_stdin = std::io::stdin(); let mut __r2r_reader = __r2r_stdin.lock();";
        self.lower_each_line_block(call, "Stdin.each_line!", reader_init, env)
    }

    fn lower_each_line_block(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        label: &str,
        reader_init: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, format!("`{label}` requires a block, e.g. `|line|`")));
        };
        let param = self.extract_single_block_param(&blk, label)?;
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), format!("empty `{label}` block")));
        };
        let written = crate::body::ruby_ergonomics::scan_written_names(&stmts);
        let borrow_only = param != "_" && is_borrow_only_str_param(&stmts, &param, &written, &self.config.helpers);
        let mut inner_env = env.clone();
        if param != "_" {
            inner_env.insert(param.clone(), Type::string());
        }
        self.mark_effect(EffectMask::IO);
        self.mark_effect(EffectMask::FALLIBLE);
        self.fallible = true;
        self.escape_count += 1;
        self.require_runtime("stream_line");
        self.loop_depth += 1;
        let body_res = self.lower_void_block_stmts(&stmts, &mut inner_env);
        self.loop_depth -= 1;
        let body_code = body_res?;
        let (utf8_bind, bind_code) = if param == "_" {
            ("let _ =", String::new())
        } else {
            let ident = rust_local_ident(&param);
            if borrow_only {
                ("let __r2r_line =", format!("let {ident}: &str = __r2r_line; "))
            } else {
                let mut_kw = if written.contains(&param) { "mut " } else { "" };
                ("let __r2r_line =", format!("let {mut_kw}{ident} = __r2r_line.to_string(); "))
            }
        };
        let code = format!(
            "{{ {reader_init} let mut __r2r_buf: Vec<u8> = vec![0u8; 256 * 1024]; let mut __r2r_pos: usize = 0; let mut __r2r_filled: usize = 0; let mut __r2r_eof = false; loop {{ let __r2r_slice: &[u8]; if let Some(__r2r_nl) = r2r_find_byte(&__r2r_buf[__r2r_pos..__r2r_filled], b'\\n') {{ let mut __r2r_end = __r2r_pos + __r2r_nl; if __r2r_end > __r2r_pos && __r2r_buf[__r2r_end - 1] == b'\\r' {{ __r2r_end -= 1; }} __r2r_slice = &__r2r_buf[__r2r_pos..__r2r_end]; __r2r_pos += __r2r_nl + 1; }} else if __r2r_eof {{ if __r2r_pos == __r2r_filled {{ break; }} let mut __r2r_end = __r2r_filled; if __r2r_end > __r2r_pos && __r2r_buf[__r2r_end - 1] == b'\\r' {{ __r2r_end -= 1; }} __r2r_slice = &__r2r_buf[__r2r_pos..__r2r_end]; __r2r_pos = __r2r_filled; }} else {{ let __r2r_rem = __r2r_filled - __r2r_pos; if __r2r_pos > 0 && __r2r_rem > 0 {{ __r2r_buf.copy_within(__r2r_pos..__r2r_filled, 0); }} __r2r_pos = 0; __r2r_filled = __r2r_rem; if __r2r_filled == __r2r_buf.len() {{ __r2r_buf.resize(__r2r_buf.len() * 2, 0); }} match std::io::Read::read(&mut __r2r_reader, &mut __r2r_buf[__r2r_filled..]) {{ Ok(0) => {{ __r2r_eof = true; }} Ok(__n) => {{ __r2r_filled += __n; }} Err(ref __e) if __e.kind() == std::io::ErrorKind::Interrupted => {{}} Err(__e) => return Err(__e.to_string()), }} continue; }} {utf8_bind} std::str::from_utf8(__r2r_slice).map_err(|__e| __e.to_string())?; {bind_code}{body_code} }} }}"
        );
        Ok(LoweredExpr::new(code, Type::Unit, true))
    }

    pub(super) fn lower_io_buffered(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        let loc = call.location();
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() {
            return Err(self.bad(&loc, "`Io.buffered` does not accept keyword arguments"));
        }
        if !pos.is_empty() {
            return Err(self.bad(
                &loc,
                format!("`Io.buffered` expects 0 argument(s), got {}", pos.len()),
            ));
        }
        let Some(blk) = call.block().and_then(|b| b.as_block_node()) else {
            return Err(self.bad(&loc, "`Io.buffered` requires a block"));
        };
        if let Some(params) = blk.parameters() {
            return Err(self.bad(&params.location(), "`Io.buffered` block does not take parameters"));
        }
        let Some(stmts) = blk.body().and_then(|b| b.as_statements_node()) else {
            return Err(self.bad(&blk.location(), "empty `Io.buffered` block"));
        };
        self.mark_effect(EffectMask::IO);
        self.require_runtime("io_helpers");
        self.require_runtime("io_buffered");
        let mut inner_env = env.clone();
        let body_code = self.lower_void_block_stmts(&stmts, &mut inner_env)?;
        let code = format!("{{ let _r2r_io_guard = R2rIoBufGuard::enter(); {body_code} }}");
        Ok(LoweredExpr::new(code, Type::Unit, true))
    }
    pub(super) fn try_lower_io_puts_fusion(
        &mut self,
        arg: &ruby_prism::Node<'a>,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        if let Some(borrowed) = self.try_lower_nth_field_borrowed(arg, env)? {
            self.mark_effect(EffectMask::IO);
            self.require_runtime("io_helpers");
            return Ok(Some(LoweredExpr::new(format!("r2r_io_puts({borrowed})"), Type::Unit, true)));
        }
        let unwrapped = crate::body::narrow::unwrap_parens(arg);
        let inner_node = unwrapped.as_ref().unwrap_or(arg);
        let Some(c) = inner_node.as_call_node() else { return Ok(None); };
        if c.block().is_some() { return Ok(None); }
        let mname = String::from_utf8_lossy(c.name().as_slice()).into_owned();
        if let Some(cr) = c.receiver().and_then(|r| r.as_constant_read_node()) {
            let cname = String::from_utf8_lossy(cr.name().as_slice());
            if matches!(cname.as_ref(), "JSON" | "Json") {
                if mname == "compact!" {
                    let inner_args = self.stdlib_pos_args(&c, "JSON.compact!", 1)?;
                    let raw = self.lower_str_arg(&inner_args[0], env, "JSON.compact!")?;
                    self.mark_effect(EffectMask::IO);
                    self.mark_effect(EffectMask::FALLIBLE);
                    self.fallible = true;
                    self.escape_count += 1;
                    self.require_runtime("json_read");
                    self.require_runtime("json_fast");
                    self.require_runtime("io_buffered");
                    return Ok(Some(LoweredExpr::new(format!("r2r_json_compact_writeln({raw})?"), Type::Unit, true)));
                }
                if mname == "extract_path!" {
                    let (pos, kw) = split_call_args(self, &c)?;
                    if kw.is_empty() && (pos.len() == 3 || pos.len() == 5) {
                        let raw = self.lower_str_arg(&pos[0], env, "JSON.extract_path!")?;
                        let keys = self.lower_str_list_arg(&pos[1], env, "JSON.extract_path!")?;
                        let rf = self.lower_expr(&pos[2], env, Some(&Type::bool()))?;
                        if rf.ty != Type::bool() {
                            return Err(self.bad(&pos[2].location(), format!("`JSON.extract_path!` expects `bool` for 3rd argument, got `{}`", rf.ty.rust_type())));
                        }
                        let (cmp_code, sk_code) = if pos.len() == 5 {
                            let cmp = self.lower_expr(&pos[3], env, Some(&Type::bool()))?;
                            if cmp.ty != Type::bool() {
                                return Err(self.bad(&pos[3].location(), format!("`JSON.extract_path!` expects `bool` for 4th argument, got `{}`", cmp.ty.rust_type())));
                            }
                            let sk = self.lower_expr(&pos[4], env, Some(&Type::bool()))?;
                            if sk.ty != Type::bool() {
                                return Err(self.bad(&pos[4].location(), format!("`JSON.extract_path!` expects `bool` for 5th argument, got `{}`", sk.ty.rust_type())));
                            }
                            (cmp.wrap(), sk.wrap())
                        } else {
                            ("true".to_string(), "false".to_string())
                        };
                        self.mark_effect(EffectMask::IO);
                        self.mark_effect(EffectMask::FALLIBLE);
                        self.fallible = true;
                        self.escape_count += 1;
                        self.require_runtime("json_read");
                        self.require_runtime("json_fast");
                        self.require_runtime("io_buffered");
                        return Ok(Some(LoweredExpr::new(
                            format!("r2r_json_extract_path_writeln({raw}, {keys}, {}, {cmp_code}, {sk_code})?", rf.wrap()),
                            Type::Unit,
                            true,
                        )));
                    }
                }
            }
            return Ok(None);
        }
        if mname == "to_s" && c.arguments().is_none() {
            if let Some(recv_node) = c.receiver() {
                if recv_node.as_constant_read_node().is_none() {
                    let recv = self.lower_expr(&recv_node, env, None)?;
                    if recv.ty.is_int() {
                        let n_code = match recv.ty {
                            Type::Scalar(ScalarType::I64) => strip_single_outer_parens(&recv.code).to_string(),
                            _ => format!("({} as i64)", recv.wrap()),
                        };
                        self.mark_effect(EffectMask::IO);
                        self.require_runtime("io_buffered");
                        return Ok(Some(LoweredExpr::new(format!("r2r_io_puts_i64({n_code})"), Type::Unit, true)));
                    }
                    let lowered_s = self.lower_receiver_builtin(&c, "to_s", recv, &[], env)?;
                    self.mark_effect(EffectMask::IO);
                    self.require_runtime("io_helpers");
                    return Ok(Some(LoweredExpr::new(format!("r2r_io_puts({})", lowered_s.as_str_ref()), Type::Unit, true)));
                }
            }
        }
        Ok(None)
    }
}
