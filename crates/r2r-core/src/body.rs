mod borrow_params;
mod calls;
mod collections;
mod control;
mod hash_ops;
mod iter_emit;
mod iter_pipeline;
mod match_expr;
mod match_patterns;
mod match_sum;
mod methods;
mod narrow;
#[cfg(test)]
mod niceties_tests;
mod regexp_ops;
mod result_enum;
mod ruby_ergonomics;
mod ruby_niceties;
mod secret;
mod set_ops;
mod stdlib;
mod stdlib_bytes;
mod stdlib_bytes_runtime;
mod stdlib_cli_runtime;
mod stdlib_dir;
mod stdlib_dir_runtime;
mod stdlib_proc_json;
mod stdlib_json_fast;
mod stdlib_json_runtime;
mod stdlib_json_scan;
mod stdlib_json_stream;
mod stdlib_par;
mod stdlib_runtime;
mod stdlib_sqlite;
mod stdlib_stream;
mod struct_ops;
mod stmts_expr;
mod types;
pub mod infer;
pub mod struct_methods;

pub use stdlib_runtime::emit_stdlib_runtime;
pub use narrow::{extract_nil_check, unwrap_parens};
pub use ruby_ergonomics::rust_string_literal;

use crate::diagnostic::{CompileError, Diagnostic, Fix, LineIndex, Related, Severity, Span};
use crate::domain::{BodyExtension, NoopExtension};
use crate::prism_util;
use crate::regex_translate::{self, RegexFlags};
use crate::type_defs::{NewtypeSpec, TaggedEnumSpec};
use crate::types::Type;
use methods::format_block_parts;
use std::collections::{BTreeMap, BTreeSet};
pub(crate) use types::default_int_lit;
use infer::InferredCallSite;
use struct_methods::{MethodCompileCtx, MethodCompileState};

/// Keyword parameter specification for a helper function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KwParam {
    pub name: String,
    pub ty: Type,
    /// Optional default Rust expression (`None` means required).
    pub default_rust: Option<String>,
}

/// Signature of a DSL-declared helper function callable from compiled bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperSig {
    pub args: Vec<Type>,
    pub returns: Type,
    pub kw: Vec<KwParam>,
    pub fallible: bool,
    pub is_async: bool,
    pub async_reason: Option<String>,
}

impl HelperSig {
    pub fn new(args: Vec<Type>, returns: Type) -> Self {
        Self {
            args,
            returns,
            kw: Vec::new(),
            fallible: false,
            is_async: false,
            async_reason: None,
        }
    }

    pub fn with_fallible(mut self, fallible: bool) -> Self {
        self.fallible = fallible;
        self
    }

    pub fn with_async(mut self, is_async: bool, reason: Option<String>) -> Self {
        self.is_async = is_async;
        self.async_reason = reason;
        self
    }

    pub fn with_kw(mut self, kw: Vec<KwParam>) -> Self {
        self.kw = kw;
        self
    }
}

/// Signature of an external `rust_fn` callable from compiled bodies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternSig {
    pub args: Vec<Type>,
    pub returns: Type,
    pub fallible: bool,
    pub is_async: bool,
}

impl ExternSig {
    pub fn new(args: Vec<Type>, returns: Type) -> Self {
        Self {
            args,
            returns,
            fallible: false,
            is_async: false,
        }
    }

    pub fn with_fallible(mut self, fallible: bool) -> Self {
        self.fallible = fallible;
        self
    }

    pub fn with_async(mut self, is_async: bool) -> Self {
        self.is_async = is_async;
        self
    }
}

/// Configuration for lowering one Ruby* body into Rust.
pub struct BodyConfig<'a, E: BodyExtension = NoopExtension> {
    pub path: &'a str,
    pub source: &'a str,
    pub params: Vec<(String, Type)>,
    pub expected_return: Option<Type>,
    pub helpers: BTreeMap<String, HelperSig>,
    pub externs: BTreeMap<String, ExternSig>,
    pub structs: BTreeMap<String, Vec<(String, Type)>>,
    pub tagged_enums: BTreeMap<String, TaggedEnumSpec>,
    pub newtypes: BTreeMap<String, NewtypeSpec>,
    pub embedded_files: BTreeMap<String, String>,
    pub wrap_return_ok: bool,
    pub extension: &'a E,
    pub method_ctx: MethodCompileCtx,
}

impl<'a, E: BodyExtension> BodyConfig<'a, E> {
    pub fn new(path: &'a str, source: &'a str, extension: &'a E) -> Self {
        Self {
            path, source, params: Vec::new(), expected_return: None,
            helpers: BTreeMap::new(), externs: BTreeMap::new(), structs: BTreeMap::new(),
            tagged_enums: BTreeMap::new(), newtypes: BTreeMap::new(),
            embedded_files: BTreeMap::new(), wrap_return_ok: false, extension,
            method_ctx: MethodCompileCtx::default(),
        }
    }

    pub fn with_params(mut self, params: Vec<(String, Type)>) -> Self { self.params = params; self }
    pub fn with_expected_return(mut self, ty: Type) -> Self { self.expected_return = Some(ty); self }
    pub fn with_helpers(mut self, helpers: BTreeMap<String, HelperSig>) -> Self { self.helpers = helpers; self }
    pub fn with_externs(mut self, externs: BTreeMap<String, ExternSig>) -> Self { self.externs = externs; self }
    pub fn with_structs(mut self, structs: BTreeMap<String, Vec<(String, Type)>>) -> Self { self.structs = structs; self }
    pub fn with_tagged_enums(mut self, tagged_enums: BTreeMap<String, TaggedEnumSpec>) -> Self { self.tagged_enums = tagged_enums; self }
    pub fn with_newtypes(mut self, newtypes: BTreeMap<String, NewtypeSpec>) -> Self { self.newtypes = newtypes; self }
    pub fn with_embedded_files(mut self, embedded_files: BTreeMap<String, String>) -> Self { self.embedded_files = embedded_files; self }
    pub fn with_wrap_return_ok(mut self, wrap: bool) -> Self { self.wrap_return_ok = wrap; self }
    pub fn with_method_ctx(mut self, ctx: MethodCompileCtx) -> Self { self.method_ctx = ctx; self }
}

/// Result of lowering a Ruby* body into a Rust expression/block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoweredBody {
    pub code: String,
    pub ty: Type,
    pub checked_ops: BTreeSet<String>,
    pub fallible: bool,
    pub uses_async: bool,
    pub async_reason: Option<String>,
    pub uses_context: bool,
    pub regexes: Vec<(String, String)>,
    pub used_helpers: BTreeSet<String>,
    pub used_externs: BTreeSet<String>,
    pub unused_locals: BTreeSet<String>,
    pub inferred_effects: r2r_zero::EffectMask,
    pub stdlib_runtime: BTreeSet<String>,
    pub uses_sqlite_runtime: bool,
    pub used_modules: BTreeSet<(String, String)>,
    pub used_struct_methods: BTreeSet<(String, String)>,
    pub self_mutated: bool,
    pub mutated_params: BTreeSet<String>,
    pub borrow_only_params: BTreeSet<String>,
    pub inferred_calls: Vec<InferredCallSite>,
}

/// Largest integer magnitude exactly representable in IEEE-754 `f64` (`2^53`).
pub const MAX_EXACT_F64_INT: i128 = 1i128 << 53;

#[derive(Debug, Clone)]
pub(crate) struct LoweredExpr {
    pub code: String,
    pub ty: Type,
    pub atomic: bool,
    pub str_lit: Option<String>,
    pub int_lit: Option<i128>,
    pub is_never: bool,
    pub(crate) source_var: Option<String>,
}

impl LoweredExpr {
    pub(crate) fn new(code: String, ty: Type, atomic: bool) -> Self {
        Self {
            code, ty, atomic, str_lit: None, int_lit: None, is_never: false, source_var: None,
        }
    }

    pub(crate) fn with_source_var(mut self, var: impl Into<String>) -> Self {
        self.source_var = Some(var.into());
        self
    }

    pub(crate) fn int_lit(code: String, val: i128) -> Self {
        Self {
            code, ty: Type::IntLit, atomic: true, str_lit: None, int_lit: Some(val), is_never: false, source_var: None,
        }
    }

    pub(crate) fn str_lit(raw: String) -> Self {
        Self {
            code: format!("{}.to_string()", rust_string_literal(&raw)),
            ty: Type::string(), atomic: true, str_lit: Some(raw), int_lit: None, is_never: false, source_var: None,
        }
    }

    pub(crate) fn never(code: String) -> Self {
        Self {
            code, ty: Type::Unit, atomic: false, str_lit: None, int_lit: None, is_never: true, source_var: None,
        }
    }

    pub(crate) fn wrap(&self) -> String {
        if self.atomic {
            self.code.clone()
        } else {
            format!("({})", self.code)
        }
    }

    pub(crate) fn as_str_ref(&self) -> String {
        if let Some(raw) = &self.str_lit {
            rust_string_literal(raw)
        } else {
            format!("&*{}", self.wrap())
        }
    }
}

/// Shared Ruby* -> Rust body compiler parameterized by a domain `BodyExtension`.
pub struct BodyCompiler<'a, E: BodyExtension = NoopExtension> {
    pub(crate) config: BodyConfig<'a, E>,
    pub(crate) index: LineIndex,
    pub(crate) checked_ops: BTreeSet<String>,
    pub(crate) fallible: bool,
    pub(crate) uses_async: bool,
    pub(crate) async_reason: Option<String>,
    pub(crate) uses_context: bool,
    pub(crate) regexes: Vec<(String, String)>,
    pub(crate) used_helpers: BTreeSet<String>,
    pub(crate) used_externs: BTreeSet<String>,
    pub(crate) declared_locals: BTreeSet<String>,
    pub(crate) read_vars: BTreeSet<String>,
    pub(crate) inferred_effects: r2r_zero::EffectMask,
    pub(crate) stdlib_runtime: BTreeSet<String>,
    pub(crate) uses_sqlite_runtime: bool,
    /// Monotonic counter incremented whenever lowering emits `?`, `return`, `raise`, or `.await`.
    /// Used by iterator/Option combinators to detect blocks that cannot live inside a Rust sync closure.
    pub(crate) escape_count: usize,
    pub(crate) mut_locals: BTreeSet<String>,
    pub(crate) loop_depth: usize,
    pub(crate) nav_counter: usize,
    pub(crate) method_state: MethodCompileState,
    pub(crate) nil_origins: BTreeMap<String, (Span, String)>,
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub fn new(config: BodyConfig<'a, E>) -> Self {
        let index = LineIndex::new(config.source);
        Self {
            config,
            index,
            checked_ops: BTreeSet::new(),
            fallible: false,
            uses_async: false,
            async_reason: None,
            uses_context: false,
            regexes: Vec::new(),
            used_helpers: BTreeSet::new(),
            used_externs: BTreeSet::new(),
            declared_locals: BTreeSet::new(),
            read_vars: BTreeSet::new(),
            inferred_effects: r2r_zero::EffectMask::EMPTY,
            stdlib_runtime: BTreeSet::new(),
            uses_sqlite_runtime: false,
            escape_count: 0,
            mut_locals: BTreeSet::new(),
            loop_depth: 0,
            nav_counter: 0,
            method_state: MethodCompileState::default(),
            nil_origins: BTreeMap::new(),
        }
    }
    pub(crate) fn mark_effect(&mut self, mask: r2r_zero::EffectMask) {
        self.inferred_effects = self.inferred_effects.union(mask);
    }
    pub(crate) fn require_runtime(&mut self, tag: &str) {
        self.stdlib_runtime.insert(tag.to_string());
    }

    /// Parse `config.source` as Ruby statements and compile them into Rust.
    pub fn compile_source(config: BodyConfig<'a, E>) -> Result<LoweredBody, CompileError> {
        let (parsed, _idx) = prism_util::parse_source(config.path, config.source)?;
        let Some(program) = parsed.node().as_program_node() else {
            return Err(CompileError::new("expected program node"));
        };
        let mut compiler = Self::new(config);
        compiler.compile_statements(&program.statements())
    }

    /// Compile a Prism `BlockNode` (such as `helper ... do |a, b| ... end` or `run do ... end`).
    pub fn compile_block(
        &mut self,
        block: &ruby_prism::BlockNode<'a>,
    ) -> Result<LoweredBody, CompileError> {
        let mut env = self.build_block_env(block)?;
        let Some(body) = block.body() else {
            return Err(self.bad(&block.location(), "empty body"));
        };
        let Some(stmts) = body.as_statements_node() else {
            return Err(self.bad(&body.location(), "expected statements in body"));
        };
        self.finish_statements(&stmts, &mut env)
    }

    /// Compile a Prism `StatementsNode` directly using `config.params` as the initial environment.
    pub fn compile_statements(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
    ) -> Result<LoweredBody, CompileError> {
        let mut env: BTreeMap<String, Type> = self.config.params.iter().cloned().collect();
        for (name, ty) in &env {
            if matches!(ty, Type::Opt(_) | Type::Nil) {
                self.record_nil_origin(
                    name,
                    &stmts.location(),
                    format!("parameter `{name}` is nullable (`{}`) here", ty.rust_type()),
                );
            }
        }
        self.finish_statements(stmts, &mut env)
    }

    fn finish_statements(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &mut BTreeMap<String, Type>,
    ) -> Result<LoweredBody, CompileError> {
        let params: BTreeSet<String> = env.keys().cloned().collect();
        let recv_mutating = self.config.method_ctx.receiver_mutating();
        let arg_mutating = self.config.method_ctx.mutating_arg_positions();
        self.mut_locals = ruby_ergonomics::scan_mut_locals_with_methods(stmts, &params, &recv_mutating, &arg_mutating);
        let expected = self.config.expected_return.clone();
        let (lets, mut tail) = self.lower_stmts_in_scope(stmts, env, expected.as_ref())?;
        if tail.is_never {
            return Err(self.bad(
                &stmts.location(),
                "body cannot end in `return`; end it with a value expression",
            ));
        }
        if let Some(ref want) = expected {
            let tail_loc = stmts.body().iter().last().map(|n| n.location()).unwrap_or_else(|| stmts.location());
            tail = self.coerce_expr(&tail_loc, tail, want)?;
        } else {
            tail.ty = types::finalize_inferred_type(default_int_lit(tail.ty));
        }
        let unused_locals: BTreeSet<String> = self
            .declared_locals
            .difference(&self.read_vars)
            .cloned()
            .collect();
        let mut inferred_effects = self.inferred_effects;
        if self.fallible { inferred_effects = inferred_effects.union(r2r_zero::EffectMask::FALLIBLE); }
        if self.uses_async { inferred_effects = inferred_effects.union(r2r_zero::EffectMask::ASYNC); }
        let borrow_only_params = borrow_params::find_borrow_only_params(
            stmts, &self.config.params, &self.mut_locals, &self.method_state.mutated_params,
            &self.config.helpers, &self.config.externs, &self.config.structs, &self.config.method_ctx,
        );
        let raw_code = format_block_parts(&lets, &tail.code);
        let code = if self.fallible || self.config.wrap_return_ok { raw_code.replace("__R2R_RET_OPEN__", "Ok(").replace("__R2R_RET_CLOSE__", ")") } else { raw_code.replace("__R2R_RET_OPEN__", "").replace("__R2R_RET_CLOSE__", "") };
        Ok(LoweredBody {
            code, ty: tail.ty, checked_ops: self.checked_ops.clone(),
            fallible: self.fallible, uses_async: self.uses_async,
            async_reason: self.async_reason.clone(), uses_context: self.uses_context,
            regexes: self.regexes.clone(), used_helpers: self.used_helpers.clone(),
            used_externs: self.used_externs.clone(), unused_locals,
            inferred_effects, stdlib_runtime: self.stdlib_runtime.clone(),
            uses_sqlite_runtime: self.uses_sqlite_runtime,
            used_modules: self.method_state.used_modules.clone(),
            used_struct_methods: self.method_state.used_struct_methods.clone(),
            self_mutated: self.method_state.self_mutated,
            mutated_params: self.method_state.mutated_params.clone(),
            borrow_only_params,
            inferred_calls: self.method_state.inferred_calls.clone(),
        })
    }

    fn build_block_env(
        &mut self,
        block: &ruby_prism::BlockNode<'a>,
    ) -> Result<BTreeMap<String, Type>, CompileError> {
        let Some(params_node) = block.parameters() else {
            let env: BTreeMap<String, Type> = self.config.params.iter().cloned().collect();
            for (name, ty) in &env {
                if matches!(ty, Type::Opt(_) | Type::Nil) {
                    self.record_nil_origin(
                        name,
                        &block.opening_loc(),
                        format!("parameter `{name}` is nullable (`{}`) here", ty.rust_type()),
                    );
                }
            }
            return Ok(env);
        };
        let Some(bp) = params_node.as_block_parameters_node() else {
            return Err(self.bad(&params_node.location(), "unsupported block parameters"));
        };
        let Some(plist) = bp.parameters() else {
            return Ok(BTreeMap::new());
        };
        if !plist.optionals().is_empty()
            || plist.rest().is_some()
            || !plist.posts().is_empty()
            || !plist.keywords().is_empty()
            || plist.keyword_rest().is_some()
            || plist.block().is_some()
        {
            return Err(self.bad(
                &plist.location(),
                "only plain required block parameters are supported",
            ));
        }
        let mut env = BTreeMap::new();
        for p in plist.requireds().iter() {
            let Some(req) = p.as_required_parameter_node() else {
                return Err(self.bad(&p.location(), "unsupported block parameter"));
            };
            let pname = String::from_utf8_lossy(req.name().as_slice()).into_owned();
            let found = self.config.params.iter().find(|(k, _)| k == &pname).map(|(_, t)| t.clone());
            if let Some(ty) = found {
                if matches!(ty, Type::Opt(_) | Type::Nil) {
                    self.record_nil_origin(
                        &pname,
                        &req.location(),
                        format!("parameter `{pname}` is nullable (`{}`) here", ty.rust_type()),
                    );
                }
                env.insert(pname, ty);
            } else {
                return Err(self.bad_suggest(
                    &req.location(),
                    format!("unknown parameter `{pname}`"),
                    &pname,
                    self.config.params.iter().map(|(k, _)| k.as_str()),
                ));
            }
        }
        Ok(env)
    }

    pub(crate) fn extract_single_block_param(
        &self,
        block: &ruby_prism::BlockNode<'a>,
        method_name: &str,
    ) -> Result<String, CompileError> {
        let mut params = self.extract_block_params(block, method_name, 1)?;
        Ok(params.remove(0))
    }

    pub(crate) fn extract_block_params(
        &self,
        block: &ruby_prism::BlockNode<'a>,
        method_name: &str,
        expected_count: usize,
    ) -> Result<Vec<String>, CompileError> {
        let Some(params_node) = block.parameters() else {
            let hint = if expected_count == 2 {
                "2 parameters, e.g. `|acc, x|`"
            } else {
                "one parameter, e.g. `|x|`"
            };
            return Err(self.bad(
                &block.location(),
                format!("`{method_name}` block requires {hint}"),
            ));
        };
        let Some(bp) = params_node.as_block_parameters_node() else {
            return Err(self.bad(&params_node.location(), "unsupported block parameters"));
        };
        let Some(plist) = bp.parameters() else {
            return Err(self.bad(
                &params_node.location(),
                format!("`{method_name}` block requires {expected_count} parameter(s)"),
            ));
        };
        if !plist.optionals().is_empty()
            || plist.rest().is_some()
            || !plist.posts().is_empty()
            || !plist.keywords().is_empty()
            || plist.keyword_rest().is_some()
            || plist.block().is_some()
        {
            return Err(self.bad(
                &plist.location(),
                format!("`{method_name}` block only supports simple required parameters"),
            ));
        }
        let reqs: Vec<_> = plist.requireds().iter().collect();
        if reqs.len() != expected_count {
            return Err(self.bad(
                &plist.location(),
                format!(
                    "`{method_name}` block takes exactly {expected_count} parameter(s), got {}",
                    reqs.len()
                ),
            ));
        }
        let mut out = Vec::with_capacity(expected_count);
        for req_node in reqs {
            let Some(req) = req_node.as_required_parameter_node() else {
                return Err(self.bad(&req_node.location(), "unsupported block parameter"));
            };
            let name = String::from_utf8_lossy(req.name().as_slice()).into_owned();
            if name != "_" && out.iter().any(|existing| existing == &name) {
                return Err(self.bad(
                    &req.location(),
                    format!("duplicate block parameter `{name}` in `{method_name}`"),
                ));
            }
            out.push(name);
        }
        Ok(out)
    }

    pub(crate) fn bad(&self, loc: &ruby_prism::Location<'_>, message: impl Into<String>) -> CompileError {
        let (start, end) = prism_util::loc_byte_range(self.config.source, loc);
        Diagnostic::bad(
            self.config.path,
            self.config.source,
            start,
            end,
            "E-BODY",
            message,
            None,
            std::iter::empty::<&str>(),
        )
    }

    pub(crate) fn bad_suggest<I, S>(
        &self,
        loc: &ruby_prism::Location<'_>,
        message: impl Into<String>,
        word: &str,
        candidates: I,
    ) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (start, end) = prism_util::loc_byte_range(self.config.source, loc);
        Diagnostic::bad(
            self.config.path,
            self.config.source,
            start,
            end,
            "E-BODY",
            message,
            Some(word),
            candidates,
        )
    }

    pub(crate) fn record_nil_origin(&mut self, var: &str, loc: &ruby_prism::Location<'_>, reason: impl Into<String>) {
        let span = prism_util::node_span(&self.index, self.config.source, loc);
        self.nil_origins.insert(var.to_string(), (span, reason.into()));
    }

    pub(crate) fn clear_nil_origin(&mut self, var: &str) {
        self.nil_origins.remove(var);
    }

    pub(crate) fn nil_origin_related(&self, var: Option<&str>) -> Vec<Related> {
        let Some(name) = var else { return Vec::new(); };
        let Some((span, msg)) = self.nil_origins.get(name) else { return Vec::new(); };
        vec![Related {
            path: self.config.path.to_string(),
            line: span.line,
            col: span.col,
            message: msg.clone(),
        }]
    }

    pub(crate) fn bad_with_context(
        &self,
        loc: &ruby_prism::Location<'_>,
        message: impl Into<String>,
        related: Vec<Related>,
        fixes: Vec<Fix>,
    ) -> CompileError {
        let span = prism_util::node_span(&self.index, self.config.source, loc);
        CompileError::from_diagnostic(Diagnostic {
            path: Some(self.config.path.to_string()),
            span: Some(span),
            severity: Severity::Error,
            code: Some("E-BODY".to_string()),
            message: message.into(),
            fixes,
            related,
        })
    }

    pub(crate) fn record_checked_op(&mut self, op_key: &str) {
        self.checked_ops.insert(op_key.to_string());
        self.fallible = true;
        self.escape_count += 1;
    }

    pub(crate) fn register_regex(
        &mut self,
        re: &ruby_prism::RegularExpressionNode<'a>,
    ) -> Result<String, CompileError> {
        let raw = std::str::from_utf8(re.unescaped())
            .map_err(|_| self.bad(&re.location(), "regex literal is not valid UTF-8"))?;
        let flags = RegexFlags::from_closing_slice(re.closing_loc().as_slice());
        let span = prism_util::node_span(&self.index, self.config.source, &re.location());
        let translated = regex_translate::translate_with_span(raw, flags, self.config.path, span)?;
        if let Some((existing_name, _)) = self.regexes.iter().find(|(_, p)| p == &translated) {
            return Ok(existing_name.clone());
        }
        let name = format!("RE_{}", self.regexes.len());
        self.regexes.push((name.clone(), translated));
        Ok(name)
    }
}
