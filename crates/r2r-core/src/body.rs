mod calls;
mod collections;
mod control;
mod iter_emit;
mod iter_pipeline;
mod match_expr;
mod match_patterns;
mod match_sum;
mod methods;
mod result_enum;
mod stmts_expr;
mod types;

use crate::diagnostic::{CompileError, Diagnostic, LineIndex};
use crate::domain::{BodyExtension, NoopExtension};
use crate::prism_util;
use crate::regex_translate::{self, RegexFlags};
use crate::type_defs::{NewtypeSpec, TaggedEnumSpec};
use crate::types::Type;
use methods::format_block_parts;
use std::collections::{BTreeMap, BTreeSet};
pub(crate) use types::default_int_lit;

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
    pub extension: &'a E,
}

impl<'a, E: BodyExtension> BodyConfig<'a, E> {
    pub fn new(path: &'a str, source: &'a str, extension: &'a E) -> Self {
        Self {
            path,
            source,
            params: Vec::new(),
            expected_return: None,
            helpers: BTreeMap::new(),
            externs: BTreeMap::new(),
            structs: BTreeMap::new(),
            tagged_enums: BTreeMap::new(),
            newtypes: BTreeMap::new(),
            extension,
        }
    }

    pub fn with_params(mut self, params: Vec<(String, Type)>) -> Self {
        self.params = params;
        self
    }

    pub fn with_expected_return(mut self, ty: Type) -> Self {
        self.expected_return = Some(ty);
        self
    }

    pub fn with_helpers(mut self, helpers: BTreeMap<String, HelperSig>) -> Self {
        self.helpers = helpers;
        self
    }

    pub fn with_externs(mut self, externs: BTreeMap<String, ExternSig>) -> Self {
        self.externs = externs;
        self
    }

    pub fn with_structs(mut self, structs: BTreeMap<String, Vec<(String, Type)>>) -> Self {
        self.structs = structs;
        self
    }
    pub fn with_tagged_enums(mut self, tagged_enums: BTreeMap<String, TaggedEnumSpec>) -> Self {
        self.tagged_enums = tagged_enums;
        self
    }
    pub fn with_newtypes(mut self, newtypes: BTreeMap<String, NewtypeSpec>) -> Self {
        self.newtypes = newtypes;
        self
    }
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
}

impl LoweredExpr {
    pub(crate) fn new(code: String, ty: Type, atomic: bool) -> Self {
        Self {
            code,
            ty,
            atomic,
            str_lit: None,
            int_lit: None,
            is_never: false,
        }
    }

    pub(crate) fn int_lit(code: String, val: i128) -> Self {
        Self {
            code,
            ty: Type::IntLit,
            atomic: true,
            str_lit: None,
            int_lit: Some(val),
            is_never: false,
        }
    }

    pub(crate) fn str_lit(raw: String) -> Self {
        Self {
            code: format!("{}.to_string()", rust_string_literal(&raw)),
            ty: Type::string(),
            atomic: true,
            str_lit: Some(raw),
            int_lit: None,
            is_never: false,
        }
    }

    pub(crate) fn never(code: String) -> Self {
        Self {
            code,
            ty: Type::Unit,
            atomic: false,
            str_lit: None,
            int_lit: None,
            is_never: true,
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
    /// Monotonic counter incremented whenever lowering emits `?`, `return`, `raise`, or `.await`.
    /// Used by iterator/Option combinators to detect blocks that cannot live inside a Rust sync closure.
    pub(crate) escape_count: usize,
}

/// Escape an arbitrary UTF-8 string into a Rust string literal (including quotes).
pub fn rust_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => out.push_str(&format!("\\u{{{:x}}}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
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
            escape_count: 0,
        }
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
        self.finish_statements(stmts, &mut env)
    }

    fn finish_statements(
        &mut self,
        stmts: &ruby_prism::StatementsNode<'a>,
        env: &mut BTreeMap<String, Type>,
    ) -> Result<LoweredBody, CompileError> {
        let expected = self.config.expected_return.clone();
        let (lets, mut tail) = self.lower_stmts_in_scope(stmts, env, expected.as_ref())?;
        if tail.is_never {
            return Err(self.bad(
                &stmts.location(),
                "body cannot end in `return`; end it with a value expression",
            ));
        }
        if let Some(ref want) = expected {
            tail = self.coerce_expr(&stmts.location(), tail, want)?;
        } else {
            tail.ty = types::finalize_inferred_type(default_int_lit(tail.ty));
        }
        let unused_locals: BTreeSet<String> = self
            .declared_locals
            .difference(&self.read_vars)
            .cloned()
            .collect();
        let code = format_block_parts(&lets, &tail.code);
        Ok(LoweredBody {
            code,
            ty: tail.ty,
            checked_ops: self.checked_ops.clone(),
            fallible: self.fallible,
            uses_async: self.uses_async,
            async_reason: self.async_reason.clone(),
            uses_context: self.uses_context,
            regexes: self.regexes.clone(),
            used_helpers: self.used_helpers.clone(),
            used_externs: self.used_externs.clone(),
            unused_locals,
        })
    }

    fn build_block_env(
        &self,
        block: &ruby_prism::BlockNode<'a>,
    ) -> Result<BTreeMap<String, Type>, CompileError> {
        let param_map: BTreeMap<&str, &Type> = self
            .config
            .params
            .iter()
            .map(|(k, v)| (k.as_str(), v))
            .collect();
        let Some(params_node) = block.parameters() else {
            return Ok(self.config.params.iter().cloned().collect());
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
            if let Some(&ty) = param_map.get(pname.as_str()) {
                env.insert(pname, ty.clone());
            } else {
                return Err(self.bad_suggest(
                    &req.location(),
                    format!("unknown parameter `{pname}`"),
                    &pname,
                    param_map.keys().copied(),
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
