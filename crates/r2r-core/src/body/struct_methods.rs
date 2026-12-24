//! Struct-method and module-function dispatch plus per-method compilation state.

use crate::body::calls::{pass_param_expr, split_call_args};
use crate::body::infer::{InferredCallSite, MethodKey, PENDING_INFER_CODE};
use crate::body::{BodyCompiler, BodyExtension, LoweredBody, LoweredExpr};
use crate::diagnostic::{CompileError, Diagnostic};
use crate::prism_util;
use crate::type_defs::methods::{method_rust_ident, module_rust_ident, MethodSig};
use crate::types::{rust_local_ident, ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Default)]
pub enum MethodKind {
    #[default]
    None,
    Struct(String),
    Module(String),
}

#[derive(Debug, Clone, Default)]
pub struct MethodCompileCtx {
    pub kind: MethodKind,
    pub infer_probe: bool,
    pub struct_method_sigs: BTreeMap<(String, String), MethodSig>,
    pub module_fns: BTreeMap<(String, String), MethodSig>,
    pub known_struct_methods: BTreeSet<(String, String)>,
    pub known_module_fns: BTreeSet<(String, String)>,
}

impl MethodCompileCtx {
    pub fn lookup(&self, key: &MethodKey) -> Option<&MethodSig> {
        match key {
            MethodKey::Struct(s, m) => self.struct_method_sigs.get(&(s.clone(), m.clone())),
            MethodKey::Module(s, m) => self.module_fns.get(&(s.clone(), m.clone())),
        }
    }

    pub fn receiver_mutating(&self) -> BTreeSet<String> {
        self.struct_method_sigs
            .iter()
            .filter(|(_, sig)| sig.mutates_self)
            .map(|((_, m), _)| m.clone())
            .collect()
    }

    pub fn mutating_arg_positions(&self) -> BTreeMap<String, BTreeSet<usize>> {
        BTreeMap::new()
    }
}

#[derive(Debug, Clone, Default)]
pub struct MethodCompileState {
    pub self_mutated: bool,
    pub mutated_params: BTreeSet<String>,
    pub used_modules: BTreeSet<(String, String)>,
    pub used_struct_methods: BTreeSet<(String, String)>,
    pub inferred_calls: Vec<InferredCallSite>,
    pub return_types: Vec<Type>,
    pub pending: bool,
}

impl<'a, E: BodyExtension> BodyCompiler<'a, E> {
    pub(crate) fn compile_method_def(
        &mut self,
        def: &ruby_prism::DefNode<'a>,
    ) -> Result<LoweredBody, CompileError> {
        let mut env: BTreeMap<String, Type> = BTreeMap::new();
        if let MethodKind::Struct(name) = &self.config.method_ctx.kind {
            env.insert("self".to_string(), Type::Struct(name.clone()));
        }
        for (p, t) in &self.config.params {
            env.insert(p.clone(), t.clone());
        }
        let Some(body) = def.body() else {
            return Ok(self.empty_method_body());
        };
        let Some(stmts) = body.as_statements_node() else {
            return Err(self.diag_code(
                &body.location(),
                "E-BODY",
                "method body must be a statement sequence",
            ));
        };
        self.finish_statements(&stmts, &mut env)
    }

    pub(crate) fn empty_method_body(&self) -> LoweredBody {
        LoweredBody {
            code: "()".to_string(),
            ty: Type::Unit,
            checked_ops: BTreeSet::new(),
            fallible: false,
            uses_async: false,
            async_reason: None,
            uses_context: false,
            regexes: Vec::new(),
            used_helpers: BTreeSet::new(),
            used_externs: BTreeSet::new(),
            unused_locals: BTreeSet::new(),
            inferred_effects: r2r_zero::EffectMask::EMPTY,
            stdlib_runtime: BTreeSet::new(),
            uses_sqlite_runtime: false,
            used_modules: BTreeSet::new(),
            used_struct_methods: BTreeSet::new(),
            self_mutated: false,
            mutated_params: BTreeSet::new(),
            borrow_only_params: BTreeSet::new(),
            inferred_calls: Vec::new(),
        }
    }

    pub(crate) fn take_method_state(&mut self) -> MethodCompileState {
        std::mem::take(&mut self.method_state)
    }

    pub(crate) fn diag_code(
        &self,
        loc: &ruby_prism::Location<'_>,
        code: &str,
        msg: impl Into<String>,
    ) -> CompileError {
        let (start, end) = prism_util::loc_byte_range(self.config.source, loc);
        Diagnostic::bad(
            self.config.path,
            self.config.source,
            start,
            end,
            code,
            msg,
            None,
            std::iter::empty::<&str>(),
        )
    }

    pub(crate) fn is_pending_infer(&self, err: &CompileError) -> bool {
        self.config.method_ctx.infer_probe
            && err
                .diagnostics
                .iter()
                .any(|d| d.code.as_deref() == Some(PENDING_INFER_CODE))
    }

    pub(crate) fn bare_call_is_known(&self, name: &str) -> bool {
        match &self.config.method_ctx.kind {
            MethodKind::Struct(s) => self
                .config
                .method_ctx
                .known_struct_methods
                .contains(&(s.clone(), name.to_string())),
            MethodKind::Module(m) => self
                .config
                .method_ctx
                .known_module_fns
                .contains(&(m.clone(), name.to_string())),
            MethodKind::None => false,
        }
    }

    fn pending_infer(&self, loc: &ruby_prism::Location<'_>, key: &MethodKey) -> CompileError {
        self.diag_code(loc, PENDING_INFER_CODE, format!("pending type inference for {key}"))
    }

    fn call_line(&self, loc: &ruby_prism::Location<'_>) -> usize {
        let (start, _) = prism_util::loc_byte_range(self.config.source, loc);
        self.config.source[..start.min(self.config.source.len())]
            .matches('\n')
            .count()
            + 1
    }

    fn param_original_for_code(&self, code: &str) -> Option<String> {
        self.config
            .params
            .iter()
            .find(|(p, t)| !t.is_copy_value() && rust_local_ident(p) == code)
            .map(|(p, _)| p.clone())
    }

    fn pass_call_arg(&self, expr: &LoweredExpr, ty: &Type, _is_mut: bool) -> String {
        match ty {
            Type::Opaque(n) if n == "Vec<u8>" => format!("&*{}", expr.wrap()),
            Type::Struct(_)
            | Type::TaggedEnum(_)
            | Type::Opaque(_)
            | Type::Map(_)
            | Type::Set(_)
            | Type::Result(_, _)
            | Type::Newtype { inner: ScalarType::String, .. }
            | Type::Secret(_) => {
                format!("&{}", expr.wrap())
            }
            _ => {
                let code = pass_param_expr(expr, ty);
                if ty.is_copy_value() {
                    crate::body::control::strip_single_outer_parens(&code).to_string()
                } else {
                    code
                }
            }
        }
    }

    fn lower_call_known(
        &mut self,
        key: &MethodKey,
        sig: &MethodSig,
        base: &str,
        pos_nodes: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
        loc: &ruby_prism::Location<'_>,
    ) -> Result<LoweredExpr, CompileError> {
        if pos_nodes.len() != sig.params.len() {
            return Err(self.diag_code(
                loc,
                "E-METHOD-ARITY",
                format!(
                    "'{key}' expects {} argument(s), got {}",
                    sig.params.len(),
                    pos_nodes.len()
                ),
            ));
        }
        let mut parts = Vec::with_capacity(sig.params.len());
        for ((pname, pty), node) in sig.params.iter().zip(pos_nodes.iter()) {
            let _ = pname;
            if *pty == Type::string() { if let Some(s) = self.try_lower_fs_entry_str_ref(node, env)? { parts.push(s); continue; } }
            let expr = self.lower_expr(node, env, Some(pty))?;
            let coerced = self.coerce_expr(&node.location(), expr, pty)?;
            parts.push(self.pass_call_arg(&coerced, pty, false));
        }
        let mut code = format!("{base}({})", parts.join(", "));
        if sig.is_async {
            self.uses_async = true;
            self.escape_count += 1;
            if self.async_reason.is_none() {
                self.async_reason = Some(format!("calls async '{key}'"));
            }
            code.push_str(".await");
        }
        if sig.fallible {
            self.fallible = true;
            self.escape_count += 1;
            code.push('?');
        }
        Ok(LoweredExpr::new(code, sig.returns.clone(), true))
    }

    fn lower_call_pending(
        &mut self,
        key: &MethodKey,
        pos_nodes: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
        loc: &ruby_prism::Location<'_>,
    ) -> Result<LoweredExpr, CompileError> {
        if !self.config.method_ctx.infer_probe {
            return Err(self.diag_code(
                loc,
                "E-BODY",
                format!("internal: unresolved call to '{key}' after inference"),
            ));
        }
        let mut arg_types = Vec::with_capacity(pos_nodes.len());
        for node in pos_nodes {
            let expr = self.lower_expr(node, env, None)?;
            arg_types.push(crate::body::default_int_lit(expr.ty));
        }
        let site = InferredCallSite {
            key: key.clone(),
            arg_types,
            path: self.config.path.to_string(),
            line: self.call_line(loc),
        };
        self.method_state.inferred_calls.push(site);
        Err(self.pending_infer(loc, key))
    }

    fn call_dispatch(
        &mut self,
        key: &MethodKey,
        base: &str,
        pos_nodes: &[ruby_prism::Node<'a>],
        env: &BTreeMap<String, Type>,
        loc: &ruby_prism::Location<'_>,
    ) -> Result<LoweredExpr, CompileError> {
        match self.config.method_ctx.lookup(key).cloned() {
            Some(sig) => self.lower_call_known(key, &sig, base, pos_nodes, env, loc),
            None => self.lower_call_pending(key, pos_nodes, env, loc),
        }
    }

    pub(super) fn note_place_mutation(&mut self, place: &str) {
        let base = place.split('.').next().unwrap_or(place);
        if base == "self" {
            self.method_state.self_mutated = true;
            return;
        }
        if let Some((p, _)) = self
            .config
            .params
            .iter()
            .find(|(p, _)| rust_local_ident(p) == base)
        {
            self.method_state.mutated_params.insert(p.clone());
        }
    }

    fn bare_self_field(&self, sname: &str, name: &str) -> Option<LoweredExpr> {
        let fields = self.config.structs.get(sname)?;
        let (_, fty) = fields.iter().find(|(f, _)| f == name)?;
        let recv = LoweredExpr::new("self".to_string(), Type::Struct(sname.to_string()), true);
        let code = self.struct_field_read_code(&recv, name, fty);
        Some(LoweredExpr::new(code, fty.clone(), true))
    }

    pub(crate) fn try_lower_bare_self_field(&self, name: &str) -> Option<LoweredExpr> {
        match &self.config.method_ctx.kind {
            MethodKind::Struct(s) => self.bare_self_field(s, name),
            _ => None,
        }
    }

    pub(crate) fn lower_self_value(
        &self,
        loc: &ruby_prism::Location<'_>,
        env: &BTreeMap<String, Type>,
    ) -> Result<LoweredExpr, CompileError> {
        if let Some(ty) = env.get("self") {
            Ok(LoweredExpr::new("self".to_string(), ty.clone(), true))
        } else if matches!(self.config.method_ctx.kind, MethodKind::Module(_)) {
            Err(self.diag_code(
                loc,
                "E-BODY",
                "self is only supported as a call receiver inside module functions",
            ))
        } else {
            Err(self.diag_code(loc, "E-BODY", "self is only supported inside struct methods"))
        }
    }

    pub(crate) fn try_lower_self_or_module_bare_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        if env.contains_key(name) || call.block().is_some() {
            return Ok(None);
        }
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() && self.bare_call_is_known(name) {
            return Err(self.diag_code(
                &call.location(),
                "E-BODY",
                "module/struct calls do not accept keyword arguments",
            ));
        }
        match &self.config.method_ctx.kind {
            MethodKind::Struct(sname) => {
                if pos.is_empty() {
                    if let Some(expr) = self.bare_self_field(sname, name) {
                        return Ok(Some(expr));
                    }
                }
                let k = (sname.clone(), name.to_string());
                if !self.config.method_ctx.known_struct_methods.contains(&k) {
                    return Ok(None);
                }
                let base = format!("self.{}", method_rust_ident(name));
                let expr = self.call_dispatch(
                    &MethodKey::Struct(k.0.clone(), k.1.clone()),
                    &base,
                    &pos,
                    env,
                    &call.location(),
                )?;
                if self
                    .config
                    .method_ctx
                    .struct_method_sigs
                    .get(&k)
                    .is_some_and(|s| s.mutates_self)
                {
                    self.method_state.self_mutated = true;
                }
                self.method_state.used_struct_methods.insert(k);
                Ok(Some(expr))
            }
            MethodKind::Module(mname) => {
                let k = (mname.clone(), name.to_string());
                if !self.config.method_ctx.known_module_fns.contains(&k) {
                    return Ok(None);
                }
                let base = format!("{}::{}", module_rust_ident(mname), method_rust_ident(name));
                let expr = self.call_dispatch(
                    &MethodKey::Module(k.0.clone(), k.1.clone()),
                    &base,
                    &pos,
                    env,
                    &call.location(),
                )?;
                self.method_state.used_modules.insert(k);
                Ok(Some(expr))
            }
            MethodKind::None => Ok(None),
        }
    }

    pub(crate) fn try_lower_self_receiver_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        if call.block().is_some() {
            return Ok(None);
        }
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() && self.bare_call_is_known(name) {
            return Err(self.diag_code(
                &call.location(),
                "E-BODY",
                "module/struct calls do not accept keyword arguments",
            ));
        }
        match &self.config.method_ctx.kind {
            MethodKind::Struct(sname) => {
                if pos.is_empty() && self.bare_self_field(sname, name).is_some() {
                    return Ok(None);
                }
                let k = (sname.clone(), name.to_string());
                if !self.config.method_ctx.known_struct_methods.contains(&k) {
                    return Ok(None);
                }
                let base = format!("self.{}", method_rust_ident(name));
                let expr = self.call_dispatch(
                    &MethodKey::Struct(k.0.clone(), k.1.clone()),
                    &base,
                    &pos,
                    env,
                    &call.location(),
                )?;
                if self
                    .config
                    .method_ctx
                    .struct_method_sigs
                    .get(&k)
                    .is_some_and(|s| s.mutates_self)
                {
                    self.method_state.self_mutated = true;
                }
                self.method_state.used_struct_methods.insert(k);
                Ok(Some(expr))
            }
            MethodKind::Module(mname) => {
                let k = (mname.clone(), name.to_string());
                if !self.config.method_ctx.known_module_fns.contains(&k) {
                    return Ok(None);
                }
                let base = format!("{}::{}", module_rust_ident(mname), method_rust_ident(name));
                let expr = self.call_dispatch(
                    &MethodKey::Module(k.0.clone(), k.1.clone()),
                    &base,
                    &pos,
                    env,
                    &call.location(),
                )?;
                self.method_state.used_modules.insert(k);
                Ok(Some(expr))
            }
            MethodKind::None => Ok(None),
        }
    }

    pub(crate) fn try_lower_struct_method_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        name: &str,
        struct_name: &str,
        recv: &LoweredExpr,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        if call.block().is_some() {
            return Ok(None);
        }
        let k = (struct_name.to_string(), name.to_string());
        if !self.config.method_ctx.known_struct_methods.contains(&k) {
            return Ok(None);
        }
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() {
            return Err(self.diag_code(
                &call.location(),
                "E-BODY",
                "struct methods do not accept keyword arguments",
            ));
        }
        let base = format!("{}.{}", recv.wrap(), method_rust_ident(name));
        let expr = self.call_dispatch(
            &MethodKey::Struct(k.0.clone(), k.1.clone()),
            &base,
            &pos,
            env,
            &call.location(),
        )?;
        if self
            .config
            .method_ctx
            .struct_method_sigs
            .get(&k)
            .is_some_and(|s| s.mutates_self)
        {
            if recv.code == "self" {
                self.method_state.self_mutated = true;
            } else if let Some(param) = self.param_original_for_code(&recv.code) {
                self.method_state.mutated_params.insert(param);
            }
        }
        self.method_state.used_struct_methods.insert(k);
        Ok(Some(expr))
    }

    pub(crate) fn try_lower_module_call(
        &mut self,
        call: &ruby_prism::CallNode<'a>,
        const_name: &str,
        name: &str,
        env: &BTreeMap<String, Type>,
    ) -> Result<Option<LoweredExpr>, CompileError> {
        let module_known = self
            .config
            .method_ctx
            .known_module_fns
            .iter()
            .any(|(m, _)| m == const_name);
        if !module_known {
            return Ok(None);
        }
        let k = (const_name.to_string(), name.to_string());
        if !self.config.method_ctx.known_module_fns.contains(&k) {
            let mut names: Vec<String> = self
                .config
                .method_ctx
                .known_module_fns
                .iter()
                .filter(|(m, _)| m == const_name)
                .map(|(_, f)| f.clone())
                .collect();
            names.sort();
            let refs: Vec<&str> = names.iter().map(String::as_str).collect();
            return Err(self.bad_suggest(
                &call.location(),
                format!("unknown function '{name}' in module '{const_name}'"),
                name,
                refs,
            ));
        }
        let (pos, kw) = split_call_args(self, call)?;
        if !kw.is_empty() {
            return Err(self.diag_code(
                &call.location(),
                "E-BODY",
                "module functions do not accept keyword arguments",
            ));
        }
        let base = format!("{}::{}", module_rust_ident(const_name), method_rust_ident(name));
        let expr = self.call_dispatch(
            &MethodKey::Module(k.0.clone(), k.1.clone()),
            &base,
            &pos,
            env,
            &call.location(),
        )?;
        self.method_state.used_modules.insert(k);
        Ok(Some(expr))
    }
}
