//! Shared monomorphic call-site inference engine for module functions and struct methods.

use crate::body::struct_methods::{MethodCompileCtx, MethodKind};
use crate::body::{BodyCompiler, BodyConfig, BodyExtension, ExternSig, HelperSig};
use crate::diagnostic::{CompileError, Diagnostic, Span};
use crate::prism_util::{self, ParsedFile};
use crate::type_defs::methods::{LoweredMethod, MethodSig, ModuleSpec, StructImplSpec};
use crate::type_defs::{NewtypeSpec, ParsedMethodDef, ParsedModuleDef, TaggedEnumSpec};
use crate::types::Type;
use std::collections::{BTreeMap, BTreeSet};

pub const PENDING_INFER_CODE: &str = "E-INTERNAL-PENDING-INFER";

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MethodKey {
    Module(String, String),
    Struct(String, String),
}

impl std::fmt::Display for MethodKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MethodKey::Module(m, n) => write!(f, "{m}.{n}"),
            MethodKey::Struct(s, n) => write!(f, "{s}#{n}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferredCallSite {
    pub key: MethodKey,
    pub arg_types: Vec<Type>,
    pub path: String,
    pub line: usize,
}

#[derive(Debug, Clone, Default)]
pub struct LoweredMethodsOutput {
    pub modules: Vec<ModuleSpec>,
    pub struct_impls: Vec<StructImplSpec>,
    pub module_sigs: BTreeMap<(String, String), MethodSig>,
    pub struct_method_sigs: BTreeMap<(String, String), MethodSig>,
}

pub struct SharedBodyEnv<'a, E: BodyExtension> {
    pub structs: &'a BTreeMap<String, Vec<(String, Type)>>,
    pub tagged_enums: &'a BTreeMap<String, TaggedEnumSpec>,
    pub newtypes: &'a BTreeMap<String, NewtypeSpec>,
    pub helpers: &'a BTreeMap<String, HelperSig>,
    pub externs: &'a BTreeMap<String, ExternSig>,
    pub embedded_files: &'a BTreeMap<String, String>,
    pub extension: &'a E,
}

impl<'a, E: BodyExtension> SharedBodyEnv<'a, E> {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        structs: &'a BTreeMap<String, Vec<(String, Type)>>,
        tagged_enums: &'a BTreeMap<String, TaggedEnumSpec>,
        newtypes: &'a BTreeMap<String, NewtypeSpec>,
        helpers: &'a BTreeMap<String, HelperSig>,
        externs: &'a BTreeMap<String, ExternSig>,
        embedded_files: &'a BTreeMap<String, String>,
        extension: &'a E,
    ) -> Self {
        Self { structs, tagged_enums, newtypes, helpers, externs, embedded_files, extension }
    }

    pub fn config<'s>(&'s self, path: &'s str, source: &'s str) -> BodyConfig<'s, E>
    where
        'a: 's,
    {
        BodyConfig::new(path, source, self.extension)
            .with_helpers(self.helpers.clone())
            .with_externs(self.externs.clone())
            .with_structs(self.structs.clone())
            .with_tagged_enums(self.tagged_enums.clone())
            .with_newtypes(self.newtypes.clone())
            .with_embedded_files(self.embedded_files.clone())
    }
}

struct Entry {
    key: MethodKey,
    def: ParsedMethodDef,
    param_types: Option<Vec<Type>>,
    params_inferred: bool,
    inferred_expect: Option<(Vec<Type>, InferredCallSite)>,
    declared_return: Option<Type>,
    sig: Option<MethodSig>,
    settled: bool,
}

impl Entry {
    fn named_params(&self) -> Vec<(String, Type)> {
        let tys = self.param_types.clone().expect("resolved param types");
        self.def.params.iter().cloned().zip(tys).collect()
    }
}

fn diag(
    units: &[(String, String)],
    unit_idx: usize,
    start: usize,
    end: usize,
    code: &str,
    msg: String,
) -> CompileError {
    let (path, source) = &units[unit_idx];
    Diagnostic::bad(path.clone(), source, start, end, code, msg, None, std::iter::empty::<&str>())
}

fn site_error(site: &InferredCallSite, code: &str, msg: String) -> CompileError {
    let span = Span { line: site.line, col: 1, end_line: site.line, end_col: 1 };
    CompileError::from_diagnostic(Diagnostic::at(site.path.clone(), span, code, msg))
}

fn find_def_node<'p>(
    parsed: &'p ParsedFile<'_>,
    start: usize,
    end: usize,
) -> Option<ruby_prism::DefNode<'p>> {
    let program = parsed.result().node().as_program_node()?;
    find_def_in_stmts(&program.statements(), parsed.source, start, end)
}

fn find_def_in_stmts<'p>(
    stmts: &ruby_prism::StatementsNode<'p>,
    source: &str,
    start: usize,
    end: usize,
) -> Option<ruby_prism::DefNode<'p>> {
    for node in stmts.body().iter() {
        if let Some(def) = node.as_def_node() {
            if prism_util::loc_byte_range(source, &def.location()) == (start, end) {
                return Some(def);
            }
        }
        let nested = node
            .as_module_node()
            .and_then(|m| m.body())
            .and_then(|b| b.as_statements_node())
            .or_else(|| node.as_class_node().and_then(|c| c.body()).and_then(|b| b.as_statements_node()))
            .or_else(|| node.as_call_node().and_then(|c| c.block()).and_then(|b| b.as_block_node()).and_then(|b| b.body()).and_then(|b| b.as_statements_node()));
        if let Some(inner) = nested {
            if let Some(found) = find_def_in_stmts(&inner, source, start, end) {
                return Some(found);
            }
        }
    }
    None
}

fn init_entry(
    key: MethodKey,
    def: ParsedMethodDef,
    units: &[(String, String)],
) -> Result<Entry, CompileError> {
    let mut entry = Entry {
        key,
        param_types: None,
        params_inferred: false,
        inferred_expect: None,
        declared_return: None,
        sig: None,
        settled: false,
        def,
    };
    if let Some(sig) = entry.def.sig.clone() {
        if sig.params.len() != entry.def.params.len() {
            let msg = format!(
                "signature has {} parameter(s) but def has {}",
                sig.params.len(),
                entry.def.params.len()
            );
            return Err(diag(units, entry.def.unit_idx, entry.def.def_start, entry.def.def_end, "E-METHOD-SIG", msg));
        }
        let mut tys = Vec::with_capacity(sig.params.len());
        for (i, (name, ty)) in sig.params.iter().enumerate() {
            if let Some(n) = name {
                if n != &entry.def.params[i] {
                    let msg = format!(
                        "signature parameter '{n}' does not match def parameter '{}'",
                        entry.def.params[i]
                    );
                    return Err(diag(units, entry.def.unit_idx, entry.def.def_start, entry.def.def_end, "E-METHOD-SIG", msg));
                }
            }
            tys.push(ty.clone());
        }
        if let Some(ret) = sig.returns.clone() {
            let named: Vec<(String, Type)> = entry.def.params.iter().cloned().zip(tys.iter().cloned()).collect();
            entry.sig = Some(MethodSig { params: named, returns: ret, fallible: false, is_async: false, mutates_self: false, mutated_params: BTreeSet::new() });
        }
        entry.param_types = Some(tys);
        entry.declared_return = sig.returns.clone();
    } else if entry.def.params.is_empty() {
        entry.param_types = Some(Vec::new());
    }
    Ok(entry)
}

fn absorb_site(site: &InferredCallSite, entries: &mut [Entry]) -> Result<bool, CompileError> {
    let Some(idx) = entries.iter().position(|e| e.key == site.key) else {
        return Err(site_error(site, "E-BODY", format!("call site references unknown method '{site_key}'", site_key = site.key)));
    };
    if site.arg_types.len() != entries[idx].def.params.len() {
        let msg = format!(
            "'{}' expects {} argument(s), got {}",
            site.key,
            entries[idx].def.params.len(),
            site.arg_types.len()
        );
        return Err(site_error(site, "E-METHOD-ARITY", msg));
    }
    if entries[idx].param_types.is_some() {
        if entries[idx].params_inferred {
            if let Some((types, first)) = &entries[idx].inferred_expect {
                if types != &site.arg_types {
                    let msg = format!(
                        "conflicting inferred parameter types for '{}': {} at {}:{} vs {} at {}:{}",
                        site.key,
                        render_types(types),
                        first.path,
                        first.line,
                        render_types(&site.arg_types),
                        site.path,
                        site.line
                    );
                    return Err(site_error(site, "E-TYPE-INFER-CONFLICT", msg));
                }
            }
        }
        return Ok(false);
    }
    entries[idx].param_types = Some(site.arg_types.clone());
    entries[idx].params_inferred = true;
    entries[idx].inferred_expect = Some((site.arg_types.clone(), site.clone()));
    Ok(true)
}

fn render_types(types: &[Type]) -> String {
    let parts: Vec<String> = types.iter().map(|t| t.rust_type()).collect();
    format!("({})", parts.join(", "))
}

fn unify_inferred_return(early: &[Type], tail: &Type) -> Type {
    let mut acc = tail.clone();
    for ty in early {
        acc = match (acc, ty) {
            (Type::Nil, Type::Nil) => Type::Nil,
            (Type::Nil, Type::Opt(inner)) => Type::Opt(inner.clone()),
            (Type::Opt(inner), Type::Nil) => Type::Opt(inner),
            (Type::Nil, other) => Type::opt(other.clone()),
            (other, Type::Nil) => if other.is_opt() { other } else { Type::opt(other) },
            (Type::Opt(a), b) if a.as_ref() == b => Type::Opt(a),
            (a, Type::Opt(b)) if &a == b.as_ref() => Type::Opt(b.clone()),
            (Type::IntLit, other) if other.is_numeric() => other.clone(),
            (a, _) => a,
        };
    }
    acc
}

fn return_matches(declared: &Type, actual: &Type) -> bool {
    declared == actual
        || matches!(
            (declared, actual),
            (Type::Unit, Type::Nil) | (Type::Opt(_), Type::Nil)
        )
}

fn split_sigs(sigs: &BTreeMap<MethodKey, MethodSig>) -> (BTreeMap<(String, String), MethodSig>, BTreeMap<(String, String), MethodSig>) {
    let mut structs = BTreeMap::new();
    let mut modules = BTreeMap::new();
    for (key, sig) in sigs {
        match key {
            MethodKey::Struct(a, b) => {
                structs.insert((a.clone(), b.clone()), sig.clone());
            }
            MethodKey::Module(a, b) => {
                modules.insert((a.clone(), b.clone()), sig.clone());
            }
        }
    }
    (structs, modules)
}

fn build_ctx(
    key: &MethodKey,
    infer_probe: bool,
    sigs: &BTreeMap<MethodKey, MethodSig>,
    known_structs: &BTreeSet<(String, String)>,
    known_modules: &BTreeSet<(String, String)>,
) -> MethodCompileCtx {
    let (struct_method_sigs, module_fns) = split_sigs(sigs);
    MethodCompileCtx {
        kind: match key {
            MethodKey::Struct(s, _) => MethodKind::Struct(s.clone()),
            MethodKey::Module(m, _) => MethodKind::Module(m.clone()),
        },
        infer_probe,
        struct_method_sigs,
        module_fns,
        known_struct_methods: known_structs.clone(),
        known_module_fns: known_modules.clone(),
    }
}

pub fn lower_modules_and_methods<'u, E: BodyExtension>(
    env: &SharedBodyEnv<'u, E>,
    units: &'u [(String, String)],
    modules: &[ParsedModuleDef],
    struct_methods: &[(String, Vec<ParsedMethodDef>)],
    seed_calls: &[InferredCallSite],
) -> Result<LoweredMethodsOutput, CompileError> {
    let mut entries: Vec<Entry> = Vec::new();
    for m in modules {
        for def in &m.methods {
            entries.push(init_entry(MethodKey::Module(m.name.clone(), def.name.clone()), def.clone(), units)?);
        }
    }
    for (sname, defs) in struct_methods {
        for def in defs {
            entries.push(init_entry(MethodKey::Struct(sname.clone(), def.name.clone()), def.clone(), units)?);
        }
    }
    for site in seed_calls {
        absorb_site(site, &mut entries)?;
    }
    let cap = entries.len() * 4 + 8;
    for _ in 0..cap {
        let sigs: BTreeMap<MethodKey, MethodSig> = entries
            .iter()
            .filter_map(|e| e.sig.clone().map(|s| (e.key.clone(), s)))
            .collect();
        let known_structs: BTreeSet<(String, String)> = entries
            .iter()
            .filter_map(|e| match &e.key {
                MethodKey::Struct(a, b) => Some((a.clone(), b.clone())),
                _ => None,
            })
            .collect();
        let known_modules: BTreeSet<(String, String)> = entries
            .iter()
            .filter_map(|e| match &e.key {
                MethodKey::Module(a, b) => Some((a.clone(), b.clone())),
                _ => None,
            })
            .collect();
        let mut iter_changed = false;
        for idx in 0..entries.len() {
            if entries[idx].param_types.is_none() {
                continue;
            }
            let key = entries[idx].key.clone();
            let def = entries[idx].def.clone();
            let named = entries[idx].named_params();
            let (path, source) = {
                let (p, s) = &units[def.unit_idx];
                (p.as_str(), s.as_str())
            };
            let parsed_local = ParsedFile::parse(path.to_string(), source)?;
            let Some(def_node) = find_def_node(&parsed_local, def.def_start, def.def_end) else {
                let msg = format!("internal: cannot locate def node for '{key}'");
                return Err(diag(units, def.unit_idx, def.def_start, def.def_end, "E-METHOD", msg));
            };
            let ctx = build_ctx(&key, true, &sigs, &known_structs, &known_modules);
            let mut cfg = env.config(path, source).with_params(named.clone()).with_method_ctx(ctx);
            if let Some(ret) = &entries[idx].declared_return {
                if matches!(ret, Type::Opt(_) | Type::List(_)) { cfg = cfg.with_expected_return(ret.clone()); }
            } else if let Some(sig) = &entries[idx].sig {
                if sig.returns != Type::Unit { cfg = cfg.with_expected_return(sig.returns.clone()); }
            }
            let mut compiler = BodyCompiler::new(cfg);
            let res = compiler.compile_method_def(&def_node);
            let state = compiler.take_method_state();
            for site in &state.inferred_calls {
                if absorb_site(site, &mut entries)? {
                    iter_changed = true;
                }
            }
            match res {
                Ok(body) => {
                    if !state.pending {
                        let returns = entries[idx].declared_return.clone().unwrap_or_else(|| unify_inferred_return(&state.return_types, &body.ty));
                        let sig = MethodSig {
                            params: named,
                            returns,
                            fallible: body.fallible,
                            is_async: body.uses_async,
                            mutates_self: state.self_mutated,
                            mutated_params: state.mutated_params.clone(),
                        };
                        if entries[idx].sig.as_ref() != Some(&sig) || !entries[idx].settled {
                            entries[idx].sig = Some(sig);
                            entries[idx].settled = true;
                            iter_changed = true;
                        }
                    }
                }
                Err(e) if is_pending(&e) || state.pending => {}
                Err(e) => return Err(e),
            }
        }
        if !iter_changed {
            break;
        }
    }
    for e in &entries {
        if e.param_types.is_none() {
            let msg = format!(
                "cannot infer parameter types for '{}'; no typed caller reached it - add a sig {{ params(...).returns(...) }} or '#: (...) -> ...' annotation",
                e.key
            );
            return Err(diag(units, e.def.unit_idx, e.def.def_start, e.def.def_end, "E-TYPE-INFER", msg));
        }
        if e.sig.is_none() {
            let msg = format!("type inference did not converge for '{}'", e.key);
            return Err(diag(units, e.def.unit_idx, e.def.def_start, e.def.def_end, "E-TYPE-INFER", msg));
        }
    }
    let final_sigs: BTreeMap<MethodKey, MethodSig> = entries
        .iter()
        .filter_map(|e| e.sig.clone().map(|s| (e.key.clone(), s)))
        .collect();
    let known_structs: BTreeSet<(String, String)> = entries
        .iter()
        .filter_map(|e| match &e.key {
            MethodKey::Struct(a, b) => Some((a.clone(), b.clone())),
            _ => None,
        })
        .collect();
    let known_modules: BTreeSet<(String, String)> = entries
        .iter()
        .filter_map(|e| match &e.key {
            MethodKey::Module(a, b) => Some((a.clone(), b.clone())),
            _ => None,
        })
        .collect();
    let mut lowered_by_key: BTreeMap<MethodKey, LoweredMethod> = BTreeMap::new();
    for idx in 0..entries.len() {
        let key = entries[idx].key.clone();
        let def = entries[idx].def.clone();
        let named = entries[idx].named_params();
        let sig = entries[idx].sig.clone().expect("checked finalized");
        let (path, source) = {
            let (p, s) = &units[def.unit_idx];
            (p.as_str(), s.as_str())
        };
        let parsed_local = ParsedFile::parse(path.to_string(), source)?;
        let Some(def_node) = find_def_node(&parsed_local, def.def_start, def.def_end) else {
            let msg = format!("internal: cannot locate def node for '{key}'");
            return Err(diag(units, def.unit_idx, def.def_start, def.def_end, "E-METHOD", msg));
        };
        let ctx = build_ctx(&key, false, &final_sigs, &known_structs, &known_modules);
        let mut cfg = env.config(path, source).with_params(named.clone()).with_method_ctx(ctx);
        if let Some(ret) = &entries[idx].declared_return {
            if matches!(ret, Type::Opt(_) | Type::List(_)) { cfg = cfg.with_expected_return(ret.clone()); }
        } else if sig.returns != Type::Unit {
            cfg = cfg.with_expected_return(sig.returns.clone());
        }
        let mut compiler = BodyCompiler::new(cfg);
        let res = compiler.compile_method_def(&def_node);
        let state = compiler.take_method_state();
        let body = res?;
        if let Some(declared) = &entries[idx].declared_return {
            if !return_matches(declared, &body.ty) {
                let msg = format!(
                    "'{}' declares return '{}' but body yields '{}'",
                    key,
                    declared.rust_type(),
                    body.ty.rust_type()
                );
                return Err(diag(units, def.unit_idx, def.def_start, def.def_end, "E-METHOD-SIG", msg));
            }
        }
        lowered_by_key.insert(
            key,
            LoweredMethod {
                name: def.name.clone(),
                params: named,
                returns: sig.returns.clone(),
                doc: def.doc.clone(),
                line: def.line,
                mutates_self: state.self_mutated,
                body_code: body.code.clone(),
                fallible: body.fallible,
                uses_async: body.uses_async,
                async_reason: body.async_reason.clone(),
                checked_ops: body.checked_ops.clone(),
                regexes: body.regexes.clone(),
                used_helpers: body.used_helpers.clone(),
                used_externs: body.used_externs.clone(),
                used_modules: state.used_modules.clone(),
                used_struct_methods: state.used_struct_methods.clone(),
                inferred_effects: body.inferred_effects,
                stdlib_runtime: body.stdlib_runtime.clone(),
                uses_sqlite_runtime: body.uses_sqlite_runtime,
                mutated_params: state.mutated_params.clone(),
                borrow_only_params: body.borrow_only_params.clone(),
            },
        );
    }
    let mut module_specs = Vec::new();
    for m in modules {
        let mut methods = Vec::new();
        for def in &m.methods {
            let key = MethodKey::Module(m.name.clone(), def.name.clone());
            let lowered = lowered_by_key.remove(&key).ok_or_else(|| {
                diag(units, def.unit_idx, def.def_start, def.def_end, "E-METHOD", format!("internal: missing lowered method '{key}'"))
            })?;
            methods.push(lowered);
        }
        module_specs.push(ModuleSpec { name: m.name.clone(), line: m.line, doc: m.doc.clone(), methods });
    }
    let mut struct_impls = Vec::new();
    for (sname, defs) in struct_methods {
        let mut methods = Vec::new();
        for def in defs {
            let key = MethodKey::Struct(sname.clone(), def.name.clone());
            let lowered = lowered_by_key.remove(&key).ok_or_else(|| {
                diag(units, def.unit_idx, def.def_start, def.def_end, "E-METHOD", format!("internal: missing lowered method '{key}'"))
            })?;
            methods.push(lowered);
        }
        struct_impls.push(StructImplSpec { struct_name: sname.clone(), methods });
    }
    let mut module_sigs = BTreeMap::new();
    let mut struct_method_sigs = BTreeMap::new();
    for (key, sig) in final_sigs {
        match key {
            MethodKey::Module(a, b) => {
                module_sigs.insert((a, b), sig);
            }
            MethodKey::Struct(a, b) => {
                struct_method_sigs.insert((a, b), sig);
            }
        }
    }
    Ok(LoweredMethodsOutput { modules: module_specs, struct_impls, module_sigs, struct_method_sigs })
}

pub fn is_pending(err: &CompileError) -> bool {
    err.diagnostics.iter().any(|d| d.code.as_deref() == Some(PENDING_INFER_CODE))
}

pub fn collect_probe_calls_from_stmts<'a, E: BodyExtension>(
    env: &SharedBodyEnv<'a, E>,
    path: &'a str,
    source: &'a str,
    params: Vec<(String, Type)>,
    mut ctx: MethodCompileCtx,
    stmts: &ruby_prism::StatementsNode<'a>,
) -> Result<Vec<InferredCallSite>, CompileError> {
    ctx.infer_probe = true;
    let cfg = env.config(path, source).with_params(params).with_method_ctx(ctx);
    let mut compiler = BodyCompiler::new(cfg);
    let res = compiler.compile_statements(stmts);
    let state = compiler.take_method_state();
    match res {
        Ok(_) => {}
        Err(e) if is_pending(&e) || state.pending => {}
        Err(e) => return Err(e),
    }
    Ok(state.inferred_calls)
}

pub fn collect_probe_calls_from_block<'a, E: BodyExtension>(
    env: &SharedBodyEnv<'a, E>,
    path: &'a str,
    source: &'a str,
    params: Vec<(String, Type)>,
    mut ctx: MethodCompileCtx,
    block: &ruby_prism::BlockNode<'a>,
) -> Result<Vec<InferredCallSite>, CompileError> {
    ctx.infer_probe = true;
    let cfg = env.config(path, source).with_params(params).with_method_ctx(ctx);
    let mut compiler = BodyCompiler::new(cfg);
    let res = compiler.compile_block(block);
    let state = compiler.take_method_state();
    match res {
        Ok(_) => {}
        Err(e) if is_pending(&e) || state.pending => {}
        Err(e) => return Err(e),
    }
    Ok(state.inferred_calls)
}
