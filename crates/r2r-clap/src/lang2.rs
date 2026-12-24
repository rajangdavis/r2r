use crate::schema::{ArgsStruct, CliIr};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex};
use r2r_core::prism_util::{as_symbol_or_string, loc_byte_range, node_token_span, DslCall};
use r2r_core::reflect::{ConstraintSummary, Effect, ReflectField, ReflectType, ReflectionTable};
use r2r_core::type_def_reader::{
    normalize_tagged_enum_spec, normalize_type_with, parse_effects_value, parse_module_node,
    parse_newtype_call, parse_resource_budget_call, parse_struct_call_with_methods,
    parse_tagged_enum_call,
};
use r2r_core::type_defs::{
    emit_newtype_rust, emit_struct_rust_with_default, emit_tagged_enum_rust,
    type_supports_default, EnumPayload, NewtypeSpec, ParsedMethodDef, ParsedModuleDef,
    StructSpec, TaggedEnumSpec,
};
use r2r_core::types::{HelperType, Type};
use r2r_core::{infer_transitive_effects, normalize_effects, ResourceBudget};
use std::collections::{BTreeMap, BTreeSet};

fn bad_err(path: &str, src: &str, s: usize, e: usize, code: &str, msg: impl Into<String>) -> CompileError {
    Diagnostic::bad(path, src, s, e, code, msg, None, std::iter::empty::<&str>())
}

/// Collected Lang-2 declarations (`enum`, `newtype`, `struct`, `budget`) during Pass 1 of CLI reading.
#[derive(Debug, Default)]
pub struct Lang2Decls {
    pub tagged_enums: Vec<TaggedEnumSpec>,
    pub newtypes: Vec<NewtypeSpec>,
    pub structs: Vec<StructSpec>,
    pub struct_methods: Vec<(String, Vec<ParsedMethodDef>)>,
    pub parsed_modules: Vec<ParsedModuleDef>,
    pub resource_budget: Option<ResourceBudget>,
    enum_lines: BTreeMap<String, usize>,
    newtype_lines: BTreeMap<String, usize>,
    struct_lines: BTreeMap<String, usize>,
    module_lines: BTreeMap<String, usize>,
}

impl Lang2Decls {
    /// Parses one `enum`, `newtype`, `struct`, `budget`, or `resource_budget` declaration and checks duplicates.
    pub fn read_decl(
        &mut self,
        path: &str,
        source: &str,
        unit_idx: usize,
        index: &LineIndex,
        raw_call: &ruby_prism::CallNode<'_>,
        args_structs: &[ArgsStruct],
    ) -> Result<(), CompileError> {
        let name = String::from_utf8_lossy(raw_call.name().as_slice()).into_owned();
        let (start, end) = loc_byte_range(source, &raw_call.location());
        let line = index.line_col(source, start).0;
        match name.as_str() {
            "enum" => {
                let spec = parse_tagged_enum_call(path, source, raw_call)?;
                self.check_unique(path, source, start, end, "enum", &spec.name, args_structs)?;
                self.enum_lines.insert(spec.name.clone(), line);
                self.tagged_enums.push(spec);
            }
            "newtype" => {
                let spec = parse_newtype_call(path, source, raw_call)?;
                self.check_unique(path, source, start, end, "newtype", &spec.name, args_structs)?;
                self.newtype_lines.insert(spec.name.clone(), line);
                self.newtypes.push(spec);
            }
            "struct" => {
                let (spec, methods) = parse_struct_call_with_methods(path, source, unit_idx, raw_call, |n| self.resolve_type(n))?;
                self.check_unique(path, source, start, end, "struct", &spec.name, args_structs)?;
                self.struct_lines.insert(spec.name.clone(), line);
                if !methods.is_empty() {
                    self.struct_methods.push((spec.name.clone(), methods));
                }
                self.structs.push(spec);
            }
            "budget" | "resource_budget" => {
                let budget = parse_resource_budget_call(path, source, raw_call)?;
                if self.resource_budget.is_some() {
                    return Err(bad_err(path, source, start, end, "E-BUDGET", "duplicate resource budget declaration"));
                }
                self.resource_budget = Some(budget);
            }
            _ => {}
        }
        Ok(())
    }

    /// Parses one `module Name ... end` declaration and checks name uniqueness against earlier declarations.
    pub fn read_module(
        &mut self,
        path: &str,
        source: &str,
        unit_idx: usize,
        _index: &LineIndex,
        mod_node: &ruby_prism::ModuleNode<'_>,
        args_structs: &[ArgsStruct],
    ) -> Result<(), CompileError> {
        let spec = parse_module_node(path, source, unit_idx, mod_node, &|n| self.resolve_type(n))?;
        let (start, end) = loc_byte_range(source, &mod_node.location());
        if let Some((prev_kind, prev_line)) = self.prior_decl_or_args(&spec.name, args_structs) {
            return Err(bad_err(
                path,
                source,
                start,
                end,
                "E-TYPEDEF",
                format!(
                    "module `{}` conflicts with {prev_kind} `{}` declared at line {prev_line}",
                    spec.name, spec.name
                ),
            ));
        }
        self.module_lines.insert(spec.name.clone(), spec.line);
        self.parsed_modules.push(spec);
        Ok(())
    }

    fn prior_decl(&self, name: &str) -> Option<(&'static str, usize)> {
        self.module_lines
            .get(name)
            .map(|l| ("module", *l))
            .or_else(|| self.enum_lines.get(name).map(|l| ("enum", *l)))
            .or_else(|| self.newtype_lines.get(name).map(|l| ("newtype", *l)))
            .or_else(|| self.struct_lines.get(name).map(|l| ("struct", *l)))
    }

    fn prior_decl_or_args(
        &self,
        name: &str,
        args_structs: &[ArgsStruct],
    ) -> Option<(&'static str, usize)> {
        self.prior_decl(name)
            .or_else(|| args_structs.iter().find(|a| a.name == name).map(|a| ("args", a.line)))
    }

    #[allow(clippy::too_many_arguments)]
    fn check_unique(
        &self,
        path: &str,
        source: &str,
        start: usize,
        end: usize,
        kind: &str,
        name: &str,
        args_structs: &[ArgsStruct],
    ) -> Result<(), CompileError> {
        if let Some((prev_kind, prev_line)) = self.prior_decl_or_args(name, args_structs) {
            let msg = if prev_kind == kind {
                format!("duplicate {kind} `{name}` (first declared at line {prev_line})")
            } else {
                format!("{kind} `{name}` conflicts with {prev_kind} `{name}` declared at line {prev_line}")
            };
            return Err(bad_err(path, source, start, end, "E-TYPEDEF", msg));
        }
        Ok(())
    }

    /// Rejects any `args` struct whose name collides with an earlier `module`, `enum`, `newtype`, or `struct`.
    pub fn validate_against_args(
        &self,
        path: &str,
        source: &str,
        index: &LineIndex,
        args_structs: &[ArgsStruct],
    ) -> Result<(), CompileError> {
        for a in args_structs {
            if let Some((prev_kind, prev_line)) = self.prior_decl(&a.name) {
                return Err(CompileError::from_diagnostic(Diagnostic::at(
                    path,
                    index.whole_line_span(source, a.line),
                    "E-TYPEDEF",
                    format!(
                        "args `{}` conflicts with {prev_kind} `{}` declared at line {prev_line}",
                        a.name, a.name
                    ),
                )));
            }
        }
        Ok(())
    }

    /// `(StructName, method_name)` pairs for every declared struct method.
    pub fn known_struct_methods(&self) -> BTreeSet<(String, String)> {
        self.struct_methods
            .iter()
            .flat_map(|(name, defs)| defs.iter().map(move |d| (name.clone(), d.name.clone())))
            .collect()
    }

    /// `(ModuleName, function_name)` pairs for every declared module function.
    pub fn known_module_fns(&self) -> BTreeSet<(String, String)> {
        self.parsed_modules
            .iter()
            .flat_map(|m| m.methods.iter().map(move |d| (m.name.clone(), d.name.clone())))
            .collect()
    }

    pub fn tagged_enum_map(&self) -> BTreeMap<String, TaggedEnumSpec> {
        self.tagged_enums.iter().map(|e| (e.name.clone(), e.clone())).collect()
    }

    pub fn newtype_map(&self) -> BTreeMap<String, NewtypeSpec> {
        self.newtypes.iter().map(|n| (n.name.clone(), n.clone())).collect()
    }

    /// Resolves a declared type name, including `?`, `<Name>_list`, and struct forms.
    /// Normalizes forward-referenced `enum`, `newtype`, and `struct` types across all decls.
    pub fn normalize_decls(&mut self) {
        let mut resolved: BTreeMap<String, Type> = BTreeMap::new();
        for s in &self.structs {
            resolved.insert(s.name.clone(), Type::Struct(s.name.clone()));
        }
        for n in &self.newtypes {
            resolved.insert(n.name.clone(), n.ty());
        }
        for e in &self.tagged_enums {
            resolved.insert(e.name.clone(), Type::tagged_enum(&e.name));
        }
        let resolve = |name: &str| resolved.get(name).cloned();
        for en in &mut self.tagged_enums {
            normalize_tagged_enum_spec(en, &resolve);
        }
        for st in &mut self.structs {
            for (_, ty) in &mut st.fields {
                let prev = std::mem::replace(ty, Type::Unit);
                *ty = normalize_type_with(prev, &resolve);
            }
        }
        for (_, methods) in &mut self.struct_methods {
            for m in methods {
                if let Some(sig) = &mut m.sig {
                    for (_, ty) in &mut sig.params {
                        let prev = std::mem::replace(ty, Type::Unit);
                        *ty = normalize_type_with(prev, &resolve);
                    }
                    if let Some(ret) = sig.returns.take() {
                        sig.returns = Some(normalize_type_with(ret, &resolve));
                    }
                }
            }
        }
    }

    pub fn resolve_type(&self, raw: &str) -> Option<Type> {
        if let Some(base) = raw.strip_suffix('?') {
            return self.resolve_type(base).map(Type::opt);
        }
        if self.tagged_enums.iter().any(|e| e.name == raw) {
            return Some(Type::tagged_enum(raw));
        }
        if let Some(nt) = self.newtypes.iter().find(|n| n.name == raw) {
            return Some(nt.ty());
        }
        if let Some(base) = raw.strip_suffix("_list") {
            return self.resolve_struct(base).map(Type::list);
        }
        self.resolve_struct(raw)
    }

    fn resolve_struct(&self, name: &str) -> Option<Type> {
        self.structs
            .iter()
            .any(|s| s.name == name)
            .then(|| Type::Struct(name.to_string()))
    }
}
/// Direct children of a unit block split into DSL calls and Ruby `module` declarations.
pub struct UnitChildren<'a> {
    pub calls: Vec<(ruby_prism::CallNode<'a>, DslCall<'a>)>,
    pub modules: Vec<ruby_prism::ModuleNode<'a>>,
}

/// Splits direct children of a unit block into DSL calls and Ruby `module` declarations.
pub fn unit_children_with_raw<'a>(
    block: &ruby_prism::BlockNode<'a>,
    index: &LineIndex,
    path: &str,
    source: &str,
) -> Result<UnitChildren<'a>, CompileError> {
    let mut out = UnitChildren { calls: Vec::new(), modules: Vec::new() };
    let Some(body) = block.body() else {
        return Ok(out);
    };
    let Some(stmts) = body.as_statements_node() else {
        let span = node_token_span(index, source, &body.location());
        return Err(CompileError::from_diagnostic(Diagnostic::at(
            path,
            span,
            "E-SYNTAX",
            "expected a list of DSL calls inside block",
        )));
    };
    for node in stmts.body().iter() {
        if let Some(module) = node.as_module_node() {
            out.modules.push(module);
            continue;
        }
        let Some(call) = node.as_call_node() else {
            let span = node_token_span(index, source, &node.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                path,
                span,
                "E-SYNTAX",
                "expected a DSL call statement",
            )));
        };
        let dsl = DslCall::from_call(&call, index, path, source)?;
        out.calls.push((call, dsl));
    }
    Ok(out)
}

/// Extracts `(CallNode, DslCall)` pairs for direct children of `cli do ... end`.
pub fn cli_children_with_raw<'a>(
    block: &ruby_prism::BlockNode<'a>, index: &LineIndex, path: &str, source: &str,
) -> Result<Vec<(ruby_prism::CallNode<'a>, DslCall<'a>)>, CompileError> {
    let Some(body) = block.body() else { return Ok(Vec::new()); };
    let Some(stmts) = body.as_statements_node() else {
        let span = node_token_span(index, source, &body.location());
        return Err(CompileError::from_diagnostic(Diagnostic::at(path, span, "E-SYNTAX", "expected a list of DSL calls inside block")));
    };
    let mut out = Vec::new();
    for node in stmts.body().iter() {
        let Some(call) = node.as_call_node() else {
            let span = node_token_span(index, source, &node.location());
            return Err(CompileError::from_diagnostic(Diagnostic::at(path, span, "E-SYNTAX", "expected a DSL call statement")));
        };
        let dsl = DslCall::from_call(&call, index, path, source)?;
        out.push((call, dsl));
    }
    Ok(out)
}

/// Parses a helper type, accepting built-in helpers, declared `enum`/`newtype`/`struct` names,
/// and single-element array shorthands such as `[:RoiItem]` for lists.
pub fn parse_helper_type(
    path: &str, source: &str, node: &ruby_prism::Node<'_>, allowed: &[&str], lang2: &Lang2Decls,
) -> Result<Type, CompileError> {
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<ruby_prism::Node<'_>> = arr.elements().iter().collect();
        let (start, end) = loc_byte_range(source, &node.location());
        if elems.len() != 1 {
            return Err(bad_err(path, source, start, end, "E-READER", "array type shorthand must have exactly one element type, e.g. `[:RoiItem]`"));
        }
        return Ok(Type::list(parse_helper_type(path, source, &elems[0], allowed, lang2)?));
    }
    let (start, end) = loc_byte_range(source, &node.location());
    let Some(s) = as_symbol_or_string(node) else {
        return Err(bad_err(path, source, start, end, "E-READER", "expected a symbol or string"));
    };
    if allowed.contains(&s.as_str()) {
        return Ok(HelperType::from_dsl(&s).expect("validated helper type"));
    }
    if let Some(ty) = lang2.resolve_type(&s) {
        return Ok(ty);
    }
    Err(Diagnostic::bad(
        path, source, start, end, "E-READER",
        format!("invalid value `:{s}` (expected one of: {})", allowed.join(", ")),
        Some(&s), allowed.iter().copied(),
    ))
}

/// Parses an array of helper type symbols (including declared `enum` and `newtype` types).
pub fn parse_helper_type_array(
    path: &str, source: &str, node: &ruby_prism::Node<'_>, allowed: &[&str], lang2: &Lang2Decls,
) -> Result<Vec<Type>, CompileError> {
    let Some(arr) = node.as_array_node() else {
        let (start, end) = loc_byte_range(source, &node.location());
        return Err(bad_err(path, source, start, end, "E-READER", "expected an array of type symbols"));
    };
    let mut out = Vec::new();
    for el in arr.elements().iter() {
        out.push(parse_helper_type(path, source, &el, allowed, lang2)?);
    }
    Ok(out)
}

/// Parses an optional `effects:` keyword argument on a `helper`, `command`, or `rust_fn`.
pub fn parse_optional_effects(
    path: &str, source: &str, call: &DslCall<'_>,
) -> Result<Option<Vec<Effect>>, CompileError> {
    match call.kw_get("effects") {
        Some(node) => parse_effects_value(path, source, node).map(Some),
        None => Ok(None),
    }
}

/// Emits declared `enum`, `newtype`, and `struct` definitions.
/// Emits nothing when no type declarations are present (preserving snapshots byte-for-byte).
pub fn emit_type_defs(o: &mut Vec<String>, ir: &CliIr) {
    for en in &ir.tagged_enums {
        o.push(emit_tagged_enum_rust(en));
        o.push(String::new());
    }
    for nt in &ir.newtypes {
        o.push(emit_newtype_rust(nt));
        o.push(String::new());
    }
    let mut default_ok: BTreeMap<&str, bool> = ir
        .structs
        .iter()
        .map(|st| (st.name.as_str(), st.fields.iter().all(|(_, ty)| type_supports_default(ty))))
        .collect();
    loop {
        let mut changed = false;
        for st in &ir.structs {
            if !default_ok.get(st.name.as_str()).copied().unwrap_or(false) {
                continue;
            }
            let still_ok = st.fields.iter().all(|(_, ty)| match ty {
                Type::Struct(other) => default_ok.get(other.as_str()).copied().unwrap_or(true),
                other => type_supports_default(other),
            });
            if !still_ok {
                default_ok.insert(st.name.as_str(), false);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for st in &ir.structs {
        let derive_default = default_ok.get(st.name.as_str()).copied().unwrap_or(true);
        o.push(emit_struct_rust_with_default(st, derive_default));
        o.push(String::new());
    }
}

/// Builds a [`ReflectionTable`] from [`CliIr`] with Lang-2 enums, newtypes, effects, and budget.
pub fn build_reflection(ir: &CliIr) -> ReflectionTable {
    let mut table = crate::reflect::build_reflection(ir);
    let has_inferred = ir.commands.iter().chain(ir.root_command.iter()).any(|c| !c.body.inferred_effects.is_pure())
        || ir.helpers.iter().any(|h| !h.body.inferred_effects.is_pure());
    let has_lang2 = !ir.tagged_enums.is_empty()
        || !ir.newtypes.is_empty()
        || ir.resource_budget.is_some()
        || ir.commands.iter().chain(ir.root_command.iter()).any(|c| c.declared_effects.is_some())
        || ir.helpers.iter().any(|h| h.declared_effects.is_some())
        || ir.externs.iter().any(|e| e.declared_effects.is_some())
        || has_inferred;
    if !has_lang2 {
        return table;
    }
    append_reflected_types(ir, &mut table.types);
    for (ep, c) in table.entrypoints.iter_mut().zip(ir.commands.iter().chain(ir.root_command.iter())) {
        ep.declared_effects = c.declared_effects.clone();
    }
    for (rh, h) in table.helpers.iter_mut().zip(&ir.helpers) {
        rh.declared_effects = h.declared_effects.clone();
    }
    if has_inferred || ir.externs.iter().any(|e| e.declared_effects.is_some()) {
        recompute_effects_with_extern_decls(ir, &mut table);
    }
    table.resource_budget = ir.resource_budget.clone();
    table.with_computed_fp()
}

fn format_dsl_type(ty: &Type) -> String {
    match ty {
        Type::Scalar(s) => s.as_dsl().to_string(),
        Type::List(i) => format!("list<{}>", format_dsl_type(i)),
        Type::Opt(i) => format!("opt<{}>", format_dsl_type(i)),
        Type::Map(v) => format!("map<{}>", format_dsl_type(v)),
        Type::Set(e) => format!("set<{}>", format_dsl_type(e)),
        Type::Result(o, e) => format!("result<{}, {}>", format_dsl_type(o), format_dsl_type(e)),
        Type::Struct(n) | Type::Opaque(n) | Type::TaggedEnum(n) => n.clone(),
        Type::Secret(k) => k.as_dsl().to_string(),
        Type::Newtype { name, .. } | Type::Enum { name, .. } => name.clone(),
        Type::Nil | Type::Unit => "()".to_string(),
        Type::IntLit => "i64".to_string(),
    }
}

fn append_reflected_types(ir: &CliIr, types: &mut Vec<ReflectType>) {
    for en in &ir.tagged_enums {
        let fields = en.variants.iter().map(|v| {
            let (dsl_type, rust_type) = match &v.payload {
                EnumPayload::Unit => ("unit".to_string(), "()".to_string()),
                EnumPayload::Tuple(tys) => (
                    format!("({})", tys.iter().map(format_dsl_type).collect::<Vec<_>>().join(", ")),
                    format!("({})", tys.iter().map(Type::rust_type).collect::<Vec<_>>().join(", ")),
                ),
                EnumPayload::Struct(fs) => (
                    format!("{{ {} }}", fs.iter().map(|(n, t)| format!("{n}: {}", format_dsl_type(t))).collect::<Vec<_>>().join(", ")),
                    format!("{{ {} }}", fs.iter().map(|(n, t)| format!("{n}: {}", t.rust_type())).collect::<Vec<_>>().join(", ")),
                ),
            };
            ReflectField { name: v.name.clone(), kind: "variant".to_string(), dsl_type, rust_type, optional: false, constraints: ConstraintSummary::default() }
        }).collect();
        types.push(ReflectType { name: en.name.clone(), kind: "enum".to_string(), line: 1, fields });
    }
    for nt in &ir.newtypes {
        let constraints = ConstraintSummary {
            min: nt.min_i64.map(|v| v.to_string()).or_else(|| nt.min_f64.map(|v| v.to_string())),
            max: nt.max_i64.map(|v| v.to_string()).or_else(|| nt.max_f64.map(|v| v.to_string())),
            min_length: nt.min_length, max_length: nt.max_length, ..ConstraintSummary::default()
        };
        types.push(ReflectType {
            name: nt.name.clone(), kind: "newtype".to_string(), line: 1,
            fields: vec![ReflectField {
                name: "value".to_string(), kind: "inner".to_string(),
                dsl_type: nt.inner.as_dsl().to_string(), rust_type: nt.rust_repr_type().to_string(),
                optional: false, constraints,
            }],
        });
    }
}

fn recompute_effects_with_extern_decls(ir: &CliIr, table: &mut ReflectionTable) {
    let extern_effects: BTreeMap<&str, Vec<Effect>> = ir.externs.iter().map(|e| {
        let mut effs = vec![Effect::Extern];
        if e.fallible { effs.push(Effect::Fallible); }
        if let Some(decl) = &e.declared_effects { effs.extend(decl.iter().copied()); }
        (e.name.as_str(), normalize_effects(effs))
    }).collect();
    for (re, e) in table.externs.iter_mut().zip(&ir.externs) {
        if let Some(effs) = extern_effects.get(e.name.as_str()) { re.effects = effs.clone(); }
    }
    let mut direct_helper: BTreeMap<String, Vec<Effect>> = BTreeMap::new();
    let mut call_graph: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for h in &ir.helpers {
        let mut effs = Vec::new();
        if !h.body.inferred_effects.is_pure() { effs.extend(r2r_core::mask_to_effects(h.body.inferred_effects)); }
        if h.body.fallible { effs.push(Effect::Fallible); }
        if h.body.uses_async { effs.push(Effect::Async); }
        for ext in &h.body.used_externs {
            if let Some(ee) = extern_effects.get(ext.as_str()) { effs.extend(ee.iter().copied()); } else { effs.push(Effect::Extern); }
        }
        direct_helper.insert(h.name.clone(), normalize_effects(effs));
        call_graph.insert(h.name.clone(), h.body.used_helpers.clone());
    }
    let helper_effects = infer_transitive_effects(&direct_helper, &call_graph);
    for (rh, h) in table.helpers.iter_mut().zip(&ir.helpers) {
        rh.effects = helper_effects.get(&h.name).cloned().unwrap_or_else(|| vec![Effect::Pure]);
    }
    for (ep, c) in table.entrypoints.iter_mut().zip(ir.commands.iter().chain(ir.root_command.iter())) {
        let mut effs = Vec::new();
        if !c.body.inferred_effects.is_pure() { effs.extend(r2r_core::mask_to_effects(c.body.inferred_effects)); }
        if c.body.fallible { effs.push(Effect::Fallible); }
        if c.body.uses_async { effs.push(Effect::Async); }
        for ext in &c.body.used_externs {
            if let Some(ee) = extern_effects.get(ext.as_str()) { effs.extend(ee.iter().copied()); } else { effs.push(Effect::Extern); }
        }
        for dep in &c.body.used_helpers {
            if let Some(de) = helper_effects.get(dep) { effs.extend(de.iter().copied()); }
        }
        ep.effects = normalize_effects(effs);
    }
}
