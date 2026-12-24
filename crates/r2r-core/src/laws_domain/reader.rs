//! Idiomatic Ruby reader and `BodyCompiler` lowerer for `laws "unit" do ... end`.

use super::anneal::{classify_fn, propagate_eligibility};
use super::ir::{crate_ident, fn_rust_ident, AnnealEligibility, LawParamIr, LawsFnIr, LawsLawIr, LawsUnitIr};
use crate::body::{BodyCompiler, BodyConfig, HelperSig};
use crate::diagnostic::{CompileError, Diagnostic, LineIndex};
use crate::domain::NoopExtension;
use crate::emit_util::to_snake_case;
use crate::prism_util::{
    as_f64, as_i64, as_string, as_symbol_or_string, loc_byte_range, parse_source, DslCall,
};
use crate::type_def_reader::{
    extract_leading_doc_and_rbs, normalize_tagged_enum_spec, normalize_type_with,
    parse_newtype_call, parse_rbs_inline_sig, parse_sorbet_sig_call, parse_struct_call,
    parse_tagged_enum_call,
};
use crate::type_defs::{NewtypeSpec, ParsedMethodSig, StructSpec, TaggedEnumSpec};
use crate::types::{is_camel, is_helper_name, is_rust_kw, is_semver, is_snake, ScalarType, Type};
use r2r_laws::FieldBounds;
use ruby_prism::Visit;
use std::collections::{BTreeMap, HashSet};

const BANNED_META_CALLS: &[&str] = &[
    "eval", "instance_eval", "class_eval", "module_eval", "define_method",
    "define_singleton_method", "method_missing", "send", "public_send", "__send__",
    "const_set", "const_get", "remove_const", "remove_method", "undef_method",
    "alias_method", "extend", "include", "prepend", "instance_variable_set",
    "class_variable_set",
];

fn err_loc(path: &str, source: &str, loc: &ruby_prism::Location<'_>, code: &str, msg: impl Into<String>) -> CompileError {
    let (s, e) = loc_byte_range(source, loc);
    Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
}

struct BanVisitor<'a> { path: &'a str, source: &'a str, error: Option<CompileError> }
impl<'a> BanVisitor<'a> {
    fn fail(&mut self, loc: &ruby_prism::Location<'_>, msg: impl Into<String>) {
        if self.error.is_none() {
            self.error = Some(err_loc(self.path, self.source, loc, "E-LAWS-FORBIDDEN", msg));
        }
    }
}
impl<'a, 'pr> Visit<'pr> for BanVisitor<'a> {
    fn visit_class_node(&mut self, node: &ruby_prism::ClassNode<'pr>) {
        self.fail(&node.location(), "`class` is forbidden in `laws` units; use `struct :Name`, `enum :Name`, `newtype :Name`, and typed `def` functions");
    }
    fn visit_singleton_class_node(&mut self, node: &ruby_prism::SingletonClassNode<'pr>) {
        self.fail(&node.location(), "singleton `class <<` is forbidden in `laws` units; use pure typed `def` functions");
    }
    fn visit_module_node(&mut self, node: &ruby_prism::ModuleNode<'pr>) {
        self.fail(&node.location(), "`module` is forbidden in `laws` units; declare types and typed `def`s directly inside `laws \"name\" do ... end`");
    }
    fn visit_def_node(&mut self, node: &ruby_prism::DefNode<'pr>) {
        if node.name().as_slice() == b"method_missing" {
            self.fail(&node.location(), "defining `method_missing` is forbidden in `laws` units (no dynamic dispatch or metaprogramming)");
            return;
        }
        ruby_prism::visit_def_node(self, node);
    }
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        let name = String::from_utf8_lossy(node.name().as_slice());
        if BANNED_META_CALLS.contains(&name.as_ref()) {
            self.fail(&node.location(), format!("metaprogramming call `{name}` is forbidden in `laws` units (no classes, modules, or metaprogramming)"));
            return;
        }
        ruby_prism::visit_call_node(self, node);
    }
}

struct TypeEnv { structs: Vec<StructSpec>, tagged_enums: Vec<TaggedEnumSpec>, newtypes: Vec<NewtypeSpec> }
impl TypeEnv {
    fn resolve(&self, name: &str) -> Option<Type> {
        if let Some(nt) = self.newtypes.iter().find(|n| n.name == name) { return Some(nt.ty()); }
        if self.tagged_enums.iter().any(|e| e.name == name) { return Some(Type::tagged_enum(name)); }
        if self.structs.iter().any(|s| s.name == name) { return Some(Type::Struct(name.to_string())); }
        None
    }
    fn normalize(&self, ty: Type) -> Type {
        normalize_type_with(ty, &|n| self.resolve(n))
    }
}

struct RawFn<'pr> {
    name: String, params: Vec<(String, Type)>, returns: Type, doc: Vec<String>, line: usize,
    def_node: ruby_prism::DefNode<'pr>,
}
struct RawLaw<'pr> {
    name: String, line: usize, params: Vec<LawParamIr>, forall_struct: Option<(String, String)>,
    cases: u32, is_property: bool, block: ruby_prism::BlockNode<'pr>,
}

/// Parse, typecheck, and lower a `laws "unit" do ... end` Ruby source into [`LawsUnitIr`].
pub fn read_laws_unit(path: &str, source: &str) -> Result<LawsUnitIr, CompileError> {
    let (parsed, index) = parse_source(path, source)?;
    let mut ban = BanVisitor { path, source, error: None };
    ban.visit(&parsed.node());
    if let Some(err) = ban.error { return Err(err); }
    let Some(program) = parsed.node().as_program_node() else {
        return Err(CompileError::new("expected Ruby program root"));
    };
    let top: Vec<_> = program.statements().body().iter().collect();
    if top.len() != 1 {
        return Err(err_loc(path, source, &program.location(), "E-LAWS-ROOT", "expected a single top-level `laws \"name\" do ... end` block"));
    }
    let Some(root_call) = top[0].as_call_node() else {
        return Err(err_loc(path, source, &top[0].location(), "E-LAWS-ROOT", "expected a top-level `laws \"name\" do ... end` call"));
    };
    let root = DslCall::from_call(&root_call, &index, path, source)?;
    if root.name != "laws" || root.pos.len() != 1 {
        return Err(err_loc(path, source, &root.loc, "E-LAWS-ROOT", "expected `laws \"unit_name\" do ... end`"));
    }
    let Some(unit_name) = as_symbol_or_string(&root.pos[0]).filter(|s| is_valid_unit_name(s)) else {
        return Err(err_loc(path, source, &root.pos[0].location(), "E-LAWS-ROOT", "`laws` unit name must be a non-empty identifier starting with a letter"));
    };
    let mut version = "0.1.0".to_string();
    for (k, kloc, val) in &root.kw {
        if k == "version" { version = parse_version_val(path, source, val)?; }
        else { return Err(err_loc(path, source, kloc, "E-LAWS-ROOT", format!("unknown `laws` option `{k}:`; supported: `version:`"))); }
    }
    let Some(root_block) = root.block.as_ref() else {
        return Err(err_loc(path, source, &root.loc, "E-LAWS-ROOT", "`laws` requires a `do ... end` block"));
    };
    let body_nodes: Vec<_> = root_block.body().and_then(|b| b.as_statements_node()).map(|s| s.body().iter().collect()).unwrap_or_default();
    let types = collect_types(path, source, &body_nodes)?;
    let (raw_fns, raw_laws) = collect_decls(path, source, &index, &body_nodes, &types, &mut version)?;
    let (fns, laws) = lower_all_bodies(path, source, &types, raw_fns, raw_laws)?;
    Ok(LawsUnitIr {
        crate_name: crate_ident(&unit_name), name: unit_name, version, source_path: path.to_string(),
        structs: types.structs, tagged_enums: types.tagged_enums, newtypes: types.newtypes, fns, laws,
    })
}

fn is_valid_unit_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn parse_version_val(path: &str, source: &str, val: &ruby_prism::Node<'_>) -> Result<String, CompileError> {
    let Some(v) = as_string(val).filter(|s| is_semver(s)) else {
        return Err(err_loc(path, source, &val.location(), "E-LAWS-SET", "`version` must be a valid semver string like \"0.1.0\""));
    };
    Ok(v)
}

fn collect_types(path: &str, source: &str, nodes: &[ruby_prism::Node<'_>]) -> Result<TypeEnv, CompileError> {
    let mut env = TypeEnv { structs: Vec::new(), tagged_enums: Vec::new(), newtypes: Vec::new() };
    let mut names = HashSet::new();
    for node in nodes {
        let Some(call) = node.as_call_node().filter(|c| c.receiver().is_none()) else { continue };
        match call.name().as_slice() {
            b"struct" => {
                let spec = parse_struct_call(path, source, &call, |n| env.resolve(n))?;
                if !names.insert(spec.name.clone()) { return Err(err_loc(path, source, &call.location(), "E-TYPEDEF", format!("duplicate type `{}`", spec.name))); }
                env.structs.push(spec);
            }
            b"enum" => {
                let spec = parse_tagged_enum_call(path, source, &call)?;
                if !names.insert(spec.name.clone()) { return Err(err_loc(path, source, &call.location(), "E-TYPEDEF", format!("duplicate type `{}`", spec.name))); }
                env.tagged_enums.push(spec);
            }
            b"newtype" => {
                let spec = parse_newtype_call(path, source, &call)?;
                if !names.insert(spec.name.clone()) { return Err(err_loc(path, source, &call.location(), "E-TYPEDEF", format!("duplicate type `{}`", spec.name))); }
                env.newtypes.push(spec);
            }
            _ => {}
        }
    }
    let resolve_map: BTreeMap<String, Type> = env
        .structs
        .iter()
        .map(|s| (s.name.clone(), Type::Struct(s.name.clone())))
        .chain(env.tagged_enums.iter().map(|e| (e.name.clone(), Type::tagged_enum(&e.name))))
        .chain(env.newtypes.iter().map(|n| (n.name.clone(), n.ty())))
        .collect();
    let resolve_fn = |n: &str| resolve_map.get(n).cloned();
    for st in &mut env.structs {
        for (_, ty) in &mut st.fields {
            let prev = std::mem::replace(ty, Type::Unit);
            *ty = normalize_type_with(prev, &resolve_fn);
        }
    }
    for en in &mut env.tagged_enums {
        normalize_tagged_enum_spec(en, &resolve_fn);
    }
    Ok(env)
}

fn collect_decls<'pr>(
    path: &str, source: &str, index: &LineIndex, nodes: &[ruby_prism::Node<'pr>],
    types: &TypeEnv, version: &mut String,
) -> Result<(Vec<RawFn<'pr>>, Vec<RawLaw<'pr>>), CompileError> {
    let mut pending_sig: Option<(ParsedMethodSig, ruby_prism::Location<'pr>)> = None;
    let mut raw_fns = Vec::new();
    let mut raw_laws = Vec::new();
    let (mut fn_names, mut law_names) = (HashSet::new(), HashSet::new());
    for node in nodes {
        if let Some(def_node) = node.as_def_node() {
            let rf = parse_def_header(path, source, index, def_node, pending_sig.take().map(|(s, _)| s), types)?;
            if !fn_names.insert(rf.name.clone()) {
                return Err(err_loc(path, source, &rf.def_node.location(), "E-LAWS-FN", format!("duplicate function `{}`", rf.name)));
            }
            raw_fns.push(rf);
            continue;
        }
        if let Some((_, sloc)) = pending_sig.take() {
            return Err(err_loc(path, source, &sloc, "E-METHOD-SIG", "dangling `sig` block must immediately precede a `def`"));
        }
        let Some(call) = node.as_call_node().filter(|c| c.receiver().is_none()) else {
            return Err(err_loc(path, source, &node.location(), "E-LAWS-STMT", "expected `set`, `struct`, `enum`, `newtype`, `sig`, `def`, or `law` inside `laws` block"));
        };
        match call.name().as_slice() {
            b"struct" | b"enum" | b"newtype" => {}
            b"set" => parse_set_directive(path, source, index, &call, version)?,
            b"sig" => pending_sig = Some((parse_sorbet_sig_call(path, source, &call, &|n| types.resolve(n))?, call.location())),
            b"law" => {
                let rl = parse_law_decl(path, source, index, &call, types)?;
                if !law_names.insert(rl.name.clone()) {
                    return Err(err_loc(path, source, &call.location(), "E-LAWS-LAW", format!("duplicate law `{}`", rl.name)));
                }
                raw_laws.push(rl);
            }
            other => {
                let name = String::from_utf8_lossy(other);
                return Err(err_loc(path, source, &call.location(), "E-LAWS-STMT", format!("unknown directive `{name}` inside `laws` block")));
            }
        }
    }
    if let Some((_, sloc)) = pending_sig {
        return Err(err_loc(path, source, &sloc, "E-METHOD-SIG", "dangling `sig` block at end of `laws` unit without a following `def`"));
    }
    Ok((raw_fns, raw_laws))
}

fn parse_set_directive(path: &str, source: &str, index: &LineIndex, call: &ruby_prism::CallNode<'_>, version: &mut String) -> Result<(), CompileError> {
    let dsl = DslCall::from_call(call, index, path, source)?;
    if dsl.block.is_some() || !dsl.kw.is_empty() || dsl.pos.len() != 2 {
        return Err(err_loc(path, source, &dsl.loc, "E-LAWS-SET", "`set` expects two arguments: `set :version, \"0.1.0\"` or `set :rust, :none`"));
    }
    match as_symbol_or_string(&dsl.pos[0]).as_deref() {
        Some("version") => *version = parse_version_val(path, source, &dsl.pos[1])?,
        Some("rust") if as_symbol_or_string(&dsl.pos[1]).as_deref() == Some("none") => {}
        Some("rust") => return Err(err_loc(path, source, &dsl.pos[1].location(), "E-LAWS-SET", "`laws` units allow only `set :rust, :none`")),
        Some(k) => return Err(err_loc(path, source, &dsl.pos[0].location(), "E-LAWS-SET", format!("unknown `set` key `:{k}`; supported: `:version`, `:rust`"))),
        None => return Err(err_loc(path, source, &dsl.pos[0].location(), "E-LAWS-SET", "`set` key must be a symbol or string")),
    }
    Ok(())
}

fn extract_rbs_or_spaced_rbs(path: &str, source: &str, def_start: usize, types: &TypeEnv) -> Result<(Vec<String>, Option<ParsedMethodSig>), CompileError> {
    let resolve = |n: &str| types.resolve(n);
    let (mut doc, mut rbs) = extract_leading_doc_and_rbs(path, source, def_start, &resolve)?;
    if rbs.is_some() { return Ok((doc, rbs)); }
    let def_line = source[..def_start.min(source.len())].matches('\n').count();
    let mut kept = Vec::with_capacity(doc.len());
    for line_text in doc.drain(..) {
        if let Some(rest) = line_text.trim_start().strip_prefix(':') {
            if rbs.is_some() {
                return Err(Diagnostic::bad(path, source, def_start, def_start, "E-METHOD-SIG", "multiple RBS signatures above one `def`", None, std::iter::empty::<&str>()));
            }
            let approx_line = def_line.saturating_sub(kept.len()).max(1);
            rbs = Some(parse_rbs_inline_sig(path, source, approx_line, rest.trim(), &resolve)?);
        } else {
            kept.push(line_text);
        }
    }
    Ok((kept, rbs))
}

fn parse_def_header<'pr>(
    path: &str, source: &str, index: &LineIndex, def_node: ruby_prism::DefNode<'pr>,
    sorbet_sig: Option<ParsedMethodSig>, types: &TypeEnv,
) -> Result<RawFn<'pr>, CompileError> {
    if def_node.receiver().is_some() {
        return Err(err_loc(path, source, &def_node.location(), "E-LAWS-FN", "singleton `def self.name` is not supported in `laws` units"));
    }
    let name = String::from_utf8_lossy(def_node.name().as_slice()).into_owned();
    if !is_helper_name(&name) || is_rust_kw(&name) {
        return Err(err_loc(path, source, &def_node.location(), "E-LAWS-FN", format!("function name `{name}` must be snake_case and not a Rust keyword")));
    }
    let param_names = extract_def_params(path, source, &def_node)?;
    let (def_start, _) = loc_byte_range(source, &def_node.location());
    let line = index.line_col(source, def_start).0;
    let (doc, rbs_sig) = extract_rbs_or_spaced_rbs(path, source, def_start, types)?;
    let sig = match (sorbet_sig, rbs_sig) {
        (Some(_), Some(_)) => return Err(err_loc(path, source, &def_node.location(), "E-METHOD-SIG", format!("function `{name}` cannot have both Sorbet `sig` and RBS `# :` signature"))),
        (Some(s), None) | (None, Some(s)) => s,
        (None, None) => return Err(err_loc(path, source, &def_node.location(), "E-METHOD-SIG", format!("untyped `def {name}` in `laws` unit; annotate with RBS `# : (i64, i64) -> i64` or Sorbet `sig {{ params(...).returns(...) }}`"))),
    };
    if sig.params.len() != param_names.len() {
        return Err(err_loc(path, source, &def_node.location(), "E-METHOD-SIG", format!("signature for `{name}` declares {} param(s), but `def` has {}", sig.params.len(), param_names.len())));
    }
    let mut typed_params = Vec::with_capacity(param_names.len());
    for (pname, (sig_pname, pty)) in param_names.into_iter().zip(sig.params.into_iter()) {
        if let Some(sp) = sig_pname.filter(|s| s != &pname) {
            return Err(err_loc(path, source, &def_node.location(), "E-METHOD-SIG", format!("signature param `{sp}` does not match `def {name}` parameter `{pname}`")));
        }
        typed_params.push((pname, types.normalize(pty)));
    }
    let returns = sig.returns.map(|t| types.normalize(t)).unwrap_or(Type::Unit);
    Ok(RawFn { name, params: typed_params, returns, doc, line, def_node })
}

fn extract_def_params(path: &str, source: &str, def_node: &ruby_prism::DefNode<'_>) -> Result<Vec<String>, CompileError> {
    let Some(plist) = def_node.parameters() else { return Ok(Vec::new()) };
    if !plist.optionals().is_empty() || plist.rest().is_some() || !plist.posts().is_empty()
        || !plist.keywords().is_empty() || plist.keyword_rest().is_some() || plist.block().is_some()
    {
        return Err(err_loc(path, source, &plist.location(), "E-LAWS-FN", "only plain required positional parameters are supported in `laws` functions"));
    }
    let mut names = Vec::new();
    for p in plist.requireds().iter() {
        let Some(req) = p.as_required_parameter_node() else {
            return Err(err_loc(path, source, &p.location(), "E-LAWS-FN", "unsupported parameter destructuring"));
        };
        let pname = String::from_utf8_lossy(req.name().as_slice()).into_owned();
        if !is_snake(&pname) { return Err(err_loc(path, source, &req.location(), "E-LAWS-FN", format!("parameter `{pname}` must be snake_case"))); }
        names.push(pname);
    }
    Ok(names)
}

fn parse_law_decl<'pr>(path: &str, source: &str, index: &LineIndex, call: &ruby_prism::CallNode<'pr>, types: &TypeEnv) -> Result<RawLaw<'pr>, CompileError> {
    let dsl = DslCall::from_call(call, index, path, source)?;
    if dsl.pos.len() != 1 {
        return Err(err_loc(path, source, &dsl.loc, "E-LAWS-LAW", "`law` expects one name argument"));
    }
    let Some(name) = as_symbol_or_string(&dsl.pos[0]).filter(|n| is_snake(n) && !is_rust_kw(n)) else {
        return Err(err_loc(path, source, &dsl.pos[0].location(), "E-LAWS-LAW", "`law` name must be a snake_case symbol or string"));
    };
    let Some(block) = dsl.block else {
        return Err(err_loc(path, source, &dsl.loc, "E-LAWS-LAW", format!("law `{name}` requires a `do ... end` block")));
    };
    let line = index.line_col(source, loc_byte_range(source, &dsl.loc).0).0;
    let (mut cases_opt, mut params, mut forall_struct, mut is_property) = (None, Vec::new(), None, false);
    for (k, kloc, val) in &dsl.kw {
        match k.as_str() {
            "cases" => {
                cases_opt = Some(as_i64(val).and_then(|v| (v > 0).then(|| u32::try_from(v).ok()).flatten())
                    .ok_or_else(|| err_loc(path, source, &val.location(), "E-LAWS-LAW", "`cases:` must be a positive integer (> 0)"))?);
            }
            "forall" => {
                is_property = true;
                if let Some(hash) = val.as_hash_node() {
                    params = parse_forall_hash(path, source, &hash, types)?;
                } else if let Some(sname) = as_symbol_or_string(val) {
                    let Some(spec) = types.structs.iter().find(|s| s.name == sname) else {
                        return Err(err_loc(path, source, &val.location(), "E-LAWS-LAW", format!("unknown struct `{sname}` in `forall:`")));
                    };
                    let pname = extract_single_block_param(&block).unwrap_or_else(|| to_snake_case(&spec.name));
                    forall_struct = Some((pname, spec.name.clone()));
                    params = spec.fields.iter().map(|(f, t)| LawParamIr { name: f.clone(), ty: t.clone(), bounds: FieldBounds::default() }).collect();
                } else {
                    return Err(err_loc(path, source, &val.location(), "E-LAWS-LAW", "`forall:` must be a hash `{ a: :i64 }` or struct name `:StructName`"));
                }
            }
            _ => return Err(err_loc(path, source, kloc, "E-LAWS-LAW", format!("unknown `law` option `{k}:`; supported: `forall:`, `cases:`"))),
        }
    }
    let cases = if is_property { cases_opt.unwrap_or(100) } else { cases_opt.unwrap_or(1) };
    Ok(RawLaw { name, line, params, forall_struct, cases, is_property, block })
}

fn extract_single_block_param(block: &ruby_prism::BlockNode<'_>) -> Option<String> {
    let reqs: Vec<_> = block.parameters()?.as_block_parameters_node()?.parameters()?.requireds().iter().collect();
    (reqs.len() == 1).then(|| reqs[0].as_required_parameter_node().map(|r| String::from_utf8_lossy(r.name().as_slice()).into_owned())).flatten()
}

fn parse_forall_hash(path: &str, source: &str, hash: &ruby_prism::HashNode<'_>, types: &TypeEnv) -> Result<Vec<LawParamIr>, CompileError> {
    let (mut out, mut seen) = (Vec::new(), HashSet::new());
    for el in hash.elements().iter() {
        let Some(assoc) = el.as_assoc_node() else { return Err(err_loc(path, source, &el.location(), "E-LAWS-LAW", "`forall:` hash cannot contain splats")); };
        let Some(pname) = as_symbol_or_string(&assoc.key()).filter(|n| is_snake(n) && !is_rust_kw(n)) else {
            return Err(err_loc(path, source, &assoc.key().location(), "E-LAWS-LAW", "`forall:` parameter name must be snake_case"));
        };
        if !seen.insert(pname.clone()) { return Err(err_loc(path, source, &assoc.key().location(), "E-LAWS-LAW", format!("duplicate `forall:` parameter `{pname}`"))); }
        let (ty, bounds) = if let Some(inner) = assoc.value().as_hash_node() {
            parse_bounded_param(path, source, &inner, types)?
        } else {
            (parse_law_type_node(path, source, &assoc.value(), types)?, FieldBounds::default())
        };
        out.push(LawParamIr { name: pname, ty, bounds });
    }
    if out.is_empty() { return Err(err_loc(path, source, &hash.location(), "E-LAWS-LAW", "`forall:` hash must declare at least one parameter")); }
    Ok(out)
}

fn parse_bounded_param(path: &str, source: &str, hash: &ruby_prism::HashNode<'_>, types: &TypeEnv) -> Result<(Type, FieldBounds), CompileError> {
    let (mut ty_opt, mut bounds) = (None, FieldBounds::default());
    for el in hash.elements().iter() {
        let Some(assoc) = el.as_assoc_node() else { return Err(err_loc(path, source, &el.location(), "E-LAWS-LAW", "parameter spec cannot contain splats")); };
        let Some(k) = as_symbol_or_string(&assoc.key()) else { return Err(err_loc(path, source, &assoc.key().location(), "E-LAWS-LAW", "parameter spec key must be a symbol or string")); };
        let v = assoc.value();
        match k.as_str() {
            "type" => ty_opt = Some(parse_law_type_node(path, source, &v, types)?),
            "min" => if let Some(i) = as_i64(&v) { bounds.min = Some(i); bounds.min_f64 = Some(i as f64); }
                else if let Some(f) = as_f64(&v) { bounds.min_f64 = Some(f); }
                else { return Err(err_loc(path, source, &v.location(), "E-LAWS-LAW", "`min:` must be numeric")); },
            "max" => if let Some(i) = as_i64(&v) { bounds.max = Some(i); bounds.max_f64 = Some(i as f64); }
                else if let Some(f) = as_f64(&v) { bounds.max_f64 = Some(f); }
                else { return Err(err_loc(path, source, &v.location(), "E-LAWS-LAW", "`max:` must be numeric")); },
            "min_length" | "min_len" => bounds.min_len = Some(as_i64(&v).and_then(|n| usize::try_from(n).ok()).ok_or_else(|| err_loc(path, source, &v.location(), "E-LAWS-LAW", "`min_length:` must be >= 0"))?),
            "max_length" | "max_len" => bounds.max_len = Some(as_i64(&v).and_then(|n| usize::try_from(n).ok()).ok_or_else(|| err_loc(path, source, &v.location(), "E-LAWS-LAW", "`max_length:` must be >= 0"))?),
            _ => return Err(err_loc(path, source, &assoc.key().location(), "E-LAWS-LAW", format!("unknown `forall:` bound `{k}:`"))),
        }
    }
    let ty = ty_opt.ok_or_else(|| err_loc(path, source, &hash.location(), "E-LAWS-LAW", "bounded `forall:` spec requires `type:`"))?;
    if let (Some(lo), Some(hi)) = (bounds.min, bounds.max) { if lo > hi { return Err(err_loc(path, source, &hash.location(), "E-LAWS-LAW", format!("`forall:` `min` ({lo}) must be <= `max` ({hi})"))); } }
    if !matches!(ty, Type::Scalar(ScalarType::F64)) { bounds.min_f64 = None; bounds.max_f64 = None; }
    Ok((ty, bounds))
}

fn parse_law_type_node(path: &str, source: &str, node: &ruby_prism::Node<'_>, types: &TypeEnv) -> Result<Type, CompileError> {
    if let Some(arr) = node.as_array_node() {
        let elems: Vec<_> = arr.elements().iter().collect();
        if elems.len() != 1 { return Err(err_loc(path, source, &node.location(), "E-LAWS-LAW", "array type shorthand expects one element type, e.g. `[:i64]`")); }
        return Ok(Type::list(parse_law_type_node(path, source, &elems[0], types)?));
    }
    let Some(raw) = as_symbol_or_string(node) else { return Err(err_loc(path, source, &node.location(), "E-LAWS-LAW", "expected a type symbol or string in `forall:`")); };
    if let Some(ty) = Type::from_dsl(&raw).or_else(|| types.resolve(&raw)) { return Ok(ty); }
    if is_camel(&raw) && !is_rust_kw(&raw) { return Err(err_loc(path, source, &node.location(), "E-LAWS-LAW", format!("unknown struct/type `{raw}` in `forall:`"))); }
    Err(err_loc(path, source, &node.location(), "E-LAWS-LAW", format!("unsupported type `{raw}` in `forall:`")))
}

fn lower_all_bodies<'pr>(path: &str, source: &str, types: &TypeEnv, raw_fns: Vec<RawFn<'pr>>, raw_laws: Vec<RawLaw<'pr>>) -> Result<(Vec<LawsFnIr>, Vec<LawsLawIr>), CompileError> {
    let structs_map: BTreeMap<_, _> = types.structs.iter().map(|s| (s.name.clone(), s.fields.clone())).collect();
    let enums_map: BTreeMap<_, _> = types.tagged_enums.iter().map(|e| (e.name.clone(), e.clone())).collect();
    let newtypes_map: BTreeMap<_, _> = types.newtypes.iter().map(|n| (n.name.clone(), n.clone())).collect();
    let mut helpers: BTreeMap<String, HelperSig> = raw_fns.iter()
        .map(|f| (f.name.clone(), HelperSig::new(f.params.iter().map(|(_, t)| t.clone()).collect(), f.returns.clone()))).collect();
    let mut lowered_fns = Vec::new();
    for _ in 0..raw_fns.len().saturating_add(1).max(1) {
        let (mut changed, mut pass_out) = (false, Vec::with_capacity(raw_fns.len()));
        for rf in &raw_fns {
            let Some(stmts) = rf.def_node.body().and_then(|b| b.as_statements_node()) else {
                return Err(err_loc(path, source, &rf.def_node.location(), "E-LAWS-FN", format!("empty function body in `def {}`", rf.name)));
            };
            let cfg = BodyConfig::new(path, source, &NoopExtension)
                .with_params(rf.params.clone()).with_expected_return(rf.returns.clone())
                .with_helpers(helpers.clone()).with_structs(structs_map.clone())
                .with_tagged_enums(enums_map.clone()).with_newtypes(newtypes_map.clone());
            let lowered = BodyCompiler::new(cfg).compile_statements(&stmts)?;
            if let Some(sig) = helpers.get_mut(&rf.name) {
                if lowered.fallible && !sig.fallible { sig.fallible = true; changed = true; }
            }
            let mut fn_ir = LawsFnIr {
                name: rf.name.clone(), rust_name: fn_rust_ident(&rf.name), params: rf.params.clone(),
                returns: rf.returns.clone(), doc: rf.doc.clone(), line: rf.line, body_code: lowered.code,
                fallible: lowered.fallible, checked_ops: lowered.checked_ops, regexes: lowered.regexes,
                used_helpers: lowered.used_helpers, stdlib_runtime: lowered.stdlib_runtime,
                eligibility: AnnealEligibility::V1Scalar,
            };
            fn_ir.eligibility = classify_fn(&fn_ir, &types.structs);
            pass_out.push(fn_ir);
        }
        lowered_fns = pass_out;
        if !changed { break; }
    }
    propagate_eligibility(&mut lowered_fns);
    let mut lowered_laws = Vec::with_capacity(raw_laws.len());
    for rl in raw_laws {
        let block_params = match &rl.forall_struct {
            Some((p, s)) => vec![(p.clone(), Type::Struct(s.clone()))],
            None => rl.params.iter().map(|p| (p.name.clone(), p.ty.clone())).collect(),
        };
        let cfg = BodyConfig::new(path, source, &NoopExtension)
            .with_params(block_params).with_expected_return(Type::bool())
            .with_helpers(helpers.clone()).with_structs(structs_map.clone())
            .with_tagged_enums(enums_map.clone()).with_newtypes(newtypes_map.clone());
        let lowered = BodyCompiler::new(cfg).compile_block(&rl.block)?;
        lowered_laws.push(LawsLawIr {
            name: rl.name, line: rl.line, params: rl.params, forall_struct: rl.forall_struct,
            cases: rl.cases, is_property: rl.is_property, body_code: lowered.code,
            fallible: lowered.fallible, checked_ops: lowered.checked_ops, regexes: lowered.regexes,
            used_helpers: lowered.used_helpers, stdlib_runtime: lowered.stdlib_runtime,
        });
    }
    Ok((lowered_fns, lowered_laws))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::type_defs::EnumPayload;

    #[test]
    fn laws_enum_forward_ref_and_optional_field_normalize() {
        let src = r#"
laws "exprs", version: "0.1.0" do
  enum :Expr do
    variant :Unary, op: :UnaryOp
    variant :ListOp, [:UnaryOp]
    variant :MaybeOp, :"UnaryOp?"
  end
  enum :UnaryOp do
    variant :Neg
  end
  struct :Holder do
    field :op, :UnaryOp, optional: true
  end
end
"#;
        let ir = read_laws_unit("exprs.rbst", src).expect("read laws unit");
        let expr = ir.tagged_enums.iter().find(|e| e.name == "Expr").unwrap();
        assert_eq!(expr.variants[0].payload, EnumPayload::Struct(vec![("op".into(), Type::tagged_enum("UnaryOp"))]));
        assert_eq!(expr.variants[1].payload, EnumPayload::Tuple(vec![Type::list(Type::tagged_enum("UnaryOp"))]));
        assert_eq!(expr.variants[2].payload, EnumPayload::Tuple(vec![Type::opt(Type::tagged_enum("UnaryOp"))]));
        let holder = ir.structs.iter().find(|s| s.name == "Holder").unwrap();
        assert_eq!(holder.fields[0].1, Type::opt(Type::tagged_enum("UnaryOp")));
    }
}
