//! Struct-method and module-function wiring: inference seeding, helper fallibility
//! fixpoint, and regex remapping for lowered method bodies.

use crate::lang2::Lang2Decls;
use crate::reader::{
    intern_regex, replace_ident_tokens, BodyKind, PendingCommand, PendingHelper, PendingLaw, Reader,
};
use crate::schema::RegexSpec;
use crate::sql::{ClapBodyExt, SqlSurface};
use r2r_core::body::infer::{
    collect_probe_calls_from_block, lower_modules_and_methods, InferredCallSite,
    LoweredMethodsOutput, SharedBodyEnv,
};
use r2r_core::body::struct_methods::{MethodCompileCtx, MethodKind};
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::prism_util::{as_string, loc_byte_range, DslCall, ParsedFile};
use r2r_core::type_defs::{LoweredMethod, ModuleSpec, StructImplSpec};
use r2r_core::types::Type;
use r2r_core::{ExternSig, HelperSig};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// One typed caller body used to seed struct/module method inference or helper fallibility.
pub(crate) struct ProbeBody<'p, 'a> {
    pub name: Option<String>,
    pub unit_idx: usize,
    pub params: Vec<(String, Type)>,
    pub returns: Type,
    pub block: &'p ruby_prism::BlockNode<'a>,
}

/// Lowered methods plus the compile context that dispatches calls to them.
pub(crate) struct MethodsWiring {
    pub modules: Vec<ModuleSpec>,
    pub struct_impls: Vec<StructImplSpec>,
    pub ctx: MethodCompileCtx,
    pub uses_http_client: bool,
}

/// Build typed probe bodies from pending helpers, commands, and laws.
pub(crate) fn probes_from<'p, 'a>(
    helpers: &'p [PendingHelper<'a>],
    commands: &'p [PendingCommand<'a>],
    laws: &'p [PendingLaw<'a>],
) -> Vec<ProbeBody<'p, 'a>> {
    let mut out = Vec::new();
    for h in helpers {
        let mut params = h.params.clone();
        for k in &h.kw {
            params.push((k.name.clone(), k.ty.clone()));
        }
        out.push(ProbeBody {
            name: Some(h.name.clone()),
            unit_idx: h.unit_idx,
            params,
            returns: h.returns.clone(),
            block: &h.block,
        });
    }
    for c in commands {
        out.push(ProbeBody {
            name: None,
            unit_idx: c.unit_idx,
            params: c.param_types.clone(),
            returns: Type::string(),
            block: &c.block,
        });
    }
    for l in laws {
        let params = l
            .params
            .iter()
            .map(|f| (f.name.clone(), f.ty.clone()))
            .collect();
        out.push(ProbeBody {
            name: None,
            unit_idx: l.unit_idx,
            params,
            returns: Type::bool(),
            block: &l.block,
        });
    }
    out
}

fn ctx_from(
    out: &LoweredMethodsOutput,
    known_structs: &BTreeSet<(String, String)>,
    known_modules: &BTreeSet<(String, String)>,
) -> MethodCompileCtx {
    MethodCompileCtx {
        kind: MethodKind::None,
        infer_probe: false,
        struct_method_sigs: out.struct_method_sigs.clone(),
        module_fns: out.module_sigs.clone(),
        known_struct_methods: known_structs.clone(),
        known_module_fns: known_modules.clone(),
    }
}

fn remap_method(m: &mut LoweredMethod, global: &mut Vec<RegexSpec>) {
    if m.regexes.is_empty() {
        return;
    }
    let mut mapping: HashMap<String, String> = HashMap::new();
    let mut updated = Vec::with_capacity(m.regexes.len());
    for (local_id, pattern) in &m.regexes {
        let global_id = intern_regex(global, pattern.clone(), false);
        mapping.insert(local_id.clone(), global_id.clone());
        updated.push((global_id, pattern.clone()));
    }
    m.body_code = replace_ident_tokens(&m.body_code, &mapping);
    m.regexes = updated;
}

impl<'a> Reader<'a> {
    /// Build probe bodies and wire all module/struct methods; a no-op when no methods are declared.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn wire_all(
        &self,
        parsed_units: &'a [ParsedFile<'a>],
        structs: &BTreeMap<String, Vec<(String, Type)>>,
        lang2: &Lang2Decls,
        helpers: &[PendingHelper<'a>],
        commands: &[PendingCommand<'a>],
        laws: &[PendingLaw<'a>],
        helper_sigs: &mut BTreeMap<String, HelperSig>,
        externs: &BTreeMap<String, ExternSig>,
        embedded: &BTreeMap<String, String>,
        sql: Option<&SqlSurface>,
        regexes: &mut Vec<RegexSpec>,
    ) -> Result<MethodsWiring, CompileError> {
        if lang2.parsed_modules.is_empty() && lang2.struct_methods.is_empty() {
            return Ok(MethodsWiring {
                modules: Vec::new(),
                struct_impls: Vec::new(),
                ctx: MethodCompileCtx::default(),
                uses_http_client: false,
            });
        }
        let probes = probes_from(helpers, commands, laws);
        self.wire_methods(
            parsed_units,
            structs,
            lang2,
            &probes,
            helper_sigs,
            externs,
            embedded,
            sql,
            regexes,
        )
    }

    /// Seed inference from typed callers, lower every module/struct method, and converge helper fallibility.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn wire_methods(
        &self,
        parsed_units: &'a [ParsedFile<'a>],
        structs: &BTreeMap<String, Vec<(String, Type)>>,
        lang2: &Lang2Decls,
        probes: &[ProbeBody<'_, 'a>],
        helper_sigs: &mut BTreeMap<String, HelperSig>,
        externs: &BTreeMap<String, ExternSig>,
        embedded: &BTreeMap<String, String>,
        sql: Option<&SqlSurface>,
        regexes: &mut Vec<RegexSpec>,
    ) -> Result<MethodsWiring, CompileError> {
        let tagged = lang2.tagged_enum_map();
        let newtypes = lang2.newtype_map();
        let known_structs = lang2.known_struct_methods();
        let known_modules = lang2.known_module_fns();
        let units: Vec<(String, String)> = parsed_units
            .iter()
            .map(|u| (u.path.clone(), u.source.to_string()))
            .collect();
        let base_ctx = MethodCompileCtx {
            known_struct_methods: known_structs.clone(),
            known_module_fns: known_modules.clone(),
            ..Default::default()
        };
        let mut seeds: Vec<InferredCallSite> = Vec::new();
        {
            let ext = ClapBodyExt::new(sql, false, true);
            let env = SharedBodyEnv::new(
                structs,
                &tagged,
                &newtypes,
                &*helper_sigs,
                externs,
                embedded,
                &ext,
            );
            for p in probes {
                let pf = &parsed_units[p.unit_idx];
                if let Ok(mut sites) = collect_probe_calls_from_block(
                    &env,
                    pf.path.as_str(),
                    pf.source,
                    p.params.clone(),
                    base_ctx.clone(),
                    p.block,
                ) {
                    seeds.append(&mut sites);
                }
            }
        }
        let lower = |sigs: &BTreeMap<String, HelperSig>,
                     seeds: &[InferredCallSite]|
         -> Result<(LoweredMethodsOutput, bool), CompileError> {
            let ext = ClapBodyExt::new(sql, false, true);
            let env = SharedBodyEnv::new(structs, &tagged, &newtypes, sigs, externs, embedded, &ext);
            let lowered = lower_modules_and_methods(
                &env,
                &units,
                &lang2.parsed_modules,
                &lang2.struct_methods,
                seeds,
            )?;
            Ok((lowered, ext.uses_http_client()))
        };
        let (mut out, mut uses_http_client) = lower(&*helper_sigs, &seeds)?;
        let mut ctx = ctx_from(&out, &known_structs, &known_modules);
        {
            let ext = ClapBodyExt::new(sql, false, true);
            let env = SharedBodyEnv::new(
                structs,
                &tagged,
                &newtypes,
                &*helper_sigs,
                externs,
                embedded,
                &ext,
            );
            let mut more: Vec<InferredCallSite> = Vec::new();
            for p in probes {
                let pf = &parsed_units[p.unit_idx];
                if let Ok(mut sites) = collect_probe_calls_from_block(
                    &env,
                    pf.path.as_str(),
                    pf.source,
                    p.params.clone(),
                    ctx.clone(),
                    p.block,
                ) {
                    more.append(&mut sites);
                }
            }
            if !more.is_empty() {
                seeds.extend(more);
                (out, uses_http_client) = lower(&*helper_sigs, &seeds)?;
                ctx = ctx_from(&out, &known_structs, &known_modules);
            }
        }
        for _ in 0..6 {
            let changed = self.recompute_helper_fallibility(
                parsed_units, probes, helper_sigs, externs, structs, lang2, embedded, sql, &ctx,
            )?;
            if !changed {
                break;
            }
            (out, uses_http_client) = lower(&*helper_sigs, &seeds)?;
            ctx = ctx_from(&out, &known_structs, &known_modules);
        }
        for spec in out.struct_impls.iter_mut() {
            for m in spec.methods.iter_mut() {
                remap_method(m, regexes);
            }
        }
        for spec in out.modules.iter_mut() {
            for m in spec.methods.iter_mut() {
                remap_method(m, regexes);
            }
        }
        Ok(MethodsWiring {
            modules: out.modules,
            struct_impls: out.struct_impls,
            ctx,
            uses_http_client,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn recompute_helper_fallibility(
        &self,
        parsed_units: &'a [ParsedFile<'a>],
        probes: &[ProbeBody<'_, 'a>],
        helper_sigs: &mut BTreeMap<String, HelperSig>,
        externs: &BTreeMap<String, ExternSig>,
        structs: &BTreeMap<String, Vec<(String, Type)>>,
        lang2: &Lang2Decls,
        embedded: &BTreeMap<String, String>,
        sql: Option<&SqlSurface>,
        ctx: &MethodCompileCtx,
    ) -> Result<bool, CompileError> {
        let mut changed = false;
        for p in probes {
            let Some(name) = p.name.as_deref() else {
                continue;
            };
            let pf = &parsed_units[p.unit_idx];
            let ur = Reader { path: pf.path.as_str(), source: pf.source, index: &pf.index };
            let (body, _) = ur.lower_body_block(
                p.block,
                p.params.clone(),
                p.returns.clone(),
                &*helper_sigs,
                externs,
                structs,
                lang2,
                embedded,
                sql,
                BodyKind::Helper,
                ctx,
            )?;
            if body.fallible {
                if let Some(sig) = helper_sigs.get_mut(name) {
                    if !sig.fallible {
                        sig.fallible = true;
                        changed = true;
                    }
                }
            }
        }
        Ok(changed)
    }
}

fn plain_str(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = as_string(node) {
        return Some(s);
    }
    let interp = node.as_interpolated_string_node()?;
    let mut out = String::new();
    for part in interp.parts().iter() {
        out.push_str(&as_string(&part)?);
    }
    Some(out)
}

/// Validate a CLI command name or alias against `[a-z0-9][a-z0-9:_-]*`.
pub(crate) fn is_valid_cli_command_token(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b':' || b == b'_' || b == b'-')
}

/// Parse and validate optional `as:` and `aliases:` keywords on `command`.
pub(crate) fn parse_command_cli_names(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    internal_name: &str,
    existing: &[PendingCommand<'_>],
) -> Result<(Option<String>, Vec<String>), CompileError> {
    let bad = |loc: &ruby_prism::Location<'_>, code: &str, msg: String| {
        let (s, e) = loc_byte_range(source, loc);
        Diagnostic::bad(path, source, s, e, code, msg, None, std::iter::empty::<&str>())
    };
    let mut used: BTreeSet<String> = BTreeSet::new();
    for c in existing {
        if let Some(ref cn) = c.cli_name {
            used.insert(cn.clone());
        } else {
            used.insert(c.name.clone());
            let kebab = c.name.replace('_', "-");
            if kebab != c.name {
                used.insert(kebab);
            }
        }
        for al in &c.aliases {
            used.insert(al.clone());
        }
    }

    let cli_name = match call.kw_get("as") {
        Some(node) => {
            let Some(val) = plain_str(node) else {
                return Err(bad(&node.location(), "E-READER", "expected a plain string literal for `as:`".to_string()));
            };
            if !is_valid_cli_command_token(&val) {
                return Err(bad(&node.location(), "E-READER", format!("invalid command `as:` `{val}`: must match `[a-z0-9][a-z0-9:_-]*`")));
            }
            if used.contains(&val) {
                return Err(bad(&node.location(), "E-CLI-DUPLICATE-COMMAND", format!("duplicate command `{val}`")));
            }
            Some(val)
        }
        None => None,
    };

    if let Some(ref cn) = cli_name {
        used.insert(cn.clone());
    } else {
        if used.contains(internal_name) {
            return Err(bad(&call.loc, "E-CLI-DUPLICATE-COMMAND", format!("duplicate command `{internal_name}`")));
        }
        used.insert(internal_name.to_string());
        let kebab = internal_name.replace('_', "-");
        if kebab != internal_name {
            if used.contains(&kebab) {
                return Err(bad(&call.loc, "E-CLI-DUPLICATE-COMMAND", format!("duplicate command `{kebab}`")));
            }
            used.insert(kebab);
        }
    }

    let mut aliases = Vec::new();
    if let Some(node) = call.kw_get("aliases") {
        let Some(arr) = node.as_array_node() else {
            return Err(bad(&node.location(), "E-READER", "`aliases:` must be an array of strings".to_string()));
        };
        for el in arr.elements().iter() {
            let Some(val) = plain_str(&el) else {
                return Err(bad(&el.location(), "E-READER", "`aliases:` entries must be plain string literals".to_string()));
            };
            if !is_valid_cli_command_token(&val) {
                return Err(bad(&el.location(), "E-READER", format!("invalid command alias `{val}`: must match `[a-z0-9][a-z0-9:_-]*`")));
            }
            if !used.insert(val.clone()) {
                return Err(bad(&el.location(), "E-CLI-DUPLICATE-COMMAND", format!("duplicate command or alias `{val}`")));
            }
            aliases.push(val);
        }
    }
    Ok((cli_name, aliases))
}
