use crate::fragments::{FragmentKind, LoadedUnits};
use crate::sql::{ClapBodyExt, SqlSurface, DB_HANDLE_TY};
use crate::schema::{
    ArgsStruct, CliIr, CommandSpec, DefaultValue, ExternSpec, FieldKind,
    FieldSpec, HelperKwSpec, HelperSpec, LawSpec, NumBound, RegexSpec, RustCrate, ARG_TYPES,
    LIST_TYPES, NUMERIC_TYPES, OWN_CRATES, RESERVED_HELPERS,
};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{
    as_bool, as_f64, as_i64, as_string, as_symbol, block_children, loc_byte_range, node_span,
    DslCall, ParsedFile,
};
use r2r_core::regex_translate::{self, RegexFlags};
use r2r_core::types::{
    is_camel, is_helper_name, is_rust_kw, is_semver, is_snake, HelperType, ScalarType, Type,
};
use crate::lang2::Lang2Decls;
use r2r_core::body::struct_methods::MethodCompileCtx;
use r2r_core::type_defs::{LoweredMethod, ModuleSpec, StructImplSpec};
use r2r_core::{
    embedded_file_const, parse_rust_policy_value, BodyCompiler, BodyConfig, Effect,
    EmbeddedFileSpec, ExternSig, HelperSig, KwParam, LoweredBody, RustEscapePolicy,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;

const CLI_CALLS: &[&str] = &[
    "set", "use_dsl", "embed_file", "args", "enum", "newtype", "struct", "budget", "resource_budget",
    "command", "run", "helper", "law", "database", "schema", "migrations", "table", "record", "query",
    "execute", "rust_crate", "rust_item", "rust_fn", "use_bindings",
];
const ARGS_CALLS: &[&str] = &["arg", "option", "flag"];
const VALUE_KW: &[&str] = &[
    "help", "optional", "default", "min", "max", "min_length", "max_length", "pattern", "enum",
    "min_items", "max_items",
];
const OPTION_KW: &[&str] = &[
    "help", "optional", "default", "min", "max", "min_length", "max_length", "pattern", "enum",
    "min_items", "max_items", "short", "env",
];
const FLAG_KW: &[&str] = &["short", "help", "count"];
const HELPER_TYPE_NAMES: &[&str] = &[
    "string", "i32", "i64", "f64", "bool", "string_list", "i64_list", "f64_list", "string?",
    "i32?", "i64?", "f64?", "bool?", "string_list?", "i64_list?", "f64_list?",
    "json", "json_list", "json?", "regexp", "regexp?", "fs_stat", "fs_stat?", "fs_entry", "fs_entry?",
    "bytes", "bytes?", "Bytes", "Bytes?", "string_matcher", "string_matcher?", "StringMatcher", "StringMatcher?",
];
const EXTERN_ARG_TYPES: &[&str] = &[
    "string", "i32", "i64", "f64", "bool", "string_list", "i64_list", "f64_list",
];

const MAX_LAW_PARAMS: usize = 12;
const DEFAULT_LAW_CASES: u32 = 256;

#[derive(Clone, Copy)]
pub(crate) enum BodyKind {
    Helper,
    Command,
    Law,
}

/// Parse and validate a `.rbst` CLI specification into a typed `CliIr`,
/// recording parse and lowering phase timings into `profiler`.
pub fn read_profiled(
    path: &str,
    source: &str,
    profiler: &mut r2r_core::Profiler,
) -> Result<CliIr, CompileError> {
    let mut use_dsls = Vec::new();
    let app_root = r2r_core::fragments::resolve_project_root(path);
    let loaded = crate::fragments::load_units(app_root.as_deref(), path, source, &mut use_dsls)?;
    let parsed_units: Vec<ParsedFile<'_>> = profiler.time("prism_parse", || {
        loaded
            .units
            .iter()
            .map(|u| ParsedFile::parse(&u.path, &u.source))
            .collect::<Result<Vec<_>, _>>()
    })?;
    let reader = Reader::for_unit(&parsed_units[0]);
    profiler.time_counted("read_and_lower", || {
        let res = reader.read_program(&loaded, &parsed_units, use_dsls);
        let count = match &res {
            Ok(ir) => (ir.commands.len() + usize::from(ir.root_command.is_some()) + ir.helpers.len() + ir.laws.len()) as u64,
            Err(_) => 0,
        };
        (res, count)
    })
}

/// Parse and validate a `.rbst` CLI specification into a typed `CliIr`.
pub fn read(path: &str, source: &str) -> Result<CliIr, CompileError> {
    let mut profiler = r2r_core::Profiler::new(path, source.len());
    read_profiled(path, source, &mut profiler)
}

pub(crate) struct PendingHelper<'a> {
    pub(crate) unit_idx: usize,
    pub(crate) from_shared: bool,
    pub(crate) name: String,
    pub(crate) line: usize,
    pub(crate) params: Vec<(String, Type)>,
    pub(crate) kw: Vec<HelperKwSpec>,
    pub(crate) returns: Type,
    pub(crate) block: ruby_prism::BlockNode<'a>,
    pub(crate) declared_effects: Option<Vec<Effect>>,
}

pub(crate) struct PendingCommand<'a> {
    pub(crate) unit_idx: usize,
    pub(crate) name: String,
    pub(crate) cli_name: Option<String>, pub(crate) aliases: Vec<String>,
    pub(crate) line: usize,
    pub(crate) args_struct: Option<String>,
    pub(crate) about: Option<String>,
    pub(crate) param_names: Vec<String>,
    pub(crate) param_types: Vec<(String, Type)>,
    pub(crate) block: ruby_prism::BlockNode<'a>,
    pub(crate) declared_effects: Option<Vec<Effect>>,
}

pub(crate) struct PendingLaw<'a> {
    pub(crate) unit_idx: usize,
    pub(crate) name: String,
    pub(crate) line: usize,
    pub(crate) forall: Option<String>,
    pub(crate) cases: u32,
    pub(crate) params: Vec<FieldSpec>,
    pub(crate) block: ruby_prism::BlockNode<'a>,
}

struct ParsedKwParam<'a> {
    name: String,
    loc: ruby_prism::Location<'a>,
    default: Option<ruby_prism::Node<'a>>,
}

struct ParsedBlockParams<'a> {
    pos: Vec<(String, ruby_prism::Location<'a>)>,
    kw: Vec<ParsedKwParam<'a>>,
}

pub(crate) struct Reader<'a> {
    pub(crate) path: &'a str,
    pub(crate) source: &'a str,
    pub(crate) index: &'a LineIndex,
}

impl<'a> Reader<'a> {
    fn for_unit(pf: &'a ParsedFile<'a>) -> Self {
        Self { path: pf.path.as_str(), source: pf.source, index: &pf.index }
    }

    fn read_program(
        &self,
        loaded: &LoadedUnits,
        parsed_units: &'a [ParsedFile<'a>],
        use_dsls: Vec<String>,
    ) -> Result<CliIr, CompileError> {
        let result = parsed_units[0].result();
        let Some(program) = result.node().as_program_node() else {
            return Err(self.bad_at_span(
                self.index.whole_line_span(self.source, 1),
                "E-CLI-TOP-LEVEL-COUNT",
                "expected exactly one top-level `cli` call",
            ));
        };
        let top_nodes: Vec<ruby_prism::Node<'a>> = program.statements().body().iter().collect();
        if top_nodes.len() != 1 {
            let loc = top_nodes
                .get(1)
                .map(|n| n.location())
                .unwrap_or_else(|| program.location());
            return Err(self.bad_loc(
                &loc,
                "E-CLI-TOP-LEVEL-COUNT",
                "expected exactly one top-level `cli` call",
            ));
        }
        let Some(top_call_node) = top_nodes[0].as_call_node() else {
            return Err(self.bad_loc(
                &top_nodes[0].location(),
                "E-READER",
                "unsupported statement in the top level (only DSL calls are allowed)",
            ));
        };
        let cli_call = DslCall::from_call(&top_call_node, self.index, self.path, self.source)?;
        if cli_call.name != "cli" {
            return Err(self.bad_suggest(
                &cli_call.loc,
                "E-READER",
                format!(
                    "unknown DSL call `{}` (valid in the top level: cli)",
                    cli_call.name
                ),
                &cli_call.name,
                ["cli"],
            ));
        }

        self.check_pos_count(&cli_call, 1, "cli(name, version:, [about:])")?;
        self.check_allowed_kw(&cli_call, &["version", "about"])?;
        let cli_name = self.expect_str(&cli_call.pos[0])?;
        if !is_cli_name(&cli_name) {
            return Err(self.bad_loc(
                &cli_call.loc,
                "E-CLI-NAME",
                "cli name must match [a-z][a-z0-9_-]*",
            ));
        }
        let version_node = self.require_kw(&cli_call, "version")?;
        let version = self.expect_str(version_node)?;
        if !is_semver(&version) {
            return Err(self.bad_loc(
                &cli_call.loc,
                "E-CLI-VERSION",
                format!("version must be semver like 0.1.0, got {version:?}"),
            ));
        }
        let about = match cli_call.kw_get("about") {
            Some(n) => Some(self.expect_str(n)?),
            None => None,
        };
        let _cli_block = self.require_decl_block(&cli_call)?;

        let source_name = Path::new(self.path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(self.path)
            .to_string();

        let mut seen_settings: BTreeSet<String> = BTreeSet::new();
        let mut pure_dsl = false;
        let mut fips_strict = false;
        let mut pqc_strict = false;
        let mut compact_profile = false;
        let mut direct_parser = false;
        let mut args_structs: Vec<ArgsStruct> = Vec::new();
        let mut pending_helpers: Vec<PendingHelper<'a>> = Vec::new();
        let mut pending_commands: Vec<PendingCommand<'a>> = Vec::new();
        let mut pending_root: Option<PendingCommand<'a>> = None;
        let mut pending_laws: Vec<PendingLaw<'a>> = Vec::new();
        let mut crates: Vec<RustCrate> = Vec::new();
        let mut rust_items: Vec<String> = Vec::new();
        let mut externs: Vec<ExternSpec> = Vec::new();
        let mut regexes: Vec<RegexSpec> = Vec::new();
        let mut embedded_files: Vec<EmbeddedFileSpec> = Vec::new();
        let mut lang2 = Lang2Decls::default();

        // Pass 1: Flatten and validate declarations across root and `use_dsl` fragments.
        let mut entries = Vec::new();
        let mut module_entries: Vec<(usize, ruby_prism::ModuleNode<'a>)> = Vec::new();
        crate::fragments::flatten_unit_decls(0, loaded, parsed_units, &mut entries, &mut module_entries)?;
        for entry in &entries {
            let ur = Reader::for_unit(&parsed_units[entry.unit_idx]);
            let child = &entry.dsl;
            match child.name.as_str() {
                "set" => ur.read_setting(child, &mut seen_settings, &mut pure_dsl, &mut fips_strict, &mut pqc_strict, &mut compact_profile, &mut direct_parser)?,
                "embed_file" => embedded_files.push(crate::fragments::load_unit_embed_file(ur.path, ur.source, ur.index, child, r2r_core::fragments::resolve_project_root(self.path).as_deref(), &embedded_files)?),
                "args" => args_structs.push(ur.read_args(child, &args_structs, &mut regexes)?),
                "enum" | "newtype" | "struct" | "budget" | "resource_budget" => lang2.read_decl(ur.path, ur.source, entry.unit_idx, ur.index, &entry.raw, &args_structs)?,
                "helper" => {
                    let mut h = ur.read_helper_header(DslCall::from_call(&entry.raw, ur.index, ur.path, ur.source)?, &pending_helpers, &externs, &lang2)?;
                    h.unit_idx = entry.unit_idx;
                    h.from_shared = loaded.units[entry.unit_idx].kind == FragmentKind::Shared;
                    pending_helpers.push(h);
                }
                "command" => {
                    let mut c = ur.read_command_header(DslCall::from_call(&entry.raw, ur.index, ur.path, ur.source)?, &args_structs, &pending_commands)?;
                    c.unit_idx = entry.unit_idx;
                    pending_commands.push(c);
                }
                "run" => {
                    if pending_root.is_some() { return Err(ur.bad_loc(&child.loc, "E-CLI-DUPLICATE-ROOT-RUN", "duplicate top-level `run`; a cli can have at most one top-level `run`")); }
                    let mut c = ur.read_root_run_header(DslCall::from_call(&entry.raw, ur.index, ur.path, ur.source)?, &args_structs)?;
                    c.unit_idx = entry.unit_idx;
                    pending_root = Some(c);
                }
                "law" => {
                    let mut l = ur.read_law_header(DslCall::from_call(&entry.raw, ur.index, ur.path, ur.source)?, &args_structs, &pending_laws)?;
                    l.unit_idx = entry.unit_idx;
                    pending_laws.push(l);
                }
                "rust_crate" => crates.push(ur.read_rust_crate(child, &crates)?),
                "rust_item" => {
                    ur.check_pos_count(child, 1, "rust_item(code)")?;
                    ur.check_allowed_kw(child, &[])?;
                    ur.forbid_block(child)?;
                    rust_items.push(ur.expect_str(&child.pos[0])?);
                }
                "rust_fn" => externs.push(ur.read_extern(child, &externs, &pending_helpers)?),
                "use_bindings" => return Err(ur.bad_loc(&child.loc, "E-UNSUPPORTED", "`use_bindings` is not yet supported in r2r-clap")),
                other if crate::sql::is_sql_decl(other) => {}
                other => return Err(ur.bad_suggest(&child.loc, "E-READER", format!("unknown DSL call `{other}` (valid in `cli`: {})", CLI_CALLS.join(", ")), other, CLI_CALLS.iter().copied())),
            }
        }
        lang2.normalize_decls();

        for (unit_idx, node) in &module_entries {
            let ur = Reader::for_unit(&parsed_units[*unit_idx]);
            lang2.read_module(ur.path, ur.source, *unit_idx, ur.index, node, &args_structs)?;
        }

        let sql_surface = crate::sql::parse_sql_surface(self.path, self.source, &cli_name, &version, pure_dsl, &entries, parsed_units)?;
        let embedded_map: BTreeMap<String, String> = embedded_files.iter().map(|e| (e.as_name.clone(), embedded_file_const(&e.as_name))).collect();
        let shared_helpers: BTreeSet<String> = pending_helpers.iter().filter(|h| h.from_shared).map(|h| h.name.clone()).collect();
        lang2.validate_against_args(self.path, self.source, self.index, &args_structs)?;
        if pending_root.is_some() && !pending_commands.is_empty() {
            return Err(self.bad_loc(&cli_call.loc, "E-CLI-MIXED-ROOT-AND-SUBCOMMAND", "a cli cannot mix top-level `run` with `command` subcommands"));
        }
        if pending_root.is_none() && pending_commands.is_empty() {
            return Err(self.bad_loc(&cli_call.loc, "E-CLI-NO-COMMAND", "a cli needs at least one `command`"));
        }

        let extern_sigs: BTreeMap<String, ExternSig> = externs
            .iter()
            .map(|e| {
                (
                    e.name.clone(),
                    ExternSig::new(e.args.clone(), e.returns.clone()).with_fallible(e.fallible),
                )
            })
            .collect();

        let struct_fields_map: BTreeMap<String, Vec<(String, Type)>> = args_structs
            .iter()
            .map(|s| {
                (
                    s.name.clone(),
                    s.fields
                        .iter()
                        .map(|f| (f.name.clone(), f.ty.clone()))
                        .collect(),
                )
            })
            .chain(lang2.structs.iter().map(|s| (s.name.clone(), s.fields.clone())))
            .collect();

        // Pass 2a: Lower helper bodies with fixed-point fallibility propagation.
        let mut helper_sigs: BTreeMap<String, HelperSig> = pending_helpers
            .iter()
            .map(|h| {
                let sig = HelperSig::new(
                    h.params.iter().map(|(_, t)| t.clone()).collect(),
                    h.returns.clone(),
                )
                .with_kw(
                    h.kw.iter()
                        .map(|k| KwParam {
                            name: k.name.clone(),
                            ty: k.ty.clone(),
                            default_rust: k.default_rust.clone(),
                        })
                        .collect(),
                );
                (h.name.clone(), sig)
            })
            .collect();

        let probe_cmds: &[PendingCommand<'_>] = pending_root.as_ref().map(std::slice::from_ref).unwrap_or(&pending_commands);
        let wiring = self.wire_all(parsed_units, &struct_fields_map, &lang2, &pending_helpers, probe_cmds, &pending_laws, &mut helper_sigs, &extern_sigs, &embedded_map, sql_surface.as_ref(), &mut regexes)?;
        let (method_ctx, modules, struct_impls, methods_uses_http_client) = (wiring.ctx, wiring.modules, wiring.struct_impls, wiring.uses_http_client);

        let mut helper_bodies: Vec<(LoweredBody, bool)> = Vec::with_capacity(pending_helpers.len());
        let max_iters = pending_helpers.len() + 2;
        for _ in 0..max_iters {
            helper_bodies.clear();
            let mut changed = false;
            for h in &pending_helpers {
                let mut params = h.params.clone();
                for k in &h.kw {
                    params.push((k.name.clone(), k.ty.clone()));
                }
                let (body, uses_http_client) = Reader::for_unit(&parsed_units[h.unit_idx]).lower_body_block(
                    &h.block, params, h.returns.clone(), &helper_sigs, &extern_sigs, &struct_fields_map, &lang2, &embedded_map, sql_surface.as_ref(), BodyKind::Helper, &method_ctx,
                )?;
                if let Some(sig) = helper_sigs.get_mut(&h.name) {
                    if body.fallible && !sig.fallible {
                        sig.fallible = true;
                        changed = true;
                    }
                }
                helper_bodies.push((body, uses_http_client));
            }
            if !changed {
                break;
            }
        }

        let mut helpers: Vec<HelperSpec> = pending_helpers
            .into_iter()
            .zip(helper_bodies)
            .map(|(h, (mut body, uses_http_client))| {
                remap_body_regexes(&mut body, &mut regexes);
                HelperSpec {
                    name: h.name, line: h.line, params: h.params, kw: h.kw, returns: h.returns,
                    body, used_in_runtime: false, used_in_laws: false, declared_effects: h.declared_effects, uses_http_client,
                }
            })
            .collect();

        // Pass 2b: Lower command run bodies (supporting both String and void `Type::Unit` streaming runs).
        let root_command: Option<CommandSpec> = match pending_root {
            Some(c) => Some(Reader::for_unit(&parsed_units[c.unit_idx]).lower_pending_command(c, &helper_sigs, &extern_sigs, &struct_fields_map, &lang2, &embedded_map, sql_surface.as_ref(), &method_ctx, &mut regexes)?),
            None => None,
        };
        let mut commands: Vec<CommandSpec> = Vec::with_capacity(pending_commands.len());
        for c in pending_commands {
            commands.push(Reader::for_unit(&parsed_units[c.unit_idx]).lower_pending_command(c, &helper_sigs, &extern_sigs, &struct_fields_map, &lang2, &embedded_map, sql_surface.as_ref(), &method_ctx, &mut regexes)?);
        }

        // Pass 2c: Lower law bodies.
        let mut laws: Vec<LawSpec> = Vec::with_capacity(pending_laws.len());
        for l in pending_laws {
            let param_types: Vec<(String, Type)> = l.params.iter().map(|f| (f.name.clone(), f.ty.clone())).collect();
            let (mut body, uses_http_client) = Reader::for_unit(&parsed_units[l.unit_idx]).lower_body_block(
                &l.block, param_types, Type::bool(), &helper_sigs, &extern_sigs, &struct_fields_map, &lang2, &embedded_map, sql_surface.as_ref(), BodyKind::Law, &method_ctx,
            )?;
            remap_body_regexes(&mut body, &mut regexes);
            laws.push(LawSpec { name: l.name, line: l.line, forall: l.forall, cases: l.cases, params: l.params, body, uses_http_client });
        }

        // Pass 3: Reachability, unused-helper refusal, checked_ops & stdlib runtime splitting.
        let reach_cmds: &[CommandSpec] = root_command.as_ref().map(std::slice::from_ref).unwrap_or(&commands);
        let (checked_ops, law_checked_ops, mut stdlib_runtime, law_stdlib_runtime, uses_sqlite_runtime, mut uses_http_client) =
            self.compute_reachability(&args_structs, reach_cmds, &mut helpers, &laws, &mut regexes, &shared_helpers, &modules, &struct_impls)?;
        uses_http_client |= methods_uses_http_client;
        for s in &lang2.structs { for (_, t) in &s.fields { collect_opaque_runtime_tags(t, &mut stdlib_runtime); } }
        helpers.retain(|h| h.used_in_runtime || h.used_in_laws);

        Ok(CliIr {
            source: source_name, name: cli_name, version, about, pure_dsl, fips_strict, pqc_strict, compact_profile, direct_parser,
            args: args_structs, root_command, commands, helpers, laws, crates, rust_items, externs,
            checked_ops, law_checked_ops, regexes,
            tagged_enums: lang2.tagged_enums, newtypes: lang2.newtypes, structs: lang2.structs,
            modules, struct_impls,
            resource_budget: lang2.resource_budget,
            embedded_files, use_dsls, stdlib_runtime: stdlib_runtime.clone(), law_stdlib_runtime: law_stdlib_runtime.clone(), uses_sqlite_runtime,
            uses_crypto_aead_runtime: stdlib_runtime.contains("crypto_aead") || law_stdlib_runtime.contains("crypto_aead"), uses_http_client,
            sql: sql_surface.map(|s| s.ir),
        })
    }

    fn read_args(
        &self,
        call: &DslCall<'a>,
        existing: &[ArgsStruct],
        regexes: &mut Vec<RegexSpec>,
    ) -> Result<ArgsStruct, CompileError> {
        self.check_pos_count(call, 1, "args(name)")?;
        self.check_allowed_kw(call, &[])?;
        let name = self.expect_camel(&call.pos[0])?;
        let block = self.require_decl_block(call)?;
        let line = self.loc_line(&call.loc);

        if existing.iter().any(|a| a.name == name) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-DUPLICATE-ARGS",
                format!("duplicate args `{name}`"),
            ));
        }

        let mut fields: Vec<FieldSpec> = Vec::new();
        for child in self.decl_children(block)? {
            let kind = match child.name.as_str() {
                "arg" => FieldKind::Arg,
                "option" => FieldKind::Option,
                "flag" => FieldKind::Flag,
                other => {
                    return Err(self.bad_suggest(
                        &child.loc,
                        "E-READER",
                        format!(
                            "unknown DSL call `{other}` (valid in `args`: {})",
                            ARGS_CALLS.join(", ")
                        ),
                        other,
                        ARGS_CALLS.iter().copied(),
                    ));
                }
            };
            self.forbid_block(&child)?;
            let fline = self.loc_line(&child.loc);

            let mut is_count = false;
            let (fname, dsl_type) = match kind {
                FieldKind::Flag => {
                    self.check_pos_count(&child, 1, "flag(name, [short:], [help:], [count:])")?;
                    self.check_allowed_kw(&child, FLAG_KW)?;
                    if let Some(cn) = child.kw_get("count") { is_count = self.expect_bool(cn)?; }
                    (self.expect_snake(&child.pos[0])?, if is_count { "i64" } else { "bool" }.to_string())
                }
                FieldKind::Arg => {
                    self.check_pos_count(&child, 2, "arg(name, type, ...)")?;
                    self.check_allowed_kw(&child, VALUE_KW)?;
                    (self.expect_snake(&child.pos[0])?, self.expect_symbol_in(&child.pos[1], ARG_TYPES)?)
                }
                FieldKind::Option => {
                    self.check_pos_count(&child, 2, "option(name, type, ...)")?;
                    self.check_allowed_kw(&child, OPTION_KW)?;
                    (self.expect_snake(&child.pos[0])?, self.expect_symbol_in(&child.pos[1], ARG_TYPES)?)
                }
            };

            if fields.iter().any(|f| f.name == fname) {
                return Err(self.bad_loc(
                    &child.loc,
                    "E-CLI-DUPLICATE-ARGUMENT",
                    format!("duplicate argument `{fname}` in args `{name}`"),
                ));
            }
            if fname == "json" {
                return Err(self.bad_loc(
                    &child.loc,
                    "E-CLI-JSON-RESERVED",
                    "`json` is reserved for the global --json flag",
                ));
            }

            let help = match child.kw_get("help") {
                Some(n) => Some(self.expect_str(n)?),
                None => None,
            };

            let short = match child.kw_get("short") {
                Some(n) => {
                    let s = self.expect_str(n)?;
                    let chars: Vec<char> = s.chars().collect();
                    if chars.len() != 1 || !chars[0].is_ascii_alphanumeric() {
                        return Err(self.bad_loc(
                            &child.loc,
                            "E-CLI-SHORT-INVALID",
                            "`short:` must be one ASCII letter or digit",
                        ));
                    }
                    let ch = chars[0];
                    if ch == 'V' {
                        return Err(self.bad_loc(
                            &child.loc,
                            "E-CLI-SHORT-RESERVED",
                            "`-V` is clap's version flag",
                        ));
                    }
                    if fields.iter().any(|f| f.short == Some(ch)) {
                        return Err(self.bad_loc(
                            &child.loc,
                            "E-CLI-SHORT-DUPLICATE",
                            format!("short flag `-{ch}` is already used in args `{name}`"),
                        ));
                    }
                    Some(ch)
                }
                None => None,
            };

            let env = match child.kw_get("env") {
                Some(n) => Some(self.expect_str(n)?),
                None => None,
            };

            let base_ty = HelperType::from_dsl(&dsl_type).ok_or_else(|| {
                self.bad_loc(&child.loc, "E-READER", format!("unknown type `:{dsl_type}`"))
            })?;

            let mut field = FieldSpec {
                kind, name: fname, ty: base_ty.clone(), dsl_type, line: fline, help, short, env,
                optional: false, default: if is_count { Some(DefaultValue::Int(0)) } else { None },
                min: None, max: None, min_length: None, max_length: None,
                pattern: None, pattern_regex_id: None, enum_values: None, min_items: None, max_items: None, is_count,
            };

            if kind != FieldKind::Flag {
                self.apply_value_options(&child, &mut field, regexes)?;
                if field.optional {
                    field.ty = Type::opt(base_ty);
                }
            }

            fields.push(field);
        }

        let positionals: Vec<&FieldSpec> = fields.iter().filter(|f| f.kind == FieldKind::Arg).collect();
        if positionals.len() >= 2 {
            for (idx, f) in positionals[..positionals.len() - 1].iter().enumerate() {
                let has_later_req = positionals[idx + 1..].iter().any(|g| !g.optional && g.default.is_none() && !LIST_TYPES.contains(&g.dsl_type.as_str()));
                let what = if LIST_TYPES.contains(&f.dsl_type.as_str()) { Some("a list") }
                    else if f.optional && has_later_req { Some("optional") }
                    else if f.default.is_some() && has_later_req { Some("defaulted") }
                    else { None };
                if let Some(reason) = what {
                    return Err(self.bad_at_span(self.index.whole_line_span(self.source, f.line), "E-CLI-POSITIONAL-ORDER",
                        format!("positional `{}` is {reason}, so it must be the last positional argument; make it an `option`", f.name)));
                }
            }
        }

        Ok(ArgsStruct { name, line, fields })
    }

    fn apply_value_options(
        &self,
        call: &DslCall<'a>,
        field: &mut FieldSpec,
        regexes: &mut Vec<RegexSpec>,
    ) -> Result<(), CompileError> {
        let dtype = field.dsl_type.as_str();

        if let Some(opt_node) = call.kw_get("optional") {
            field.optional = self.expect_bool(opt_node)?;
        }

        for key in ["min", "max"] {
            if let Some(val_node) = call.kw_get(key) {
                if !NUMERIC_TYPES.contains(&dtype) {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-CLI-BOUND-NOT-NUMERIC",
                        format!("`{key}:` applies to numeric arguments, not :{dtype}"),
                    ));
                }
                let bound = self.parse_num_bound(&call.loc, val_node, key, dtype)?;
                if key == "min" {
                    field.min = Some(bound);
                } else {
                    field.max = Some(bound);
                }
            }
        }
        if let (Some(lo), Some(hi)) = (field.min, field.max) {
            if lo.as_f64() > hi.as_f64() {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-MIN-ABOVE-MAX",
                    "`min:` is above `max:`",
                ));
            }
        }

        for key in ["min_length", "max_length", "pattern", "enum"] {
            if call.kw_get(key).is_some() && dtype != "string" {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-LENGTH-NOT-STRING",
                    format!("`{key}:` applies to :string arguments, not :{dtype}"),
                ));
            }
        }

        for key in ["min_items", "max_items"] {
            if let Some(val_node) = call.kw_get(key) {
                if !LIST_TYPES.contains(&dtype) {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-CLI-ITEMS-NOT-LIST",
                        format!("`{key}:` applies to list arguments, not :{dtype}"),
                    ));
                }
                let u = self.expect_uint(val_node)?;
                if key == "min_items" {
                    field.min_items = Some(u);
                } else {
                    field.max_items = Some(u);
                }
            }
        }
        if let (Some(lo), Some(hi)) = (field.min_items, field.max_items) {
            if lo > hi {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-MIN-ITEMS-ABOVE-MAX",
                    "`min_items:` is above `max_items:`",
                ));
            }
        }

        if let Some(val_node) = call.kw_get("min_length") {
            field.min_length = Some(self.expect_uint(val_node)?);
        }
        if let Some(val_node) = call.kw_get("max_length") {
            field.max_length = Some(self.expect_uint(val_node)?);
        }
        if let (Some(lo), Some(hi)) = (field.min_length, field.max_length) {
            if lo > hi {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-MIN-LENGTH-ABOVE-MAX",
                    "`min_length:` is above `max_length:`",
                ));
            }
        }

        if let Some(pat_node) = call.kw_get("pattern") {
            if call.kw_get("enum").is_some() {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-PATTERN-WITH-ENUM",
                    "`pattern:` and `enum:` cannot be combined; `enum:` already fixes the values",
                ));
            }
            if field.min_length.is_some() || field.max_length.is_some() {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-PATTERN-WITH-LENGTH",
                    "`pattern:` and `min_length:`/`max_length:` cannot be combined yet; put the length in the pattern",
                ));
            }
            let pat = self.expect_str(pat_node)?;
            let span = node_span(self.index, self.source, &pat_node.location());
            let translated =
                regex_translate::translate_with_span(&pat, RegexFlags::default(), self.path, span)?;
            let anchored = format!(r"\A(?:{translated})\z");
            let id = intern_regex(regexes, anchored, true);
            field.pattern = Some(pat);
            field.pattern_regex_id = Some(id);
        }

        if let Some(enum_node) = call.kw_get("enum") {
            let vals = self.expect_str_array(enum_node)?;
            if vals.is_empty() {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-ENUM-EMPTY",
                    "`enum:` needs at least one value",
                ));
            }
            let mut uniq = BTreeSet::new();
            for v in &vals {
                if !uniq.insert(v.as_str()) {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-CLI-ENUM-DUPLICATE",
                        "`enum:` values must be distinct",
                    ));
                }
            }
            field.enum_values = Some(vals);
        }

        if let Some(def_node) = call.kw_get("default") {
            self.apply_field_default(&call.loc, def_node, field)?;
        }

        Ok(())
    }

    fn parse_num_bound(
        &self,
        call_loc: &ruby_prism::Location<'a>,
        val_node: &ruby_prism::Node<'a>,
        key: &str,
        dtype: &str,
    ) -> Result<NumBound, CompileError> {
        if let Some(n) = as_i64(val_node) {
            if dtype == "i32" && (n < i32::MIN as i64 || n > i32::MAX as i64) {
                return Err(self.bad_loc(
                    call_loc,
                    "E-CLI-BOUND-RANGE",
                    format!("`{key}:` does not fit in :{dtype}"),
                ));
            }
            if dtype == "f64" {
                return Ok(NumBound::Float(n as f64));
            }
            return Ok(NumBound::Int(n));
        }
        if let Some(f) = as_f64(val_node) {
            if dtype != "f64" {
                return Err(self.bad_loc(
                    call_loc,
                    "E-CLI-BOUND-NOT-INTEGER",
                    format!("`{key}:` must be an integer for an :{dtype} argument"),
                ));
            }
            return Ok(NumBound::Float(f));
        }
        Err(self.bad_loc(
            &val_node.location(),
            "E-READER",
            "expected a number literal",
        ))
    }

    fn apply_field_default(
        &self,
        call_loc: &ruby_prism::Location<'a>,
        val_node: &ruby_prism::Node<'a>,
        field: &mut FieldSpec,
    ) -> Result<(), CompileError> {
        if field.optional {
            return Err(self.bad_loc(
                call_loc,
                "E-READER",
                "`default:` and `optional:` cannot be combined (a field with a default is always present)",
            ));
        }
        let dtype = field.dsl_type.as_str();
        let val = match dtype {
            "string" => {
                let s = self.expect_str_for_default(call_loc, val_node, "a string", dtype)?;
                if let Some(min_len) = field.min_length {
                    if s.chars().count() < min_len {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` is shorter than `min_length:`",
                        ));
                    }
                }
                if let Some(max_len) = field.max_length {
                    if s.chars().count() > max_len {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` is longer than `max_length:`",
                        ));
                    }
                }
                if let Some(ref allowed) = field.enum_values {
                    if !allowed.iter().any(|a| a == &s) {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` is not one of the `enum:` values",
                        ));
                    }
                }
                DefaultValue::Str(s)
            }
            "i32" | "i64" => {
                let Some(n) = as_i64(val_node) else {
                    return Err(self.bad_loc(
                        call_loc,
                        "E-READER",
                        format!("`default:` must be an integer for the :{dtype} field"),
                    ));
                };
                if dtype == "i32" && (n < i32::MIN as i64 || n > i32::MAX as i64) {
                    return Err(self.bad_loc(
                        call_loc,
                        "E-READER",
                        "`default:` does not fit in an :i32 field",
                    ));
                }
                if let Some(lo) = field.min {
                    if (n as f64) < lo.as_f64() {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` is below `min:`",
                        ));
                    }
                }
                if let Some(hi) = field.max {
                    if (n as f64) > hi.as_f64() {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` is above `max:`",
                        ));
                    }
                }
                DefaultValue::Int(n)
            }
            "f64" => {
                let f = as_f64(val_node).or_else(|| as_i64(val_node).map(|n| n as f64));
                let Some(f) = f else {
                    return Err(self.bad_loc(
                        call_loc,
                        "E-READER",
                        "`default:` must be a number for the :f64 field",
                    ));
                };
                if let Some(lo) = field.min {
                    if f < lo.as_f64() {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` is below `min:`",
                        ));
                    }
                }
                if let Some(hi) = field.max {
                    if f > hi.as_f64() {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` is above `max:`",
                        ));
                    }
                }
                DefaultValue::Float(f)
            }
            "string_list" => {
                let Some(arr) = val_node.as_array_node() else {
                    return Err(self.bad_loc(
                        call_loc,
                        "E-READER",
                        "`default:` must be a list of strings for the :string_list field",
                    ));
                };
                let mut items = Vec::new();
                for el in arr.elements().iter() {
                    let Some(s) = as_plain_string(&el) else {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` must be a list of strings for the :string_list field",
                        ));
                    };
                    items.push(s);
                }
                self.check_list_default_len(call_loc, items.len(), field)?;
                DefaultValue::StrList(items)
            }
            "i64_list" => {
                let Some(arr) = val_node.as_array_node() else {
                    return Err(self.bad_loc(
                        call_loc,
                        "E-READER",
                        "`default:` must be a list of integers for the :i64_list field",
                    ));
                };
                let mut items = Vec::new();
                for el in arr.elements().iter() {
                    let Some(n) = as_i64(&el) else {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` must be a list of integers for the :i64_list field",
                        ));
                    };
                    items.push(n);
                }
                self.check_list_default_len(call_loc, items.len(), field)?;
                DefaultValue::IntList(items)
            }
            "f64_list" => {
                let Some(arr) = val_node.as_array_node() else {
                    return Err(self.bad_loc(
                        call_loc,
                        "E-READER",
                        "`default:` must be a list of numbers for the :f64_list field",
                    ));
                };
                let mut items = Vec::new();
                for el in arr.elements().iter() {
                    let Some(f) = as_f64(&el).or_else(|| as_i64(&el).map(|n| n as f64)) else {
                        return Err(self.bad_loc(
                            call_loc,
                            "E-READER",
                            "`default:` must be a list of numbers for the :f64_list field",
                        ));
                    };
                    items.push(f);
                }
                self.check_list_default_len(call_loc, items.len(), field)?;
                DefaultValue::FloatList(items)
            }
            other => {
                return Err(self.bad_loc(
                    call_loc,
                    "E-READER",
                    format!("`default:` does not apply to :{other} fields"),
                ));
            }
        };
        field.default = Some(val);
        Ok(())
    }

    fn expect_str_for_default(
        &self,
        call_loc: &ruby_prism::Location<'a>,
        val_node: &ruby_prism::Node<'a>,
        kind_words: &str,
        dtype: &str,
    ) -> Result<String, CompileError> {
        if let Some(s) = as_plain_string(val_node) {
            Ok(s)
        } else {
            Err(self.bad_loc(
                call_loc,
                "E-READER",
                format!("`default:` must be {kind_words} for the :{dtype} field"),
            ))
        }
    }

    fn check_list_default_len(
        &self,
        call_loc: &ruby_prism::Location<'a>,
        len: usize,
        field: &FieldSpec,
    ) -> Result<(), CompileError> {
        if let Some(min_i) = field.min_items {
            if len < min_i {
                return Err(self.bad_loc(
                    call_loc,
                    "E-READER",
                    "`default:` has fewer items than `min_items:`",
                ));
            }
        }
        if let Some(max_i) = field.max_items {
            if len > max_i {
                return Err(self.bad_loc(
                    call_loc,
                    "E-READER",
                    "`default:` has more items than `max_items:`",
                ));
            }
        }
        Ok(())
    }

    fn read_helper_header(
        &self,
        mut call: DslCall<'a>,
        existing: &[PendingHelper<'a>],
        externs: &[ExternSpec],
        lang2: &Lang2Decls,
    ) -> Result<PendingHelper<'a>, CompileError> {
        self.check_pos_count(&call, 1, "helper(name, args:, returns:, [kw:], [effects:])")?;
        self.check_allowed_kw(&call, &["args", "returns", "kw", "effects"])?;
        let declared_effects = crate::lang2::parse_optional_effects(self.path, self.source, &call)?;
        let name = self.expect_helper_name(&call.pos[0])?;
        let args_node = self.require_kw(&call, "args")?;
        let ret_node = self.require_kw(&call, "returns")?;
        let line = self.loc_line(&call.loc);

        if let Some(prev) = existing.iter().find(|h| h.name == name) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-DUPLICATE-HELPER",
                format!(
                    "duplicate helper `{name}` (first declared at line {})",
                    prev.line
                ),
            ));
        }
        if externs.iter().any(|e| e.name == name) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-HELPER-IS-RUST-FN",
                format!("helper `{name}` has the same name as a rust_fn"),
            ));
        }
        if RESERVED_HELPERS.contains(&name.as_str()) || name.starts_with("__") {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-HELPER-RESERVED",
                format!("`{name}` is reserved; pick another helper name"),
            ));
        }

        let arg_types = crate::lang2::parse_helper_type_array(self.path, self.source, args_node, HELPER_TYPE_NAMES, lang2)?;
        let returns = crate::lang2::parse_helper_type(self.path, self.source, ret_node, HELPER_TYPE_NAMES, lang2)?;

        let mut kw_decls: Vec<(String, Type, String, bool)> = Vec::new();
        if let Some(kw_node) = call.kw_get("kw") {
            let Some(hash) = kw_node.as_hash_node() else {
                return Err(self.bad_loc(
                    &kw_node.location(),
                    "E-READER",
                    "expected a hash literal `{ name: [type, required] }`",
                ));
            };
            let mut seen_kw = BTreeSet::new();
            for elem in hash.elements().iter() {
                let Some(assoc) = elem.as_assoc_node() else {
                    return Err(self.bad_loc(
                        &elem.location(),
                        "E-READER",
                        "unsupported entry in `kw:` (use `name: [type, true]`)",
                    ));
                };
                let Some(kname) = as_symbol(&assoc.key()) else {
                    return Err(self.bad_loc(
                        &assoc.key().location(),
                        "E-READER",
                        "keyword parameter key must be a symbol",
                    ));
                };
                if !is_snake(&kname) || is_rust_kw(&kname) {
                    return Err(self.bad_loc(
                        &assoc.location(),
                        "E-READER",
                        format!(
                            "keyword parameter `{kname}` must be snake_case and not a Rust keyword"
                        ),
                    ));
                }
                if !seen_kw.insert(kname.clone()) {
                    return Err(self.bad_loc(
                        &assoc.location(),
                        "E-READER",
                        format!("duplicate keyword parameter `{kname}`"),
                    ));
                }
                let val = assoc.value();
                let Some(pair) = val.as_array_node() else {
                    return Err(self.bad_loc(
                        &val.location(),
                        "E-READER",
                        format!("keyword parameter `{kname}:` needs `[type, required]`"),
                    ));
                };
                let pair_elems: Vec<_> = pair.elements().iter().collect();
                if pair_elems.len() != 2 {
                    return Err(self.bad_loc(
                        &val.location(),
                        "E-READER",
                        format!("keyword parameter `{kname}:` needs `[type, required]`"),
                    ));
                }
                let ty_name = self.expect_symbol_in(&pair_elems[0], HELPER_TYPE_NAMES)?;
                let ty = HelperType::from_dsl(&ty_name).expect("validated helper type");
                let req = self.expect_bool(&pair_elems[1])?;
                kw_decls.push((kname, ty, ty_name, req));
            }
        }

        let block = self.take_body_block(&mut call)?;
        let parsed_params = self.parse_block_params(&block)?;
        if parsed_params.pos.len() != arg_types.len() {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-HELPER-ARITY",
                format!(
                    "helper `{name}` declares {} argument type(s) but its block takes {}",
                    arg_types.len(),
                    parsed_params.pos.len()
                ),
            ));
        }

        let mut kw_specs: Vec<HelperKwSpec> = Vec::with_capacity(kw_decls.len());
        for (kname, kty, kty_name, req) in &kw_decls {
            let Some(found) = parsed_params.kw.iter().find(|p| &p.name == kname) else {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-HELPER-KW-MISSING",
                    format!(
                        "helper `{name}` declares keyword `{kname}:` but its block has no such parameter"
                    ),
                ));
            };
            if *req {
                if found.default.is_some() {
                    return Err(self.bad_loc(
                        &found.loc,
                        "E-CLI-HELPER-KW-REQUIRED-DEFAULT",
                        format!(
                            "keyword parameter `{kname}:` is required in `kw:` but the block gives it a default"
                        ),
                    ));
                }
                kw_specs.push(HelperKwSpec {
                    name: kname.clone(),
                    ty: kty.clone(),
                    required: true,
                    default: None,
                    default_rust: None,
                });
            } else {
                let Some(ref def_node) = found.default else {
                    return Err(self.bad_loc(
                        &found.loc,
                        "E-CLI-HELPER-KW-OPTIONAL-NO-DEFAULT",
                        format!(
                            "keyword parameter `{kname}:` is optional in `kw:` so the block must give it a literal default"
                        ),
                    ));
                };
                let (default, default_rust) =
                    self.parse_helper_kw_default(def_node, kty, kty_name, kname)?;
                kw_specs.push(HelperKwSpec {
                    name: kname.clone(),
                    ty: kty.clone(),
                    required: false,
                    default,
                    default_rust: Some(default_rust),
                });
            }
        }

        for p in &parsed_params.kw {
            if !kw_decls.iter().any(|(k, _, _, _)| k == &p.name) {
                return Err(self.bad_loc(
                    &p.loc,
                    "E-CLI-HELPER-KW-UNDECLARED",
                    format!(
                        "helper `{name}` block has keyword parameter `{}:` that `kw:` does not declare",
                        p.name
                    ),
                ));
            }
        }

        let params: Vec<(String, Type)> = parsed_params
            .pos
            .into_iter()
            .zip(arg_types)
            .map(|((pname, _), ty)| (pname, ty))
            .collect();

        Ok(PendingHelper { unit_idx: 0, from_shared: false, name, line, params, kw: kw_specs, returns, block, declared_effects })
    }

    fn parse_helper_kw_default(
        &self,
        node: &ruby_prism::Node<'a>,
        ty: &Type,
        ty_name: &str,
        kname: &str,
    ) -> Result<(Option<DefaultValue>, String), CompileError> {
        if node.as_nil_node().is_some() {
            if !ty.is_opt() {
                return Err(self.bad_loc(
                    &node.location(),
                    "E-READER",
                    format!(
                        "keyword parameter `{kname}:` is not nil-able, so its default cannot be nil"
                    ),
                ));
            }
            return Ok((None, "None".to_string()));
        }
        let base = ty.unwrap_opt().unwrap_or(ty);
        let val = match base {
            Type::Scalar(ScalarType::String) => {
                let Some(s) = as_plain_string(node) else {
                    return Err(self.bad_loc(
                        &node.location(),
                        "E-READER",
                        format!("the default for keyword `{kname}:` must be a string literal"),
                    ));
                };
                DefaultValue::Str(s)
            }
            Type::Scalar(ScalarType::I32 | ScalarType::I64) => {
                let Some(n) = as_i64(node) else {
                    return Err(self.bad_loc(
                        &node.location(),
                        "E-READER",
                        format!("the default for keyword `{kname}:` must be an integer literal"),
                    ));
                };
                DefaultValue::Int(n)
            }
            Type::Scalar(ScalarType::F64) => {
                let Some(f) = as_f64(node).or_else(|| as_i64(node).map(|n| n as f64)) else {
                    return Err(self.bad_loc(
                        &node.location(),
                        "E-READER",
                        format!("the default for keyword `{kname}:` must be a number literal"),
                    ));
                };
                DefaultValue::Float(f)
            }
            Type::Scalar(ScalarType::Bool) => {
                let Some(b) = as_bool(node) else {
                    return Err(self.bad_loc(
                        &node.location(),
                        "E-READER",
                        format!("the default for keyword `{kname}:` must be true or false"),
                    ));
                };
                DefaultValue::Bool(b)
            }
            Type::List(elem) => match elem.as_ref() {
                Type::Scalar(ScalarType::String) => {
                    let Some(arr) = node.as_array_node() else {
                        return Err(self.bad_loc(
                            &node.location(),
                            "E-READER",
                            format!(
                                "the default for keyword `{kname}:` must be an array of string literals"
                            ),
                        ));
                    };
                    let mut out = Vec::new();
                    for el in arr.elements().iter() {
                        let Some(s) = as_plain_string(&el) else {
                            return Err(self.bad_loc(
                                &el.location(),
                                "E-READER",
                                format!(
                                    "the default for keyword `{kname}:` must be an array of string literals"
                                ),
                            ));
                        };
                        out.push(s);
                    }
                    DefaultValue::StrList(out)
                }
                Type::Scalar(ScalarType::I64) => {
                    let Some(arr) = node.as_array_node() else {
                        return Err(self.bad_loc(
                            &node.location(),
                            "E-READER",
                            format!(
                                "the default for keyword `{kname}:` must be an array of integer literals"
                            ),
                        ));
                    };
                    let mut out = Vec::new();
                    for el in arr.elements().iter() {
                        let Some(n) = as_i64(&el) else {
                            return Err(self.bad_loc(
                                &el.location(),
                                "E-READER",
                                format!(
                                    "the default for keyword `{kname}:` must be an array of integer literals"
                                ),
                            ));
                        };
                        out.push(n);
                    }
                    DefaultValue::IntList(out)
                }
                Type::Scalar(ScalarType::F64) => {
                    let Some(arr) = node.as_array_node() else {
                        return Err(self.bad_loc(
                            &node.location(),
                            "E-READER",
                            format!(
                                "the default for keyword `{kname}:` must be an array of number literals"
                            ),
                        ));
                    };
                    let mut out = Vec::new();
                    for el in arr.elements().iter() {
                        let Some(f) = as_f64(&el).or_else(|| as_i64(&el).map(|n| n as f64)) else {
                            return Err(self.bad_loc(
                                &el.location(),
                                "E-READER",
                                format!(
                                    "the default for keyword `{kname}:` must be an array of number literals"
                                ),
                            ));
                        };
                        out.push(f);
                    }
                    DefaultValue::FloatList(out)
                }
                _ => {
                    return Err(self.bad_loc(
                        &node.location(),
                        "E-READER",
                        format!(
                            "keyword parameter `{kname}:` of type :{ty_name} cannot have a literal default"
                        ),
                    ));
                }
            },
            _ => {
                return Err(self.bad_loc(
                    &node.location(),
                    "E-READER",
                    format!(
                        "keyword parameter `{kname}:` of type :{ty_name} cannot have a literal default"
                    ),
                ));
            }
        };
        let rust_expr = val.to_rust_param_expr(ty);
        Ok((Some(val), rust_expr))
    }

    fn read_command_header(
        &self,
        call: DslCall<'a>,
        args_structs: &[ArgsStruct],
        existing: &[PendingCommand<'a>],
    ) -> Result<PendingCommand<'a>, CompileError> {
        self.check_pos_count(&call, 1, "command(name, [args:], [about:], [effects:])")?;
        self.check_allowed_kw(&call, &["args", "about", "effects", "as", "aliases"])?;
        let declared_effects = crate::lang2::parse_optional_effects(self.path, self.source, &call)?;
        let name = self.expect_snake(&call.pos[0])?;
        let (cli_name, aliases) = crate::reader_methods::parse_command_cli_names(self.path, self.source, &call, &name, existing)?;
        let line = self.loc_line(&call.loc);

        if existing.iter().any(|c| c.name == name) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-DUPLICATE-COMMAND",
                format!("duplicate command `{name}`"),
            ));
        }

        let args_struct = match call.kw_get("args") {
            Some(n) => Some(self.expect_camel(n)?),
            None => None,
        };
        let resolved_struct = match &args_struct {
            Some(sname) => Some(self.find_args(&call.loc, sname, args_structs)?),
            None => None,
        };
        let about = match call.kw_get("about") {
            Some(n) => Some(self.expect_str(n)?),
            None => None,
        };
        let cmd_block = self.require_decl_block(&call)?;
        let children = self.decl_children(cmd_block)?;

        let mut runs = Vec::new();
        for mut child in children {
            if child.name != "run" {
                return Err(self.bad_suggest(
                    &child.loc,
                    "E-READER",
                    format!("unknown DSL call `{}` (valid in `command`: run)", child.name),
                    &child.name,
                    ["run"],
                ));
            }
            self.check_pos_count(&child, 0, "run()")?;
            self.check_allowed_kw(&child, &[])?;
            let run_block = self.take_body_block(&mut child)?;
            runs.push(run_block);
        }
        if runs.len() != 1 {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-COMMAND-RUN-COUNT",
                format!(
                    "command `{name}` needs exactly one `run do ... end` block, got {}",
                    runs.len()
                ),
            ));
        }
        let run_block = runs.pop().unwrap();
        let (param_names, param_types) = self.bind_run_params(&run_block, resolved_struct, &format!("command `{name}`"))?;
        Ok(PendingCommand { unit_idx: 0, name, cli_name, aliases, line, args_struct, about, param_names, param_types, block: run_block, declared_effects })
    }

    fn read_root_run_header(&self, mut call: DslCall<'a>, args_structs: &[ArgsStruct]) -> Result<PendingCommand<'a>, CompileError> {
        self.check_pos_count(&call, 0, "run([args:], [about:], [effects:])")?;
        self.check_allowed_kw(&call, &["args", "about", "effects"])?;
        let declared_effects = crate::lang2::parse_optional_effects(self.path, self.source, &call)?;
        let line = self.loc_line(&call.loc);
        let args_struct = match call.kw_get("args") { Some(n) => Some(self.expect_camel(n)?), None => None };
        let resolved_struct = match &args_struct { Some(sname) => Some(self.find_args(&call.loc, sname, args_structs)?), None => None };
        let about = match call.kw_get("about") { Some(n) => Some(self.expect_str(n)?), None => None };
        let run_block = self.take_body_block(&mut call)?;
        let (param_names, param_types) = self.bind_run_params(&run_block, resolved_struct, "top-level `run`")?;
        Ok(PendingCommand { unit_idx: 0, name: "root".to_string(), cli_name: None, aliases: Vec::new(), line, args_struct, about, param_names, param_types, block: run_block, declared_effects })
    }

    fn bind_run_params(&self, run_block: &ruby_prism::BlockNode<'a>, resolved_struct: Option<&ArgsStruct>, owner: &str) -> Result<(Vec<String>, Vec<(String, Type)>), CompileError> {
        let parsed_params = self.parse_block_params(run_block)?;
        if !parsed_params.kw.is_empty() { return Err(self.bad_loc(&parsed_params.kw[0].loc, "E-READER", "`run` block takes only plain positional parameters")); }
        let (mut param_names, mut param_types) = (Vec::new(), Vec::new());
        match resolved_struct {
            Some(s) => {
                let fnames: Vec<&str> = s.fields.iter().map(|f| f.name.as_str()).collect();
                for (pname, ploc) in parsed_params.pos {
                    let Some(field) = s.fields.iter().find(|f| f.name == pname) else {
                        return Err(self.bad_suggest(&ploc, "E-READER", format!("`{pname}` is not a field of {} (fields: {})", s.name, fnames.join(", ")), &pname, fnames.iter().copied()));
                    };
                    param_names.push(pname.clone());
                    param_types.push((pname, field.ty.clone()));
                }
            }
            None => if let Some((pname, ploc)) = parsed_params.pos.first() {
                return Err(self.bad_loc(ploc, "E-READER", format!("{owner} declares no `args:` struct, so `run` cannot take parameter `{pname}`")));
            },
        }
        Ok((param_names, param_types))
    }

    fn read_law_header(
        &self,
        mut call: DslCall<'a>,
        args_structs: &[ArgsStruct],
        existing: &[PendingLaw<'a>],
    ) -> Result<PendingLaw<'a>, CompileError> {
        self.check_pos_count(&call, 1, "law(name, [forall:], [cases:])")?;
        self.check_allowed_kw(&call, &["forall", "cases"])?;
        let name = self.expect_snake(&call.pos[0])?;
        let forall = match call.kw_get("forall") {
            Some(n) => Some(self.expect_camel(n)?),
            None => None,
        };
        let cases_opt = match call.kw_get("cases") {
            Some(n) => Some(self.expect_uint(n)?),
            None => None,
        };
        let line = self.loc_line(&call.loc);

        if existing.iter().any(|l| l.name == name) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-DUPLICATE-LAW",
                format!("duplicate law `{name}`"),
            ));
        }

        let block = self.take_body_block(&mut call)?;
        let parsed_params = self.parse_block_params(&block)?;
        if !parsed_params.kw.is_empty() {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-LAW-PARAMS",
                "a law's block takes only plain parameters (the fields of its forall: struct)",
            ));
        }

        if cases_opt.is_some() && forall.is_none() {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-LAW-CASES",
                "`cases:` needs `forall:`; an example law runs once",
            ));
        }
        if let Some(c) = cases_opt {
            if c < 1 {
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-LAW-CASES",
                    "`cases:` must be at least 1",
                ));
            }
        }
        if parsed_params.pos.len() > MAX_LAW_PARAMS {
            let loc = block
                .parameters()
                .map(|p| p.location())
                .unwrap_or(call.loc);
            return Err(self.bad_loc(
                &loc,
                "E-CLI-LAW-PARAMS",
                format!(
                    "a law takes at most {MAX_LAW_PARAMS} parameters, got {}",
                    parsed_params.pos.len()
                ),
            ));
        }

        let mut law_params: Vec<FieldSpec> = Vec::new();
        if let Some(ref sname) = forall {
            let s = self.find_args(&call.loc, sname, args_structs)?;
            let field_names: Vec<&str> = s.fields.iter().map(|f| f.name.as_str()).collect();
            if parsed_params.pos.is_empty() {
                let sample = field_names
                    .iter()
                    .take(2)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ");
                return Err(self.bad_loc(
                    &call.loc,
                    "E-CLI-LAW-PARAMS",
                    format!("law `{name}` names no fields; write `do |{sample}|`"),
                ));
            }
            let params_loc = block
                .parameters()
                .map(|p| p.location())
                .unwrap_or(call.loc);
            for (pname, _ploc) in &parsed_params.pos {
                let Some(field) = s.fields.iter().find(|f| f.name == *pname) else {
                    return Err(self.bad_suggest(
                        &params_loc,
                        "E-CLI-LAW-FIELD",
                        format!(
                            "`{pname}` is not a field of {} (fields: {})",
                            s.name,
                            field_names.join(", ")
                        ),
                        pname,
                        field_names.iter().copied(),
                    ));
                };
                law_params.push(field.clone());
            }
        } else if !parsed_params.pos.is_empty() {
            let params_loc = block
                .parameters()
                .map(|p| p.location())
                .unwrap_or(call.loc);
            return Err(self.bad_loc(
                &params_loc,
                "E-CLI-LAW-PARAMS",
                "an example law takes no parameters; add `forall: :Args` to quantify over inputs",
            ));
        }

        let cases = match cases_opt {
            Some(c) => u32::try_from(c).unwrap_or(u32::MAX),
            None => DEFAULT_LAW_CASES,
        };

        Ok(PendingLaw {
            unit_idx: 0,
            name,
            line,
            forall,
            cases,
            params: law_params,
            block,
        })
    }

    fn read_rust_crate(
        &self,
        call: &DslCall<'a>,
        existing: &[RustCrate],
    ) -> Result<RustCrate, CompileError> {
        self.check_pos_count(call, 2, "rust_crate(crate, version)")?;
        self.check_allowed_kw(call, &[])?;
        self.forbid_block(call)?;
        let name = self.expect_str(&call.pos[0])?;
        let version = self.expect_str(&call.pos[1])?;
        if !is_cli_name(&name) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-CRATE-NAME",
                "crate name must match [a-z][a-z0-9_-]*",
            ));
        }
        if OWN_CRATES.contains(&name.as_str()) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-CRATE-OWN",
                format!("`{name}` is already a dependency of every generated cli"),
            ));
        }
        if !is_crate_version(&version) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-CRATE-VERSION",
                "crate version must look like 1, 1.2 or 1.2.3 (optionally ^ or ~)",
            ));
        }
        if existing.iter().any(|c| c.name == name) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-DUPLICATE-CRATE",
                format!("duplicate rust_crate `{name}`"),
            ));
        }
        Ok(RustCrate {
            name,
            version,
            line: self.loc_line(&call.loc),
        })
    }

    fn read_extern(
        &self,
        call: &DslCall<'a>,
        existing: &[ExternSpec],
        helpers: &[PendingHelper<'a>],
    ) -> Result<ExternSpec, CompileError> {
        self.check_pos_count(call, 1, "rust_fn(name, args:, returns:, [fallible:], [effects:])")?;
        self.check_allowed_kw(call, &["args", "returns", "fallible", "effects"])?;
        let declared_effects = crate::lang2::parse_optional_effects(self.path, self.source, call)?;
        self.forbid_block(call)?;
        let name = self.expect_snake(&call.pos[0])?;
        let args_node = self.require_kw(call, "args")?;
        let ret_node = self.require_kw(call, "returns")?;
        let fallible = match call.kw_get("fallible") {
            Some(node) => self.expect_bool(node)?,
            None => false,
        };
        if existing.iter().any(|e| e.name == name) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-DUPLICATE-RUST-FN",
                format!("duplicate rust_fn `{name}`"),
            ));
        }
        if helpers.iter().any(|h| h.name == name) {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-HELPER-IS-RUST-FN",
                format!("helper `{name}` has the same name as a rust_fn"),
            ));
        }
        let args = self.expect_type_array(args_node, EXTERN_ARG_TYPES)?;
        let ret_name = self.expect_symbol_in(ret_node, HELPER_TYPE_NAMES)?;
        let returns = HelperType::from_dsl(&ret_name).expect("validated helper type");
        Ok(ExternSpec { name, line: self.loc_line(&call.loc), args, returns, fallible, declared_effects })
    }

    #[allow(clippy::too_many_arguments)]
    fn read_setting(
        &self,
        call: &DslCall<'a>,
        seen: &mut BTreeSet<String>,
        pure_dsl: &mut bool,
        fips_strict: &mut bool,
        pqc_strict: &mut bool,
        compact_profile: &mut bool,
        direct_parser: &mut bool,
    ) -> Result<(), CompileError> {
        if let Some(ref blk) = call.block {
            return Err(self.bad_loc(
                &blk.location(),
                "E-CLI-SET",
                "`set` does not take a block",
            ));
        }
        if let Some((k, kloc, _)) = call.kw.first() {
            return Err(self.bad_loc(
                kloc,
                "E-CLI-SET",
                format!(
                    "`set` does not take keyword arguments (unexpected `{k}:`); expected `set :key, :value`"
                ),
            ));
        }
        if call.pos.len() != 2 {
            return Err(self.bad_loc(
                &call.loc,
                "E-CLI-SET",
                format!(
                    "`set` takes 2 positional symbol arguments (`set :key, :value`), got {}",
                    call.pos.len()
                ),
            ));
        }
        let Some(key) = as_symbol(&call.pos[0]) else {
            return Err(self.bad_loc(
                &call.pos[0].location(),
                "E-CLI-SET",
                "`set` key must be a symbol (supported: :rust, :fips, :pqc, :profile, :parser)",
            ));
        };
        let Some(val) = as_symbol(&call.pos[1]) else {
            return Err(self.bad_loc(
                &call.pos[1].location(),
                "E-CLI-SET",
                format!("`set :{key}` value must be a symbol"),
            ));
        };

        match key.as_str() {
            "rust" => {
                if !seen.insert(key.clone()) {
                    return Err(self.bad_loc(
                        &call.loc,
                        "E-CLI-SET",
                        "duplicate `set :rust` declaration",
                    ));
                }
                match parse_rust_policy_value(&val) {
                    Some(p) => *pure_dsl = matches!(p, RustEscapePolicy::None),
                    None => {
                        return Err(self.bad_suggest(
                            &call.pos[1].location(),
                            "E-CLI-SET",
                            format!(
                                "unsupported value `:{val}` for `set :rust` (supported: :none, :allow)"
                            ),
                            &val,
                            ["none", "allow"],
                        ));
                    }
                }
            }
            "fips" | "pqc" | "profile" | "parser" => {
                if !seen.insert(key.clone()) {
                    return Err(self.bad_loc(&call.loc, "E-CLI-SET", format!("duplicate `set :{key}` declaration")));
                }
                let (flag, on, off) = match key.as_str() {
                    "fips" => (fips_strict, "strict", "off"),
                    "pqc" => (pqc_strict, "strict", "off"),
                    "parser" => (direct_parser, "direct", "clap"),
                    _ => (compact_profile, "compact", "default"),
                };
                match val.as_str() {
                    v if v == on => *flag = true,
                    v if v == off => *flag = false,
                    other => {
                        return Err(self.bad_suggest(
                            &call.pos[1].location(),
                            "E-CLI-SET",
                            format!("unsupported value `:{other}` for `set :{key}` (supported: :{on}, :{off})"),
                            other,
                            [on, off],
                        ));
                    }
                }
            }
            other => {
                return Err(self.bad_suggest(
                    &call.pos[0].location(),
                    "E-CLI-SET",
                    format!("unknown `set` key `:{other}` (supported: :rust, :fips, :pqc, :profile, :parser)"),
                    other,
                    ["rust", "fips", "pqc", "profile", "parser"],
                ));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_pending_command(&self, c: PendingCommand<'a>, helpers: &BTreeMap<String, HelperSig>, externs: &BTreeMap<String, ExternSig>, structs: &BTreeMap<String, Vec<(String, Type)>>, lang2: &Lang2Decls, embedded: &BTreeMap<String, String>, sql: Option<&SqlSurface>, ctx: &MethodCompileCtx, regexes: &mut Vec<RegexSpec>) -> Result<CommandSpec, CompileError> {
        let (mut body, uses_http_client, returns_unit) = match self.lower_body_block(&c.block, c.param_types.clone(), Type::string(), helpers, externs, structs, lang2, embedded, sql, BodyKind::Command, ctx) {
            Ok((b, h)) => (b, h, false),
            Err(orig) => match self.lower_body_block(&c.block, c.param_types, Type::Unit, helpers, externs, structs, lang2, embedded, sql, BodyKind::Command, ctx) {
                Ok((b, h)) if b.ty == Type::Unit => (b, h, true),
                _ => return Err(orig),
            },
        };
        remap_body_regexes(&mut body, regexes);
        Ok(CommandSpec { name: c.name, cli_name: c.cli_name, aliases: c.aliases, line: c.line, args_struct: c.args_struct, about: c.about, param_names: c.param_names, body, declared_effects: c.declared_effects, uses_http_client, returns_unit })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn lower_body_block(
        &self,
        block: &ruby_prism::BlockNode<'a>,
        mut params: Vec<(String, Type)>,
        expected_return: Type,
        helpers: &BTreeMap<String, HelperSig>,
        externs: &BTreeMap<String, ExternSig>,
        structs: &BTreeMap<String, Vec<(String, Type)>>,
        lang2: &Lang2Decls,
        embedded_files: &BTreeMap<String, String>,
        sql: Option<&SqlSurface>,
        kind: BodyKind,
        ctx: &MethodCompileCtx,
    ) -> Result<(LoweredBody, bool), CompileError> {
        let Some(body_node) = block.body() else {
            return Err(self.bad_loc(&block.location(), "E-BODY", "empty body"));
        };
        let Some(stmts) = body_node.as_statements_node() else {
            return Err(self.bad_loc(&body_node.location(), "E-BODY", "expected statements in body"));
        };
        if matches!(kind, BodyKind::Command) && sql.is_some() && !params.iter().any(|(n, _)| n == "db") {
            params.push(("db".to_string(), Type::Opaque(DB_HANDLE_TY.to_string())));
        }
        let ext = ClapBodyExt::new(sql, matches!(kind, BodyKind::Command), !matches!(kind, BodyKind::Law));
        let cfg = BodyConfig::new(self.path, self.source, &ext)
            .with_params(params)
            .with_expected_return(expected_return)
            .with_helpers(helpers.clone())
            .with_externs(externs.clone())
            .with_structs(structs.clone())
            .with_tagged_enums(lang2.tagged_enum_map())
            .with_newtypes(lang2.newtype_map())
            .with_embedded_files(embedded_files.clone())
            .with_method_ctx(ctx.clone())
            .with_wrap_return_ok(matches!(kind, BodyKind::Command | BodyKind::Law));
        let mut compiler = BodyCompiler::new(cfg);
        let mut body = compiler
            .compile_statements(&stmts)
            .map_err(|err| reword_body_error(err, kind))?;
        let db_eff = ext.recorded_effects();
        if !db_eff.is_pure() {
            body.inferred_effects = body.inferred_effects.union(db_eff);
        }
        Ok((body, ext.uses_http_client()))
    }

    #[allow(clippy::type_complexity)]
    fn compute_reachability(
        &self,
        args_structs: &[ArgsStruct],
        commands: &[CommandSpec],
        helpers: &mut [HelperSpec],
        laws: &[LawSpec],
        regexes: &mut [RegexSpec],
        shared_helpers: &BTreeSet<String>,
        modules: &[ModuleSpec],
        struct_impls: &[StructImplSpec],
    ) -> Result<(BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, BTreeSet<String>, bool, bool), CompileError> {
        let helper_map: HashMap<&str, &HelperSpec> =
            helpers.iter().map(|h| (h.name.as_str(), h)).collect();

        let closure = |roots: Vec<&BTreeSet<String>>| -> BTreeSet<String> {
            let mut seen = BTreeSet::new();
            let mut queue: VecDeque<String> = VecDeque::new();
            for set in roots {
                for name in set {
                    queue.push_back(name.clone());
                }
            }
            while let Some(name) = queue.pop_front() {
                if !seen.insert(name.clone()) {
                    continue;
                }
                if let Some(h) = helper_map.get(name.as_str()) {
                    for dep in &h.body.used_helpers {
                        if !seen.contains(dep) {
                            queue.push_back(dep.clone());
                        }
                    }
                }
            }
            seen
        };

        let method_bodies: Vec<&LoweredMethod> = modules
            .iter()
            .flat_map(|m| m.methods.iter())
            .chain(struct_impls.iter().flat_map(|s| s.methods.iter()))
            .collect();
        let command_helpers: BTreeSet<String> = commands
            .iter()
            .flat_map(|c| c.body.used_helpers.iter().cloned())
            .collect();
        let method_helpers: BTreeSet<String> = method_bodies
            .iter()
            .flat_map(|m| m.used_helpers.iter().cloned())
            .collect();
        let runtime_helpers = closure(vec![&command_helpers, &method_helpers]);
        let law_helpers = closure(laws.iter().map(|l| &l.body.used_helpers).collect());

        for h in helpers.iter_mut() {
            h.used_in_runtime = runtime_helpers.contains(&h.name);
            h.used_in_laws = law_helpers.contains(&h.name);
            if !h.used_in_runtime && !h.used_in_laws && !shared_helpers.contains(&h.name) {
                return Err(self.bad_at_span(
                    self.index.whole_line_span(self.source, h.line),
                    "E-CLI-UNUSED-HELPER",
                    format!(
                        "helper `{}` is never used; call it from a command or a law, or remove it",
                        h.name
                    ),
                ));
            }
        }

        let mut checked_ops = BTreeSet::new();
        let mut live_regex_ids = BTreeSet::new();

        let runtime_args: BTreeSet<&str> = commands
            .iter()
            .filter_map(|c| c.args_struct.as_deref())
            .collect();
        for a in args_structs {
            if !runtime_args.contains(a.name.as_str()) {
                continue;
            }
            for f in &a.fields {
                if let Some(ref rid) = f.pattern_regex_id {
                    live_regex_ids.insert(rid.clone());
                }
            }
        }
        for c in commands {
            checked_ops.extend(c.body.checked_ops.iter().cloned());
            for (rid, _) in &c.body.regexes {
                live_regex_ids.insert(rid.clone());
            }
        }
        for h in helpers.iter().filter(|h| h.used_in_runtime) {
            checked_ops.extend(h.body.checked_ops.iter().cloned());
            for (rid, _) in &h.body.regexes {
                live_regex_ids.insert(rid.clone());
            }
        }
        for m in &method_bodies {
            checked_ops.extend(m.checked_ops.iter().cloned());
            for (rid, _) in &m.regexes {
                live_regex_ids.insert(rid.clone());
            }
        }

        let mut law_checked_ops = BTreeSet::new();
        for l in laws {
            for op in &l.body.checked_ops {
                if !checked_ops.contains(op) {
                    law_checked_ops.insert(op.clone());
                }
            }
        }
        for h in helpers
            .iter()
            .filter(|h| !h.used_in_runtime && h.used_in_laws)
        {
            for op in &h.body.checked_ops {
                if !checked_ops.contains(op) {
                    law_checked_ops.insert(op.clone());
                }
            }
        }

        let mut stdlib_runtime = BTreeSet::new();
        let mut law_stdlib_runtime = BTreeSet::new();
        let mut uses_sqlite_runtime = false;
        let mut uses_http_client = false;
        for c in commands {
            stdlib_runtime.extend(c.body.stdlib_runtime.iter().cloned());
            uses_sqlite_runtime |= c.body.uses_sqlite_runtime; uses_http_client |= c.uses_http_client;
        }
        for h in helpers.iter().filter(|h| h.used_in_runtime) {
            stdlib_runtime.extend(h.body.stdlib_runtime.iter().cloned());
            collect_helper_opaque_tags(h, &mut stdlib_runtime);
            uses_sqlite_runtime |= h.body.uses_sqlite_runtime; uses_http_client |= h.uses_http_client;
        }
        for m in &method_bodies {
            stdlib_runtime.extend(m.stdlib_runtime.iter().cloned());
            collect_opaque_runtime_tags(&m.returns, &mut stdlib_runtime);
            for (_, t) in &m.params { collect_opaque_runtime_tags(t, &mut stdlib_runtime); }
            uses_sqlite_runtime |= m.uses_sqlite_runtime;
        }
        for l in laws {
            for tag in &l.body.stdlib_runtime {
                if !stdlib_runtime.contains(tag) { law_stdlib_runtime.insert(tag.clone()); }
            }
            uses_sqlite_runtime |= l.body.uses_sqlite_runtime; uses_http_client |= l.uses_http_client;
        }
        for h in helpers.iter().filter(|h| !h.used_in_runtime && h.used_in_laws) {
            for tag in &h.body.stdlib_runtime {
                if !stdlib_runtime.contains(tag) { law_stdlib_runtime.insert(tag.clone()); }
            }
            let mut sig_tags = BTreeSet::new();
            collect_helper_opaque_tags(h, &mut sig_tags);
            for tag in sig_tags { if !stdlib_runtime.contains(&tag) { law_stdlib_runtime.insert(tag); } }
            uses_sqlite_runtime |= h.body.uses_sqlite_runtime; uses_http_client |= h.uses_http_client;
        }

        for r in regexes.iter_mut() {
            r.runtime = live_regex_ids.contains(&r.id);
        }

        Ok((checked_ops, law_checked_ops, stdlib_runtime, law_stdlib_runtime, uses_sqlite_runtime, uses_http_client))
    }

    fn find_args<'b>(
        &self,
        loc: &ruby_prism::Location<'a>,
        name: &str,
        args_structs: &'b [ArgsStruct],
    ) -> Result<&'b ArgsStruct, CompileError> {
        if let Some(found) = args_structs.iter().find(|a| a.name == name) {
            return Ok(found);
        }
        let declared: Vec<&str> = args_structs.iter().map(|a| a.name.as_str()).collect();
        let list = if declared.is_empty() {
            "none is declared above".to_string()
        } else {
            format!("declared above: {}", declared.join(", "))
        };
        Err(self.bad_suggest(
            loc,
            "E-READER",
            format!("args `{name}` is not declared above ({list})"),
            name,
            declared.iter().copied(),
        ))
    }

    fn decl_children(&self, block: &ruby_prism::BlockNode<'a>) -> Result<Vec<DslCall<'a>>, CompileError> {
        block_children(block, self.index, self.path, self.source)
    }

    fn parse_block_params(
        &self,
        block: &ruby_prism::BlockNode<'a>,
    ) -> Result<ParsedBlockParams<'a>, CompileError> {
        let Some(params_node) = block.parameters() else {
            return Ok(ParsedBlockParams {
                pos: Vec::new(),
                kw: Vec::new(),
            });
        };
        let Some(bp) = params_node.as_block_parameters_node() else {
            return Err(self.bad_loc(
                &params_node.location(),
                "E-READER",
                "unsupported block parameters",
            ));
        };
        if !bp.locals().is_empty() {
            return Err(self.bad_loc(
                &bp.location(),
                "E-READER",
                "block-local variables are not allowed",
            ));
        }
        let Some(plist) = bp.parameters() else {
            return Ok(ParsedBlockParams {
                pos: Vec::new(),
                kw: Vec::new(),
            });
        };
        if !plist.optionals().is_empty()
            || !plist.posts().is_empty()
            || plist.rest().is_some()
            || plist.keyword_rest().is_some()
            || plist.block().is_some()
        {
            return Err(self.bad_loc(
                &plist.location(),
                "E-READER",
                "only required positional parameters and keyword parameters are allowed",
            ));
        }

        let mut seen = BTreeSet::new();
        let mut pos = Vec::new();
        for p in plist.requireds().iter() {
            let Some(req) = p.as_required_parameter_node() else {
                return Err(self.bad_loc(
                    &p.location(),
                    "E-READER",
                    "unsupported parameter in block",
                ));
            };
            let pname = String::from_utf8_lossy(req.name().as_slice()).into_owned();
            if !is_snake(&pname) || is_rust_kw(&pname) {
                return Err(self.bad_loc(
                    &req.location(),
                    "E-READER",
                    format!("parameter `{pname}` must be snake_case and not a Rust keyword"),
                ));
            }
            if !seen.insert(pname.clone()) {
                return Err(self.bad_loc(
                    &req.location(),
                    "E-READER",
                    format!("duplicate parameter `{pname}`"),
                ));
            }
            pos.push((pname, req.location()));
        }

        let mut kw = Vec::new();
        for k in plist.keywords().iter() {
            if let Some(rk) = k.as_required_keyword_parameter_node() {
                let kname = String::from_utf8_lossy(rk.name().as_slice()).into_owned();
                if !is_snake(&kname) || is_rust_kw(&kname) {
                    return Err(self.bad_loc(
                        &rk.location(),
                        "E-READER",
                        format!("parameter `{kname}` must be snake_case and not a Rust keyword"),
                    ));
                }
                if !seen.insert(kname.clone()) {
                    return Err(self.bad_loc(
                        &rk.location(),
                        "E-READER",
                        format!("duplicate parameter `{kname}`"),
                    ));
                }
                kw.push(ParsedKwParam {
                    name: kname,
                    loc: rk.location(),
                    default: None,
                });
            } else if let Some(ok) = k.as_optional_keyword_parameter_node() {
                let kname = String::from_utf8_lossy(ok.name().as_slice()).into_owned();
                if !is_snake(&kname) || is_rust_kw(&kname) {
                    return Err(self.bad_loc(
                        &ok.location(),
                        "E-READER",
                        format!("parameter `{kname}` must be snake_case and not a Rust keyword"),
                    ));
                }
                if !seen.insert(kname.clone()) {
                    return Err(self.bad_loc(
                        &ok.location(),
                        "E-READER",
                        format!("duplicate parameter `{kname}`"),
                    ));
                }
                kw.push(ParsedKwParam {
                    name: kname,
                    loc: ok.location(),
                    default: Some(ok.value()),
                });
            } else {
                return Err(self.bad_loc(
                    &k.location(),
                    "E-READER",
                    "unsupported keyword parameter in block",
                ));
            }
        }

        Ok(ParsedBlockParams { pos, kw })
    }

    fn check_pos_count(
        &self,
        call: &DslCall<'a>,
        expected: usize,
        shape: &str,
    ) -> Result<(), CompileError> {
        if call.pos.len() != expected {
            return Err(self.bad_loc(
                &call.loc,
                "E-READER",
                format!(
                    "`{}` takes {expected} positional argument(s), got {}; expected `{shape}`",
                    call.name,
                    call.pos.len()
                ),
            ));
        }
        Ok(())
    }

    fn check_allowed_kw(&self, call: &DslCall<'a>, allowed: &[&str]) -> Result<(), CompileError> {
        for (k, kloc, _) in &call.kw {
            if !allowed.contains(&k.as_str()) {
                return Err(self.bad_suggest(
                    kloc,
                    "E-READER",
                    format!(
                        "unknown keyword `{k}:` for `{}` (allowed: {})",
                        call.name,
                        allowed.join(", ")
                    ),
                    k,
                    allowed.iter().copied(),
                ));
            }
        }
        Ok(())
    }

    fn require_kw<'b>(
        &self,
        call: &'b DslCall<'a>,
        key: &str,
    ) -> Result<&'b ruby_prism::Node<'a>, CompileError> {
        call.kw_get(key).ok_or_else(|| {
            self.bad_loc(
                &call.loc,
                "E-READER",
                format!("`{}` requires `{key}:`", call.name),
            )
        })
    }

    fn require_decl_block<'b>(
        &self,
        call: &'b DslCall<'a>,
    ) -> Result<&'b ruby_prism::BlockNode<'a>, CompileError> {
        let Some(ref blk) = call.block else {
            return Err(self.bad_loc(
                &call.loc,
                "E-READER",
                format!("`{}` needs a do ... end block", call.name),
            ));
        };
        if let Some(params) = blk.parameters() {
            return Err(self.bad_loc(
                &params.location(),
                "E-READER",
                format!("`{}` block takes no parameters", call.name),
            ));
        }
        Ok(blk)
    }

    fn take_body_block(
        &self,
        call: &mut DslCall<'a>,
    ) -> Result<ruby_prism::BlockNode<'a>, CompileError> {
        call.block.take().ok_or_else(|| {
            self.bad_loc(
                &call.loc,
                "E-READER",
                format!("`{}` needs a do ... end block", call.name),
            )
        })
    }

    fn forbid_block(&self, call: &DslCall<'a>) -> Result<(), CompileError> {
        if let Some(ref blk) = call.block {
            return Err(self.bad_loc(
                &blk.location(),
                "E-READER",
                format!("`{}` takes no block", call.name),
            ));
        }
        Ok(())
    }

    fn expect_str(&self, node: &ruby_prism::Node<'a>) -> Result<String, CompileError> {
        as_plain_string(node).ok_or_else(|| {
            self.bad_loc(
                &node.location(),
                "E-READER",
                "expected a plain string literal",
            )
        })
    }

    fn expect_bool(&self, node: &ruby_prism::Node<'a>) -> Result<bool, CompileError> {
        as_bool(node).ok_or_else(|| {
            self.bad_loc(&node.location(), "E-READER", "expected true or false")
        })
    }

    fn expect_uint(&self, node: &ruby_prism::Node<'a>) -> Result<usize, CompileError> {
        let Some(n) = as_i64(node) else {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                "expected a non-negative integer literal",
            ));
        };
        usize::try_from(n).map_err(|_| {
            self.bad_loc(
                &node.location(),
                "E-READER",
                "expected a non-negative integer literal",
            )
        })
    }

    fn expect_snake(&self, node: &ruby_prism::Node<'a>) -> Result<String, CompileError> {
        let Some(s) = as_symbol(node) else {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                "expected a symbol literal",
            ));
        };
        if !is_snake(&s) {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                format!("`:{s}` must be snake_case"),
            ));
        }
        if is_rust_kw(&s) {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                format!("`:{s}` is a Rust keyword"),
            ));
        }
        Ok(s)
    }

    fn expect_helper_name(&self, node: &ruby_prism::Node<'a>) -> Result<String, CompileError> {
        let Some(s) = as_symbol(node) else {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                "expected a symbol literal",
            ));
        };
        if !is_helper_name(&s) {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                format!("`:{s}` must be snake_case, optionally ending in `?`"),
            ));
        }
        if is_rust_kw(&s) {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                format!("`:{s}` is a Rust keyword"),
            ));
        }
        Ok(s)
    }

    fn expect_camel(&self, node: &ruby_prism::Node<'a>) -> Result<String, CompileError> {
        let Some(s) = as_symbol(node) else {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                "expected a symbol literal",
            ));
        };
        if !is_camel(&s) {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                format!("`:{s}` must be CamelCase"),
            ));
        }
        if is_rust_kw(&s) {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                format!("`:{s}` is a Rust keyword"),
            ));
        }
        Ok(s)
    }

    fn expect_symbol_in(
        &self,
        node: &ruby_prism::Node<'a>,
        allowed: &[&str],
    ) -> Result<String, CompileError> {
        let Some(s) = as_symbol(node) else {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                "expected a symbol literal",
            ));
        };
        if !allowed.contains(&s.as_str()) {
            let list = allowed
                .iter()
                .map(|a| format!(":{a}"))
                .collect::<Vec<_>>()
                .join(" ");
            return Err(self.bad_suggest(
                &node.location(),
                "E-READER",
                format!("`:{s}` is not one of {list}"),
                &s,
                allowed.iter().copied(),
            ));
        }
        Ok(s)
    }

    fn expect_str_array(&self, node: &ruby_prism::Node<'a>) -> Result<Vec<String>, CompileError> {
        let Some(arr) = node.as_array_node() else {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                "expected an array of string literals",
            ));
        };
        let mut out = Vec::new();
        for el in arr.elements().iter() {
            out.push(self.expect_str(&el)?);
        }
        Ok(out)
    }

    fn expect_type_array(
        &self,
        node: &ruby_prism::Node<'a>,
        allowed: &[&str],
    ) -> Result<Vec<Type>, CompileError> {
        let Some(arr) = node.as_array_node() else {
            return Err(self.bad_loc(
                &node.location(),
                "E-READER",
                "expected an array of type symbols",
            ));
        };
        let mut out = Vec::new();
        for el in arr.elements().iter() {
            let name = self.expect_symbol_in(&el, allowed)?;
            let ty = HelperType::from_dsl(&name).expect("validated type symbol");
            out.push(ty);
        }
        Ok(out)
    }

    fn loc_line(&self, loc: &ruby_prism::Location<'a>) -> usize {
        let (start, _) = loc_byte_range(self.source, loc);
        self.index.line_col(self.source, start).0
    }

    fn bad_loc(
        &self,
        loc: &ruby_prism::Location<'a>,
        code: &str,
        message: impl Into<String>,
    ) -> CompileError {
        let (start, end) = loc_byte_range(self.source, loc);
        Diagnostic::bad(
            self.path,
            self.source,
            start,
            end,
            code,
            message,
            None,
            std::iter::empty::<&str>(),
        )
    }

    fn bad_suggest<I, S>(
        &self,
        loc: &ruby_prism::Location<'a>,
        code: &str,
        message: impl Into<String>,
        word: &str,
        candidates: I,
    ) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let (start, end) = loc_byte_range(self.source, loc);
        Diagnostic::bad(
            self.path,
            self.source,
            start,
            end,
            code,
            message,
            Some(word),
            candidates,
        )
    }

    fn bad_at_span(&self, span: Span, code: &str, message: impl Into<String>) -> CompileError {
        CompileError::from_diagnostic(Diagnostic::at(self.path, span, code, message))
    }
}

fn as_plain_string(node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = as_string(node) {
        return Some(s);
    }
    if let Some(interp) = node.as_interpolated_string_node() {
        let mut out = String::new();
        for part in interp.parts().iter() {
            out.push_str(&as_string(&part)?);
        }
        return Some(out);
    }
    None
}

fn is_cli_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_crate_version(s: &str) -> bool {
    let rest = s
        .strip_prefix('^')
        .or_else(|| s.strip_prefix('~'))
        .unwrap_or(s);
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

pub(crate) fn intern_regex(regexes: &mut Vec<RegexSpec>, pattern: String, runtime: bool) -> String {
    if let Some(existing) = regexes.iter_mut().find(|r| r.pattern == pattern) {
        if runtime {
            existing.runtime = true;
        }
        return existing.id.clone();
    }
    let id = format!("RE_{}", regexes.len() + 1);
    regexes.push(RegexSpec {
        id: id.clone(),
        pattern,
        runtime,
    });
    id
}

/// Remap body-local regex identifiers (`RE_0`, `RE_1`, ...) to globally unique `RE_1`..`RE_N` IDs.
fn remap_body_regexes(body: &mut LoweredBody, global: &mut Vec<RegexSpec>) {
    if body.regexes.is_empty() {
        return;
    }
    let mut mapping: HashMap<String, String> = HashMap::new();
    let mut updated_regexes = Vec::with_capacity(body.regexes.len());
    for (local_id, pattern) in &body.regexes {
        let global_id = intern_regex(global, pattern.clone(), false);
        mapping.insert(local_id.clone(), global_id.clone());
        updated_regexes.push((global_id, pattern.clone()));
    }
    body.code = replace_ident_tokens(&body.code, &mapping);
    body.regexes = updated_regexes;
}

/// Single-pass identifier-boundary replacement (avoids cascading collisions like RE_1 -> RE_2 -> RE_3).
pub(crate) fn replace_ident_tokens(code: &str, mapping: &HashMap<String, String>) -> String {
    let bytes = code.as_bytes();
    let mut out = String::with_capacity(code.len());
    let mut i = 0;
    let mut in_str = false;
    let mut escape = false;
    while i < bytes.len() {
        if in_str {
            let b = bytes[i];
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            let ch = code[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if bytes[i] == b'\'' {
            if code[i..].starts_with("'\"'") {
                out.push_str("'\"'");
                i += 3;
                continue;
            }
            if code[i..].starts_with("'\\\"'") {
                out.push_str("'\\\"'");
                i += 4;
                continue;
            }
        }
        if bytes[i] == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if bytes[i] == b'R' && code[i..].starts_with("RE_") {
            let prev_ok = i == 0 || !is_ident_byte(bytes[i - 1]);
            if prev_ok {
                let mut end = i + 3;
                while end < bytes.len() && bytes[end].is_ascii_digit() {
                    end += 1;
                }
                let next_ok = end == bytes.len() || !is_ident_byte(bytes[end]);
                if end > i + 3 && next_ok {
                    let token = &code[i..end];
                    if let Some(replacement) = mapping.get(token) {
                        out.push_str(replacement);
                        i = end;
                        continue;
                    }
                }
            }
        }
        let ch = code[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn reword_body_error(mut err: CompileError, kind: BodyKind) -> CompileError {
    for diag in &mut err.diagnostics {
        let trimmed = diag
            .message
            .strip_prefix("type mismatch: ")
            .unwrap_or(&diag.message);
        match kind {
            BodyKind::Law => {
                if let Some(got) = trimmed
                    .strip_prefix("expected `bool`, got `")
                    .and_then(|s| s.strip_suffix('`'))
                {
                    diag.message = format!("a law must end in a true/false value, got {got}");
                } else if diag.message.contains("body cannot end in") {
                    diag.message =
                        "a law cannot end in `raise` or `return`; end it in a true/false value"
                            .to_string();
                }
            }
            BodyKind::Command => {
                if let Some(got) = trimmed
                    .strip_prefix("expected `String`, got `")
                    .and_then(|s| s.strip_suffix('`'))
                {
                    diag.message = format!(
                        "body must return a string, got {got}; end it in the string to print (use .to_s)"
                    );
                } else if diag.message.contains("body cannot end in") {
                    diag.message =
                        "a run body cannot end in `raise` or `return`; end it in the string to print"
                            .to_string();
                }
            }
            BodyKind::Helper => {}
        }
    }
    err
}

fn collect_opaque_runtime_tags(ty: &Type, out: &mut BTreeSet<String>) {
    match ty {
        Type::Opaque(n) => match n.as_str() {
            "R2rJson" => { out.insert("json_read".to_string()); }
            "R2rStringMatcher" => { out.insert("aho_corasick".to_string()); }
            "R2rRegex" => { out.insert("runtime_regex".to_string()); }
            "R2rFsStat" | "R2rFsEntry" => { out.insert("fs_dir".to_string()); }
            _ => {}
        },
        Type::Opt(inner) | Type::List(inner) | Type::Map(inner) | Type::Set(inner) => collect_opaque_runtime_tags(inner, out),
        Type::Result(ok, err) => { collect_opaque_runtime_tags(ok, out); collect_opaque_runtime_tags(err, out); }
        _ => {}
    }
}

fn collect_helper_opaque_tags(h: &HelperSpec, out: &mut BTreeSet<String>) {
    collect_opaque_runtime_tags(&h.returns, out);
    for (_, t) in &h.params { collect_opaque_runtime_tags(t, out); }
    for k in &h.kw { collect_opaque_runtime_tags(&k.ty, out); }
}
