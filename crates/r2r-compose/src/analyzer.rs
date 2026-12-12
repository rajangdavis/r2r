use crate::boundary::{build_boundary_lock, verify_against_lock, BoundaryLock};
use crate::ir::{
    normalize_dsl, ComposeIr, ContractType, PartKind, PartSpec, ResolveAction, ShapeField,
    TakesCheck, Transport,
};
use crate::reader_shapes::{
    diag_at_line, extract_part_structure, verify_gives_matches, verify_primitive_takes,
    verify_shape_satisfies,
};
use r2r_core::prism_util::{as_symbol_or_string, looks_like_nsh_source, normalize_nsh_when, parse_source, top_level_calls};
use r2r_core::r2r_zero::EffectMask;
use r2r_core::{CompileError, Effect};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

/// One operation exposed by a part (from its DSL file or external contract).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExposedOp {
    pub name: String,
    pub input: Vec<ShapeField>,
    pub output: Option<String>,
    pub effects: Vec<Effect>,
    pub untaken_field: Option<(String, String)>,
}

/// Extracted structural metadata for one part in a composition.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PartAnalysis {
    pub name: String,
    pub dsl: Option<String>,
    pub source: Option<String>,
    pub detected_root: Option<String>,
    pub transport: Option<String>,
    pub events_route: Option<String>,
    pub port: Option<u16>,
    pub operations: Vec<ExposedOp>,
    pub commands: Vec<String>,
    pub synthesized: bool,
}

/// One resolved operation crossing a validated connection boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalyzedOp {
    pub effective_name: String,
    pub provider_op: String,
    pub input: Vec<ShapeField>,
    pub takes: Option<String>,
    pub gives: Option<String>,
    pub effects: Vec<Effect>,
    pub declared_effects: Option<Vec<Effect>>,
    pub effect_mask: EffectMask,
}

/// Validated connection edge from one consumer to one provider.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalyzedLink {
    pub consumer: String,
    pub provider: String,
    pub over: Transport,
    pub operations: Vec<AnalyzedOp>,
    pub provider_command: Vec<String>,
    pub events_route: Option<String>,
    pub line: usize,
}

impl AnalyzedLink {
    /// Crate-root direct capability module name (`<provider>_direct`) when `self.over == Transport::Direct`.
    pub fn direct_module_name(&self) -> Option<String> {
        (self.over == Transport::Direct).then(|| format!("{}_direct", self.provider))
    }
}

/// Complete semantic analysis result for a ComposeIr.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnalyzedCompose {
    pub parts: BTreeMap<String, PartAnalysis>,
    pub links: Vec<AnalyzedLink>,
    pub entry_part: Option<String>,
    pub serve_parts: Vec<String>,
    pub serve_aliases: BTreeMap<String, String>,
    pub pack_order: Vec<String>,
    pub boundary_lock: BoundaryLock,
}

fn expected_roots(dsl: &str) -> Option<&'static [&'static str]> {
    match normalize_dsl(dsl) {
        "mcp" => Some(&["mcp"]),
        "cli" => Some(&["cli"]),
        "ui" => Some(&["ui"]),
        "tui" => Some(&["tui"]),
        "web" => Some(&["application", "server"]),
        "temporal" => Some(&["temporal"]),
        "shader" => Some(&["shader"]),
        "video" => Some(&["video"]),
        "audio" => Some(&["midi", "audio", "dsp"]),
        "slm" => Some(&["slm"]),
        "zero_core" => Some(&["core"]),
        _ => None,
    }
}

fn is_server_dsl(dsl: Option<&str>) -> bool { matches!(dsl, Some("mcp" | "web")) }
fn is_command_dsl(dsl: Option<&str>) -> bool { matches!(dsl, Some("cli" | "ui" | "tui")) }
fn is_taking_dsl(dsl: Option<&str>) -> bool { matches!(dsl, Some("cli" | "ui" | "tui" | "mcp" | "web")) }
fn is_lsp_consumer_dsl(dsl: Option<&str>) -> bool { matches!(dsl, Some("ui" | "tui")) }

fn is_synthesized_mcp_cli(ir: &ComposeIr, part: &PartSpec, file: &str, dsl: &str) -> bool {
    dsl == "cli"
        && file == format!("{}.rbst", part.name)
        && ir.output.connects.iter().any(|c| {
            c.over == Transport::Mcp && c.consumers.iter().any(|cn| cn == &part.name)
        })
}

fn is_direct_provider(part: &PartSpec) -> bool {
    match &part.kind {
        PartKind::Contract { .. } => true,
        PartKind::Program { .. } => false,
        PartKind::DomainFile { dsl, .. } => {
            matches!(normalize_dsl(dsl.as_str()), "zero_core" | "temporal" | "shader" | "video" | "audio" | "cli" | "mcp" | "slm")
        }
    }
}

fn effects_to_mask(effects: &[Effect]) -> EffectMask {
    let mut mask = EffectMask::EMPTY;
    for &e in effects {
        mask = mask.union(e.to_mask());
    }
    mask
}

/// Analyze and validate all structural, transport, K14 capability, and boundary.lock invariants.
pub fn analyze(ir: &ComposeIr) -> Result<AnalyzedCompose, CompileError> {
    let mut parts = BTreeMap::new();
    for part in &ir.parts {
        parts.insert(part.name.clone(), analyze_part(ir, part)?);
    }

    let serve_set: HashSet<&str> = ir.output.serves.iter().map(String::as_str).collect();
    for name in &ir.output.serves {
        let Some(part) = ir.part(name) else {
            return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-UNKNOWN-PART", format!("serve references unknown part '{name}'")));
        };
        if part.is_contract() {
            return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-SERVE-CONTRACT", format!("cannot serve external contract part '{name}'")));
        }
        if !is_server_dsl(part.dsl()) {
            return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-SERVE-NOT-SERVER", format!("part '{name}' is not a server-capable domain (mcp or web)")));
        }
    }

    check_port_clashes(ir, &parts)?;
    let entry_part = resolve_entry(ir, &serve_set)?;
    if ir.output.serves.is_empty() && entry_part.is_none() {
        return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-NO-SERVE", "output must declare serve or at least one command/entry part"));
    }

    for (alias, target) in &ir.output.serve_aliases {
        let clash = ir.parts.iter().any(|p| p.name == *alias && !p.optional && p.name != entry_part.as_deref().unwrap_or_default() && is_command_dsl(p.dsl()));
        if clash {
            return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-CMD-CLASH", format!("serve alias '{alias}' for part '{target}' collides with a command part dispatched by name")));
        }
    }

    let connected_providers: HashSet<&str> = ir.output.connects.iter().flat_map(|c| c.providers.iter().map(String::as_str)).collect();
    for part in &ir.parts {
        if is_server_dsl(part.dsl())
            && !serve_set.contains(part.name.as_str())
            && !connected_providers.contains(part.name.as_str())
            && entry_part.as_deref() != Some(part.name.as_str())
        {
            return Err(diag_at_line(&ir.path, part.line, "E-COMPOSE-SERVER-NOT-SERVED", format!("server part '{}' is neither listed in serve nor connected as a provider", part.name)));
        }
    }

    if let Some(ref entry_name) = entry_part {
        if let Some(entry_info) = parts.get(entry_name) {
            let entry_cmds: HashSet<&str> = entry_info.commands.iter().map(String::as_str).collect();
            for part in &ir.parts {
                if part.name != *entry_name
                    && (is_command_dsl(part.dsl()) || serve_set.contains(part.name.as_str()))
                    && entry_cmds.contains(part.name.as_str())
                {
                    return Err(diag_at_line(&ir.path, part.line, "E-COMPOSE-PART-SHADOWS-COMMAND", format!("part '{}' shadows command '{}' of entry part '{}'", part.name, part.name, entry_name)));
                }
            }
        }
    }

    let pack_order = crate::packs::validate_compose_packs(ir)?;
    let links = analyze_connections(ir, &parts)?;
    check_direct_cycles(ir, &links)?;
    crate::laws::check(ir, &links, entry_part.as_deref())?;

    let boundary_lock = build_boundary_lock(ir, &links);
    if !ir.path.is_empty() {
        let lock_dir = Path::new(&ir.path)
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let lock_path = lock_dir.join("boundary.lock");
        if lock_path.exists() {
            let existing = std::fs::read_to_string(&lock_path).map_err(|e| {
                diag_at_line(
                    &ir.path,
                    ir.line,
                    "E-COMPOSE-BOUNDARY-LOCK",
                    format!("failed to read '{}': {e}", lock_path.display()),
                )
            })?;
            verify_against_lock(&boundary_lock, &existing)?;
        }
    }

    Ok(AnalyzedCompose {
        parts,
        links,
        entry_part,
        serve_parts: ir.output.serves.clone(),
        serve_aliases: ir.output.serve_aliases.clone(),
        pack_order,
        boundary_lock,
    })
}

fn check_port_clashes(ir: &ComposeIr, parts: &BTreeMap<String, PartAnalysis>) -> Result<(), CompileError> {
    let (mut stdio_owner, mut port_owners): (Option<&str>, HashMap<u16, &str>) = (None, HashMap::new());
    for name in &ir.output.serves {
        let Some(info) = parts.get(name) else { continue };
        if info.transport.as_deref() == Some("stdio") {
            if let Some(prev) = stdio_owner {
                return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-PORT-CLASH", format!("served parts '{prev}' and '{name}' both listen on stdio")));
            }
            stdio_owner = Some(name.as_str());
        } else if let Some(port) = info.port {
            if let Some(prev) = port_owners.insert(port, name.as_str()) {
                return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-PORT-CLASH", format!("served parts '{prev}' and '{name}' both listen on port {port}")));
            }
        }
    }
    Ok(())
}

fn resolve_entry(ir: &ComposeIr, serve_set: &HashSet<&str>) -> Result<Option<String>, CompileError> {
    if let Some(ref e) = ir.output.entry {
        let Some(part) = ir.part(e) else {
            return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-UNKNOWN-PART", format!("entry references unknown part '{e}'")));
        };
        if part.is_contract() {
            return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-ENTRY-CONTRACT", format!("entry cannot be external contract part '{e}'")));
        }
        if part.optional {
            return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-OPTIONAL-ENTRY", format!("optional part '{e}' cannot be the mandatory entry part")));
        }
        if serve_set.contains(e.as_str()) {
            return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-ENTRY-SERVED", format!("entry part '{e}' is also listed in serve")));
        }
        if !is_command_dsl(part.dsl()) && !is_server_dsl(part.dsl()) {
            return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-PART-NOT-COMMAND", format!("entry part '{e}' must be a cli, ui, or tui part, or a web/mcp server part")));
        }
        return Ok(Some(e.clone()));
    }
    let cmds: Vec<&str> = ir
        .parts
        .iter()
        .filter(|p| is_command_dsl(p.dsl()) && !p.optional && !serve_set.contains(p.name.as_str()))
        .map(|p| p.name.as_str())
        .collect();
    if cmds.len() > 1 {
        return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-ENTRY-AMBIGUOUS", format!("multiple command parts ({}) declared without an explicit entry :part", cmds.join(", "))));
    }
    Ok(cmds.first().map(|s| (*s).to_string()))
}

fn analyze_part(ir: &ComposeIr, part: &PartSpec) -> Result<PartAnalysis, CompileError> {
    match &part.kind {
        PartKind::Contract { operations } => {
            let mut ops = Vec::with_capacity(operations.len());
            for op in operations {
                let input = if let Some(ref shape_name) = op.takes_shape {
                    if let Some(shape) = ir.shapes.get(shape_name) {
                        shape.fields.clone()
                    } else if let Some(ct) = ContractType::from_dsl(shape_name) {
                        vec![ShapeField::new("req", ct).at_line(op.line)]
                    } else {
                        return Err(diag_at_line(&ir.path, op.line, "E-COMPOSE-UNKNOWN-SHAPE", format!("operation '{}' references unknown shape '{shape_name}'", op.name)));
                    }
                } else {
                    op.input.clone()
                };
                ops.push(ExposedOp {
                    name: op.name.clone(),
                    input,
                    output: op.output.clone(),
                    effects: r2r_core::normalize_effects(op.effects.iter().copied()),
                    untaken_field: None,
                });
            }
            Ok(PartAnalysis { name: part.name.clone(), operations: ops, ..PartAnalysis::default() })
        }
        PartKind::Program { .. } => Ok(PartAnalysis { name: part.name.clone(), ..PartAnalysis::default() }),
        PartKind::DomainFile { file, resolved_path, dsl, crate_name } => {
            let dsl = normalize_dsl(dsl);
            let Some(roots) = expected_roots(dsl) else {
                return Err(diag_at_line(&ir.path, part.line, "E-COMPOSE-UNKNOWN-DSL", format!("unknown dsl ':{dsl}' for part '{}'", part.name)));
            };
            let src = match std::fs::read_to_string(resolved_path) {
                Ok(s) => s,
                Err(_) if is_synthesized_mcp_cli(ir, part, file, dsl) => {
                    return Ok(PartAnalysis {
                        name: part.name.clone(),
                        dsl: Some(dsl.to_string()),
                        source: None,
                        detected_root: Some("cli".to_string()),
                        synthesized: true,
                        ..PartAnalysis::default()
                    });
                }
                Err(_) => {
                    return Err(diag_at_line(&ir.path, part.line, "E-COMPOSE-PART-NO-FILE", format!("part '{}' file '{file}' not found at '{resolved_path}'", part.name)));
                }
            };
            let is_nsh_ui = dsl == "ui" && crate_name.as_deref() == Some("nsh");
            let is_gpui_ui = dsl == "ui" && crate_name.as_deref() == Some("gpui");
            let parse_src = if is_nsh_ui || looks_like_nsh_source(&src) {
                std::borrow::Cow::Owned(normalize_nsh_when(&src))
            } else {
                std::borrow::Cow::Borrowed(src.as_str())
            };
            let (parsed, index) = parse_source(resolved_path, &parse_src)?;
            let top = top_level_calls(&parsed, &index, resolved_path, &parse_src)?;
            let detected = top.first().map(|c| c.name.clone());
            let root_crate = top.first().and_then(|c| c.kw_get("crate")).and_then(as_symbol_or_string);
            let root_ok = if is_nsh_ui {
                match detected.as_deref() {
                    Some("nsh") => root_crate.as_deref().is_none_or(|c| c == "nsh"),
                    Some("ui") => root_crate.as_deref() == Some("nsh"),
                    _ => false,
                }
            } else if is_gpui_ui {
                detected.as_deref() == Some("ui") && root_crate.as_deref().is_none_or(|c| c == "gpui")
            } else {
                detected.as_deref().is_some_and(|r| roots.contains(&r))
            };
            if !root_ok {
                let expected = if is_nsh_ui {
                    "nsh or ui (with crate: :nsh)".to_string()
                } else if is_gpui_ui {
                    "ui (with crate: :gpui or omitted)".to_string()
                } else {
                    roots.join(" or ")
                };
                return Err(diag_at_line(
                    &ir.path, part.line, "E-COMPOSE-DSL-MISMATCH",
                    format!("part '{}' declared dsl: :{dsl} (expected root {expected}), but '{file}' has root '{}'", part.name, detected.as_deref().unwrap_or("<none>")),
                ));
            }
            let connects_mcp = dsl == "cli"
                && ir.output.connects.iter().any(|c| {
                    c.over == Transport::Mcp && c.consumers.iter().any(|cn| cn == &part.name)
                });
            let mut info = PartAnalysis {
                name: part.name.clone(),
                dsl: Some(dsl.to_string()),
                source: Some(src.clone()),
                detected_root: detected,
                synthesized: connects_mcp,
                ..PartAnalysis::default()
            };
            if let Some(root_call) = top.first() {
                extract_part_structure(resolved_path, &parse_src, &index, dsl, root_call, &mut info)?;
            }
            Ok(info)
        }
    }
}

fn analyze_connections(
    ir: &ComposeIr,
    parts: &BTreeMap<String, PartAnalysis>,
) -> Result<Vec<AnalyzedLink>, CompileError> {
    let mut links = Vec::new();
    let mut seen_pairs: HashSet<(String, String)> = HashSet::new();
    let mut consumer_exposed: HashMap<String, HashMap<String, String>> = HashMap::new();

    for conn in &ir.output.connects {
        for r in &conn.resolves {
            if !conn.providers.contains(&r.from) {
                return Err(diag_at_line(&ir.path, r.line, "E-COMPOSE-RESOLVE-PROVIDER", format!("resolve references provider '{}' which is not in connect to:", r.from)));
            }
            let Some(pinfo) = parts.get(&r.from) else {
                return Err(diag_at_line(&ir.path, r.line, "E-COMPOSE-UNKNOWN-PART", format!("resolve references unknown provider '{}'", r.from)));
            };
            if !pinfo.operations.iter().any(|op| op.name == r.op) {
                return Err(diag_at_line(&ir.path, r.line, "E-COMPOSE-RESOLVE-OPERATION", format!("provider '{}' does not expose operation '{}'", r.from, r.op)));
            }
        }

        for tc in &conn.takes {
            if let Some(ref s) = tc.takes {
                if ContractType::from_dsl(s).is_none() && !ir.shapes.contains_key(s) {
                    return Err(diag_at_line(&ir.path, tc.line, "E-COMPOSE-UNKNOWN-SHAPE", format!("operation '{}' references unknown shape '{s}'", tc.op)));
                }
            }
            if let Some(ref g) = tc.gives {
                if ContractType::from_dsl(g).is_none() && !ir.shapes.contains_key(g) {
                    return Err(diag_at_line(&ir.path, tc.line, "E-COMPOSE-UNKNOWN-SHAPE", format!("operation '{}' gives unknown type or shape '{g}'", tc.op)));
                }
            }
            let any_provider_has = conn.providers.iter().any(|p| {
                parts.get(p).is_some_and(|pi| {
                    pi.operations.iter().any(|op| {
                        op.name == tc.op
                            || conn.resolves.iter().any(|r| {
                                r.from == *p
                                    && r.op == op.name
                                    && matches!(&r.action, ResolveAction::Rename(n) if n == &tc.op)
                            })
                    })
                })
            });
            if !any_provider_has {
                let code = if conn.over == Transport::Direct { "E-CAP-SHAPE" } else { "E-COMPOSE-TAKES-OPERATION" };
                return Err(diag_at_line(&ir.path, tc.line, code, format!("none of the connected providers expose operation '{}'", tc.op)));
            }
        }

        for consumer in &conn.consumers {
            let Some(cpart) = ir.part(consumer) else {
                return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-UNKNOWN-PART", format!("connect references unknown consumer '{consumer}'")));
            };
            if cpart.is_contract() || cpart.is_program() {
                return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-CONNECT-CONTRACT-CONSUMER", format!("external part '{consumer}' cannot be a connect consumer")));
            }
            let c_cmds: HashSet<&str> = parts[consumer].commands.iter().map(String::as_str).collect();

            for provider in &conn.providers {
                let Some(ppart) = ir.part(provider) else {
                    return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-UNKNOWN-PART", format!("connect references unknown provider '{provider}'")));
                };
                if consumer == provider {
                    return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-CONNECT-SELF", format!("part '{consumer}' cannot connect to itself")));
                }
                if !seen_pairs.insert((consumer.clone(), provider.clone())) {
                    return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-CONNECT-DUPLICATE", format!("duplicate connection from '{consumer}' to '{provider}'")));
                }
                let pinfo = &parts[provider];

                let (ops, provider_command) = match conn.over {
                    Transport::Lsp => {
                        let PartKind::Program { command } = &ppart.kind else {
                            return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-LSP-NOT-A-PROGRAM", format!("over: :lsp provider '{provider}' must be an external program part with command:")));
                        };
                        if !is_lsp_consumer_dsl(cpart.dsl()) {
                            return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-CONSUMER-NO-LSP", format!("consumer '{consumer}' does not support LSP (requires ui or tui)")));
                        }
                        (Vec::new(), command.clone())
                    }
                    Transport::Mcp => {
                        if !ppart.is_contract() && ppart.dsl() != Some("mcp") {
                            return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-PROVIDER-NO-CLIENT", format!("over: :mcp provider '{provider}' must be an mcp or external contract part")));
                        }
                        if !is_taking_dsl(cpart.dsl()) {
                            return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-CONSUMER-TAKES-NOTHING", format!("consumer '{consumer}' cannot connect over :mcp")));
                        }
                        (validate_link_ops(ir, conn, provider, pinfo, &c_cmds, &mut consumer_exposed, consumer)?, Vec::new())
                    }
                    Transport::Direct => {
                        if !is_direct_provider(ppart) {
                            return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-DIRECT-PROVIDER", format!("over: :direct provider '{provider}' must be an in-process part or contract (not an external program)")));
                        }
                        (validate_link_ops(ir, conn, provider, pinfo, &c_cmds, &mut consumer_exposed, consumer)?, Vec::new())
                    }
                };
                links.push(AnalyzedLink { consumer: consumer.clone(), provider: provider.clone(), over: conn.over, operations: ops, provider_command, events_route: if conn.over == Transport::Mcp { pinfo.events_route.clone() } else { None }, line: conn.line });
            }
        }
    }
    Ok(links)
}

#[allow(clippy::too_many_arguments)]
fn validate_link_ops(
    ir: &ComposeIr,
    conn: &crate::ir::ConnectSpec,
    provider: &str,
    pinfo: &PartAnalysis,
    consumer_cmds: &HashSet<&str>,
    consumer_exposed: &mut HashMap<String, HashMap<String, String>>,
    consumer: &str,
) -> Result<Vec<AnalyzedOp>, CompileError> {
    let checks_by_op: HashMap<&str, &TakesCheck> = conn.takes.iter().map(|tc| (tc.op.as_str(), tc)).collect();

    let resolve_map: HashMap<&str, &ResolveAction> = conn.resolves.iter().filter(|r| r.from == provider).map(|r| (r.op.as_str(), &r.action)).collect();
    let mut out = Vec::new();
    for op in &pinfo.operations {
        let effective = match resolve_map.get(op.name.as_str()) {
            Some(ResolveAction::Hide) => continue,
            Some(ResolveAction::Rename(new_name)) => new_name.clone(),
            None => op.name.clone(),
        };
        if let Some((ref fname, ref fty)) = op.untaken_field {
            return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-FIELD-UNTAKEN", format!("operation '{}' field '{fname}' has unsupported contract type '{fty}'", op.name)));
        }
        if consumer_cmds.contains(effective.as_str()) {
            return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-OPERATION-CLASH", format!("connected operation '{effective}' from '{provider}' clashes with command '{effective}' on '{consumer}'")));
        }
        if let Some(prev) = consumer_exposed.entry(consumer.to_string()).or_default().insert(effective.clone(), provider.to_string()) {
            return Err(diag_at_line(&ir.path, conn.line, "E-COMPOSE-OPERATION-SHARED", format!("operation '{effective}' is exposed to '{consumer}' by both '{prev}' and '{provider}'; add a resolve directive")));
        }

        let actual_effects = r2r_core::normalize_effects(op.effects.iter().copied());
        let actual_mask = effects_to_mask(&actual_effects);
        let (mut takes_shape, mut gives_ty, mut declared_effects) = (None, op.output.clone(), None);

        if let Some(tc) = checks_by_op.get(effective.as_str()).or_else(|| checks_by_op.get(op.name.as_str())) {
            let shape_code = if conn.over == Transport::Direct { "E-CAP-SHAPE" } else { "E-COMPOSE-SHAPE-UNSATISFIED" };
            if let Some(ref sname) = tc.takes {
                if let Some(shape) = ir.shapes.get(sname) {
                    verify_shape_satisfies(&ir.path, tc.line, shape_code, &op.name, shape, &op.input)?;
                } else if let Some(prim_ty) = ContractType::from_dsl(sname) {
                    verify_primitive_takes(&ir.path, tc.line, shape_code, &op.name, prim_ty, &op.input)?;
                }
                takes_shape = Some(sname.clone());
            }
            if let Some(ref gname) = tc.gives {
                verify_gives_matches(&ir.path, tc.line, &op.name, gname, op.output.as_deref())?;
                gives_ty = Some(gname.clone());
            }
            if conn.over == Transport::Direct || tc.effects.is_some() {
                let allowed = tc.effects.clone().unwrap_or_else(|| vec![Effect::Pure]);
                let disallowed = actual_mask.bits() & !effects_to_mask(&allowed).bits();
                if disallowed != 0 {
                    let bad: Vec<String> = r2r_core::mask_to_effects(EffectMask::from_bits_truncate(disallowed)).into_iter().map(|e| e.to_string()).collect();
                    return Err(diag_at_line(&ir.path, tc.line, "E-CAP-EFFECT", format!("operation '{}' on boundary '{} -> {}' exceeds allowed effects with disallowed effect(s) [{}]", op.name, consumer, provider, bad.join(", "))));
                }
                declared_effects = Some(allowed);
            }
        }

        out.push(AnalyzedOp {
            effective_name: effective,
            provider_op: op.name.clone(),
            input: op.input.clone(),
            takes: takes_shape,
            gives: gives_ty,
            effects: actual_effects,
            declared_effects,
            effect_mask: actual_mask,
        });
    }
    Ok(out)
}


fn check_direct_cycles(ir: &ComposeIr, links: &[AnalyzedLink]) -> Result<(), CompileError> {
    let (mut adj, mut nodes): (BTreeMap<&str, BTreeSet<&str>>, BTreeSet<&str>) = (BTreeMap::new(), BTreeSet::new());
    for link in links {
        if link.over == Transport::Direct {
            adj.entry(link.consumer.as_str()).or_default().insert(link.provider.as_str());
            nodes.insert(link.consumer.as_str());
            nodes.insert(link.provider.as_str());
        }
    }
    let (mut state, mut stack): (HashMap<&str, u8>, Vec<&str>) = (HashMap::new(), Vec::new());
    for &start in &nodes {
        if state.get(start).copied().unwrap_or(0) == 0 {
            if let Some(cycle) = dfs_cycle(start, &adj, &mut state, &mut stack) {
                return Err(diag_at_line(&ir.path, ir.output.line, "E-COMPOSE-DIRECT-CYCLE", format!("cyclic over: :direct dependency detected: {}", cycle.join(" -> "))));
            }
        }
    }
    Ok(())
}

fn dfs_cycle<'a>(node: &'a str, adj: &BTreeMap<&'a str, BTreeSet<&'a str>>, state: &mut HashMap<&'a str, u8>, stack: &mut Vec<&'a str>) -> Option<Vec<&'a str>> {
    state.insert(node, 1);
    stack.push(node);
    if let Some(neighbors) = adj.get(node) {
        for &next in neighbors {
            match state.get(next).copied().unwrap_or(0) {
                1 => {
                    let pos = stack.iter().position(|&n| n == next).unwrap_or(0);
                    let mut cycle = stack[pos..].to_vec();
                    cycle.push(next);
                    return Some(cycle);
                }
                0 => if let Some(c) = dfs_cycle(next, adj, state, stack) { return Some(c); },
                _ => {}
            }
        }
    }
    stack.pop();
    state.insert(node, 2);
    None
}
