use crate::ir::{
    is_valid_crate_name, is_valid_ident, normalize_dsl, ComposeIr, ConnectSpec, OutputSpec,
    PartKind, PartSpec,
    ResolveAction, ResolveSpec, TakesCheck, Transport,
};
use crate::laws::parse_law;
use crate::reader_shapes::{
    diag_at_line, diag_err, loc_line, parse_compose_prism, parse_contract_ops, parse_effects_node,
    parse_shape_call, parse_shapes_file, resolve_relative,
};
use r2r_core::prism_util::{
    as_bool, as_string, as_string_array, as_symbol_or_string, block_children, top_level_calls,
    DslCall,
};
use r2r_core::{CompileError, LineIndex};
use std::collections::{BTreeMap, HashSet};

/// Parse a compose :name do ... end source string into ComposeIr.
pub fn read(path: &str, source: &str) -> Result<ComposeIr, CompileError> {
    // Prism has no `..=` range operator; normalize numeric `..=` outside strings and
    // comments to `.. ` (same byte length) so `range: 0..=63` parses as inclusive `..`.
    let normalized = normalize_inclusive_ranges(source);
    let source = normalized.as_str();
    let (parsed, index) = parse_compose_prism(path, source)?;
    let top = top_level_calls(&parsed, &index, path, source)?;
    if top.len() != 1 || top[0].name != "compose" {
        return Err(diag_at_line(path, 1, "E-COMPOSE-ROOT", "compose file must contain a single top-level compose :name do ... end block"));
    }
    let root = &top[0];
    if root.pos.len() != 1 || !root.kw.is_empty() {
        return Err(diag_err(path, source, &root.loc, "E-COMPOSE-ROOT", "expected compose :name do ... end"));
    }
    let Some(name) = as_symbol_or_string(&root.pos[0]) else {
        return Err(diag_err(path, source, &root.pos[0].location(), "E-COMPOSE-NAME-EXPECTED", "compose name must be a symbol or string"));
    };
    if !is_valid_crate_name(&name) {
        return Err(diag_err(path, source, &root.pos[0].location(), "E-COMPOSE-CRATE-NAME", format!("invalid compose crate name '{name}'; must match [a-z][a-z0-9_-]*")));
    }
    let Some(block) = &root.block else {
        return Err(diag_err(path, source, &root.loc, "E-COMPOSE-NO-BLOCK", format!("compose '{name}' requires a do ... end block")));
    };

    let mut parts = Vec::new();
    let mut part_names = HashSet::new();
    let mut shapes = BTreeMap::new();
    let mut packs = Vec::new();
    let mut packs_workspace = false;
    let mut laws = Vec::new();
    let mut output: Option<OutputSpec> = None;
    let mut pure_dsl = false;
    let mut rust_set_seen = false;

    for child in block_children(block, &index, path, source)? {
        match child.name.as_str() {
            "set" => {
                let value = parse_set_call(path, source, &child)?;
                if rust_set_seen {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-SET", "duplicate set :rust; the pure-DSL escape policy may be declared at most once"));
                }
                let policy = r2r_core::parse_rust_policy_value(&value).ok_or_else(|| diag_err(path, source, &child.pos[1].location(), "E-COMPOSE-SET", format!("invalid set :rust value ':{value}'; expected :none or :allow")))?;
                pure_dsl = matches!(policy, r2r_core::RustEscapePolicy::None);
                rust_set_seen = true;
            }
            "part" => {
                let part = parse_part_call(path, source, &index, &child, &part_names)?;
                part_names.insert(part.name.clone());
                parts.push(part);
            }
            "shape" => {
                let shape = parse_shape_call(path, source, &index, &child)?;
                if shapes.contains_key(&shape.name) {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-SHAPE-DUPLICATE", format!("duplicate shape '{}'", shape.name)));
                }
                shapes.insert(shape.name.clone(), shape);
            }
            "shapes" => parse_shapes_file(path, source, &child, &mut shapes)?,
            "pack" => packs.push(crate::packs::parse_compose_pack(path, source, &index, &child)?),
            "law" => laws.push(parse_law(path, source, &index, &child)?),
            "packs_workspace" => packs_workspace = crate::packs::parse_packs_workspace(path, source, &child)?,
            "output" => {
                if output.is_some() {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-DUPLICATE-OUTPUT", "duplicate output block; compose accepts only one output :binary block"));
                }
                output = Some(parse_output_call(path, source, &index, &child)?);
            }
            other => {
                return Err(diag_err(path, source, &child.loc, "E-COMPOSE-UNKNOWN-STATEMENT", format!("unknown statement '{other}' inside compose; expected set, part, shape, shapes, pack, packs_workspace, or output")));
            }
        }
    }

    let Some(output) = output else {
        return Err(diag_err(path, source, &root.loc, "E-COMPOSE-NO-OUTPUT", format!("compose '{name}' is missing an output :binary do ... end block")));
    };

    Ok(ComposeIr {
        name,
        path: path.to_string(),
        source: source.to_string(),
        parts,
        shapes,
        packs,
        packs_workspace,
        laws,
        pure_dsl,
        output,
        line: loc_line(&index, source, &root.loc),
    })
}

fn parse_set_call(path: &str, source: &str, call: &DslCall<'_>) -> Result<String, CompileError> {
    if !call.kw.is_empty() || call.block.is_some() || call.pos.len() != 2 {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-SET", "expected set :key, :value (e.g. set :rust, :none)"));
    }
    let Some(key) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-SET", "set key must be a symbol such as :rust"));
    };
    if key != "rust" {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-SET", format!("unknown compose setting ':{key}'; only :rust is supported")));
    }
    let Some(value) = as_symbol_or_string(&call.pos[1]) else {
        return Err(diag_err(path, source, &call.pos[1].location(), "E-COMPOSE-SET", "set :rust value must be :none or :allow"));
    };
    Ok(value)
}

fn parse_part_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    seen_parts: &HashSet<String>,
) -> Result<PartSpec, CompileError> {
    if call.pos.is_empty() || call.pos.len() > 2 {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-USAGE", r#"expected part :name [, "file.rbst"], dsl: :domain or external: true"#));
    }
    let Some(name) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-NAME-EXPECTED", "part name must be a symbol or string"));
    };
    if name == "serve" {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-PART-NAME-SERVE", "part name 'serve' is reserved for the composed server dispatcher"));
    }
    if name == "main" {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-PART-NAME-MAIN", "part name 'main' is reserved for the composed binary entrypoint (src/main.rs)"));
    }
    if !is_valid_ident(&name) {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-PART-NAME", format!("part name '{name}' must match [a-z][a-z0-9_]*")));
    }
    if seen_parts.contains(&name) {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-PART-DUPLICATE", format!("duplicate part '{name}'")));
    }

    let explicit_file = if call.pos.len() == 2 {
        let Some(f) = as_string(&call.pos[1]) else {
            return Err(diag_err(path, source, &call.pos[1].location(), "E-COMPOSE-PART-USAGE", "explicit part path must be a string literal"));
        };
        Some(f)
    } else {
        None
    };

    if explicit_file.is_some() && call.block.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-FILE-AND-BLOCK", format!("part '{name}' cannot specify both a file path and an inline contract block")));
    }

    let (mut dsl, mut crate_name, mut external, mut command_node, mut optional) = (None, None, false, None, false);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "dsl" => dsl = Some(as_symbol_or_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-PART-USAGE", "dsl: must be a symbol or string"))?),
            "crate" => crate_name = Some(as_symbol_or_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-PART-USAGE", "crate: must be a symbol or string"))?),
            "external" => external = as_bool(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-PART-USAGE", "external: must be true or false"))?,
            "command" => command_node = Some(v),
            "optional" => optional = as_bool(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-PART-USAGE", "optional: must be true or false"))?,
            _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-PART-USAGE", format!("unknown part option '{k}:'"))),
        }
    }

    let line = loc_line(index, source, &call.loc);

    if let Some(block) = &call.block {
        if !external {
            return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-NEEDS-EXTERNAL", format!("inline contract part '{name}' requires external: true")));
        }
        if dsl.is_some() {
            return Err(diag_err(path, source, &call.loc, "E-COMPOSE-CONTRACT-DSL", format!("external contract part '{name}' cannot declare dsl:")));
        }
        if command_node.is_some() {
            return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-COMMAND-USAGE", format!("part '{name}' cannot combine command: with an inline contract block")));
        }
        let ops = parse_contract_ops(path, source, index, block, &name)?;
        return Ok(PartSpec { name, kind: PartKind::Contract { operations: ops }, optional, line });
    }

    if let Some(cmd_node) = command_node {
        if !external || dsl.is_some() || explicit_file.is_some() || crate_name.is_some() {
            return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-COMMAND-USAGE", format!(r#"program part '{name}' requires external: true, command: "..." without dsl: or file"#)));
        }
        let command = parse_command_value(path, source, cmd_node)?;
        return Ok(PartSpec { name, kind: PartKind::Program { command }, optional, line });
    }

    if external {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-EMPTY", format!("external part '{name}' must provide a contract block or command:")));
    }

    let Some(dsl_raw) = dsl else {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-NEEDS-DSL", format!("part '{name}' must specify dsl: :domain (or external: true)")));
    };
    let dsl_val = normalize_dsl(&dsl_raw).to_string();

    if dsl_val == "ui" {
        match crate_name.as_deref() {
            None => return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-NEEDS-CRATE", format!("ui part '{name}' requires crate: :gpui or :nsh"))),
            Some("gpui" | "nsh") => {}
            Some(other) => return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-CRATE-MISMATCH", format!("ui part '{name}' requires crate: :gpui or :nsh, got '{other}'"))),
        }
    } else if crate_name.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-PART-CRATE-NOT-UI", format!("crate: is only supported for dsl: :ui parts, not dsl: :{dsl_val}")));
    }

    let default_file = format!("{name}.rbst");
    let file = match explicit_file {
        Some(f) if f == default_file => {
            return Err(diag_err(path, source, &call.pos[1].location(), "E-COMPOSE-PART-FILE-REDUNDANT", format!("explicit file '{f}' matches default '{default_file}'; omit it")));
        }
        Some(f) => f,
        None => default_file,
    };
    let resolved_path = resolve_relative(path, &file).to_string_lossy().into_owned();
    Ok(PartSpec {
        name,
        kind: PartKind::DomainFile { file, resolved_path, dsl: dsl_val, crate_name },
        optional,
        line,
    })
}

fn parse_command_value(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<Vec<String>, CompileError> {
    if let Some(s) = as_string(node) {
        let parts: Vec<String> = s.split_whitespace().map(str::to_string).collect();
        if !parts.is_empty() {
            return Ok(parts);
        }
    } else if let Some(arr) = as_string_array(node) {
        if !arr.is_empty() && arr.iter().all(|s| !s.trim().is_empty()) {
            return Ok(arr);
        }
    }
    Err(diag_err(path, source, &node.location(), "E-COMPOSE-PART-COMMAND", "command: must be a non-empty string or array of strings"))
}

fn parse_output_call(path: &str, source: &str, index: &LineIndex, call: &DslCall<'_>) -> Result<OutputSpec, CompileError> {
    if call.pos.len() != 1 || !call.kw.is_empty() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-OUTPUT-KIND", "expected output :binary do ... end"));
    }
    let Some(kind) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-OUTPUT-KIND", "output kind must be :binary"));
    };
    if kind != "binary" {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-OUTPUT-KIND", format!("unsupported output kind '{kind}'; only :binary is supported")));
    }
    let Some(block) = &call.block else {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-OUTPUT-NO-BLOCK", "output :binary requires a do ... end block"));
    };

    let mut serves: Option<Vec<String>> = None;
    let mut serve_aliases: BTreeMap<String, String> = BTreeMap::new();
    let mut entry: Option<String> = None;
    let mut connects = Vec::new();

    for child in block_children(block, index, path, source)? {
        match child.name.as_str() {
            "serve" => {
                if serves.is_some() {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-DUPLICATE-SERVE", "duplicate serve statement inside output"));
                }
                if child.pos.is_empty() || child.block.is_some() {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-NAMES-EXPECTED", "expected serve :part1 [, :part2 ...], as: :alias"));
                }
                let mut alias: Option<String> = None;
                for (k, kloc, v) in &child.kw {
                    if k != "as" {
                        return Err(diag_err(path, source, kloc, "E-COMPOSE-NAMES-EXPECTED", format!("unknown serve option '{k}:'")));
                    }
                    if alias.is_some() || child.pos.len() != 1 {
                        return Err(diag_err(path, source, kloc, "E-COMPOSE-SERVE-ALIAS", "serve alias requires exactly one served part and a single as: keyword"));
                    }
                    let Some(name) = as_symbol_or_string(v) else {
                        return Err(diag_err(path, source, &v.location(), "E-COMPOSE-SERVE-ALIAS", "serve alias must be a symbol or string"));
                    };
                    if name == "serve" || !is_valid_ident(&name) {
                        return Err(diag_err(path, source, &v.location(), "E-COMPOSE-SERVE-ALIAS", format!("invalid serve alias '{name}'; must match [a-z][a-z0-9_]* and not be 'serve'")));
                    }
                    alias = Some(name);
                }
                let (mut list, mut seen) = (Vec::new(), HashSet::new());
                for arg in &child.pos {
                    let Some(p) = as_symbol_or_string(arg) else {
                        return Err(diag_err(path, source, &arg.location(), "E-COMPOSE-NAME-EXPECTED", "serve argument must be a part name"));
                    };
                    if !seen.insert(p.clone()) {
                        return Err(diag_err(path, source, &arg.location(), "E-COMPOSE-SERVE-TWICE", format!("part '{p}' listed more than once in serve")));
                    }
                    list.push(p);
                }
                if let Some(alias) = alias {
                    if serve_aliases.insert(alias.clone(), list[0].clone()).is_some() {
                        return Err(diag_err(path, source, &child.loc, "E-COMPOSE-SERVE-ALIAS", format!("duplicate serve alias '{alias}'")));
                    }
                }
                serves = Some(list);
            }
            "entry" => {
                if entry.is_some() {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-DUPLICATE-ENTRY", "duplicate entry statement inside output"));
                }
                if child.pos.len() != 1 || !child.kw.is_empty() || child.block.is_some() {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-NAME-EXPECTED", "expected entry :part"));
                }
                let Some(e) = as_symbol_or_string(&child.pos[0]) else {
                    return Err(diag_err(path, source, &child.pos[0].location(), "E-COMPOSE-NAME-EXPECTED", "entry argument must be a part name"));
                };
                entry = Some(e);
            }
            "connect" | "link" => connects.push(parse_connect_call(path, source, index, &child)?),
            other => return Err(diag_err(path, source, &child.loc, "E-COMPOSE-UNKNOWN-STATEMENT", format!("unknown statement '{other}' inside output; expected serve, entry, or connect"))),
        }
    }

    Ok(OutputSpec {
        kind,
        serves: serves.unwrap_or_default(),
        serve_aliases,
        entry,
        connects,
        line: loc_line(index, source, &call.loc),
    })
}

fn parse_name_or_list(path: &str, source: &str, node: &ruby_prism::Node<'_>, code: &str) -> Result<Vec<String>, CompileError> {
    if let Some(s) = as_symbol_or_string(node) {
        return Ok(vec![s]);
    }
    if let Some(arr) = as_string_array(node) {
        if !arr.is_empty() {
            return Ok(arr);
        }
    }
    Err(diag_err(path, source, &node.location(), code, "expected a part name or non-empty list of part names"))
}

fn parse_connect_call(path: &str, source: &str, index: &LineIndex, call: &DslCall<'_>) -> Result<ConnectSpec, CompileError> {
    if call.pos.is_empty() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-CONNECT-USAGE", "expected connect :consumer, to: :provider, over: :mcp | :lsp | :direct"));
    }
    let mut consumers = Vec::new();
    for arg in &call.pos {
        consumers.extend(parse_name_or_list(path, source, arg, "E-COMPOSE-CONNECT-USAGE")?);
    }
    let (mut providers, mut over) = (None, None);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "to" => providers = Some(parse_name_or_list(path, source, v, "E-COMPOSE-CONNECT-USAGE")?),
            "over" => {
                let raw = as_symbol_or_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-TRANSPORT-UNKNOWN", "over: must be :mcp, :lsp, or :direct"))?;
                over = Some(Transport::from_dsl(&raw).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-TRANSPORT-UNKNOWN", format!("unknown transport '{raw}'; expected :mcp, :lsp, or :direct")))?);
            }
            _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-CONNECT-USAGE", format!("unknown connect option '{k}:'"))),
        }
    }
    let Some(providers) = providers else {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-CONNECT-USAGE", "connect requires to: :provider"));
    };
    let Some(over) = over else {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-CONNECT-USAGE", "connect requires over: :mcp | :lsp | :direct"));
    };

    let (mut resolves, mut takes) = (Vec::new(), Vec::new());
    let (mut seen_resolves, mut seen_takes) = (HashSet::new(), HashSet::new());
    if let Some(block) = &call.block {
        for child in block_children(block, index, path, source)? {
            match child.name.as_str() {
                "resolve" => {
                    let res = parse_resolve_call(path, source, index, &child)?;
                    if !seen_resolves.insert((res.from.clone(), res.op.clone())) {
                        return Err(diag_err(path, source, &child.loc, "E-COMPOSE-RESOLVE-DUPLICATE", format!("duplicate resolve for operation '{}' from '{}'", res.op, res.from)));
                    }
                    resolves.push(res);
                }
                "operation" => {
                    let tc = parse_takes_call(path, source, index, &child)?;
                    if !seen_takes.insert(tc.op.clone()) {
                        return Err(diag_err(path, source, &child.loc, "E-COMPOSE-TAKES-DUPLICATE", format!("duplicate operation check for '{}'", tc.op)));
                    }
                    takes.push(tc);
                }
                other => return Err(diag_err(path, source, &child.loc, "E-COMPOSE-CONNECT-STATEMENT", format!("unexpected statement '{other}' inside connect; expected resolve or operation"))),
            }
        }
    }

    Ok(ConnectSpec {
        consumers,
        providers,
        over,
        resolves,
        takes,
        line: loc_line(index, source, &call.loc),
    })
}

fn parse_resolve_call(path: &str, source: &str, index: &LineIndex, call: &DslCall<'_>) -> Result<ResolveSpec, CompileError> {
    if call.pos.len() != 1 || call.block.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-RESOLVE-USAGE", "expected resolve :op, from: :provider, as: :new_name | hide: true"));
    }
    let Some(op) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-RESOLVE-USAGE", "resolve op must be a name"));
    };
    let (mut from, mut as_name, mut hide) = (None, None, None);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "from" => from = Some(as_symbol_or_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-RESOLVE-USAGE", "from: must be a provider name"))?),
            "as" => {
                let s = as_symbol_or_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-RESOLVE-AS", "as: must be a valid identifier"))?;
                if !is_valid_ident(&s) {
                    return Err(diag_err(path, source, &v.location(), "E-COMPOSE-RESOLVE-AS", format!("invalid rename target '{s}'")));
                }
                as_name = Some(s);
            }
            "hide" => {
                if as_bool(v) != Some(true) {
                    return Err(diag_err(path, source, &v.location(), "E-COMPOSE-RESOLVE-HIDE", "hide: must be true"));
                }
                hide = Some(true);
            }
            _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-RESOLVE-USAGE", format!("unknown resolve option '{k}:'"))),
        }
    }
    let Some(from) = from else {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-RESOLVE-USAGE", "resolve requires from: :provider"));
    };
    let action = match (as_name, hide) {
        (Some(n), None) => ResolveAction::Rename(n),
        (None, Some(true)) => ResolveAction::Hide,
        _ => return Err(diag_err(path, source, &call.loc, "E-COMPOSE-RESOLVE-CHOICE", "resolve must specify exactly one of as: :new_name or hide: true")),
    };
    Ok(ResolveSpec { op, from, action, line: loc_line(index, source, &call.loc) })
}

fn parse_takes_call(path: &str, source: &str, index: &LineIndex, call: &DslCall<'_>) -> Result<TakesCheck, CompileError> {
    if call.pos.len() != 1 || call.block.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-TAKES-USAGE", "expected operation :op, takes: :shape [, gives: :type] [, effects: [:pure]]"));
    }
    let Some(op) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-TAKES-USAGE", "operation name must be a symbol or string"));
    };
    let (mut takes, mut gives, mut effects) = (None, None, None);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "takes" => takes = Some(as_symbol_or_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-TAKES-USAGE", "takes: must be a shape name"))?),
            "gives" | "returns" => gives = Some(as_symbol_or_string(v).ok_or_else(|| diag_err(path, source, &v.location(), "E-COMPOSE-TAKES-USAGE", "gives: must be a type or shape name"))?),
            "effects" => effects = Some(parse_effects_node(path, source, v, "E-COMPOSE-TAKES-USAGE")?),
            _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-TAKES-USAGE", format!("unknown operation option '{k}:'"))),
        }
    }
    if takes.is_none() && gives.is_none() && effects.is_none() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-TAKES-USAGE", format!("operation '{op}' must specify at least one of takes:, gives:, or effects:")));
    }
    Ok(TakesCheck { op, takes, gives, effects, line: loc_line(index, source, &call.loc) })
}

/// Replace numeric `..=` range operators with `.. ` (preserving byte offsets) while
/// leaving string literals and `#` comments untouched.
fn normalize_inclusive_ranges(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                out.push(bytes[i]);
                i += 1;
            }
            continue;
        }
        if b == b'"' || b == b'\'' {
            let quote = b;
            out.push(b);
            i += 1;
            while i < bytes.len() {
                let c = bytes[i];
                out.push(c);
                i += 1;
                if c == b'\\' && i < bytes.len() {
                    out.push(bytes[i]);
                    i += 1;
                } else if c == quote {
                    break;
                }
            }
            continue;
        }
        if i + 2 < bytes.len()
            && bytes[i] == b'.'
            && bytes[i + 1] == b'.'
            && bytes[i + 2] == b'='
            && out.last().is_some_and(|p| p.is_ascii_digit())
            && bytes.get(i + 3).is_some_and(|n| n.is_ascii_digit() || *n == b'-' || *n == b' ')
        {
            out.extend_from_slice(b".. ");
            i += 3;
            continue;
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_else(|_| source.to_string())
}
