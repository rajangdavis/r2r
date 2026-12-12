use crate::analyzer::AnalyzedLink;
use crate::ir::{
    is_valid_ident, ComposeIr, LawAssertion, LawAssertionKind, LawForall, LawRange, LawScalar,
    LawSpec, PropertyLaw, Transport,
};
use crate::reader_shapes::{diag_at_line, diag_err, loc_line};
use r2r_core::prism_util::{
    as_i64, as_string_array, as_symbol_or_string, block_children, loc_byte_range, DslCall,
};
use r2r_core::{CompileError, LineIndex};
use std::collections::{BTreeSet, HashSet};

/// Parse a law declaration (structural or executable property).
pub(crate) fn parse_law(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<LawSpec, CompileError> {
    if call.pos.len() != 1 {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", "expected law :name [, cases: N] do ... end"));
    }
    let Some(name) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-LAW-USAGE", "law name must be a symbol or string"));
    };
    if !is_valid_ident(&name) {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-LAW-USAGE", format!("law name '{name}' must match [a-z][a-z0-9_]*")));
    }
    let mut cases: Option<u32> = None;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "cases" => {
                let Some(n) = as_i64(v) else {
                    return Err(diag_err(path, source, &v.location(), "E-COMPOSE-LAW-USAGE", "cases: must be a positive integer"));
                };
                if n <= 0 {
                    return Err(diag_err(path, source, &v.location(), "E-COMPOSE-LAW-VACUOUS", format!("law '{name}' declares cases: {n}; property laws require at least one case")));
                }
                cases = Some(u32::try_from(n).unwrap_or(u32::MAX));
            }
            _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-LAW-USAGE", format!("unknown law option '{k}:'"))),
        }
    }
    let Some(block) = &call.block else {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-EMPTY", format!("law '{name}' has no block body")));
    };
    let line = loc_line(index, source, &call.loc);
    let children = block_children(block, index, path, source)?;
    if children.is_empty() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-EMPTY", format!("law '{name}' block is empty")));
    }
    let mut assertions = Vec::new();
    let mut foralls = Vec::new();
    let mut body: Option<(String, usize)> = None;
    for child in &children {
        match child.name.as_str() {
            "forall" => {
                if cases.is_none() {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-LAW-USAGE", "forall is only valid inside a property law with cases: N"));
                }
                foralls.push(parse_forall(path, source, index, child)?);
            }
            "assert" | "body" => {
                if cases.is_none() {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-LAW-USAGE", "assert is only valid inside a property law with cases: N"));
                }
                if body.is_some() {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-LAW-USAGE", "property law may declare only one assert body"));
                }
                body = Some(parse_assert_expr(path, source, index, child)?);
            }
            _ => {
                if cases.is_some() {
                    return Err(diag_err(path, source, &child.loc, "E-COMPOSE-LAW-USAGE", "property laws may only contain forall and assert statements"));
                }
                assertions.push(parse_assertion(path, source, index, child)?);
            }
        }
    }
    match cases {
        Some(c) => {
            let Some((expr, expr_line)) = body else {
                return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-EMPTY", format!("property law '{name}' is missing an assert body")));
            };
            if expr.trim().is_empty() {
                return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-EMPTY", format!("property law '{name}' has an empty assertion body")));
            }
            Ok(LawSpec {
                name,
                line,
                cases: Some(c),
                assertions: Vec::new(),
                property: Some(PropertyLaw { foralls, expr, line: expr_line }),
            })
        }
        None => {
            if assertions.is_empty() {
                return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-EMPTY", format!("structural law '{name}' declares no assertions")));
            }
            Ok(LawSpec { name, line, cases: None, assertions, property: None })
        }
    }
}

fn parse_forall(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<LawForall, CompileError> {
    if call.pos.len() != 2 || call.block.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", "expected forall :name, :i64, range: 0..64 or forall :name, :bool"));
    }
    let Some(name) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-LAW-USAGE", "forall name must be a symbol"));
    };
    if !is_valid_ident(&name) {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-LAW-USAGE", format!("forall name '{name}' must match [a-z][a-z0-9_]*")));
    }
    let Some(ty) = as_symbol_or_string(&call.pos[1]) else {
        return Err(diag_err(path, source, &call.pos[1].location(), "E-COMPOSE-LAW-USAGE", "forall type must be :i64 or :bool"));
    };
    let scalar = match ty.as_str() {
        "i64" | "i32" | "u64" | "u32" => LawScalar::I64,
        "bool" => LawScalar::Bool,
        other => return Err(diag_err(path, source, &call.pos[1].location(), "E-COMPOSE-LAW-USAGE", format!("unsupported forall type ':{other}'; expected :i64 or :bool"))),
    };
    let mut range = None;
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "range" => range = Some(parse_range(path, source, v)?),
            _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-LAW-USAGE", format!("unknown forall option '{k}:'"))),
        }
    }
    match scalar {
        LawScalar::I64 if range.is_none() => {
            return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", format!("forall '{name}' of type :i64 requires range: a..b or range: a..=b")));
        }
        LawScalar::Bool if range.is_some() => {
            return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", format!("forall '{name}' of type :bool does not accept range:")));
        }
        _ => {}
    }
    Ok(LawForall { name, scalar, range, line: loc_line(index, source, &call.loc) })
}

fn parse_range(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<LawRange, CompileError> {
    let Some(range) = node.as_range_node() else {
        return Err(diag_err(path, source, &node.location(), "E-COMPOSE-LAW-USAGE", "range must be a literal start..end or start..=end"));
    };
    let (Some(left), Some(right)) = (range.left(), range.right()) else {
        return Err(diag_err(path, source, &node.location(), "E-COMPOSE-LAW-USAGE", "range must specify both start and end bounds"));
    };
    let (Some(start), Some(end)) = (as_i64(&left), as_i64(&right)) else {
        return Err(diag_err(path, source, &node.location(), "E-COMPOSE-LAW-USAGE", "range bounds must be integer literals"));
    };
    let inclusive = range.operator_loc().as_slice() == b"..";
    if end < start || (!inclusive && end == start) {
        return Err(diag_err(path, source, &node.location(), "E-COMPOSE-LAW-USAGE", "range must cover at least one value"));
    }
    Ok(LawRange { start, end, inclusive })
}

fn parse_assert_expr(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<(String, usize), CompileError> {
    if call.pos.len() != 1 || !call.kw.is_empty() || call.block.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", "expected assert <boolean expression>"));
    }
    let node = &call.pos[0];
    let (start, end) = loc_byte_range(source, &node.location());
    let expr = source.get(start..end).unwrap_or("").trim().to_string();
    if expr.is_empty() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-EMPTY", "assert body is empty"));
    }
    Ok((expr, loc_line(index, source, &call.loc)))
}

fn parse_assertion(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<LawAssertion, CompileError> {
    let line = loc_line(index, source, &call.loc);
    let kind = match call.name.as_str() {
        "require_acyclic" => LawAssertionKind::RequireAcyclic { over: parse_direct(path, source, call)? },
        "require_pure" => LawAssertionKind::RequirePure { over: parse_direct(path, source, call)? },
        "forbid_external" => {
            parse_no_args(path, source, call, "forbid_external")?;
            LawAssertionKind::ForbidExternal
        }
        "require_direct" => {
            let (consumer, provider, ops) = parse_require_direct(path, source, call)?;
            LawAssertionKind::RequireDirect { consumer, provider, ops }
        }
        "shared_provider" => {
            let (provider, consumers, over) = parse_shared_provider(path, source, call)?;
            LawAssertionKind::SharedProvider { provider, consumers, over }
        }
        "require_optional" => {
            if call.pos.len() != 1 || !call.kw.is_empty() || call.block.is_some() {
                return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", "expected require_optional :part"));
            }
            let Some(part) = as_symbol_or_string(&call.pos[0]) else {
                return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-LAW-USAGE", "require_optional requires a part name"));
            };
            LawAssertionKind::RequireOptional { part }
        }
        other => return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", format!("unknown law assertion '{other}'"))),
    };
    Ok(LawAssertion { kind, line })
}

fn parse_direct(path: &str, source: &str, call: &DslCall<'_>) -> Result<Transport, CompileError> {
    if call.pos.len() != 1 || !call.kw.is_empty() || call.block.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", format!("expected {} :direct", call.name)));
    }
    let Some(t) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-LAW-USAGE", "transport must be :direct"));
    };
    match t.as_str() {
        "direct" => Ok(Transport::Direct),
        other => Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-LAW-USAGE", format!("unsupported transport ':{other}'; composition laws currently support :direct"))),
    }
}

fn parse_no_args(path: &str, source: &str, call: &DslCall<'_>, name: &str) -> Result<(), CompileError> {
    if !call.pos.is_empty() || !call.kw.is_empty() || call.block.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", format!("expected {name}")));
    }
    Ok(())
}

fn parse_name_list(path: &str, source: &str, node: &ruby_prism::Node<'_>) -> Result<Vec<String>, CompileError> {
    if let Some(s) = as_symbol_or_string(node) {
        return Ok(vec![s]);
    }
    if let Some(arr) = as_string_array(node) {
        if !arr.is_empty() {
            return Ok(arr);
        }
    }
    Err(diag_err(path, source, &node.location(), "E-COMPOSE-LAW-USAGE", "expected a name or non-empty list of names"))
}

fn parse_require_direct(path: &str, source: &str, call: &DslCall<'_>) -> Result<(String, String, Vec<String>), CompileError> {
    if call.pos.len() != 1 || call.block.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", "expected require_direct :consumer, to: :provider [, ops: [:op]]"));
    }
    let Some(consumer) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-LAW-USAGE", "require_direct consumer must be a part name"));
    };
    let (mut provider, mut ops) = (None, Vec::new());
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "to" => {
                let list = parse_name_list(path, source, v)?;
                if list.len() != 1 {
                    return Err(diag_err(path, source, &v.location(), "E-COMPOSE-LAW-USAGE", "require_direct to: must name exactly one provider"));
                }
                provider = list.into_iter().next();
            }
            "ops" => ops = parse_name_list(path, source, v)?,
            _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-LAW-USAGE", format!("unknown require_direct option '{k}:'"))),
        }
    }
    let Some(provider) = provider else {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", "require_direct requires to: :provider"));
    };
    Ok((consumer, provider, ops))
}

fn parse_shared_provider(path: &str, source: &str, call: &DslCall<'_>) -> Result<(String, Vec<String>, Transport), CompileError> {
    if call.pos.len() != 1 || call.block.is_some() {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", "expected shared_provider :provider, consumers: [:a, :b], over: :direct"));
    }
    let Some(provider) = as_symbol_or_string(&call.pos[0]) else {
        return Err(diag_err(path, source, &call.pos[0].location(), "E-COMPOSE-LAW-USAGE", "shared_provider provider must be a part name"));
    };
    let (mut consumers, mut over) = (None, Transport::Direct);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "consumers" => consumers = Some(parse_name_list(path, source, v)?),
            "over" => {
                let Some(t) = as_symbol_or_string(v) else {
                    return Err(diag_err(path, source, &v.location(), "E-COMPOSE-LAW-USAGE", "over: must be :direct"));
                };
                over = match t.as_str() {
                    "direct" => Transport::Direct,
                    other => return Err(diag_err(path, source, &v.location(), "E-COMPOSE-LAW-USAGE", format!("unsupported transport ':{other}'; composition laws currently support :direct"))),
                };
            }
            _ => return Err(diag_err(path, source, kloc, "E-COMPOSE-LAW-USAGE", format!("unknown shared_provider option '{k}:'"))),
        }
    }
    let Some(consumers) = consumers else {
        return Err(diag_err(path, source, &call.loc, "E-COMPOSE-LAW-USAGE", "shared_provider requires consumers: [:a, :b]"));
    };
    Ok((provider, consumers, over))
}

/// Validate duplicate names, vacuous property laws, and every structural/property assertion.
pub(crate) fn check(ir: &ComposeIr, links: &[AnalyzedLink], entry: Option<&str>) -> Result<(), CompileError> {
    let mut seen: HashSet<&str> = HashSet::new();
    for law in &ir.laws {
        if !seen.insert(law.name.as_str()) {
            return Err(diag_at_line(&ir.path, law.line, "E-COMPOSE-LAW-DUP", format!("duplicate composition law '{}'", law.name)));
        }
        if law.cases == Some(0) {
            return Err(diag_at_line(&ir.path, law.line, "E-COMPOSE-LAW-VACUOUS", format!("property law '{}' declares 0 cases", law.name)));
        }
        if let Some(prop) = &law.property {
            check_property(ir, links, prop)?;
        }
        for assertion in &law.assertions {
            check_assertion(ir, links, entry, assertion)?;
        }
    }
    Ok(())
}

fn check_property(ir: &ComposeIr, links: &[AnalyzedLink], prop: &PropertyLaw) -> Result<(), CompileError> {
    if prop.expr.trim().is_empty() {
        return Err(diag_at_line(&ir.path, prop.line, "E-COMPOSE-LAW-EMPTY", "property law assertion body is empty"));
    }
    for f in &prop.foralls {
        if let LawScalar::I64 = f.scalar {
            let Some(range) = f.range else {
                return Err(diag_at_line(&ir.path, f.line, "E-COMPOSE-LAW-USAGE", format!("forall '{}' of type :i64 requires a range", f.name)));
            };
            if range.span() == 0 {
                return Err(diag_at_line(&ir.path, f.line, "E-COMPOSE-LAW-USAGE", format!("forall '{}' range covers no values", f.name)));
            }
        }
    }
    for (provider, op) in referenced_ops(&prop.expr) {
        let found = links.iter().find(|l| {
            l.over == Transport::Direct && l.provider == provider && l.operations.iter().any(|o| o.effective_name == op || o.provider_op == op)
        });
        let Some(link) = found else {
            return Err(diag_at_line(&ir.path, prop.line, "E-COMPOSE-LAW-UNKNOWN-OP", format!("law references '{provider}::{op}', but no over: :direct link exposes that operation")));
        };
        let aop = link.operations.iter().find(|o| o.effective_name == op || o.provider_op == op).expect("operation present");
        if !aop.effect_mask.is_pure() {
            return Err(diag_at_line(&ir.path, prop.line, "E-COMPOSE-LAW-IMPURE", format!("law calls '{provider}::{op}', but that direct operation is not pure")));
        }
    }
    Ok(())
}

fn check_assertion(
    ir: &ComposeIr,
    links: &[AnalyzedLink],
    entry: Option<&str>,
    assertion: &LawAssertion,
) -> Result<(), CompileError> {
    match &assertion.kind {
        LawAssertionKind::RequireAcyclic { .. } => {
            if let Some(cycle) = find_cycle(links) {
                return Err(diag_at_line(&ir.path, assertion.line, "E-COMPOSE-LAW-ACYCLIC", format!("require_acyclic :direct violated: {cycle}")));
            }
            Ok(())
        }
        LawAssertionKind::RequirePure { .. } => {
            for link in links.iter().filter(|l| l.over == Transport::Direct) {
                for op in &link.operations {
                    if !op.effect_mask.is_pure() {
                        return Err(diag_at_line(&ir.path, assertion.line, "E-COMPOSE-LAW-PURE", format!("require_pure :direct violated: {}::{} carries non-pure effects", link.provider, op.effective_name)));
                    }
                }
            }
            Ok(())
        }
        LawAssertionKind::ForbidExternal => {
            if let Some(part) = ir.parts.iter().find(|p| p.is_contract() || p.is_program()) {
                return Err(diag_at_line(&ir.path, assertion.line, "E-COMPOSE-LAW-EXTERNAL", format!("forbid_external violated: external part '{}' is declared", part.name)));
            }
            Ok(())
        }
        LawAssertionKind::RequireDirect { consumer, provider, ops } => {
            let Some(link) = links.iter().find(|l| l.over == Transport::Direct && &l.consumer == consumer && &l.provider == provider) else {
                return Err(diag_at_line(&ir.path, assertion.line, "E-COMPOSE-LAW-DIRECT", format!("require_direct violated: no over: :direct link from '{consumer}' to '{provider}'")));
            };
            for op in ops {
                if !link.operations.iter().any(|o| &o.effective_name == op || &o.provider_op == op) {
                    return Err(diag_at_line(&ir.path, assertion.line, "E-COMPOSE-LAW-DIRECT", format!("require_direct violated: '{consumer}' -> '{provider}' does not wire operation '{op}'")));
                }
            }
            Ok(())
        }
        LawAssertionKind::SharedProvider { provider, consumers, over } => {
            for consumer in consumers {
                if !links.iter().any(|l| &l.consumer == consumer && &l.provider == provider && l.over == *over) {
                    return Err(diag_at_line(&ir.path, assertion.line, "E-COMPOSE-LAW-SHARED", format!("shared_provider violated: '{consumer}' does not connect to '{provider}' over :{}", over.as_dsl())));
                }
            }
            Ok(())
        }
        LawAssertionKind::RequireOptional { part } => {
            let Some(spec) = ir.part(part) else {
                return Err(diag_at_line(&ir.path, assertion.line, "E-COMPOSE-LAW-OPTIONAL", format!("require_optional violated: unknown part '{part}'")));
            };
            if !spec.optional {
                return Err(diag_at_line(&ir.path, assertion.line, "E-COMPOSE-LAW-OPTIONAL", format!("require_optional violated: part '{part}' is not declared optional: true")));
            }
            if entry == Some(spec.name.as_str()) {
                return Err(diag_at_line(&ir.path, assertion.line, "E-COMPOSE-LAW-OPTIONAL", format!("require_optional violated: optional part '{part}' is the mandatory entry part")));
            }
            Ok(())
        }
    }
}

fn find_cycle(links: &[AnalyzedLink]) -> Option<String> {
    let edges: Vec<(&str, &str)> = links
        .iter()
        .filter(|l| l.over == Transport::Direct)
        .map(|l| (l.consumer.as_str(), l.provider.as_str()))
        .collect();
    let mut nodes = BTreeSet::new();
    for (a, b) in &edges {
        nodes.insert(*a);
        nodes.insert(*b);
    }
    let names: Vec<&str> = nodes.into_iter().collect();
    let n = names.len();
    let mut adj = vec![Vec::new(); n];
    for (a, b) in &edges {
        let Some(i) = names.iter().position(|x| x == a) else { continue };
        let Some(j) = names.iter().position(|x| x == b) else { continue };
        adj[i].push(j);
    }
    let mut state = vec![0u8; n];
    for start in 0..n {
        if state[start] == 0 {
            let mut path = Vec::new();
            if let Some(mut cycle) = dfs_cycle(start, &adj, &mut state, &mut path) {
                cycle.push(cycle[0]);
                let labels: Vec<&str> = cycle.iter().map(|&i| names[i]).collect();
                return Some(labels.join(" -> "));
            }
        }
    }
    None
}

fn dfs_cycle(node: usize, adj: &[Vec<usize>], state: &mut [u8], path: &mut Vec<usize>) -> Option<Vec<usize>> {
    state[node] = 1;
    path.push(node);
    for &next in &adj[node] {
        match state[next] {
            1 => {
                let pos = path.iter().position(|&n| n == next).unwrap_or(0);
                return Some(path[pos..].to_vec());
            }
            0 => {
                if let Some(cycle) = dfs_cycle(next, adj, state, path) {
                    return Some(cycle);
                }
            }
            _ => {}
        }
    }
    path.pop();
    state[node] = 2;
    None
}

/// Extract provider.op( references from a property-law expression.
pub(crate) fn referenced_ops(expr: &str) -> Vec<(String, String)> {
    let bytes = expr.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        if !is_ident_start(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < bytes.len() && is_ident_continue(bytes[i]) {
            i += 1;
        }
        let first = &expr[start..i];
        let mut j = skip_ws(bytes, i);
        if j >= bytes.len() || bytes[j] != b'.' {
            continue;
        }
        j = skip_ws(bytes, j + 1);
        if j >= bytes.len() || !is_ident_start(bytes[j]) {
            continue;
        }
        let second_start = j;
        j += 1;
        while j < bytes.len() && is_ident_continue(bytes[j]) {
            j += 1;
        }
        let second = &expr[second_start..j];
        let k = skip_ws(bytes, j);
        if k < bytes.len() && bytes[k] == b'(' {
            out.push((first.to_string(), second.to_string()));
        }
        i = j;
    }
    out
}

fn skip_ws(bytes: &[u8], mut i: usize) -> usize {
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i
}

fn is_ident_start(b: u8) -> bool { b.is_ascii_alphabetic() || b == b'_' }
fn is_ident_continue(b: u8) -> bool { b.is_ascii_alphanumeric() || b == b'_' }