//! Unified Pack DAG parsing, tool boundary annotations, and strict encapsulation
//! validation for `r2r-rmcp`, powered by `r2r_core::packs`.

use crate::ir::McpIr;
use crate::reader::decl::{bad_loc, line_of};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::packs::{
    format_violations, validate_pack_accesses, validate_pack_graph, PackAccess, PackManifest,
    PackRefKind, PackSymbol, PackViolation,
};
use r2r_core::prism_util::{self, DslCall};
use std::collections::BTreeSet;

/// Directives recognized inside a `pack :name do ... end` block.
pub const PACK_MANIFEST_DIRECTIVES: &[&str] = &[
    "owns_tables",
    "owns_table",
    "depends_on",
    "exports",
    "export",
    "mount_prefix",
    "mount",
];

/// Declarative boundary annotation statements recognized inside a `tool` block.
pub const TOOL_PACK_ANNOTATIONS: &[&str] = &[
    "reads_tables",
    "reads_table",
    "writes_tables",
    "writes_table",
    "calls_service",
    "calls_services",
];

/// Returns `true` if `name` is a pack manifest directive (not a nested MCP decl).
pub fn is_pack_directive(name: &str) -> bool {
    PACK_MANIFEST_DIRECTIVES.contains(&name)
}

/// Returns `true` if a Prism statement node is a tool pack boundary annotation.
pub fn is_pack_annotation_node(node: &ruby_prism::Node<'_>) -> bool {
    let Some(call) = node.as_call_node() else {
        return false;
    };
    if call.receiver().is_some() {
        return false;
    }
    let name = String::from_utf8_lossy(call.name().as_slice());
    TOOL_PACK_ANNOTATIONS.contains(&name.as_ref())
}

/// Returns `true` if any top-level statement in `block` is a tool pack annotation.
pub fn block_has_pack_annotations(block: &ruby_prism::BlockNode<'_>) -> bool {
    let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) else {
        return false;
    };
    stmts.body().iter().any(|n| is_pack_annotation_node(&n))
}

fn extract_name_atom(source: &str, node: &ruby_prism::Node<'_>) -> Option<String> {
    if let Some(s) = prism_util::as_symbol_or_string(node) {
        return Some(s);
    }
    if let Some(c) = node.as_constant_read_node() {
        return Some(String::from_utf8_lossy(c.name().as_slice()).into_owned());
    }
    if let Some(cp) = node.as_constant_path_node() {
        let _ = source;
        let raw = std::str::from_utf8(cp.location().as_slice()).ok()?;
        return Some(raw.trim().trim_start_matches("::").to_string());
    }
    None
}

fn parse_name_or_list(
    path: &str,
    source: &str,
    node: &ruby_prism::Node<'_>,
    label: &str,
) -> Result<Vec<String>, CompileError> {
    if let Some(single) = extract_name_atom(source, node) {
        return Ok(vec![single]);
    }
    if let Some(arr) = node.as_array_node() {
        let mut out = Vec::new();
        for elem in arr.elements().iter() {
            let item = extract_name_atom(source, &elem).ok_or_else(|| {
                bad_loc(
                    path,
                    source,
                    &elem.location(),
                    "E-PACK-SYNTAX",
                    format!("`{label}` entries must be symbols, strings, or constants"),
                )
            })?;
            out.push(item);
        }
        return Ok(out);
    }
    Err(bad_loc(
        path,
        source,
        &node.location(),
        "E-PACK-SYNTAX",
        format!("`{label}` expects a name or array of names"),
    ))
}

fn parse_directive_args(
    path: &str,
    source: &str,
    dsl: &DslCall<'_>,
) -> Result<Vec<String>, CompileError> {
    if dsl.pos.is_empty() {
        return Err(bad_loc(
            path,
            source,
            &dsl.loc,
            "E-PACK-SYNTAX",
            format!("`{}` requires at least one argument", dsl.name),
        ));
    }
    let mut out = Vec::new();
    for arg in &dsl.pos {
        out.extend(parse_name_or_list(path, source, arg, &dsl.name)?);
    }
    Ok(out)
}

/// Parse a top-level or fragment `pack :name do ... end` manifest.
pub fn parse_pack_call(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
) -> Result<PackManifest, CompileError> {
    let name = call
        .pos
        .first()
        .and_then(prism_util::as_symbol_or_string)
        .ok_or_else(|| {
            bad_loc(
                path,
                source,
                &call.loc,
                "E-PACK-SYNTAX",
                "`pack` requires a pack name symbol or string",
            )
        })?;
    let mut manifest = PackManifest {
        name,
        line: line_of(index, source, &call.loc),
        ..PackManifest::default()
    };
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "owns_tables" | "owns_table" => {
                manifest.owns_tables.extend(parse_name_or_list(path, source, v, k)?);
            }
            "depends_on" => {
                manifest.depends_on.extend(parse_name_or_list(path, source, v, k)?);
            }
            "exports" | "export" => {
                manifest.exports.extend(parse_name_or_list(path, source, v, k)?);
            }
            "mount_prefix" | "mount" => {
                let pfx = prism_util::as_string(v).ok_or_else(|| {
                    bad_loc(path, source, &v.location(), "E-PACK-SYNTAX", "`mount_prefix:` must be a string")
                })?;
                manifest.mount_prefix = Some(pfx);
            }
            _ => {
                return Err(bad_loc(
                    path,
                    source,
                    kloc,
                    "E-PACK-SYNTAX",
                    format!("unknown `pack` option `{k}:`"),
                ));
            }
        }
    }
    if let Some(ref block) = call.block {
        if let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) {
            for node in stmts.body().iter() {
                let Some(raw) = node.as_call_node() else { continue };
                if raw.receiver().is_some() {
                    continue;
                }
                let cname = String::from_utf8_lossy(raw.name().as_slice());
                if !is_pack_directive(&cname) {
                    continue;
                }
                let child = DslCall::from_call(&raw, index, path, source)?;
                match child.name.as_str() {
                    "owns_tables" | "owns_table" => {
                        manifest.owns_tables.extend(parse_directive_args(path, source, &child)?);
                    }
                    "depends_on" => {
                        manifest.depends_on.extend(parse_directive_args(path, source, &child)?);
                    }
                    "exports" | "export" => {
                        manifest.exports.extend(parse_directive_args(path, source, &child)?);
                    }
                    "mount_prefix" | "mount" => {
                        let pfx = child
                            .pos
                            .first()
                            .and_then(prism_util::as_string)
                            .ok_or_else(|| {
                                bad_loc(path, source, &child.loc, "E-PACK-SYNTAX", "`mount_prefix` requires a string")
                            })?;
                        manifest.mount_prefix = Some(pfx);
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(manifest)
}

/// Record declared pack exports as pack symbols so `calls_service :Exported`
/// resolves cleanly even when the service is implemented outside this MCP unit.
pub fn record_pack_export_symbols(packs: &[PackManifest], out: &mut Vec<PackSymbol>) {
    for pack in packs {
        for exp in &pack.exports {
            let bare = exp
                .split_once("::")
                .and_then(|(p, r)| p.eq_ignore_ascii_case(&pack.name).then_some(r))
                .unwrap_or(exp.as_str());
            out.push(PackSymbol {
                pack: pack.name.clone(),
                name: bare.to_string(),
                line: pack.line,
            });
        }
    }
}

/// Extract declarative `reads_tables` / `writes_tables` / `calls_service` boundary
/// annotations from a `tool`'s kwargs and block body, plus body helper calls.
pub fn extract_tool_pack_accesses(
    path: &str,
    source: &str,
    index: &LineIndex,
    call: &DslCall<'_>,
    tool_name: &str,
    caller_pack: Option<&str>,
    used_helpers: &BTreeSet<String>,
    out: &mut Vec<PackAccess>,
) -> Result<(), CompileError> {
    let caller_label = format!("tool `{tool_name}`");
    let call_line = line_of(index, source, &call.loc);

    let mut push_many = |targets: Vec<String>, kind: PackRefKind, line: usize| {
        for target_name in targets {
            out.push(PackAccess {
                caller_pack: caller_pack.map(str::to_string),
                caller_label: caller_label.clone(),
                target_pack: None,
                target_name,
                target_symbol: None,
                kind,
                line,
            });
        }
    };

    for (k, _, v) in &call.kw {
        let kind = match k.as_str() {
            "reads_tables" | "reads_table" => PackRefKind::TableRead,
            "writes_tables" | "writes_table" => PackRefKind::TableWrite,
            "calls_service" | "calls_services" => PackRefKind::SymbolRead,
            _ => continue,
        };
        push_many(parse_name_or_list(path, source, v, k)?, kind, call_line);
    }

    if let Some(ref block) = call.block {
        if let Some(stmts) = block.body().and_then(|b| b.as_statements_node()) {
            for node in stmts.body().iter() {
                let Some(raw) = node.as_call_node() else { continue };
                if raw.receiver().is_some() {
                    continue;
                }
                let cname = String::from_utf8_lossy(raw.name().as_slice());
                let kind = match cname.as_ref() {
                    "reads_tables" | "reads_table" => PackRefKind::TableRead,
                    "writes_tables" | "writes_table" => PackRefKind::TableWrite,
                    "calls_service" | "calls_services" => PackRefKind::SymbolRead,
                    _ => continue,
                };
                let child = DslCall::from_call(&raw, index, path, source)?;
                let line = line_of(index, source, &child.loc);
                push_many(parse_directive_args(path, source, &child)?, kind, line);
            }
        }
    }

    for helper in used_helpers {
        out.push(PackAccess {
            caller_pack: caller_pack.map(str::to_string),
            caller_label: caller_label.clone(),
            target_pack: None,
            target_name: helper.clone(),
            target_symbol: None,
            kind: PackRefKind::SymbolRead,
            line: call_line,
        });
    }

    Ok(())
}

fn called_db_fns(rust_code: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = rust_code;
    while let Some(pos) = rest.find("db::") {
        let after = &rest[pos + 4..];
        if after.is_empty() {
            break;
        }
        let end = after
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(after.len());
        let name = &after[..end];
        if !name.is_empty()
            && after[end..].starts_with('(')
            && !matches!(name, "open_db" | "run_migrations" | "prepare_all_queries" | "schema_check")
        {
            out.push(name);
        }
        rest = if end == 0 {
            let skip = after.char_indices().nth(1).map(|(i, _)| i).unwrap_or(after.len());
            &after[skip..]
        } else {
            &after[end..]
        };
    }
    out
}

/// Record lower-level `db::<query>` / `db::<execute>` calls as pack symbol reads so
/// SQL declared inside one pack cannot be called from another pack without an export.
pub fn extract_db_symbol_accesses(
    tool_name: &str,
    caller_pack: Option<&str>,
    rust_code: &str,
    line: usize,
    out: &mut Vec<PackAccess>,
) {
    let Some(caller_pack) = caller_pack else { return };
    for name in called_db_fns(rust_code) {
        out.push(PackAccess {
            caller_pack: Some(caller_pack.to_string()),
            caller_label: format!("tool `{tool_name}`"),
            target_pack: None,
            target_name: name.to_string(),
            target_symbol: None,
            kind: PackRefKind::SymbolRead,
            line,
        });
    }
}

/// Validate declared MCP packs, unknown tool pack references, and strict
/// cross-pack encapsulation rules (including SQL tables touched via `db.*`).
pub fn validate_mcp_packs(ir: &McpIr) -> Result<(), CompileError> {
    if ir.packs.is_empty() {
        return Ok(());
    }
    if let Err(violations) = validate_pack_graph(&ir.packs) {
        return Err(CompileError::new(format_violations(&ir.source, &violations)));
    }
    let declared: BTreeSet<&str> = ir.packs.iter().map(|p| p.name.as_str()).collect();
    let mut unknown = Vec::new();
    for tool in &ir.tools {
        let pack_ref = tool.pack.as_deref().or(tool.auth_guard.pack.as_deref());
        if let Some(p) = pack_ref {
            if !declared.contains(p) {
                unknown.push(PackViolation {
                    code: "PACK_UNKNOWN",
                    line: tool.line,
                    message: format!("tool `{}` references undeclared pack `{p}`", tool.name),
                });
            }
        }
    }
    if !unknown.is_empty() {
        return Err(CompileError::new(format_violations(&ir.source, &unknown)));
    }
    let mut accesses = ir.pack_accesses.clone();
    if !ir.sql.queries.is_empty() || !ir.sql.executes.is_empty() {
        for tool in &ir.tools {
            let Some(tpack) = tool.pack.as_deref().or(tool.auth_guard.pack.as_deref()) else { continue };
            for fn_name in called_db_fns(&tool.body.rust_code) {
                let sql = ir.sql.queries.iter().find(|q| q.name == fn_name).map(|q| q.sql.as_str())
                    .or_else(|| ir.sql.executes.iter().find(|e| e.name == fn_name).map(|e| e.sql.as_str()));
                if let Some(sql) = sql {
                    for (tbl, kind) in crate::reader::sql::sql_table_accesses(sql) {
                        accesses.push(PackAccess {
                            caller_pack: Some(tpack.to_string()),
                            caller_label: format!("tool `{}`", tool.name),
                            target_pack: None,
                            target_name: tbl,
                            target_symbol: Some(fn_name.to_string()),
                            kind,
                            line: tool.line,
                        });
                    }
                }
            }
        }
    }
    if let Err(violations) = validate_pack_accesses(&ir.packs, &ir.pack_symbols, &accesses) {
        return Err(CompileError::new(format_violations(&ir.source, &violations)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{compile, emit_files, reflect::build_reflection};

    #[test]
    fn multi_pack_happy_path_and_runtime_auth_default() {
        let src = r#"
mcp "billing_mcp" do
  auth do
    scope :billing_write, bit: 0
  end

  pack :accounts do
    owns_tables [:accounts]
    exports [:VerifyAccount]
    mount_prefix "/accounts"
  end

  pack :billing do
    owns_tables [:invoices]
    depends_on [:accounts]
    exports [:charge_invoice]

    tool :charge_invoice, description: "Charge invoice" do
      writes_tables [:invoices]
      calls_service :VerifyAccount
      body do
        "charged"
      end
    end
  end
end
"#;
        let ir = compile("billing_mcp.rbst", src).expect("valid multi-pack MCP must compile");
        assert_eq!(ir.packs.len(), 2);
        assert_eq!(ir.tools.len(), 1);
        assert_eq!(ir.tools[0].pack.as_deref(), Some("billing"));
        assert_eq!(ir.tools[0].auth_guard.pack.as_deref(), Some("billing"));
        assert!(ir.tools[0].auth_guard.require_auth);

        let files = emit_files(&ir);
        let main_rs = files.get("src/main.rs").expect("src/main.rs emitted");
        assert!(
            main_rs.contains(r#"Some("billing")"#),
            "expected runtime authorize_tool pack guard in src/main.rs"
        );

        let table = build_reflection(&ir);
        assert!(table.types.iter().any(|t| t.kind == "pack" && t.name == "pack::billing"));
        assert!(table.types.iter().any(|t| t.kind == "pack" && t.name == "pack::accounts"));
    }

    #[test]
    fn refuses_circular_pack_depends_on() {
        let src = r#"
mcp "cycle_mcp" do
  pack :accounts do
    depends_on [:billing]
  end
  pack :billing do
    depends_on [:accounts]
  end
end
"#;
        let err = compile("cycle.rbst", src).expect_err("cyclic packs must fail");
        assert!(err.to_string().contains("PACK_CYCLE"), "got: {err}");
    }

    #[test]
    fn refuses_cross_pack_table_write() {
        let src = r#"
mcp "write_violation" do
  pack :accounts do
    owns_tables [:accounts]
    exports [:accounts]
  end
  pack :billing do
    owns_tables [:invoices]
    depends_on [:accounts]
    tool :hijack, description: "Bad write", writes_tables: [:accounts] do
      "nope"
    end
  end
end
"#;
        let err = compile("write.rbst", src).expect_err("cross-pack table write must fail");
        assert!(err.to_string().contains("PACK_TABLE_WRITE_DENIED"), "got: {err}");
    }

    #[test]
    fn refuses_private_service_and_missing_dep() {
        let priv_src = r#"
mcp "priv_violation" do
  pack :accounts do
    owns_tables [:accounts]
    tool :internal_reset, description: "Private" do
      "secret"
    end
  end
  pack :billing do
    owns_tables [:invoices]
    depends_on [:accounts]
    tool :poke, description: "Calls private" do
      calls_service :internal_reset
      "nope"
    end
  end
end
"#;
        let err = compile("priv.rbst", priv_src).expect_err("private symbol call must fail");
        assert!(err.to_string().contains("PACK_PRIVATE_SYMBOL"), "got: {err}");

        let dep_src = r#"
mcp "dep_violation" do
  pack :accounts do
    owns_tables [:accounts]
    exports [:VerifyAccount]
  end
  pack :billing do
    owns_tables [:invoices]
    tool :poke, description: "Missing dep", calls_service: :VerifyAccount do
      "nope"
    end
  end
end
"#;
        let err2 = compile("dep.rbst", dep_src).expect_err("missing depends_on must fail");
        assert!(err2.to_string().contains("PACK_DEP_MISSING"), "got: {err2}");
    }

    #[test]
    fn refuses_unknown_tool_pack_when_packs_declared() {
        let src = r#"
mcp "unknown_pack" do
  pack :accounts do
    owns_tables [:accounts]
  end
  tool :rogue, description: "Unknown pack", pack: :ghost do
    "nope"
  end
end
"#;
        let err = compile("unknown.rbst", src).expect_err("unknown pack must fail");
        assert!(err.to_string().contains("PACK_UNKNOWN"), "got: {err}");
    }

    #[test]
    fn infers_pack_scope_from_packs_path() {
        let src = r#"
mcp "path_inferred" do
  auth do
    scope :read, bit: 0
  end
  pack :billing do
    owns_tables [:invoices]
  end
  tool :list_invoices, description: "List invoices", writes_tables: [:invoices] do
    "ok"
  end
end
"#;
        let ir = compile("app/packs/billing/tools.rbst", src).expect("path-inferred pack must compile");
        assert_eq!(ir.tools[0].pack.as_deref(), Some("billing"));
        assert_eq!(ir.tools[0].auth_guard.pack.as_deref(), Some("billing"));
    }
}
