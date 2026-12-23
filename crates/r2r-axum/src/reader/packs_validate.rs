use crate::ir::AxumIr;
use crate::ir_packs::ServiceKind;
use crate::reader::packs::extract_const_or_sym;
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::packs::{
    format_violations, validate_pack_accesses, validate_pack_graph, PackAccess, PackRefKind,
    PackSymbol,
};
use r2r_core::prism_util;
use std::collections::{BTreeMap, BTreeSet};

fn line_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(
        path,
        Span { line: line.max(1), col: 1, end_line: line.max(1), end_col: 1 },
        code,
        msg,
    ))
}

/// Validate pack DAG, services/organizers, and strict cross-pack encapsulation.
pub fn validate_packs_and_services(path: &str, ir: &AxumIr) -> Result<(), CompileError> {
    if !ir.packs_cfg.packs.is_empty() {
        if let Err(errs) = validate_pack_graph(&ir.packs_cfg.packs) {
            return Err(CompileError::new(format_violations(path, &errs)));
        }
    }

    // 1. Validate service uniqueness, organizer steps, and organizer DAG acyclicity.
    let mut seen_svcs = BTreeSet::new();
    for svc in &ir.packs_cfg.services {
        let key = svc.fn_name();
        if !seen_svcs.insert(key) {
            return Err(line_err(path, svc.line, "E-SVC-DUP", format!("duplicate service declaration `{}`", svc.name)));
        }
    }
    let mut org_edges: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for svc in &ir.packs_cfg.services {
        if svc.kind == ServiceKind::Organizer {
            let mut deps = Vec::new();
            for step in &svc.steps {
                let Some(target) = ir.packs_cfg.find_service(svc.pack.as_deref(), step) else {
                    return Err(line_err(path, svc.line, "E-SVC-UNKNOWN-STEP", format!("organizer `{}` references unknown step `{step}`", svc.name)));
                };
                deps.push(target.name.clone());
            }
            org_edges.insert(svc.name.clone(), deps);
        }
    }
    let (mut visiting, mut visited) = (BTreeSet::new(), BTreeSet::new());
    for svc in &ir.packs_cfg.services {
        if svc.kind == ServiceKind::Organizer && !visited.contains(&svc.name) {
            if let Some(cyc) = detect_org_cycle(&svc.name, &org_edges, &mut visiting, &mut visited) {
                return Err(line_err(path, svc.line, "E-SVC-CYCLE", format!("cyclic organizer step involving `{cyc}`")));
            }
        }
    }

    // 2. Collect pack-owned symbols and cross-boundary accesses.
    let mut symbols = Vec::new();
    for svc in &ir.packs_cfg.services {
        if let Some(ref p) = svc.pack {
            symbols.push(PackSymbol { pack: p.clone(), name: svc.name.clone(), line: svc.line });
        }
    }
    for m in &ir.sql.models {
        if let Some(p) = ir.packs_cfg.model_packs.get(&m.name) {
            symbols.push(PackSymbol { pack: p.clone(), name: m.name.clone(), line: m.line });
        }
    }
    for q in &ir.sql.queries {
        if let Some(p) = ir.packs_cfg.query_packs.get(&q.name) {
            symbols.push(PackSymbol { pack: p.clone(), name: q.name.clone(), line: q.line });
        }
    }
    for ex in &ir.sql.executes {
        if let Some(p) = ir.packs_cfg.execute_packs.get(&ex.name) {
            symbols.push(PackSymbol { pack: p.clone(), name: ex.name.clone(), line: ex.line });
        }
    }

    let mut owned_tables = BTreeSet::new();
    for p in &ir.packs_cfg.packs {
        owned_tables.extend(p.owns_tables.iter().cloned());
    }

    let mut accesses = Vec::new();
    for q in &ir.sql.queries {
        let caller_pack = ir.packs_cfg.query_packs.get(&q.name).cloned();
        for (tbl, kind) in sql_table_accesses(&q.sql) {
            accesses.push(PackAccess {
                caller_pack: caller_pack.clone(),
                caller_label: format!("query '{}'", q.name),
                target_pack: None,
                target_name: tbl,
                target_symbol: None,
                kind,
                line: q.line,
            });
        }
    }
    for ex in &ir.sql.executes {
        let caller_pack = ir.packs_cfg.execute_packs.get(&ex.name).cloned();
        for (tbl, kind) in sql_table_accesses(&ex.sql) {
            accesses.push(PackAccess {
                caller_pack: caller_pack.clone(),
                caller_label: format!("execute '{}'", ex.name),
                target_pack: None,
                target_name: tbl,
                target_symbol: None,
                kind,
                line: ex.line,
            });
        }
    }

    for svc in &ir.packs_cfg.services {
        let label = format!("{} '{}'", svc.kind.as_dsl(), svc.name);
        if svc.kind == ServiceKind::Organizer {
            for step in &svc.steps {
                let target_pack = ir.packs_cfg.find_service(svc.pack.as_deref(), step).and_then(|t| t.pack.clone());
                accesses.push(PackAccess {
                    caller_pack: svc.pack.clone(),
                    caller_label: label.clone(),
                    target_pack,
                    target_name: step.clone(),
                    target_symbol: None,
                    kind: PackRefKind::SymbolRead,
                    line: svc.line,
                });
            }
        }
        scan_body(path, ir, &owned_tables, &svc.body_source, svc.pack.clone(), &label, svc.line, &mut accesses)?;
    }

    for (idx, route) in ir.routes.iter().enumerate() {
        let cpack = ir.packs_cfg.route_packs.get(&idx).cloned();
        let label = format!("route '{} {}'", route.method.as_upper(), route.path);
        scan_body(path, ir, &owned_tables, &route.body_source, cpack, &label, route.line, &mut accesses)?;
    }
    if let Some(ref nf) = ir.not_found {
        scan_body(path, ir, &owned_tables, &nf.body_source, None, "route 'not_found'", nf.line, &mut accesses)?;
    }

    if !ir.packs_cfg.packs.is_empty() {
        if let Err(errs) = validate_pack_accesses(&ir.packs_cfg.packs, &symbols, &accesses) {
            return Err(CompileError::new(format_violations(path, &errs)));
        }
    }
    Ok(())
}

fn detect_org_cycle(
    node: &str,
    edges: &BTreeMap<String, Vec<String>>,
    visiting: &mut BTreeSet<String>,
    visited: &mut BTreeSet<String>,
) -> Option<String> {
    if !visiting.insert(node.to_string()) {
        return Some(node.to_string());
    }
    if let Some(nexts) = edges.get(node) {
        for n in nexts {
            if visiting.contains(n) {
                return Some(n.clone());
            }
            if !visited.contains(n) {
                if let Some(cyc) = detect_org_cycle(n, edges, visiting, visited) {
                    return Some(cyc);
                }
            }
        }
    }
    visiting.remove(node);
    visited.insert(node.to_string());
    None
}

struct BodyAccessScanner<'a> {
    path: &'a str,
    ir: &'a AxumIr,
    owned_tables: &'a BTreeSet<String>,
    caller_pack: Option<String>,
    caller_label: &'a str,
    line: usize,
    accesses: &'a mut Vec<PackAccess>,
    err: Option<CompileError>,
}

impl<'pr> ruby_prism::Visit<'pr> for BodyAccessScanner<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if self.err.is_some() {
            return;
        }
        let cname = std::str::from_utf8(node.name().as_slice()).unwrap_or("");
        if node.receiver().is_none() && cname == "call_service" {
            if let Some(first) = node.arguments().and_then(|a| a.arguments().iter().next()) {
                if let Some(target_raw) = extract_const_or_sym(&first) {
                    let Some(target) = self.ir.packs_cfg.find_service(self.caller_pack.as_deref(), &target_raw) else {
                        self.err = Some(line_err(self.path, self.line, "E-SVC-UNKNOWN", format!("{} calls unknown service `{target_raw}`", self.caller_label)));
                        return;
                    };
                    self.accesses.push(PackAccess {
                        caller_pack: self.caller_pack.clone(),
                        caller_label: self.caller_label.to_string(),
                        target_pack: target.pack.clone(),
                        target_name: target_raw,
                        target_symbol: None,
                        kind: PackRefKind::SymbolRead,
                        line: self.line,
                    });
                }
            }
        } else if cname == "call" {
            if let Some(recv) = node.receiver().and_then(|r| extract_const_or_sym(&r)) {
                if let Some(target) = self.ir.packs_cfg.find_service(self.caller_pack.as_deref(), &recv) {
                    self.accesses.push(PackAccess {
                        caller_pack: self.caller_pack.clone(),
                        caller_label: self.caller_label.to_string(),
                        target_pack: target.pack.clone(),
                        target_name: recv,
                        target_symbol: None,
                        kind: PackRefKind::SymbolRead,
                        line: self.line,
                    });
                }
            }
        } else if let Some(recv) = node.receiver() {
            if let Some(recv_name) = extract_const_or_sym(&recv) {
                let bare = recv_name.rsplit_once("::").map(|(_, r)| r).unwrap_or(&recv_name);
                if let Some(model) = self.ir.sql.models.iter().find(|m| m.name == bare) {
                    let kind = match cname {
                        "create" | "create!" | "insert" | "insert_all" | "update" | "update!"
                        | "update_all" | "delete" | "delete_all" | "destroy" | "destroy_all"
                        | "upsert" | "upsert_all" | "save" | "save!" | "reset_counters" => Some(PackRefKind::TableWrite),
                        "find" | "find_by" | "find_by!" | "find_by_token_for" | "find_by_token_for!" | "authenticate_by" | "all" | "where" | "first" | "first!" | "last" | "count"
                        | "exists?" | "paginate" | "order" | "limit" | "offset" | "eager_load"
                        | "includes" | "group" | "having" | "pluck" | "select"
                        | "find_each" | "in_batches" | "strict_loading" => Some(PackRefKind::TableRead),
                        _ => None,
                    };
                    if let Some(kind) = kind {
                        let mpack = self.ir.packs_cfg.model_packs.get(&model.name).cloned();
                        if self.owned_tables.contains(&model.table) {
                            self.accesses.push(PackAccess {
                                caller_pack: self.caller_pack.clone(),
                                caller_label: self.caller_label.to_string(),
                                target_pack: mpack,
                                target_name: model.table.clone(),
                                target_symbol: Some(model.name.clone()),
                                kind,
                                line: self.line,
                            });
                        } else if mpack.is_some() {
                            self.accesses.push(PackAccess {
                                caller_pack: self.caller_pack.clone(),
                                caller_label: self.caller_label.to_string(),
                                target_pack: mpack,
                                target_name: model.name.clone(),
                                target_symbol: None,
                                kind: PackRefKind::SymbolRead,
                                line: self.line,
                            });
                        }
                    }
                }
            } else if recv.as_call_node().is_some_and(|r| r.receiver().is_none() && r.name().as_slice() == b"db") {
                self.record_sql_fn_call(cname, node);
            }
        } else if cname == "execute" || cname == "query" {
            self.record_inline_sql(node);
        } else {
            self.record_sql_fn_call(cname, node);
        }
        ruby_prism::visit_call_node(self, node);
    }
}

impl BodyAccessScanner<'_> {
    fn record_inline_sql(&mut self, node: &ruby_prism::CallNode<'_>) {
        if let Some(first) = node.arguments().and_then(|a| a.arguments().iter().next()) {
            if let Some(sql) = prism_util::as_string(&first) {
                for (tbl, kind) in sql_table_accesses(&sql) {
                    self.accesses.push(PackAccess {
                        caller_pack: self.caller_pack.clone(),
                        caller_label: self.caller_label.to_string(),
                        target_pack: None,
                        target_name: tbl,
                        target_symbol: None,
                        kind,
                        line: self.line,
                    });
                }
            }
        }
    }

    fn record_sql_fn_call(&mut self, cname: &str, node: &ruby_prism::CallNode<'_>) {
        if cname == "execute" || cname == "query" {
            self.record_inline_sql(node);
        }
        if let Some(q) = self.ir.sql.queries.iter().find(|q| q.name == cname) {
            if let Some(p) = self.ir.packs_cfg.query_packs.get(&q.name) {
                self.accesses.push(PackAccess {
                    caller_pack: self.caller_pack.clone(),
                    caller_label: self.caller_label.to_string(),
                    target_pack: Some(p.clone()),
                    target_name: q.name.clone(),
                    target_symbol: None,
                    kind: PackRefKind::SymbolRead,
                    line: self.line,
                });
            }
            for (tbl, kind) in sql_table_accesses(&q.sql) {
                self.accesses.push(PackAccess {
                    caller_pack: self.caller_pack.clone(),
                    caller_label: self.caller_label.to_string(),
                    target_pack: None,
                    target_name: tbl,
                    target_symbol: None,
                    kind,
                    line: self.line,
                });
            }
        }
        if let Some(ex) = self.ir.sql.executes.iter().find(|ex| ex.name == cname) {
            if let Some(p) = self.ir.packs_cfg.execute_packs.get(&ex.name) {
                self.accesses.push(PackAccess {
                    caller_pack: self.caller_pack.clone(),
                    caller_label: self.caller_label.to_string(),
                    target_pack: Some(p.clone()),
                    target_name: ex.name.clone(),
                    target_symbol: None,
                    kind: PackRefKind::SymbolRead,
                    line: self.line,
                });
            }
            for (tbl, kind) in sql_table_accesses(&ex.sql) {
                self.accesses.push(PackAccess {
                    caller_pack: self.caller_pack.clone(),
                    caller_label: self.caller_label.to_string(),
                    target_pack: None,
                    target_name: tbl,
                    target_symbol: None,
                    kind,
                    line: self.line,
                });
            }
        }
    }
}

fn scan_body(
    path: &str,
    ir: &AxumIr,
    owned_tables: &BTreeSet<String>,
    body_source: &str,
    caller_pack: Option<String>,
    caller_label: &str,
    line: usize,
    accesses: &mut Vec<PackAccess>,
) -> Result<(), CompileError> {
    let trimmed = body_source.trim();
    if trimmed.is_empty() {
        return Ok(());
    }
    let wrapped = if trimmed.starts_with("do") || trimmed.starts_with('{') {
        format!("__r2r_body {trimmed}")
    } else {
        trimmed.to_string()
    };
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() {
        return Ok(());
    }
    let mut scanner = BodyAccessScanner {
        path,
        ir,
        owned_tables,
        caller_pack,
        caller_label,
        line,
        accesses,
        err: None,
    };
    ruby_prism::Visit::visit(&mut scanner, &parsed.node());
    if let Some(e) = scanner.err {
        return Err(e);
    }
    Ok(())
}

/// Extract `(table_name, PackRefKind)` references from a raw SQL statement,
/// adapting the shared r2r-sql table-access extractor to pack semantics.
fn sql_table_accesses(sql: &str) -> Vec<(String, PackRefKind)> {
    let access = r2r_sql::extract_sql_table_accesses(sql);
    access
        .reads
        .into_iter()
        .map(|t| (t, PackRefKind::TableRead))
        .chain(access.writes.into_iter().map(|t| (t, PackRefKind::TableWrite)))
        .collect()
}
