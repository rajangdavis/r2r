use crate::ir::AxumIr;
use crate::reader::model::{find_model_query, model_query_fn_name, split_args, table_col_map, to_snake};
use crate::reader::model_ext::{constant_path_name, find_model};
use crate::reader::model_parse::parse_model_chain;
use crate::reader::model_r2::{parse_find_batch_call, validate_strict_loading_route};
use crate::reader::model_role::{is_connected_to_call, validate_db_role_route};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_core::prism_util;
use r2r_core::types::ScalarType;
use r2r_sql::{FilterOp, ModelQueryKind, ModelQuerySpec, SqlIr, WhereFilter};
use std::collections::BTreeMap;

struct RouteModelCollector<'a> {
    path: &'a str,
    route_idx: usize,
    route_line: usize,
    chain_idx: usize,
    in_tx: bool,
    sql: &'a mut SqlIr,
    diags: Vec<Diagnostic>,
    has_read: bool,
    has_write: bool,
}

impl RouteModelCollector<'_> {
    fn push_diag(&mut self, code: &str, msg: impl Into<String>) {
        let l = self.route_line.max(1);
        self.diags.push(Diagnostic::at(
            self.path,
            Span { line: l, col: 1, end_line: l, end_col: 1 },
            code,
            msg,
        ));
    }
}

impl<'pr> ruby_prism::Visit<'pr> for RouteModelCollector<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if node.receiver().is_none() && node.name().as_slice() == b"transaction" && node.block().is_some() {
            if self.in_tx {
                self.push_diag("E-SQL-TX", "nested `transaction` blocks are not supported");
                return;
            }
            if node.arguments().is_some() {
                self.push_diag("E-SQL-TX", "`transaction` does not accept arguments");
                return;
            }
            self.in_tx = true;
            ruby_prism::visit_call_node(self, node);
            self.in_tx = false;
            return;
        }
        if is_connected_to_call(node) {
            ruby_prism::visit_call_node(self, node);
            return;
        }
        let cname = std::str::from_utf8(node.name().as_slice()).unwrap_or("");
        if matches!(cname, "reset_counters" | "save_with_nested" | "save_with_nested!") {
            self.has_write = true;
        }
        match validate_token_for_call(node, self.sql) {
            Ok(Some(is_read)) => {
                if is_read { self.has_read = true; }
                ruby_prism::visit_call_node(self, node);
                return;
            }
            Err(msg) => { self.push_diag("E-MODEL-TOKEN", msg); return; }
            Ok(None) => {}
        }
        match parse_authenticate_by_call(node, self.sql) {
            Ok(Some(parsed)) => {
                self.has_read = true;
                let kind = parsed.query_kind();
                let mname = parsed.model_name.clone();
                let fn_name = format!(
                    "mq_auth_{}_{}",
                    crate::reader::model::to_snake(&parsed.mrust_name),
                    parsed.col_slug()
                );
                let mut child_nodes: Vec<ruby_prism::Node<'_>> = parsed.cols.into_iter().map(|(_, _, n)| n).collect();
                child_nodes.push(parsed.password);
                if find_model_query(self.sql, &mname, &kind).is_none()
                    && !self.sql.model_queries.iter().any(|q| q.fn_name == fn_name)
                {
                    self.sql.model_queries.push(ModelQuerySpec {
                        fn_name,
                        model: mname,
                        kind,
                        line: self.route_line,
                    });
                }
                for cn in &child_nodes { ruby_prism::Visit::visit(self, cn); }
                return;
            }
            Err(msg) => { self.push_diag("E-MODEL-AUTH-BY", msg); return; }
            Ok(None) => {}
        }
        match parse_find_batch_call(node, self.sql) {
            Ok(Some(chain)) => {
                self.has_read = true;
                if find_model_query(self.sql, &chain.model, &chain.kind).is_none() {
                    let fn_name = model_query_fn_name(self.route_idx, self.chain_idx, &chain.model, chain.op_slug());
                    self.chain_idx += 1;
                    self.sql.model_queries.push(ModelQuerySpec { fn_name, model: chain.model, kind: chain.kind, line: self.route_line });
                }
                for f in &chain.filters { if let Some(ref vn) = f.value_node { ruby_prism::Visit::visit(self, vn); } }
                for opt in [&chain.batch_start, &chain.batch_finish, &chain.batch_size] { if let Some(arg) = opt { ruby_prism::Visit::visit(self, arg); } }
                if let Some(block) = node.block() { ruby_prism::Visit::visit(self, &block); }
                return;
            }
            Err(msg) => { self.push_diag("E-MODEL-QUERY", msg); return; }
            Ok(None) => {}
        }
        match parse_model_chain(&node.as_node(), self.sql) {
            Ok(Some(mut chain)) => {
                if let r2r_sql::ModelQueryKind::Insert { columns, .. } = &mut chain.kind {
                    if let Some(model) = self.sql.models.iter().find(|m| m.name == chain.model) {
                        for column in crate::reader::model_ext::before_create_columns(model) {
                            if !columns.contains(&column) { columns.push(column); }
                        }
                    }
                }
                if chain.is_write() {
                    self.has_write = true;
                } else {
                    self.has_read = true;
                }
                if find_model_query(self.sql, &chain.model, &chain.kind).is_none() {
                    let fn_name = model_query_fn_name(
                        self.route_idx,
                        self.chain_idx,
                        &chain.model,
                        chain.op_slug(),
                    );
                    self.chain_idx += 1;
                    self.sql.model_queries.push(ModelQuerySpec {
                        fn_name,
                        model: chain.model,
                        kind: chain.kind,
                        line: self.route_line,
                    });
                }
                for f in &chain.filters {
                    if let Some(ref vnode) = f.value_node {
                        ruby_prism::Visit::visit(self, vnode);
                    }
                }
                for cv in &chain.col_values {
                    ruby_prism::Visit::visit(self, &cv.value_node);
                }
                for ip in &chain.insert_params {
                    ruby_prism::Visit::visit(self, &ip.value_node);
                }
                for opt in [
                    &chain.find_id,
                    &chain.limit,
                    &chain.offset,
                    &chain.page,
                    &chain.per_page,
                    &chain.having_val,
                    &chain.upsert_rows,
                ] {
                    if let Some(arg) = opt {
                        ruby_prism::Visit::visit(self, arg);
                    }
                }
                return;
            }
            Err(msg) => {
                self.push_diag("E-MODEL-QUERY", msg);
                return;
            }
            Ok(None) => {}
        }
        ruby_prism::visit_call_node(self, node);
    }

    fn visit_return_node(&mut self, node: &ruby_prism::ReturnNode<'pr>) {
        if self.in_tx {
            self.push_diag(
                "E-SQL-TX",
                "`return` is not allowed inside a `transaction` block; use `raise` to abort and roll back",
            );
        }
        ruby_prism::visit_return_node(self, node);
    }
}

fn collect_ast_queries(
    path: &str,
    route_idx: usize,
    route_line: usize,
    node: &ruby_prism::Node<'_>,
    sql: &mut SqlIr,
    all_diags: &mut Vec<Diagnostic>,
) -> (bool, bool) {
    let mut collector = RouteModelCollector {
        path,
        route_idx,
        route_line,
        chain_idx: 0,
        in_tx: false,
        sql,
        diags: Vec::new(),
        has_read: false,
        has_write: false,
    };
    ruby_prism::Visit::visit(&mut collector, node);
    all_diags.extend(collector.diags);
    (collector.has_read, collector.has_write)
}

/// Walk all route, model `def`, `current`, and `rescue_from` bodies in `ir` to collect
/// compile-time Sokuryu `ModelQuerySpec`s into `ir.sql.model_queries` and validate `transaction` blocks.
/// Returns per-route `(has_read, has_write)` flags for effect inference.
pub fn collect_route_model_queries(
    path: &str,
    ir: &mut AxumIr,
) -> Result<Vec<(bool, bool)>, CompileError> {
    let mut flags = vec![(false, false); ir.routes.len()];
    let route_bodies: Vec<(usize, usize, String)> = ir
        .routes
        .iter()
        .enumerate()
        .map(|(i, r)| (i, r.line, r.body_source.clone()))
        .chain(ir.not_found.as_ref().map(|nf| (ir.routes.len(), nf.line, nf.body_source.clone())))
        .collect();

    synthesize_token_find_queries(&mut ir.sql);
    let mut all_diags = Vec::new();
    for (route_idx, route_line, body_source) in route_bodies {
        let trimmed = body_source.trim();
        if trimmed.is_empty() {
            continue;
        }
        let wrapped = format!("__r2r_route {trimmed}");
        let parsed = ruby_prism::parse(wrapped.as_bytes());
        if parsed.errors().next().is_some() {
            continue;
        }
        let rw = collect_ast_queries(path, route_idx, route_line, &parsed.node(), &mut ir.sql, &mut all_diags);
        if route_idx < flags.len() {
            flags[route_idx] = rw;
        }
        validate_strict_loading_route(path, route_line, &parsed.node(), &ir.sql, &mut all_diags);
        validate_db_role_route(path, route_line, &parsed.node(), &ir.sql, &mut all_diags);
    }

    let mut extra_idx = ir.routes.len() + 1;
    let model_methods: Vec<(usize, String)> = ir
        .sql
        .models
        .iter()
        .flat_map(|m| m.methods.iter())
        .map(|method| {
            let prelude: Vec<String> = method.params.iter().map(|p| format!("{p} = nil")).collect();
            let src = if prelude.is_empty() {
                method.body_source.clone()
            } else {
                format!("{}\n{}", prelude.join("\n"), method.body_source)
            };
            (method.line, src)
        })
        .collect();
    for (line, src) in model_methods {
        if src.trim().is_empty() {
            continue;
        }
        let parsed = ruby_prism::parse(src.as_bytes());
        if parsed.errors().next().is_some() {
            continue;
        }
        let _ = collect_ast_queries(path, extra_idx, line, &parsed.node(), &mut ir.sql, &mut all_diags);
        extra_idx += 1;
    }

    let extra_blocks: Vec<(usize, String)> = ir
        .cp5c
        .currents
        .iter()
        .map(|c| (c.line, c.body_source.clone()))
        .chain(ir.cp5c.app_controller.rescues.iter().map(|r| (r.line, r.body_source.clone())))
        .chain(ir.cp5c.controller_extras.values().flat_map(|e| e.rescues.iter()).map(|r| (r.line, r.body_source.clone())))
        .collect();
    for (line, body) in extra_blocks {
        let trimmed = body.trim();
        if trimmed.is_empty() {
            continue;
        }
        let wrapped = format!("__r2r_cur {trimmed}");
        let parsed = ruby_prism::parse(wrapped.as_bytes());
        if parsed.errors().next().is_some() {
            continue;
        }
        let _ = collect_ast_queries(path, extra_idx, line, &parsed.node(), &mut ir.sql, &mut all_diags);
        extra_idx += 1;
    }

    if all_diags.is_empty() {
        Ok(flags)
    } else {
        Err(CompileError::from_diagnostics(all_diags))
    }
}

/// Parsed `Model.authenticate_by(k1: v1, ..., password: pw)` call.
pub(crate) struct ParsedAuthByCall<'a> {
    pub model_name: String,
    pub mrust_name: String,
    pub cols: Vec<(String, ScalarType, ruby_prism::Node<'a>)>,
    pub password: ruby_prism::Node<'a>,
}

impl<'a> ParsedAuthByCall<'a> {
    pub(crate) fn col_slug(&self) -> String {
        self.cols.iter().map(|(c, _, _)| c.as_str()).collect::<Vec<_>>().join("_")
    }
    pub(crate) fn query_kind(&self) -> ModelQueryKind {
        let filters = self.cols.iter().map(|(c, ty, _)| WhereFilter {
            column: c.clone(), op: FilterOp::Eq, param_name: c.clone(),
            ty: *ty, table_alias: None, negated: false,
        }).collect();
        ModelQueryKind::First { filters, joins: Vec::new(), order: Vec::new(), bang: false }
    }
}

/// Parse and validate `Model.authenticate_by(k1: v1, ..., password: pw)`.
pub(crate) fn parse_authenticate_by_call<'a>(
    call: &ruby_prism::CallNode<'a>,
    sql: &SqlIr,
) -> Result<Option<ParsedAuthByCall<'a>>, String> {
    if sql.models.is_empty() || call.name().as_slice() != b"authenticate_by" { return Ok(None); }
    let Some(recv) = call.receiver() else { return Ok(None); };
    let Some(cname) = constant_path_name(&recv) else { return Ok(None); };
    let Some(model) = find_model(sql, &cname) else { return Ok(None); };
    if call.block().is_some() { return Err(format!("`{}.authenticate_by` does not accept a block", model.name)); }
    if model.password.is_none() { return Err(format!("`{}.authenticate_by` requires `has_secure_password` on `{}`", model.name, model.name)); }
    let (pos, kw) = split_args(call)?;
    if !pos.is_empty() { return Err(format!("`{}.authenticate_by` only accepts keyword arguments", model.name)); }
    let mut pw_node: Option<ruby_prism::Node<'a>> = None;
    let mut lookup_map: BTreeMap<String, ruby_prism::Node<'a>> = BTreeMap::new();
    for (k, v) in kw {
        if k == "password" { pw_node = Some(v); } else { lookup_map.insert(k, v); }
    }
    let Some(password) = pw_node else { return Err(format!("`{}.authenticate_by` requires `password:`", model.name)); };
    if lookup_map.is_empty() { return Err(format!("`{}.authenticate_by` requires at least one lookup column alongside `password:`", model.name)); }
    let ctable = table_col_map(&model.table, sql).ok_or_else(|| format!("table `{}` for `{}` is not loaded in schema", model.table, model.name))?;
    let mut cols = Vec::with_capacity(lookup_map.len());
    for (col, vnode) in lookup_map {
        let Some(&ty) = ctable.get(&col) else { return Err(format!("unknown column `{col}` in `{}.authenticate_by`", model.name)); };
        cols.push((col, ty, vnode));
    }
    Ok(Some(ParsedAuthByCall { model_name: model.name.clone(), mrust_name: model.rust_name(), cols, password }))
}

/// Validate `Model.find_by_token_for[!]` and `record.generate_token_for`, returning `Some(is_read)` when matched.
fn validate_token_for_call(call: &ruby_prism::CallNode<'_>, sql: &SqlIr) -> Result<Option<bool>, String> {
    if sql.models.is_empty() { return Ok(None); }
    let op = std::str::from_utf8(call.name().as_slice()).unwrap_or("");
    if matches!(op, "find_by_token_for" | "find_by_token_for!") {
        let Some(recv) = call.receiver() else { return Ok(None); };
        let Some(cname) = constant_path_name(&recv) else { return Ok(None); };
        let Some(model) = find_model(sql, &cname) else { return Ok(None); };
        if call.block().is_some() { return Err(format!("`{}.{op}` does not accept a block", model.name)); }
        let (pos, kw) = split_args(call)?;
        if pos.len() != 2 || kw.iter().any(|(k, _)| k != "secret") {
            return Err(format!("`{}.{op}` expects `(:purpose, token[, secret: ...])`", model.name));
        }
        let purpose = prism_util::as_symbol_or_string(&pos[0]).ok_or_else(|| format!("`{}.{op}` purpose must be a symbol or string", model.name))?;
        if r2r_sql::model_token_generator(model, &purpose).is_none() {
            return Err(format!("unknown token purpose `:{purpose}` on model `{}`", model.name));
        }
        return Ok(Some(true));
    }
    if op == "generate_token_for" && call.receiver().is_some() {
        if call.block().is_some() { return Err("`generate_token_for` does not accept a block".to_string()); }
        let (pos, kw) = split_args(call)?;
        if pos.len() != 1 || kw.iter().any(|(k, _)| k != "secret") {
            return Err("`generate_token_for` expects `(:purpose[, secret: ...])`".to_string());
        }
        let purpose = prism_util::as_symbol_or_string(&pos[0]).ok_or_else(|| "`generate_token_for` purpose must be a symbol or string".to_string())?;
        if !sql.models.iter().any(|m| r2r_sql::model_token_generator(m, &purpose).is_some()) {
            return Err(format!("unknown token purpose `:{purpose}` in `generate_token_for`"));
        }
        return Ok(Some(false));
    }
    Ok(None)
}

/// Synthesize `mq_tok_<snake>_find` PK queries for models declaring `generates_token_for`.
fn synthesize_token_find_queries(sql: &mut SqlIr) {
    let kind = ModelQueryKind::Find { eager_load: None };
    let mut pending = Vec::new();
    for m in &sql.models {
        if m.token_generators.is_empty() || find_model_query(sql, &m.name, &kind).is_some() { continue; }
        let fn_name = format!("mq_tok_{}_find", to_snake(&m.rust_name()));
        if sql.model_queries.iter().any(|q| q.fn_name == fn_name) { continue; }
        pending.push(ModelQuerySpec { fn_name, model: m.name.clone(), kind: kind.clone(), line: m.line });
    }
    sql.model_queries.extend(pending);
}
