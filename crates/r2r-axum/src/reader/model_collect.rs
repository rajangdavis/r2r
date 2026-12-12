use crate::ir::AxumIr;
use crate::reader::model::{find_model_query, model_query_fn_name};
use crate::reader::model_parse::parse_model_chain;
use r2r_core::diagnostic::{CompileError, Diagnostic, Span};
use r2r_sql::{ModelQuerySpec, SqlIr};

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
        match parse_model_chain(&node.as_node(), self.sql) {
            Ok(Some(chain)) => {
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

/// Walk all route bodies in `ir` to collect compile-time Trax `ModelQuerySpec`s into
/// `ir.sql.model_queries` and validate `transaction` blocks before `validate_sql_ir` runs.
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
        let mut collector = RouteModelCollector {
            path,
            route_idx,
            route_line,
            chain_idx: 0,
            in_tx: false,
            sql: &mut ir.sql,
            diags: Vec::new(),
            has_read: false,
            has_write: false,
        };
        ruby_prism::Visit::visit(&mut collector, &parsed.node());
        all_diags.extend(collector.diags);
        if route_idx < flags.len() {
            flags[route_idx] = (collector.has_read, collector.has_write);
        }
    }

    if all_diags.is_empty() {
        Ok(flags)
    } else {
        Err(CompileError::from_diagnostics(all_diags))
    }
}
