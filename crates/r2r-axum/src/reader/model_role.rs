//! Wave R2b-2a compile-time `connected_to(role: :reading | :writing)` validation
//! (`E-DB-ROLE`, `E-DB-READONLY-WRITE`) for route bodies.

use crate::reader::model::split_args;
use crate::reader::model_ext::{constant_path_name, find_model};
use r2r_core::diagnostic::{Diagnostic, Span};
use r2r_core::prism_util;
use r2r_sql::{DbRole, SqlIr};

const CLASS_WRITE_METHODS: &[&str] = &[
    "create", "create!", "insert", "insert!", "insert_all", "upsert_all",
    "update_all", "touch_all", "delete_all", "destroy_all", "insert_from",
    "reset_counters", "update", "destroy", "becomes!",
];

const INSTANCE_WRITE_METHODS: &[&str] = &[
    "save", "save!", "update", "update!", "destroy", "destroy!",
    "becomes!", "save_with_nested", "save_with_nested!", "touch",
    "increment!", "decrement!",
];

/// Return true when `call` is bare `connected_to(...)` or `<Const>.connected_to(...)`.
pub(crate) fn is_connected_to_call(call: &ruby_prism::CallNode<'_>) -> bool {
    if call.name().as_slice() != b"connected_to" {
        return false;
    }
    match call.receiver() {
        None => true,
        Some(recv) => constant_path_name(&recv).is_some(),
    }
}

/// Parse and validate `connected_to(role: :reading | :writing[, prevent_writes: bool]) do ... end`.
pub(crate) fn parse_connected_to_call(
    call: &ruby_prism::CallNode<'_>,
) -> Result<Option<(DbRole, bool)>, String> {
    if !is_connected_to_call(call) {
        return Ok(None);
    }
    if call.block().and_then(|b| b.as_block_node()).is_none() {
        return Err("`connected_to` requires a `do ... end` block".to_string());
    }
    let (pos, kw) = split_args(call)?;
    if !pos.is_empty() {
        return Err("`connected_to` only accepts keyword arguments (`role:`, `prevent_writes:`)".to_string());
    }
    let mut role: Option<DbRole> = None;
    let mut prevent_writes: Option<bool> = None;
    for (k, v) in kw {
        match k.as_str() {
            "role" => {
                let raw = prism_util::as_symbol_or_string(&v)
                    .ok_or_else(|| "`connected_to` `role:` must be `:reading` or `:writing`".to_string())?;
                role = Some(match raw.as_str() {
                    "reading" => DbRole::Reading,
                    "writing" => DbRole::Writing,
                    other => return Err(format!("unknown `connected_to` role `:{other}`; expected `:reading` or `:writing`")),
                });
            }
            "prevent_writes" => {
                if v.as_true_node().is_some() {
                    prevent_writes = Some(true);
                } else if v.as_false_node().is_some() {
                    prevent_writes = Some(false);
                } else {
                    return Err("`connected_to` `prevent_writes:` must be `true` or `false`".to_string());
                }
            }
            other => {
                return Err(format!("unknown keyword argument `{other}:` in `connected_to`; expected `role:` or `prevent_writes:`"));
            }
        }
    }
    let Some(role) = role else {
        return Err("`connected_to` requires `role: :reading` or `role: :writing`".to_string());
    };
    let pw = prevent_writes.unwrap_or(role == DbRole::Reading);
    Ok(Some((role, pw)))
}

fn is_db_receiver(node: &ruby_prism::Node<'_>) -> bool {
    node.as_call_node().is_some_and(|c| {
        c.receiver().is_none() && c.name().as_slice() == b"db" && c.arguments().is_none()
    })
}

fn is_sql_execute(sql: &SqlIr, name: &str) -> bool {
    sql.executes.iter().any(|e| e.name == name)
}

fn is_model_chain_receiver(node: &ruby_prism::Node<'_>, sql: &SqlIr) -> bool {
    if let Some(cname) = constant_path_name(node) {
        return find_model(sql, &cname).is_some();
    }
    if let Some(call) = node.as_call_node() {
        if let Some(recv) = call.receiver() {
            return is_model_chain_receiver(&recv, sql);
        }
    }
    false
}

struct DbRoleChecker<'a> {
    path: &'a str,
    route_line: usize,
    sql: &'a SqlIr,
    role_stack: Vec<(DbRole, bool)>,
    in_tx: usize,
    diags: &'a mut Vec<Diagnostic>,
}

impl DbRoleChecker<'_> {
    fn prevent_writes(&self) -> bool {
        self.role_stack.last().is_some_and(|&(_, pw)| pw)
    }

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

impl<'pr> ruby_prism::Visit<'pr> for DbRoleChecker<'_> {
    fn visit_call_node(&mut self, node: &ruby_prism::CallNode<'pr>) {
        if is_connected_to_call(node) {
            if self.in_tx > 0 {
                self.push_diag(
                    "E-DB-ROLE",
                    "`connected_to` is not allowed inside a `transaction` block",
                );
                return;
            }
            match parse_connected_to_call(node) {
                Ok(Some((role, pw))) => {
                    self.role_stack.push((role, pw));
                    if let Some(block) = node.block() {
                        ruby_prism::Visit::visit(self, &block);
                    }
                    self.role_stack.pop();
                }
                Err(msg) => self.push_diag("E-DB-ROLE", msg),
                Ok(None) => {}
            }
            return;
        }
        let cname = std::str::from_utf8(node.name().as_slice()).unwrap_or("");
        let recv = node.receiver();
        let is_tx_block = cname == "transaction"
            && node.block().is_some()
            && recv.as_ref().is_none_or(|r| constant_path_name(r).is_some());
        if is_tx_block && !self.prevent_writes() {
            self.in_tx += 1;
            ruby_prism::visit_call_node(self, node);
            self.in_tx -= 1;
            return;
        }
        if self.prevent_writes() {
            if is_tx_block {
                self.push_diag(
                    "E-DB-READONLY-WRITE",
                    "`transaction` is not allowed inside a `connected_to(role: :reading)` block; switch to `connected_to(role: :writing)`",
                );
            } else if recv.as_ref().is_some_and(is_db_receiver) && is_sql_execute(self.sql, cname) {
                self.push_diag(
                    "E-DB-READONLY-WRITE",
                    format!("write execute `db.{cname}` is not allowed inside a `connected_to(role: :reading)` block"),
                );
            } else if recv.is_none() && is_sql_execute(self.sql, cname) {
                self.push_diag(
                    "E-DB-READONLY-WRITE",
                    format!("write execute `{cname}` is not allowed inside a `connected_to(role: :reading)` block"),
                );
            } else if recv.is_none() && matches!(cname, "attach" | "purge") {
                self.push_diag(
                    "E-DB-READONLY-WRITE",
                    format!("storage mutation `{cname}` is not allowed inside a `connected_to(role: :reading)` block"),
                );
            } else if recv.as_ref().is_some_and(|r| is_model_chain_receiver(r, self.sql))
                && CLASS_WRITE_METHODS.contains(&cname)
            {
                self.push_diag(
                    "E-DB-READONLY-WRITE",
                    format!("model write `.{cname}` is not allowed inside a `connected_to(role: :reading)` block"),
                );
            } else if recv.is_some() && INSTANCE_WRITE_METHODS.contains(&cname) {
                self.push_diag(
                    "E-DB-READONLY-WRITE",
                    format!("instance write `.{cname}` is not allowed inside a `connected_to(role: :reading)` block"),
                );
            }
        }
        ruby_prism::visit_call_node(self, node);
    }
}

/// Validate `connected_to(role: ...)` blocks and write-guarding rules for a single route body.
pub(crate) fn validate_db_role_route(
    path: &str,
    route_line: usize,
    body_node: &ruby_prism::Node<'_>,
    sql: &SqlIr,
    diags: &mut Vec<Diagnostic>,
) {
    let mut checker = DbRoleChecker {
        path,
        route_line,
        sql,
        role_stack: Vec::new(),
        in_tx: 0,
        diags,
    };
    ruby_prism::Visit::visit(&mut checker, body_node);
}
