//! Deterministic, zero-false-positive static IR performance & hygiene analyzer.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::expr::{BinOp, IrExpr, IrLit, IrStmt};
use crate::module::{IrFn, IrModule};
use crate::opt::OptStats;
use crate::sim_web::CAP_HTML_CONCAT;
use crate::types::IrType;

pub const NOTICE_DEAD_CODE: &str = "P-IR-DEAD-CODE";
pub const NOTICE_CONST_FOLD: &str = "P-IR-CONST-FOLD";
pub const NOTICE_UNBOUNDED_LOOP: &str = "P-IR-UNBOUNDED-LOOP";
pub const NOTICE_UNUSED_CAP: &str = "P-IR-UNUSED-CAP";
pub const NOTICE_LARGE_FN: &str = "P-IR-LARGE-FN";
pub const NOTICE_REDUNDANT_ALLOC: &str = "P-IR-REDUNDANT-ALLOC";

/// Threshold above which a single IR function triggers [`NOTICE_LARGE_FN`].
pub const LARGE_FN_NODE_THRESHOLD: usize = 120;

/// Severity level for static narrow-waist IR performance and hygiene notices.
/// Mirrors `r2r_core::provenance::IrNoticeSeverity` with identical serde encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IrNoticeSeverity {
    Info,
    Warning,
}

impl IrNoticeSeverity {
    pub const fn as_str(self) -> &'static str {
        match self { Self::Info => "info", Self::Warning => "warning" }
    }
}

impl std::fmt::Display for IrNoticeSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Deterministic static performance or hygiene notice over narrow-waist IR.
/// Mirrors `r2r_core::provenance::IrPerfNotice` with identical fields and serde layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrPerfNotice {
    pub code: String,
    pub severity: IrNoticeSeverity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    pub message: String,
    pub suggestion: String,
}

/// Runs deterministic static performance and hygiene analysis over `module` and optional
/// optimizer statistics `opt_stats`.
pub fn analyze_ir_perf(module: &IrModule, opt_stats: Option<&OptStats>) -> Vec<IrPerfNotice> {
    let mut notices = Vec::new();

    if let Some(stats) = opt_stats {
        if stats.dead_fns_removed > 0 || stats.dead_stmts_removed > 0 {
            notices.push(IrPerfNotice {
                code: NOTICE_DEAD_CODE.to_string(),
                severity: IrNoticeSeverity::Info,
                function: None,
                message: format!("optimizer eliminated {} dead private function(s) and {} dead statement(s)", stats.dead_fns_removed, stats.dead_stmts_removed),
                suggestion: "Remove unreachable private helpers or constant-false branches from the DSL source.".to_string(),
            });
        }
        if stats.constants_folded > 0 {
            notices.push(IrPerfNotice {
                code: NOTICE_CONST_FOLD.to_string(),
                severity: IrNoticeSeverity::Info,
                function: None,
                message: format!("optimizer folded {} compile-time constant expression(s)", stats.constants_folded),
                suggestion: "Consider hoisting repeated compile-time constants into named `const` declarations.".to_string(),
            });
        }
    }

    let mut used_caps: BTreeSet<String> = BTreeSet::new();
    for func in &module.functions {
        analyze_fn(func, &mut used_caps, &mut notices);
    }
    for law in &module.laws {
        let mut scan = FnScan::caps_only(&mut used_caps);
        scan_stmts(&law.body, &mut scan);
    }
    for state in &module.states {
        let mut scan = FnScan::caps_only(&mut used_caps);
        for (_, default_expr) in &state.field_defaults {
            scan_expr(default_expr, &mut scan);
        }
    }

    for decl in &module.capabilities {
        if !used_caps.contains(decl.id.as_str()) {
            notices.push(IrPerfNotice {
                code: NOTICE_UNUSED_CAP.to_string(),
                severity: IrNoticeSeverity::Warning,
                function: None,
                message: format!("declared capability `{}` is never referenced by any function or law", decl.id),
                suggestion: format!("Remove unused capability `{}` to preserve least-privilege boundaries.", decl.id),
            });
        }
    }

    notices
}

struct FnScan<'a> {
    nodes: usize,
    loop_depth: usize,
    max_loop_depth: usize,
    unbounded_loops: usize,
    loop_allocs: usize,
    var_types: BTreeMap<&'a str, &'a IrType>,
    used_caps: &'a mut BTreeSet<String>,
}

impl<'a> FnScan<'a> {
    fn caps_only(used_caps: &'a mut BTreeSet<String>) -> Self {
        Self { nodes: 0, loop_depth: 0, max_loop_depth: 0, unbounded_loops: 0, loop_allocs: 0, var_types: BTreeMap::new(), used_caps }
    }
}

fn analyze_fn(func: &IrFn, used_caps: &mut BTreeSet<String>, notices: &mut Vec<IrPerfNotice>) {
    let mut scan = FnScan::caps_only(used_caps);
    for p in &func.params {
        scan.var_types.insert(p.name.as_str(), &p.ty);
    }
    scan_stmts(&func.body, &mut scan);

    if scan.unbounded_loops > 0 || scan.max_loop_depth >= 2 {
        let message = match (scan.unbounded_loops > 0, scan.max_loop_depth >= 2) {
            (true, true) => format!("function `{}` contains {} unbounded/invalid loop(s) and nested loop depth {}", func.name, scan.unbounded_loops, scan.max_loop_depth),
            (true, false) => format!("function `{}` contains {} loop(s) with missing or exceeded fuel bound", func.name, scan.unbounded_loops),
            (false, _) => format!("function `{}` has nested loop depth {} (>= 2)", func.name, scan.max_loop_depth),
        };
        notices.push(IrPerfNotice {
            code: NOTICE_UNBOUNDED_LOOP.to_string(),
            severity: IrNoticeSeverity::Warning,
            function: Some(func.name.clone()),
            message,
            suggestion: "Use explicit bounded iteration (`max_iters > 0`) and flatten nested loops or cap total fuel budget.".to_string(),
        });
    }

    if scan.nodes > LARGE_FN_NODE_THRESHOLD {
        notices.push(IrPerfNotice {
            code: NOTICE_LARGE_FN.to_string(),
            severity: IrNoticeSeverity::Info,
            function: Some(func.name.clone()),
            message: format!("function `{}` has {} IR nodes (threshold: {})", func.name, scan.nodes, LARGE_FN_NODE_THRESHOLD),
            suggestion: "Split large functions into smaller pure helpers to improve readability and inlining.".to_string(),
        });
    }

    if scan.loop_allocs > 0 {
        notices.push(IrPerfNotice {
            code: NOTICE_REDUNDANT_ALLOC.to_string(),
            severity: IrNoticeSeverity::Warning,
            function: Some(func.name.clone()),
            message: format!("function `{}` performs {} string/list concatenation or allocation operation(s) inside a loop", func.name, scan.loop_allocs),
            suggestion: "Preallocate a buffer with known capacity or stream output to avoid quadratic loop allocations.".to_string(),
        });
    }
}

fn scan_stmts<'a>(stmts: &'a [IrStmt], scan: &mut FnScan<'a>) {
    for stmt in stmts {
        scan.nodes += 1;
        match stmt {
            IrStmt::Let { name, ty, value, .. } => {
                if let Some(t) = ty { scan.var_types.insert(name.as_str(), t); }
                scan_expr(value, scan);
            }
            IrStmt::Assign { value, .. } | IrStmt::AssignField { value, .. } | IrStmt::Expr(value) => scan_expr(value, scan),
            IrStmt::AssignIndex { index, value, .. } => { scan_expr(index, scan); scan_expr(value, scan); }
            IrStmt::If { cond, then_body, else_body } => {
                scan_expr(cond, scan); scan_stmts(then_body, scan); scan_stmts(else_body, scan);
            }
            IrStmt::Match { scrutinee, arms } => {
                scan_expr(scrutinee, scan);
                for arm in arms { scan_stmts(&arm.body, scan); }
            }
            IrStmt::ForBounded { start, end_exclusive, max_iters, body, .. } => {
                if *max_iters == 0 || *end_exclusive < *start || end_exclusive.abs_diff(*start) > *max_iters {
                    scan.unbounded_loops += 1;
                }
                scan.loop_depth += 1;
                scan.max_loop_depth = scan.max_loop_depth.max(scan.loop_depth);
                scan_stmts(body, scan);
                scan.loop_depth -= 1;
            }
            IrStmt::Return(Some(expr)) => scan_expr(expr, scan),
            IrStmt::Return(None) => {}
        }
    }
}

fn scan_expr<'a>(expr: &'a IrExpr, scan: &mut FnScan<'a>) {
    scan.nodes += 1;
    match expr {
        IrExpr::Lit(_) | IrExpr::Var(_) => {}
        IrExpr::Unary { expr, .. } | IrExpr::Field { base: expr, .. } | IrExpr::Try(expr)
        | IrExpr::Cast { expr, .. } | IrExpr::ArrayRepeat { value: expr, .. } => scan_expr(expr, scan),
        IrExpr::OptionLit(inner) => { if let Some(e) = inner { scan_expr(e, scan); } }
        IrExpr::Binary { op, lhs, rhs } => {
            if scan.loop_depth > 0 && matches!(op, BinOp::Add(_))
                && (is_heap_seq_expr(lhs, &scan.var_types) || is_heap_seq_expr(rhs, &scan.var_types))
            {
                scan.loop_allocs += 1;
            }
            scan_expr(lhs, scan); scan_expr(rhs, scan);
        }
        IrExpr::Index { base, index } => { scan_expr(base, scan); scan_expr(index, scan); }
        IrExpr::Call { args, .. } | IrExpr::EnumLit { args, .. } | IrExpr::ArrayLit(args) => {
            for arg in args { scan_expr(arg, scan); }
        }
        IrExpr::CapCall { cap, args } => {
            scan.used_caps.insert(cap.as_str().to_string());
            if scan.loop_depth > 0 && (cap.as_str() == CAP_HTML_CONCAT || cap.as_str().ends_with("::concat")) {
                scan.loop_allocs += 1;
            }
            for arg in args { scan_expr(arg, scan); }
        }
        IrExpr::MethodCall { receiver, method, args } => {
            if scan.loop_depth > 0 && is_alloc_method(method) { scan.loop_allocs += 1; }
            scan_expr(receiver, scan);
            for arg in args { scan_expr(arg, scan); }
        }
        IrExpr::StructLit { fields, .. } => { for (_, val) in fields { scan_expr(val, scan); } }
        IrExpr::IfExpr { cond, then_expr, else_expr } => {
            scan_expr(cond, scan); scan_expr(then_expr, scan); scan_expr(else_expr, scan);
        }
        IrExpr::Fold { start, end, max_iters, init, body, .. } => {
            scan_expr(start, scan); scan_expr(end, scan); scan_expr(init, scan);
            if *max_iters == 0 { scan.unbounded_loops += 1; }
            scan.loop_depth += 1;
            scan.max_loop_depth = scan.max_loop_depth.max(scan.loop_depth);
            scan_stmts(body, scan);
            scan.loop_depth -= 1;
        }
        IrExpr::Block(stmts) => scan_stmts(stmts, scan),
    }
}

fn is_alloc_method(method: &str) -> bool {
    matches!(method, "concat" | "push_str" | "push" | "append" | "extend" | "join" | "to_string" | "to_owned")
}

fn is_heap_seq_expr(expr: &IrExpr, var_types: &BTreeMap<&str, &IrType>) -> bool {
    match expr {
        IrExpr::Lit(IrLit::Str(_) | IrLit::Bytes(_)) | IrExpr::ArrayLit(_) => true,
        IrExpr::Var(name) => matches!(var_types.get(name.as_str()), Some(IrType::Str | IrType::Bytes | IrType::Vec(_))),
        _ => false,
    }
}
