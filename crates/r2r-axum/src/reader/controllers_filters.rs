//! Sokuryu Controller `after_action`, `around_action`, `skip_after_action`, and `skip_around_action` support.

use crate::ir::{AroundFilterBody, AxumIr, ControllerDefSpec, ControllerSpec, FilterActionSpec, RouteFilterChain, SkipBeforeActionSpec};
use crate::ir_cp5c::ControllerExtras;
use crate::reader::controllers::{controllers_inline, parse_sym_list, pluralize, scope_body_locals, skip_applies};
use crate::reader::decl::{bad_loc, bad_suggest};
use r2r_core::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use r2r_core::prism_util::{self, loc_byte_range, DslCall};
use ruby_prism::Visit;
use std::collections::{BTreeMap, BTreeSet};

fn line_err(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg))
}

/// Parse an `after_action` or `around_action` declaration inside a controller or concern block.
pub(crate) fn parse_filter_action(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, kind: &str) -> Result<FilterActionSpec, CompileError> {
    if call.pos.len() != 1 {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", format!("`{kind}` requires a single method symbol")));
    }
    let method = prism_util::as_symbol_or_string(&call.pos[0]).filter(|s| !s.trim().is_empty())
        .ok_or_else(|| bad_loc(path, source, &call.pos[0].location(), "E-AXUM-CTRL", format!("`{kind}` requires a method symbol")))?;
    let (mut only, mut except) = (None, None);
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "only" => only = Some(parse_sym_list(path, source, v, "only")?),
            "except" => except = Some(parse_sym_list(path, source, v, "except")?),
            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-CTRL", format!("unknown `{kind}` option `{other}:`"), other, ["only", "except"])),
        }
    }
    if only.is_some() && except.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", format!("`{kind}` cannot specify both `only:` and `except:`")));
    }
    Ok(FilterActionSpec { method, only, except, line: prism_util::node_span(index, source, &call.loc).line })
}

/// Parse a `skip_after_action` or `skip_around_action` declaration inside a controller or concern block.
pub(crate) fn parse_skip_filter_action(path: &str, source: &str, call: &DslCall<'_>, index: &LineIndex, kind: &str) -> Result<Vec<SkipBeforeActionSpec>, CompileError> {
    if call.pos.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", format!("`{kind}` requires a method symbol")));
    }
    let (mut only, mut except) = (Vec::new(), Vec::new());
    for (k, kloc, v) in &call.kw {
        match k.as_str() {
            "only" => only = parse_sym_list(path, source, v, "only")?,
            "except" => except = parse_sym_list(path, source, v, "except")?,
            other => return Err(bad_suggest(path, source, kloc, "E-AXUM-CTRL", format!("unknown `{kind}` option `{other}:`"), other, ["only", "except"])),
        }
    }
    if !only.is_empty() && !except.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-AXUM-CTRL", format!("`{kind}` cannot specify both `only:` and `except:`")));
    }
    let line = prism_util::node_span(index, source, &call.loc).line;
    call.pos.iter().map(|p| {
        let method = prism_util::as_symbol_or_string(p).filter(|s| !s.trim().is_empty())
            .ok_or_else(|| bad_loc(path, source, &p.location(), "E-AXUM-CTRL", format!("`{kind}` expects method symbols")))?;
        Ok(SkipBeforeActionSpec { method, only: only.clone(), except: except.clone(), line })
    }).collect()
}

/// Append newly parsed `after`/`around` filters and skips from `extras` onto `ctrl`.
pub(crate) fn sync_controller_filters(ir: &mut AxumIr, norm: &str, extras: &ControllerExtras) {
    let Some(ctrl) = ir.controllers.iter_mut().find(|c| c.name == norm) else { return; };
    ctrl.after_actions.extend(extras.after_actions.iter().cloned());
    ctrl.around_actions.extend(extras.around_actions.iter().cloned());
    ctrl.skip_after_actions.extend(extras.skip_after_actions.iter().cloned());
    ctrl.skip_around_actions.extend(extras.skip_around_actions.iter().cloned());
}

/// Prepend concern-derived `after`/`around` filters and skips onto `ctrl`, keeping child order.
pub(crate) fn merge_extras_filters(ctrl: &mut ControllerSpec, extras: &ControllerExtras) {
    let mut afters: Vec<_> = extras.after_actions.iter().filter(|aa| !ctrl.after_actions.iter().any(|x| x.method == aa.method)).cloned().collect();
    afters.extend(ctrl.after_actions.iter().cloned());
    ctrl.after_actions = afters;
    let mut arounds: Vec<_> = extras.around_actions.iter().filter(|ar| !ctrl.around_actions.iter().any(|x| x.method == ar.method)).cloned().collect();
    arounds.extend(ctrl.around_actions.iter().cloned());
    ctrl.around_actions = arounds;
    let mut skip_afters: Vec<_> = extras.skip_after_actions.iter().filter(|sa| !ctrl.skip_after_actions.iter().any(|x| x.method == sa.method && x.only == sa.only && x.except == sa.except)).cloned().collect();
    skip_afters.extend(ctrl.skip_after_actions.iter().cloned());
    ctrl.skip_after_actions = skip_afters;
    let mut skip_arounds: Vec<_> = extras.skip_around_actions.iter().filter(|sr| !ctrl.skip_around_actions.iter().any(|x| x.method == sr.method && x.only == sr.only && x.except == sr.except)).cloned().collect();
    skip_arounds.extend(ctrl.skip_around_actions.iter().cloned());
    ctrl.skip_around_actions = skip_arounds;
}

fn inherit_filter_list(parent: &[FilterActionSpec], own: &[FilterActionSpec], known: &BTreeSet<String>) -> Vec<FilterActionSpec> {
    let mut out = Vec::new();
    for f in parent {
        if own.iter().any(|x| x.method == f.method) { continue; }
        let mut f = f.clone();
        if let Some(o) = f.only.as_mut() {
            o.retain(|a| known.contains(a));
            if o.is_empty() { continue; }
        }
        if let Some(e) = f.except.as_mut() { e.retain(|a| known.contains(a)); }
        out.push(f);
    }
    out.extend(own.iter().cloned());
    out
}

fn inherit_skip_list(parent: &[SkipBeforeActionSpec], own: &[SkipBeforeActionSpec]) -> Vec<SkipBeforeActionSpec> {
    let mut out: Vec<_> = parent.iter().filter(|s| !own.iter().any(|x| x.method == s.method && x.only == s.only && x.except == s.except)).cloned().collect();
    out.extend(own.iter().cloned());
    out
}

/// Copy `ApplicationController` `after_action`, `around_action`, and skip declarations into children.
pub(crate) fn inherit_filters(ir: &mut AxumIr) {
    let Some(app) = ir.controllers.iter().find(|c| c.name == "application").cloned() else { return; };
    let mut referenced: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for pr in &ir.pending_routes {
        if !pr.action.is_empty() {
            let target = if ir.controllers.iter().any(|c| c.name == pr.controller) { pr.controller.clone() } else {
                let pl = pluralize(&pr.controller);
                if ir.controllers.iter().any(|c| c.name == pl) { pl } else { pr.controller.clone() }
            };
            referenced.entry(target).or_default().insert(pr.action.clone());
        }
    }
    for ctrl in ir.controllers.iter_mut().filter(|c| c.name != "application") {
        let mut known: BTreeSet<String> = ctrl.defs.iter().map(|d| d.name.clone()).collect();
        if let Some(acts) = referenced.get(&ctrl.name) { known.extend(acts.iter().cloned()); }
        ctrl.after_actions = inherit_filter_list(&app.after_actions, &ctrl.after_actions, &known);
        ctrl.around_actions = inherit_filter_list(&app.around_actions, &ctrl.around_actions, &known);
        ctrl.skip_after_actions = inherit_skip_list(&app.skip_after_actions, &ctrl.skip_after_actions);
        ctrl.skip_around_actions = inherit_skip_list(&app.skip_around_actions, &ctrl.skip_around_actions);
    }
}

struct YieldCounter { count: usize }
impl<'pr> Visit<'pr> for YieldCounter {
    fn visit_yield_node(&mut self, node: &ruby_prism::YieldNode<'pr>) { self.count += 1; ruby_prism::visit_yield_node(self, node); }
}

fn split_around_body(path: &str, line: usize, method: &str, ctrl_raw: &str, expanded: &str) -> Result<(String, String), CompileError> {
    let wrapped = format!("def __r2r_around\n{expanded}\nend");
    let parsed = ruby_prism::parse(wrapped.as_bytes());
    if parsed.errors().next().is_some() {
        return Err(line_err(path, line, "E-CTRL-AROUND-YIELD", format!("`around_action :{method}` in controller `{ctrl_raw}` could not be parsed")));
    }
    let def_node = parsed.node().as_program_node().and_then(|p| p.statements().body().iter().next()).and_then(|s| s.as_def_node());
    let Some(def_node) = def_node else {
        return Err(line_err(path, line, "E-CTRL-AROUND-YIELD", format!("`around_action :{method}` in controller `{ctrl_raw}` must contain a top-level `yield` statement")));
    };
    let mut counter = YieldCounter { count: 0 };
    counter.visit(&parsed.node());
    if counter.count == 0 {
        return Err(line_err(path, line, "E-CTRL-AROUND-YIELD", format!("`around_action :{method}` in controller `{ctrl_raw}` must contain a top-level `yield` statement")));
    }
    if counter.count > 1 {
        return Err(line_err(path, line, "E-CTRL-AROUND-YIELD", format!("`around_action :{method}` in controller `{ctrl_raw}` may contain only one `yield` statement (found {})", counter.count)));
    }
    let stmts: Vec<_> = def_node.body().and_then(|b| b.as_statements_node()).map(|s| s.body().iter().collect()).unwrap_or_default();
    let top_yields: Vec<usize> = stmts.iter().enumerate().filter_map(|(i, s)| s.as_yield_node().map(|_| i)).collect();
    if top_yields.len() != 1 {
        return Err(line_err(path, line, "E-CTRL-AROUND-YIELD", format!("`around_action :{method}` in controller `{ctrl_raw}` `yield` must be a top-level statement, not nested inside a branch or block")));
    }
    let idx = top_yields[0];
    let pre = if idx > 0 {
        let ((s, _), (_, e)) = (loc_byte_range(&wrapped, &stmts[0].location()), loc_byte_range(&wrapped, &stmts[idx - 1].location()));
        wrapped.get(s..e).unwrap_or("").trim().to_string()
    } else { String::new() };
    let post = if idx + 1 < stmts.len() {
        let ((s, _), (_, e)) = (loc_byte_range(&wrapped, &stmts[idx + 1].location()), loc_byte_range(&wrapped, &stmts[stmts.len() - 1].location()));
        wrapped.get(s..e).unwrap_or("").trim().to_string()
    } else { String::new() };
    Ok((pre, post))
}

fn validate_filter_target_and_actions(path: &str, kind: &str, spec: &FilterActionSpec, ctrl_raw: &str, def_map: &BTreeMap<String, &ControllerDefSpec>, known_actions: &BTreeSet<String>) -> Result<(), CompileError> {
    if !def_map.contains_key(&spec.method) {
        return Err(line_err(path, spec.line, "E-CTRL-FILTER-MISSING", format!("`{kind} :{}` in controller `{ctrl_raw}` references missing `def {}`", spec.method, spec.method)));
    }
    for list in [&spec.only, &spec.except].into_iter().flatten() {
        for act in list {
            if !known_actions.contains(act) {
                return Err(line_err(path, spec.line, "E-AXUM-CTRL", format!("`{kind} :{}` in controller `{ctrl_raw}` references unknown action `:{act}`", spec.method)));
            }
        }
    }
    Ok(())
}

/// Validate controller `after_action` and `around_action` targets, action lists, and `yield` structure.
pub(crate) fn validate_controller_filters(path: &str, ctrl: &ControllerSpec, def_map: &BTreeMap<String, &ControllerDefSpec>, known_actions: &BTreeSet<String>) -> Result<(), CompileError> {
    for aa in &ctrl.after_actions {
        validate_filter_target_and_actions(path, "after_action", aa, &ctrl.raw_name, def_map, known_actions)?;
    }
    for ar in &ctrl.around_actions {
        validate_filter_target_and_actions(path, "around_action", ar, &ctrl.raw_name, def_map, known_actions)?;
        let def_spec = def_map.get(&ar.method).expect("validated above");
        let expanded = controllers_inline::expand_controller_defs(&def_spec.body_source, def_map, 0);
        split_around_body(path, ar.line, &ar.method, &ctrl.raw_name, &expanded)?;
    }
    Ok(())
}

fn filter_applies(spec: &FilterActionSpec, action: &str, skips: &[SkipBeforeActionSpec], route_skips: &[String]) -> bool {
    let in_scope = match (&spec.only, &spec.except) {
        (Some(o), _) => o.iter().any(|x| x == action),
        (_, Some(e)) => !e.iter().any(|x| x == action),
        _ => true,
    };
    in_scope && !route_skips.iter().any(|s| s == &spec.method) && !skip_applies(skips, &spec.method, action)
}

fn is_bare_return(stmt: &ruby_prism::Node<'_>) -> bool {
    stmt.as_return_node().is_some_and(|r| r.arguments().is_none())
}

fn single_bare_return_guard(src: &str, stmt: &ruby_prism::Node<'_>) -> Option<(&'static str, (usize, usize))> {
    if let Some(un_n) = stmt.as_unless_node().filter(|n| n.else_clause().is_none()) {
        let body: Vec<_> = un_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        if body.len() == 1 && is_bare_return(&body[0]) {
            return Some(("if", loc_byte_range(src, &un_n.predicate().location())));
        }
    }
    if let Some(if_n) = stmt.as_if_node().filter(|n| n.subsequent().is_none()) {
        let body: Vec<_> = if_n.statements().map(|s| s.body().iter().collect()).unwrap_or_default();
        if body.len() == 1 && is_bare_return(&body[0]) {
            return Some(("unless", loc_byte_range(src, &if_n.predicate().location())));
        }
    }
    None
}

fn desugar_stmts(src: &str, stmts: &[ruby_prism::Node<'_>]) -> String {
    let mut out = Vec::new();
    for (i, stmt) in stmts.iter().enumerate() {
        if is_bare_return(stmt) { break; }
        if let Some((kw, (ps, pe))) = single_bare_return_guard(src, stmt) {
            let rest = &stmts[i + 1..];
            if !rest.is_empty() {
                let inner = desugar_stmts(src, rest);
                if !inner.trim().is_empty() {
                    let pred = src.get(ps..pe).unwrap_or("").trim();
                    out.push(format!("{kw} ({pred})\n{inner}\nend"));
                }
            }
            break;
        }
        let (s, e) = loc_byte_range(src, &stmt.location());
        let piece = src.get(s..e).unwrap_or("").trim();
        if !piece.is_empty() { out.push(piece.to_string()); }
    }
    out.join("\n")
}

/// Desugar top-level bare `return unless <pred>` / `return if <pred>` guards in filter bodies.
pub(crate) fn desugar_filter_early_returns(src: &str) -> String {
    if src.trim().is_empty() { return src.to_string(); }
    let parsed = ruby_prism::parse(src.as_bytes());
    if parsed.errors().next().is_some() { return src.to_string(); }
    let Some(prog) = parsed.node().as_program_node() else { return src.to_string(); };
    let stmts: Vec<_> = prog.statements().body().iter().collect();
    if stmts.is_empty() { return src.to_string(); }
    desugar_stmts(src, &stmts)
}

fn scope_segment(ir: &AxumIr, body: String, ctrl: &ControllerSpec, def_map: &BTreeMap<String, &ControllerDefSpec>, bound_locals: &mut BTreeSet<String>) -> String {
    let mut seg_parts = Vec::new();
    let scoped = scope_body_locals(ir, body, &ctrl.layout_locals, def_map, &mut seg_parts, bound_locals);
    if !scoped.trim().is_empty() { seg_parts.push(scoped); }
    seg_parts.join("\n")
}

/// Resolve combined route body and optional [`RouteFilterChain`] for a lowered controller route.
#[allow(clippy::too_many_arguments)]
pub(crate) fn resolve_route_combined_and_chain(
    ir: &AxumIr, ctrl: &ControllerSpec, action_name: &str, def_map: &BTreeMap<String, &ControllerDefSpec>,
    route_skips: &[String], mut before_parts: Vec<String>, inlined_action: String, bound_locals: &mut BTreeSet<String>,
) -> (String, Option<RouteFilterChain>) {
    let active_arounds: Vec<&FilterActionSpec> = ctrl.around_actions.iter().filter(|ar| filter_applies(ar, action_name, &ctrl.skip_around_actions, route_skips)).collect();
    let active_afters: Vec<&FilterActionSpec> = ctrl.after_actions.iter().filter(|aa| filter_applies(aa, action_name, &ctrl.skip_after_actions, route_skips)).collect();
    if active_arounds.is_empty() && active_afters.is_empty() {
        let scoped = scope_body_locals(ir, inlined_action, &ctrl.layout_locals, def_map, &mut before_parts, bound_locals);
        if !scoped.trim().is_empty() { before_parts.push(scoped); }
        return (format!("do\n{}\nend", before_parts.join("\n")), None);
    }
    let before_source = before_parts.join("\n");
    let mut raw_arounds = Vec::with_capacity(active_arounds.len());
    for ar in &active_arounds {
        let expanded = def_map.get(&ar.method).map(|d| controllers_inline::expand_controller_defs(&d.body_source, def_map, 0)).unwrap_or_default();
        raw_arounds.push(split_around_body("", ar.line, &ar.method, &ctrl.raw_name, &expanded).unwrap_or_default());
    }
    let mut around_filters = Vec::with_capacity(raw_arounds.len());
    for (pre_raw, _) in &raw_arounds {
        around_filters.push(AroundFilterBody { pre_source: scope_segment(ir, pre_raw.clone(), ctrl, def_map, bound_locals), post_source: String::new() });
    }
    let action_source = scope_segment(ir, inlined_action, ctrl, def_map, bound_locals);
    for (idx, (_, post_raw)) in raw_arounds.into_iter().enumerate().rev() {
        around_filters[idx].post_source = scope_segment(ir, post_raw, ctrl, def_map, bound_locals);
    }
    let mut after_sources = Vec::with_capacity(active_afters.len());
    for aa in &active_afters {
        let expanded = def_map.get(&aa.method).map(|d| controllers_inline::expand_controller_defs(&d.body_source, def_map, 0)).unwrap_or_default();
        let expanded = desugar_filter_early_returns(&expanded);
        let after_source = scope_segment(ir, expanded, ctrl, def_map, bound_locals);
        if !after_source.trim().is_empty() { after_sources.push(after_source); }
    }
    let mut combined_parts = Vec::new();
    if !before_source.trim().is_empty() { combined_parts.push(before_source.clone()); }
    for af in &around_filters { if !af.pre_source.trim().is_empty() { combined_parts.push(af.pre_source.clone()); } }
    if !action_source.trim().is_empty() { combined_parts.push(action_source.clone()); }
    for af in around_filters.iter().rev() { if !af.post_source.trim().is_empty() { combined_parts.push(af.post_source.clone()); } }
    for after in &after_sources { combined_parts.push(after.clone()); }
    let combined = format!("do\n{}\nend", combined_parts.join("\n"));
    (combined, Some(RouteFilterChain { before_source, around_filters, action_source, after_sources }))
}

#[cfg(test)]
mod tests {
    use crate::ir_cp5c::Cp5cConfig;
    use crate::reader::read;

    #[test]
    fn after_and_around_action_with_only_except_and_chain_order() {
        let src = r#"
application "ctrl_filters_app" do
  controller "Posts" do
    before_action :load_ctx
    around_action :outer_wrap, only: [:show, :index]
    around_action :inner_wrap, except: [:index]
    after_action :audit_first
    after_action :audit_second, except: [:index]
    def load_ctx
      ctx = "init"
    end
    def outer_wrap
      step_outer_pre = 1
      yield
      step_outer_post = 2
    end
    def inner_wrap
      step_inner_pre = 3
      yield
      step_inner_post = 4
    end
    def audit_first
      log_first = 5
    end
    def audit_second
      log_second = 6
    end
    def index
      render plain: "index"
    end
    def show
      render plain: "show"
    end
  end
  resources :posts, only: [:index, :show]
end
"#;
        let ir = read("app.rbst", src).expect("valid filters should lower");
        let show_key = Cp5cConfig::route_key(crate::ir::HttpMethod::Get, "/posts/:id");
        let show_chain = ir.cp5c.route_filters.get(&show_key).expect("show should have RouteFilterChain");
        assert_eq!(show_chain.before_source, "ctx = \"init\"");
        assert_eq!(show_chain.around_filters.len(), 2);
        assert_eq!(show_chain.around_filters[0].pre_source, "step_outer_pre = 1");
        assert_eq!(show_chain.around_filters[0].post_source, "step_outer_post = 2");
        assert_eq!(show_chain.around_filters[1].pre_source, "step_inner_pre = 3");
        assert_eq!(show_chain.around_filters[1].post_source, "step_inner_post = 4");
        assert_eq!(show_chain.action_source, "render plain: \"show\"");
        assert_eq!(show_chain.after_sources, vec!["log_first = 5", "log_second = 6"]);
        let show_route = ir.routes.iter().find(|r| r.path == "/posts/:id").expect("show route");
        assert_eq!(show_route.body_source, "do\nctx = \"init\"\nstep_outer_pre = 1\nstep_inner_pre = 3\nrender plain: \"show\"\nstep_inner_post = 4\nstep_outer_post = 2\nlog_first = 5\nlog_second = 6\nend");
        let idx_key = Cp5cConfig::route_key(crate::ir::HttpMethod::Get, "/posts");
        let idx_chain = ir.cp5c.route_filters.get(&idx_key).expect("index has outer_wrap + audit_first");
        assert_eq!(idx_chain.around_filters.len(), 1);
        assert_eq!(idx_chain.after_sources, vec!["log_first = 5"]);
    }

    #[test]
    fn skip_after_and_skip_around_and_unfiltered_route_omits_chain() {
        let src = r#"
application "ctrl_skips_app" do
  controller "Items" do
    around_action :wrap
    after_action :audit
    skip_around_action :wrap, only: [:index]
    skip_after_action :audit, except: [:show]
    def wrap
      w1 = 1
      yield
      w2 = 2
    end
    def audit
      done = true
    end
    def index
      render plain: "index"
    end
    def show
      render plain: "show"
    end
  end
  resources :items, only: [:index, :show]
end
"#;
        let ir = read("app.rbst", src).expect("skips should lower");
        assert!(!ir.cp5c.route_filters.contains_key(&Cp5cConfig::route_key(crate::ir::HttpMethod::Get, "/items")));
        let show_chain = ir.cp5c.route_filters.get(&Cp5cConfig::route_key(crate::ir::HttpMethod::Get, "/items/:id")).expect("show keeps wrap and audit");
        assert_eq!(show_chain.around_filters.len(), 1);
        assert_eq!(show_chain.after_sources, vec!["done = true"]);
    }

    #[test]
    fn inherits_from_application_controller_and_concern() {
        let src = r#"
application "ctrl_inherit_app" do
  application_controller do
    concern :Auditable do
      after_action :concern_audit
      def concern_audit
        c_log = 1
      end
    end
    around_action :app_timer
    after_action :app_tail
    def app_timer
      t0 = 1
      yield
      t1 = 2
    end
    def app_tail
      tail_log = 3
    end
  end
  controller "Reports" do
    include :Auditable
    after_action :local_audit
    def local_audit
      local_log = 4
    end
    def index
      render plain: "ok"
    end
  end
  resources :reports, only: [:index]
end
"#;
        let ir = read("app.rbst", src).expect("inherited filters should lower");
        let chain = ir.cp5c.route_filters.get(&Cp5cConfig::route_key(crate::ir::HttpMethod::Get, "/reports")).expect("reports index has inherited chain");
        assert_eq!(chain.around_filters.len(), 1);
        assert_eq!(chain.around_filters[0].pre_source, "t0 = 1");
        assert_eq!(chain.around_filters[0].post_source, "t1 = 2");
        assert_eq!(chain.after_sources, vec!["tail_log = 3", "c_log = 1", "local_log = 4"]);
    }

    #[test]
    fn rejects_missing_filter_def_and_conflicting_only_except() {
        let missing_src = "application \"err_missing\" do\n  controller \"Posts\" do\n    after_action :nope\n    def index\n      render plain: \"ok\"\n    end\n  end\n  resources :posts, only: [:index]\nend\n";
        let msg = read("app.rbst", missing_src).unwrap_err().to_string();
        assert!(msg.contains("E-CTRL-FILTER-MISSING"), "unexpected error: {msg}");
        let both_src = "application \"err_both\" do\n  controller \"Posts\" do\n    around_action :wrap, only: [:index], except: [:index]\n    def wrap\n      yield\n    end\n    def index\n      render plain: \"ok\"\n    end\n  end\n  resources :posts, only: [:index]\nend\n";
        let msg = read("app.rbst", both_src).unwrap_err().to_string();
        assert!(msg.contains("E-AXUM-CTRL"), "unexpected error: {msg}");
    }

    #[test]
    fn rejects_invalid_around_action_yield_shapes() {
        for bad_body in ["x = 1", "yield\nyield", "if true\n  yield\nend"] {
            let src = format!("application \"err_yield\" do\n  controller \"Posts\" do\n    around_action :wrap\n    def wrap\n      {bad_body}\n    end\n    def index\n      render plain: \"ok\"\n    end\n  end\n  resources :posts, only: [:index]\nend\n");
            let msg = read("app.rbst", &src).unwrap_err().to_string();
            assert!(msg.contains("E-CTRL-AROUND-YIELD"), "expected E-CTRL-AROUND-YIELD for `{bad_body}`, got: {msg}");
        }
    }
}
