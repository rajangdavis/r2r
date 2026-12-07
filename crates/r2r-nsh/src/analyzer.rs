use crate::ir::{
    contains_raw_color, is_valid_ident, is_valid_semver_str, to_pascal_ident, to_snake_ident,
    ActionOp, LiteralVal, NshIr, NshType, PropSpec, ReactiveExpr, RecordSpec, ThemeToken, ViewNode, ViewSpec,
};
use r2r_core::{CompileError, Diagnostic, Severity, Span};
use std::collections::{BTreeMap, BTreeSet};

fn err(ir: &NshIr, span: Span, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(
        Diagnostic { path: Some(ir.source.clone()), span: Some(span), severity: Severity::Error, code: Some(code.to_string()), message: msg.into(), fixes: Vec::new(), related: Vec::new() },
    )
}

/// Perform fail-closed semantic analysis on an [`NshIr`].
pub fn analyze(ir: &mut NshIr) -> Result<(), CompileError> {
    if ir.name.trim().is_empty() {
        return Err(err(ir, ir.span, "E-NSH-SYNTAX", "application name cannot be empty"));
    }
    if !is_valid_semver_str(&ir.version) {
        return Err(err(ir, ir.span, "E-NSH-SYNTAX", format!("invalid semver version `{}`", ir.version)));
    }
    if ir.app_id.trim().is_empty() {
        return Err(err(ir, ir.span, "E-NSH-SYNTAX", "application `id:` cannot be empty"));
    }
    if (ir.settings.fips.is_strict() || ir.settings.pqc.is_strict()) && (ir.settings.net || ir.settings.websocket) {
        return Err(err(
            ir, ir.span, "E-NSH-FIPS-NET",
            "cannot enable `set :net, :on` or `set :websocket, :on` under `set :fips, :strict` or `set :pqc, :strict` (upstream NSH networking links non-FIPS `ring`)",
        ));
    }

    let mut records_by_name: BTreeMap<String, &RecordSpec> = BTreeMap::new();
    let (mut rec_pascals, mut rec_snakes) = (BTreeSet::new(), BTreeSet::new());
    for rec in &ir.records {
        if !is_valid_ident(&rec.name) {
            return Err(err(ir, rec.span, "E-NSH-SYNTAX", format!("invalid record identifier `{}`", rec.name)));
        }
        let rec_pascal = to_pascal_ident(&rec.name);
        if rec_pascal == "Store" || !rec_pascals.insert(rec_pascal) || !rec_snakes.insert(to_snake_ident(&rec.name)) {
            return Err(err(ir, rec.span, "E-NSH-DUPLICATE", format!("duplicate or colliding record `{}`", rec.name)));
        }
        let mut fseen = BTreeSet::new();
        for f in &rec.fields {
            if !is_valid_ident(&f.name) {
                return Err(err(ir, f.span, "E-NSH-SYNTAX", format!("invalid field `{}` on record `{}`", f.name, rec.name)));
            }
            if !fseen.insert(to_snake_ident(&f.name)) {
                return Err(err(ir, f.span, "E-NSH-DUPLICATE", format!("duplicate or colliding field `{}` on record `{}`", f.name, rec.name)));
            }
        }
        if let Some(k) = &rec.key {
            if !rec.fields.iter().any(|f| f.name == *k) {
                return Err(err(ir, rec.span, "E-NSH-LIST-KEY", format!("record `{}` declares `key: :{k}` which is not a field", rec.name)));
            }
        }
        records_by_name.insert(rec.name.clone(), rec);
    }
    for rec in &ir.records {
        for f in &rec.fields { check_type_exists(ir, &f.ty, f.span, &records_by_name)?; }
    }

    let mut state_names: BTreeSet<String> = BTreeSet::new();
    let mut state_map: BTreeMap<String, &NshType> = BTreeMap::new();
    for st in &ir.states {
        if !is_valid_ident(&st.name) {
            return Err(err(ir, st.span, "E-NSH-SYNTAX", format!("invalid state identifier `{}`", st.name)));
        }
        let st_snake = to_snake_ident(&st.name);
        if st_snake == "new" || !state_names.insert(st_snake) {
            return Err(err(ir, st.span, "E-NSH-DUPLICATE", format!("duplicate or colliding state `{}`", st.name)));
        }
        check_type_exists(ir, &st.ty, st.span, &records_by_name)?;
        if let Some(LiteralVal::Float(v)) = &st.default {
            if !v.is_finite() {
                return Err(err(ir, st.span, "E-NSH-SYNTAX", format!("non-finite float default on state `{}`", st.name)));
            }
        }
        state_map.insert(st.name.clone(), &st.ty);
    }

    let mut reactive_symbols: BTreeSet<String> = ir.states.iter().map(|s| s.name.clone()).collect();
    for d in &ir.derives {
        if !is_valid_ident(&d.name) {
            return Err(err(ir, d.span, "E-NSH-SYNTAX", format!("invalid derive identifier `{}`", d.name)));
        }
        let d_snake = to_snake_ident(&d.name);
        if d_snake == "new" || !state_names.insert(d_snake) {
            return Err(err(ir, d.span, "E-NSH-DUPLICATE", format!("duplicate or colliding derive `{}`", d.name)));
        }
        check_type_exists(ir, &d.ty, d.span, &records_by_name)?;
        reactive_symbols.insert(d.name.clone());
    }
    for d in &ir.derives { check_state_refs(ir, &d.expr, &reactive_symbols)?; }

    let (mut act_snakes, mut act_set) = (BTreeSet::new(), BTreeSet::new());
    for act in &ir.actions {
        if !is_valid_ident(&act.name) {
            return Err(err(ir, act.span, "E-NSH-SYNTAX", format!("invalid action identifier `{}`", act.name)));
        }
        let act_snake = to_snake_ident(&act.name);
        if act_snake == "new" || state_names.contains(&act_snake) || !act_snakes.insert(act_snake) {
            return Err(err(ir, act.span, "E-NSH-DUPLICATE", format!("duplicate or colliding action `{}`", act.name)));
        }
        let mut pseen = BTreeSet::new();
        for p in &act.params {
            if !is_valid_ident(&p.name) {
                return Err(err(ir, p.span, "E-NSH-SYNTAX", format!("invalid param `{}` on action `{}`", p.name, act.name)));
            }
            if !pseen.insert(to_snake_ident(&p.name)) {
                return Err(err(ir, p.span, "E-NSH-DUPLICATE", format!("duplicate param `{}` on action `{}`", p.name, act.name)));
            }
            check_type_exists(ir, &p.ty, p.span, &records_by_name)?;
        }
        for op in &act.ops {
            let (target, sp) = match op {
                ActionOp::Set { field, span, .. } | ActionOp::Inc { field, span, .. } | ActionOp::Dec { field, span, .. }
                | ActionOp::Toggle { field, span } | ActionOp::Push { field, span, .. } | ActionOp::Clear { field, span } => (field.as_str(), *span),
                ActionOp::ToggleField { list_field, span, .. } => (list_field.as_str(), *span),
            };
            if !state_map.contains_key(target) {
                return Err(err(ir, sp, "E-NSH-UNKNOWN-TOKEN", format!("action `{}` references unknown state `{target}`", act.name)));
            }
        }
        act_set.insert(act.name.clone());
    }

    let mut theme_keys: BTreeSet<(String, String)> = BTreeSet::new();
    let mut control_tokens: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    for tok in &ir.theme {
        let name = tok.name();
        if !is_valid_ident(name) {
            return Err(err(ir, tok.span(), "E-NSH-SYNTAX", format!("invalid theme token `{name}`")));
        }
        if !theme_keys.insert((tok.kind_name().to_string(), to_snake_ident(name))) {
            return Err(err(ir, tok.span(), "E-NSH-DUPLICATE", format!("duplicate theme {} token `{name}`", tok.kind_name())));
        }
        match tok {
            ThemeToken::Size { value, span, .. } => {
                if !value.is_finite() || *value < 0.0 {
                    return Err(err(ir, *span, "E-NSH-SYNTAX", format!("theme size `{name}` must be a finite non-negative number")));
                }
            }
            ThemeToken::Control { style, track, thumb, .. } => {
                let has_style = style.as_deref().is_some_and(|s| !s.trim().is_empty());
                let has_switch_slots = track.as_deref().is_some_and(|s| !s.trim().is_empty())
                    && thumb.as_deref().is_some_and(|s| !s.trim().is_empty());
                control_tokens.insert(to_snake_ident(name), (has_style, has_switch_slots));
            }
            ThemeToken::Color { .. } => {}
        }
    }

    let (mut view_pascals, mut view_snakes, mut view_names) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut views_by_name: BTreeMap<String, &ViewSpec> = BTreeMap::new();
    for v in &ir.views {
        if !is_valid_ident(&v.name) {
            return Err(err(ir, v.span, "E-NSH-SYNTAX", format!("invalid view identifier `{}`", v.name)));
        }
        let vp = to_pascal_ident(&v.name);
        let vs = to_snake_ident(&v.name);
        if vp == "Store" || vs == "render_app" || rec_pascals.contains(&vp) || !view_pascals.insert(vp) || !view_snakes.insert(vs) {
            return Err(err(ir, v.span, "E-NSH-DUPLICATE", format!("duplicate or colliding view `{}`", v.name)));
        }
        let mut pseen = BTreeSet::new();
        for prop in &v.props {
            if !is_valid_ident(&prop.name) {
                return Err(err(ir, prop.span, "E-NSH-SYNTAX", format!("invalid prop `{}` on view `{}`", prop.name, v.name)));
            }
            if !pseen.insert(to_snake_ident(&prop.name)) {
                return Err(err(ir, prop.span, "E-NSH-DUPLICATE", format!("duplicate prop `{}` on view `{}`", prop.name, v.name)));
            }
            check_type_exists(ir, &prop.ty, prop.span, &records_by_name)?;
        }
        view_names.insert(v.name.clone());
        views_by_name.insert(v.name.clone(), v);
    }
    if let Some(root) = &ir.root_view {
        if !view_names.contains(root) {
            return Err(err(ir, ir.span, "E-NSH-UNKNOWN-TYPE", format!("declared root view `{root}` does not exist")));
        }
    }

    let ctx = ViewCtx {
        records: &records_by_name, states: &state_map, reactive_symbols: &reactive_symbols,
        actions: &act_set, theme_keys: &theme_keys, control_tokens: &control_tokens,
        views: &view_names, views_by_name: &views_by_name,
    };
    for v in &ir.views { check_nodes(ir, &v.nodes, &v.props, &[], false, &ctx)?; }

    let mut law_names: BTreeSet<String> = BTreeSet::new();
    for law in &ir.laws {
        if !is_valid_ident(&law.name) {
            return Err(err(ir, law.span, "E-NSH-LAW", format!("invalid law identifier `{}`", law.name)));
        }
        if !law_names.insert(to_snake_ident(&law.name)) {
            return Err(err(ir, law.span, "E-NSH-DUPLICATE", format!("duplicate or colliding law `{}`", law.name)));
        }
        if law.steps.is_empty() && law.max_recomputes.is_none() {
            return Err(err(ir, law.span, "E-NSH-LAW", format!("law `{}` must contain at least one step or assertion", law.name)));
        }
        for step in &law.steps {
            if let crate::ir::LawStep::Scroll { offset, span, .. } = step {
                if !offset.is_finite() { return Err(err(ir, *span, "E-NSH-LAW", "scroll offset must be a finite number")); }
            }
        }
    }
    Ok(())
}

struct ViewCtx<'a> {
    records: &'a BTreeMap<String, &'a RecordSpec>,
    states: &'a BTreeMap<String, &'a NshType>,
    reactive_symbols: &'a BTreeSet<String>,
    actions: &'a BTreeSet<String>,
    theme_keys: &'a BTreeSet<(String, String)>,
    control_tokens: &'a BTreeMap<String, (bool, bool)>,
    views: &'a BTreeSet<String>,
    views_by_name: &'a BTreeMap<String, &'a ViewSpec>,
}

fn check_type_exists(ir: &NshIr, ty: &NshType, span: Span, records: &BTreeMap<String, &RecordSpec>) -> Result<(), CompileError> {
    match ty {
        NshType::Record(name) if !records.contains_key(name) => Err(err(ir, span, "E-NSH-UNKNOWN-TYPE", format!("unknown record type `{name}`"))),
        NshType::Array(inner) => check_type_exists(ir, inner, span, records),
        NshType::Action(ps) => { for p in ps { check_type_exists(ir, p, span, records)?; } Ok(()) }
        _ => Ok(()),
    }
}

fn check_state_refs(ir: &NshIr, expr: &ReactiveExpr, syms: &BTreeSet<String>) -> Result<(), CompileError> {
    for r in &expr.refs_state {
        if !syms.contains(r) { return Err(err(ir, expr.span, "E-NSH-UNKNOWN-TOKEN", format!("unknown state or derive `@{r}`"))); }
    }
    Ok(())
}

fn check_expr_refs(ir: &NshIr, expr: &ReactiveExpr, props: &[PropSpec], ctx: &ViewCtx<'_>) -> Result<(), CompileError> {
    check_state_refs(ir, expr, ctx.reactive_symbols)?;
    for p in &expr.refs_props {
        if !props.iter().any(|decl| decl.name == *p) {
            return Err(err(ir, expr.span, "E-NSH-UNKNOWN-TOKEN", format!("unknown prop `props.{p}`")));
        }
    }
    for t in &expr.refs_theme {
        let mut parts = t.split('.');
        let kind = parts.next().unwrap_or("");
        let name = parts.next().unwrap_or("");
        if parts.next().is_some() || !ctx.theme_keys.contains(&(kind.to_string(), to_snake_ident(name))) {
            return Err(err(ir, expr.span, "E-NSH-UNKNOWN-TOKEN", format!("unknown theme token `theme.{t}`")));
        }
    }
    Ok(())
}

fn check_style_attr(ir: &NshIr, val: Option<&str>, default_kind: Option<&str>, span: Span, ctx: &ViewCtx<'_>) -> Result<(), CompileError> {
    let Some(raw) = val else { return Ok(()); };
    if contains_raw_color(raw) {
        return Err(err(ir, span, "E-NSH-RAW-COLOR", format!("raw color `{raw}` forbidden in `view`; use `theme.color.*`")));
    }
    if let Some(rest) = raw.strip_prefix("theme.") {
        let mut parts = rest.split('.');
        let kind = parts.next().unwrap_or("");
        let name = parts.next().unwrap_or("");
        if parts.next().is_some() || !ctx.theme_keys.contains(&(kind.to_string(), to_snake_ident(name))) {
            return Err(err(ir, span, "E-NSH-UNKNOWN-TOKEN", format!("unknown theme token `theme.{rest}`")));
        }
    } else if let Some(kind) = default_kind {
        if !is_valid_ident(raw) || !ctx.theme_keys.contains(&(kind.to_string(), to_snake_ident(raw))) {
            return Err(err(ir, span, "E-NSH-UNKNOWN-TOKEN", format!("unknown theme {kind} token `{raw}`")));
        }
    }
    Ok(())
}

fn check_action_ref(ir: &NshIr, call: Option<&crate::ir::ActionCall>, props: &[PropSpec], ctx: &ViewCtx<'_>) -> Result<(), CompileError> {
    let Some(c) = call else { return Ok(()); };
    if ctx.actions.contains(&c.name) || props.iter().any(|p| p.name == c.name) { return Ok(()); }
    Err(err(ir, c.span, "E-NSH-UNKNOWN-TOKEN", format!("unknown action or callback prop `{}`", c.name)))
}

fn is_ident_byte(b: u8) -> bool { b.is_ascii_alphanumeric() || b == b'_' }

fn refs_list_var(raw: &str, list_vars: &[String]) -> bool {
    let bytes = raw.as_bytes();
    list_vars.iter().any(|v| {
        if raw.trim() == v { return true; }
        let pat = format!("{v}.");
        let mut offset = 0;
        while let Some(pos) = raw[offset..].find(&pat) {
            let abs = offset + pos;
            if abs == 0 || !is_ident_byte(bytes[abs - 1]) { return true; }
            offset = abs + pat.len();
        }
        false
    })
}

fn nodes_have_local_signal(nodes: &[ViewNode], views: &BTreeMap<String, &ViewSpec>, visited: &mut BTreeSet<String>) -> bool {
    for node in nodes {
        match node {
            ViewNode::LocalSignal { .. } => return true,
            ViewNode::VStack { children, .. } | ViewNode::HStack { children, .. } | ViewNode::Box { children, .. }
            | ViewNode::When { children, .. } | ViewNode::List { children, .. } => {
                if nodes_have_local_signal(children, views, visited) { return true; }
            }
            ViewNode::Render { view, .. } => {
                if view_has_local_signal(view, views, visited) { return true; }
            }
            _ => {}
        }
    }
    false
}

fn view_has_local_signal(view_name: &str, views: &BTreeMap<String, &ViewSpec>, visited: &mut BTreeSet<String>) -> bool {
    if !visited.insert(view_name.to_string()) { return false; }
    views.get(view_name).map(|v| nodes_have_local_signal(&v.nodes, views, visited)).unwrap_or(false)
}

fn check_nodes(ir: &NshIr, nodes: &[ViewNode], props: &[PropSpec], list_vars: &[String], in_list: bool, ctx: &ViewCtx<'_>) -> Result<(), CompileError> {
    for node in nodes {
        match node {
            ViewNode::VStack { gap, padding, style, bg, children, span } | ViewNode::HStack { gap, padding, style, bg, children, span } => {
                check_style_attr(ir, gap.as_deref(), Some("size"), *span, ctx)?;
                check_style_attr(ir, padding.as_deref(), Some("size"), *span, ctx)?;
                check_style_attr(ir, style.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, bg.as_deref(), None, *span, ctx)?;
                check_nodes(ir, children, props, list_vars, in_list, ctx)?;
            }
            ViewNode::Box { padding, style, bg, border, children, span } => {
                check_style_attr(ir, padding.as_deref(), Some("size"), *span, ctx)?;
                check_style_attr(ir, style.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, bg.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, border.as_deref(), None, *span, ctx)?;
                check_nodes(ir, children, props, list_vars, in_list, ctx)?;
            }
            ViewNode::Text { value, color, style, span } => {
                check_expr_refs(ir, value, props, ctx)?;
                check_style_attr(ir, color.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, style.as_deref(), None, *span, ctx)?;
            }
            ViewNode::Button { label, on_press, style, color, bg, span } => {
                check_expr_refs(ir, label, props, ctx)?;
                check_action_ref(ir, on_press.as_ref(), props, ctx)?;
                check_style_attr(ir, color.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, bg.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, style.as_deref(), None, *span, ctx)?;
                let has_btn_style = style.as_deref()
                    .and_then(|s| s.strip_prefix("theme.control."))
                    .and_then(|n| ctx.control_tokens.get(&to_snake_ident(n)))
                    .map(|(has_style, _)| *has_style)
                    .unwrap_or(false);
                if !has_btn_style {
                    return Err(err(ir, *span, "E-NSH-UNSTYLED-CONTROL", "`button` requires explicit `style: \"theme.control.*\"` referencing a control token with non-empty `style:`"));
                }
            }
            ViewNode::Switch { checked, on_change, style, track_style, thumb_style, color, span } => {
                check_expr_refs(ir, checked, props, ctx)?;
                check_action_ref(ir, on_change.as_ref(), props, ctx)?;
                check_style_attr(ir, style.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, track_style.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, thumb_style.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, color.as_deref(), None, *span, ctx)?;
                let via_control = style.as_deref()
                    .and_then(|s| s.strip_prefix("theme.control."))
                    .and_then(|n| ctx.control_tokens.get(&to_snake_ident(n)))
                    .map(|(has_style, has_slots)| *has_style || *has_slots)
                    .unwrap_or(false);
                let via_slots = track_style.as_deref().is_some_and(|s| !s.trim().is_empty())
                    && thumb_style.as_deref().is_some_and(|s| !s.trim().is_empty());
                if !via_control && !via_slots {
                    return Err(err(ir, *span, "E-NSH-UNSTYLED-CONTROL", "`switch` requires `style: \"theme.control.switch\"` or both non-empty `track_style:` and `thumb_style:`"));
                }
            }
            ViewNode::Input { value, on_change, on_submit, style, color, span, .. } => {
                check_expr_refs(ir, value, props, ctx)?;
                check_action_ref(ir, on_change.as_ref(), props, ctx)?;
                check_action_ref(ir, on_submit.as_ref(), props, ctx)?;
                check_style_attr(ir, style.as_deref(), None, *span, ctx)?;
                check_style_attr(ir, color.as_deref(), None, *span, ctx)?;
            }
            ViewNode::When { cond, snapshot, children, span } => {
                check_expr_refs(ir, cond, props, ctx)?;
                if *snapshot || cond.uses_get_snapshot || cond.is_static_literal || (!cond.is_reactive() && !refs_list_var(&cond.raw, list_vars)) {
                    return Err(err(ir, *span, "E-NSH-STATIC-WHEN", "`when` requires a reactive signal/prop condition (static literals and `.get()` snapshots freeze)"));
                }
                check_nodes(ir, children, props, list_vars, in_list, ctx)?;
            }
            ViewNode::List { source, item_var, children, span, .. } => {
                if !is_valid_ident(item_var) { return Err(err(ir, *span, "E-NSH-SYNTAX", format!("invalid list item `{item_var}`"))); }
                let state_name = source.raw.trim().trim_start_matches('@').trim_start_matches(':');
                let Some(ty) = ctx.states.get(state_name) else { return Err(err(ir, *span, "E-NSH-UNKNOWN-TOKEN", format!("`list` references unknown state `{state_name}`"))); };
                let Some(rec_name) = ty.element_record_name() else { return Err(err(ir, *span, "E-NSH-LIST-KEY", format!("`list` source `{state_name}` must be an array of a keyed `record`"))); };
                let Some(rec) = ctx.records.get(rec_name) else { return Err(err(ir, *span, "E-NSH-UNKNOWN-TYPE", format!("unknown list record `{rec_name}`"))); };
                let Some(key_field) = &rec.key else { return Err(err(ir, *span, "E-NSH-LIST-KEY", format!("record `{rec_name}` backing `list` must declare `key: :field_name`"))); };
                if !rec.fields.iter().any(|f| f.name == *key_field) { return Err(err(ir, *span, "E-NSH-LIST-KEY", format!("record `{rec_name}` key `{key_field}` is not a declared field"))); }
                let mut next_vars = list_vars.to_vec();
                next_vars.push(item_var.clone());
                check_nodes(ir, children, props, &next_vars, true, ctx)?;
            }
            ViewNode::Render { view, span, .. } => {
                if !ctx.views.contains(view) { return Err(err(ir, *span, "E-NSH-UNKNOWN-TYPE", format!("`render` references unknown view `{view}`"))); }
                if in_list && view_has_local_signal(view, ctx.views_by_name, &mut BTreeSet::new()) {
                    return Err(err(ir, *span, "E-NSH-CELL-SIGNAL", format!("rendered view `{view}` declares local signal inside recycled `list` item scope")));
                }
            }
            ViewNode::LocalSignal { name, init_expr, from_prop, span } => {
                if in_list { return Err(err(ir, *span, "E-NSH-CELL-SIGNAL", format!("local signal `{name}` forbidden inside recycled `list` item scope"))); }
                let refs_prop = *from_prop || init_expr.as_deref().map(|e| props.iter().any(|p| e == p.name || e.contains(&format!("{}.", p.name)))).unwrap_or(false);
                if refs_prop { return Err(err(ir, *span, "E-NSH-PROP-FORK", format!("cannot fork prop into local mutable state/signal `{name}`"))); }
            }
        }
    }
    Ok(())
}
