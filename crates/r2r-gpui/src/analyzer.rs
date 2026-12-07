use crate::connected::{attach_external_links, validate_servers, ConnectedModule};
use crate::fragments::ParsedSources;
use crate::ir::{ActionRef, ThemeTokenKind, UiIr, ViewNode};
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::prism_util::ParsedFile;
use r2r_core::types::{ScalarType, Type};
use std::collections::{BTreeMap, BTreeSet};

/// Validate semantic invariants on a single parsed file and compute reactive dirty masks.
pub fn analyze(parsed: &ParsedFile<'_>, ir: UiIr) -> Result<UiIr, CompileError> {
    let files = [parsed];
    analyze_files(&files, ir)
}

/// Validate semantic invariants across a root file and all loaded fragments, attaching external links.
pub fn analyze_sources(
    sources: &ParsedSources<'_>,
    mut ir: UiIr,
    links: &[ConnectedModule],
) -> Result<UiIr, CompileError> {
    attach_external_links(sources, &mut ir, links)?;
    let files: Vec<&ParsedFile<'_>> = sources.files.iter().collect();
    ir = analyze_files(&files, ir)?;
    validate_servers(sources, &mut ir)?;
    Ok(ir)
}

fn file_of<'a>(files: &[&'a ParsedFile<'a>], idx: usize) -> &'a ParsedFile<'a> {
    files.get(idx).copied().unwrap_or(files[0])
}

fn analyze_files(files: &[&ParsedFile<'_>], mut ir: UiIr) -> Result<UiIr, CompileError> {
    check_pure_dsl(files, &ir)?;
    check_duplicates(files, &ir)?;
    check_records(files, &ir)?;
    check_state_refs(files, &ir)?;
    check_themes(files, &mut ir)?;
    check_action_refs(files, &ir)?;
    check_held_and_typed(files, &ir)?;
    check_view_refs(files, &ir)?;

    if ir.views.is_empty() && ir.requires.is_empty() {
        ir.warnings
            .push("ui unit declares no `view` block".to_string());
    }

    propagate_partial_reads(&mut ir);
    crate::partials::expand_partials(files, &mut ir)?;
    assign_dirty_masks(&mut ir);
    Ok(ir)
}

fn check_pure_dsl(files: &[&ParsedFile<'_>], ir: &UiIr) -> Result<(), CompileError> {
    if !ir.options.pure_dsl {
        return Ok(());
    }
    if let Some(ex) = ir.externs.first() {
        return Err(bad_range(
            file_of(files, ex.file_idx), ex.byte_start, ex.byte_end, "E-PURE-DSL",
            format!("`rust_fn :{}` is forbidden under `set :rust, :none`", ex.name),
        ));
    }
    if let Some((_, s, e)) = ir.rust_items.first() {
        return Err(bad_range(
            files[0], *s, *e, "E-PURE-DSL",
            "`rust_item` is forbidden under `set :rust, :none`",
        ));
    }
    if let Some(cr) = ir.crates.first() {
        return Err(bad_range(
            file_of(files, cr.file_idx), cr.byte_start, cr.byte_end, "E-PURE-DSL",
            format!("`rust_crate \"{}\"` is forbidden under `set :rust, :none`", cr.name),
        ));
    }
    Ok(())
}

fn check_duplicates(files: &[&ParsedFile<'_>], ir: &UiIr) -> Result<(), CompileError> {
    let mut type_names = BTreeSet::new();
    for rec in &ir.records {
        if !type_names.insert(rec.name.clone()) {
            return Err(bad_range(file_of(files, rec.file_idx), rec.byte_start, rec.byte_end, "E-DUP-RECORD", format!("duplicate record `{}`", rec.name)));
        }
    }
    for b in &ir.bindings {
        if type_names.contains(&b.module_name) {
            return Err(bad_range(files[0], 0, 0, "E-GPUI-BINDING", format!("binding module `{}` collides with record `{}`", b.module_name, b.module_name)));
        }
    }
    for en in &ir.tagged_enums {
        if !type_names.insert(en.name.clone()) {
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                &files[0].path, files[0].index.whole_line_span(files[0].source, 1),
                "E-DUP-ENUM", format!("duplicate type/enum `{}`", en.name),
            )));
        }
    }
    for nt in &ir.newtypes {
        if !type_names.insert(nt.name.clone()) {
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                &files[0].path, files[0].index.whole_line_span(files[0].source, 1),
                "E-DUP-NEWTYPE", format!("duplicate type/newtype `{}`", nt.name),
            )));
        }
    }

    let mut state_slots = BTreeSet::new();
    for f in &ir.state.fields {
        if !state_slots.insert(f.name.clone()) {
            return Err(bad_range(file_of(files, f.file_idx), f.byte_start, f.byte_end, "E-DUP-STATE", format!("duplicate state slot `{}`", f.name)));
        }
    }
    for l in &ir.state.lists {
        if !state_slots.insert(l.name.clone()) {
            return Err(bad_range(file_of(files, l.file_idx), l.byte_start, l.byte_end, "E-DUP-STATE", format!("duplicate state slot `{}`", l.name)));
        }
    }
    for d in &ir.state.derives {
        if !state_slots.insert(d.name.clone()) {
            return Err(bad_range(file_of(files, d.file_idx), d.byte_start, d.byte_end, "E-DUP-STATE", format!("duplicate state slot `{}`", d.name)));
        }
    }

    let mut actions = BTreeSet::new();
    for a in &ir.actions {
        if !actions.insert(a.name.clone()) {
            return Err(bad_range(file_of(files, a.file_idx), a.byte_start, a.byte_end, "E-DUP-ACTION", format!("duplicate action `{}`", a.name)));
        }
    }
    let mut keys = BTreeSet::new();
    for kb in &ir.keys {
        if !keys.insert(kb.keystroke.clone()) {
            return Err(bad_range(file_of(files, kb.file_idx), kb.byte_start, kb.byte_end, "E-DUP-KEY", format!("duplicate key binding `{}`", kb.keystroke)));
        }
    }
    let mut comps = BTreeSet::new();
    for c in &ir.components {
        if !comps.insert(c.name.clone()) {
            return Err(bad_range(file_of(files, c.file_idx), c.byte_start, c.byte_end, "E-DUP-COMPONENT", format!("duplicate component `{}`", c.name)));
        }
    }
    let mut views = BTreeSet::new();
    for v in &ir.views {
        if !views.insert(v.name.clone()) {
            return Err(bad_range(file_of(files, v.file_idx), v.byte_start, v.byte_end, "E-DUP-VIEW", format!("duplicate view `{}`", v.name)));
        }
    }
    let mut partials = BTreeSet::new();
    for p in &ir.partials {
        if !partials.insert(p.name.clone()) {
            return Err(bad_range(file_of(files, p.file_idx), p.byte_start, p.byte_end, "E-DUP-PARTIAL", format!("duplicate partial `{}`", p.name)));
        }
    }
    let mut helpers = BTreeSet::new();
    for h in &ir.helpers {
        if !helpers.insert(h.name.clone()) {
            return Err(bad_range(file_of(files, h.file_idx), h.byte_start, h.byte_end, "E-DUP-HELPER", format!("duplicate helper `{}`", h.name)));
        }
    }
    let mut externs = BTreeSet::new();
    for ex in &ir.externs {
        if !externs.insert(ex.name.clone()) {
            return Err(bad_range(file_of(files, ex.file_idx), ex.byte_start, ex.byte_end, "E-DUP-EXTERN", format!("duplicate `rust_fn` `{}`", ex.name)));
        }
    }
    let mut themes = BTreeSet::new();
    for th in &ir.themes {
        if !themes.insert(th.name.clone()) {
            return Err(bad_range(file_of(files, th.file_idx), th.byte_start, th.byte_end, "E-DUP-THEME", format!("duplicate theme `{}`", th.name)));
        }
    }
    let mut laws = BTreeSet::new();
    for l in &ir.laws {
        if !laws.insert(l.name.clone()) {
            return Err(bad_range(file_of(files, l.file_idx), l.byte_start, l.byte_end, "E-DUP-LAW", format!("duplicate law `{}`", l.name)));
        }
    }
    Ok(())
}

fn check_records(files: &[&ParsedFile<'_>], ir: &UiIr) -> Result<(), CompileError> {
    for rec in &ir.records {
        let pf = file_of(files, rec.file_idx);
        let mut seen = BTreeSet::new();
        for f in &rec.fields {
            if !seen.insert(f.name.clone()) {
                return Err(bad_range(file_of(files, f.file_idx), f.byte_start, f.byte_end, "E-RECORD", format!("duplicate field `{}` in record `{}`", f.name, rec.name)));
            }
        }
        if !rec.key.is_empty() && rec.field(&rec.key).is_none() {
            return Err(bad_range(pf, rec.byte_start, rec.byte_end, "E-RECORD-KEY", format!("record `{}` declares `key: :{}` which is not a field", rec.name, rec.key)));
        }
    }
    Ok(())
}

fn check_state_refs(files: &[&ParsedFile<'_>], ir: &UiIr) -> Result<(), CompileError> {
    let rec_names: Vec<&str> = ir.records.iter().map(|r| r.name.as_str()).collect();
    for list in &ir.state.lists {
        if !rec_names.iter().any(|&r| r == list.of) {
            let pf = file_of(files, list.file_idx);
            return Err(Diagnostic::bad(
                &pf.path, pf.source, list.of_byte_start, list.of_byte_end, "E-UNKNOWN-RECORD",
                format!("state list `{}` references unknown record `{}`", list.name, list.of),
                Some(&list.of), rec_names.iter().copied(),
            ));
        }
    }
    Ok(())
}

fn check_themes(files: &[&ParsedFile<'_>], ir: &mut UiIr) -> Result<(), CompileError> {
    for th in &mut ir.themes {
        for tok in &mut th.tokens {
            if tok.kind == ThemeTokenKind::Color {
                if let Some(rgb) = parse_hex_color(&tok.value) {
                    tok.hex_rgb = Some(rgb);
                } else {
                    let pf = file_of(files, tok.file_idx);
                    return Err(bad_range(
                        pf, tok.byte_start, tok.byte_end, "E-THEME-COLOR",
                        format!("invalid hex color `{}` for token `{}` in theme `{}` (expected `#RGB`, `#RRGGBB`, or `0xRRGGBB`)", tok.value, tok.name, th.name),
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Parse a CSS-style hex color string (`#RGB`, `#RGBA`, `#RRGGBB`, `#RRGGBBAA`) into `0xRRGGBB`.
pub fn parse_hex_color(raw: &str) -> Option<u32> {
    let hex = raw.strip_prefix('#')?;
    if !matches!(hex.len(), 3 | 4 | 6 | 8) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    match hex.len() {
        3 | 4 => {
            let r = u32::from_str_radix(&hex[0..1], 16).ok()?;
            let g = u32::from_str_radix(&hex[1..2], 16).ok()?;
            let b = u32::from_str_radix(&hex[2..3], 16).ok()?;
            Some(((r * 17) << 16) | ((g * 17) << 8) | (b * 17))
        }
        6 | 8 => u32::from_str_radix(&hex[0..6], 16).ok(),
        _ => None,
    }
}

fn check_action_refs(files: &[&ParsedFile<'_>], ir: &UiIr) -> Result<(), CompileError> {
    let action_names: Vec<&str> = ir.actions.iter().map(|a| a.name.as_str()).collect();
    for kb in &ir.keys {
        if !action_names.iter().any(|&a| a == kb.action) {
            let pf = file_of(files, kb.file_idx);
            return Err(Diagnostic::bad(
                &pf.path, pf.source, kb.byte_start, kb.byte_end, "E-UNKNOWN-ACTION",
                format!("key binding `{}` references unknown action `:{}`", kb.keystroke, kb.action),
                Some(&kb.action), action_names.iter().copied(),
            ));
        }
    }
    for v in &ir.views { check_nodes_actions(files, &v.nodes, &action_names)?; }
    for c in &ir.components { check_nodes_actions(files, &c.nodes, &action_names)?; }
    for p in &ir.partials { check_nodes_actions(files, &p.nodes, &action_names)?; }
    Ok(())
}

fn check_held_and_typed(files: &[&ParsedFile<'_>], ir: &UiIr) -> Result<(), CompileError> {
    let action_names: Vec<&str> = ir.actions.iter().map(|a| a.name.as_str()).collect();
    if let Some(typed) = &ir.typed {
        if let Some(act) = &typed.action {
            if !action_names.iter().any(|&a| a == act) {
                let pf = file_of(files, typed.file_idx);
                return Err(Diagnostic::bad(
                    &pf.path, pf.source, typed.byte_start, typed.byte_end, "E-UNKNOWN-ACTION",
                    format!("`typed` references unknown action `:{act}`"),
                    Some(act), action_names.iter().copied(),
                ));
            }
        }
    }
    let mut held_mods = BTreeSet::new();
    let field_names: Vec<&str> = ir.state.fields.iter().map(|f| f.name.as_str()).collect();
    for h in &ir.held {
        let pf = file_of(files, h.file_idx);
        if !held_mods.insert(h.modifier.clone()) {
            return Err(bad_range(pf, h.byte_start, h.byte_end, "E-HELD", format!("modifier `{}` is bound by `held` twice", h.modifier)));
        }
        let Some(field) = ir.state.fields.iter().find(|f| f.name == h.field) else {
            return Err(Diagnostic::bad(
                &pf.path, pf.source, h.byte_start, h.byte_end, "E-HELD",
                format!("`held` references unknown state field `:{}`", h.field),
                Some(&h.field), field_names.iter().copied(),
            ));
        };
        if field.ty != Type::Scalar(ScalarType::Bool) {
            return Err(bad_range(pf, h.byte_start, h.byte_end, "E-HELD", format!("`held` target `:{}` must be a `:bool` state field", h.field)));
        }
    }
    Ok(())
}

fn check_nodes_actions(files: &[&ParsedFile<'_>], nodes: &[ViewNode], action_names: &[&str]) -> Result<(), CompileError> {
    for n in nodes {
        match n {
            ViewNode::Container { on_click, children, .. } => {
                check_opt_action(files, on_click.as_ref(), action_names)?;
                check_nodes_actions(files, children, action_names)?;
            }
            ViewNode::Text { on_click_char, on_secondary_click_char, .. } => {
                check_opt_action(files, on_click_char.as_ref(), action_names)?;
                check_opt_action(files, on_secondary_click_char.as_ref(), action_names)?;
            }
            ViewNode::Button { on_click, .. } => check_opt_action(files, on_click.as_ref(), action_names)?,
            ViewNode::Input { on_submit, on_change, .. } => {
                check_opt_action(files, on_submit.as_ref(), action_names)?;
                check_opt_action(files, on_change.as_ref(), action_names)?;
            }
            ViewNode::List { children, .. } => check_nodes_actions(files, children, action_names)?,
            ViewNode::If { then_nodes, else_nodes, .. } => {
                check_nodes_actions(files, then_nodes, action_names)?;
                check_nodes_actions(files, else_nodes, action_names)?;
            }
            ViewNode::ComponentCall { on_click, on_change, children, .. } => {
                check_opt_action(files, on_click.as_ref(), action_names)?;
                check_opt_action(files, on_change.as_ref(), action_names)?;
                check_nodes_actions(files, children, action_names)?;
            }
            ViewNode::Paint { .. } => {}
        }
    }
    Ok(())
}

fn check_opt_action(files: &[&ParsedFile<'_>], aref: Option<&ActionRef>, action_names: &[&str]) -> Result<(), CompileError> {
    let Some(r) = aref else { return Ok(()); };
    if !action_names.iter().any(|&a| a == r.name) {
        let pf = file_of(files, r.file_idx);
        return Err(Diagnostic::bad(
            &pf.path, pf.source, r.byte_start, r.byte_end, "E-UNKNOWN-ACTION",
            format!("event handler references unknown action `:{}`", r.name),
            Some(&r.name), action_names.iter().copied(),
        ));
    }
    Ok(())
}

fn check_view_refs(files: &[&ParsedFile<'_>], ir: &UiIr) -> Result<(), CompileError> {
    let list_names: Vec<&str> = ir.state.lists.iter().map(|l| l.name.as_str()).collect();
    for v in &ir.views {
        if let Some(rl) = &v.row_list {
            if !list_names.iter().any(|&l| l == rl) {
                let pf = file_of(files, v.file_idx);
                return Err(Diagnostic::bad(
                    &pf.path, pf.source, v.byte_start, v.byte_end, "E-UNKNOWN-LIST",
                    format!("view `{}` references unknown state list `:{rl}`", v.name),
                    Some(rl), list_names.iter().copied(),
                ));
            }
        }
    }
    Ok(())
}

fn collect_called_names(nodes: &[ViewNode], out: &mut BTreeSet<String>) {
    for n in nodes {
        match n {
            ViewNode::Container { children, .. } | ViewNode::List { children, .. } => collect_called_names(children, out),
            ViewNode::If { then_nodes, else_nodes, .. } => {
                collect_called_names(then_nodes, out);
                collect_called_names(else_nodes, out);
            }
            ViewNode::ComponentCall { name, children, .. } => {
                out.insert(name.clone());
                collect_called_names(children, out);
            }
            _ => {}
        }
    }
}

fn propagate_partial_reads(ir: &mut UiIr) {
    if ir.partials.is_empty() { return; }
    let partial_reads: BTreeMap<String, Vec<String>> = ir.partials.iter().map(|p| (p.name.clone(), p.reads.clone())).collect();
    for v in &mut ir.views {
        let mut called = BTreeSet::new();
        collect_called_names(&v.nodes, &mut called);
        for pname in called {
            if let Some(reads) = partial_reads.get(&pname) {
                for r in reads {
                    if !v.reads.contains(r) { v.reads.push(r.clone()); }
                }
            }
        }
    }
}

fn assign_dirty_masks(ir: &mut UiIr) {
    let mut slot_bits: BTreeMap<String, u64> = BTreeMap::new();
    let mut bit_idx = 0u32;
    let mut next_bit = |name: &str| -> u64 {
        let mask = 1u64 << (bit_idx % 64);
        bit_idx += 1;
        slot_bits.insert(name.to_string(), mask);
        mask
    };
    for f in &mut ir.state.fields { f.bit = next_bit(&f.name); }
    for l in &mut ir.state.lists { l.bit = next_bit(&l.name); }
    for d in &mut ir.state.derives { d.bit = next_bit(&d.name); }

    let derive_deps: Vec<(u64, u64)> = ir.state.derives.iter().map(|d| {
        let mut rmask = 0u64;
        for r in &d.reads { if let Some(&b) = slot_bits.get(r) { rmask |= b; } }
        (d.bit, rmask)
    }).collect();

    for a in &mut ir.actions {
        let mut mask = 0u64;
        for w in &a.writes { if let Some(&b) = slot_bits.get(w) { mask |= b; } }
        for _ in 0..derive_deps.len() {
            let prev = mask;
            for &(dbit, rmask) in &derive_deps {
                if (mask & rmask) != 0 { mask |= dbit; }
            }
            if mask == prev { break; }
        }
        a.dirty_mask = mask;
    }

    for v in &mut ir.views {
        let mut mask = 0u64;
        for r in &v.reads { if let Some(&b) = slot_bits.get(r) { mask |= b; } }
        if let Some(rl) = &v.row_list { if let Some(&b) = slot_bits.get(rl) { mask |= b; } }
        v.dirty_mask = mask;
    }
}

fn bad_range(parsed: &ParsedFile<'_>, start: usize, end: usize, code: &str, msg: impl Into<String>) -> CompileError {
    Diagnostic::bad(&parsed.path, parsed.source, start, end, code, msg, None, std::iter::empty::<&str>())
}
