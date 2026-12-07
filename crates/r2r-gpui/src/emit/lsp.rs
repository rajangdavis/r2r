use crate::bindings::BindingTy;
use crate::emit::runtime::emit_callback_match;
use crate::emit::sanitize_ident;
use crate::ir::UiIr;
use std::fmt::Write as _;

/// Emit State methods `__<server>_published`, `__<server>_hovered`, `__<server>_tokened`,
/// and `__<server>_completed` using plain std types so headless `state.rs` stays zero-dep.
pub(crate) fn emit_state_lsp_methods(out: &mut String, ir: &UiIr) {
    if ir.servers.is_empty() {
        return;
    }
    let has_derives = !ir.state.derives.is_empty();
    for srv in &ir.servers {
        if let Some(lname) = srv.problems_list.as_deref() {
            if let Some(rec) = find_list_record(ir, lname) {
                let bit = format!("F_{}", sanitize_ident(lname).to_ascii_uppercase());
                let has_f = |name: &str| rec.fields.iter().any(|f| f.name == name);
                let p_line = if has_f("line") { "line" } else { "_" };
                let p_col = if has_f("col") { "col" } else { "_" };
                let p_end_line = if has_f("end_line") { "end_line" } else { "_" };
                let p_end_col = if has_f("end_col") { "end_col" } else { "_" };
                let p_msg = if has_f("message") { "message" } else { "_" };
                let field_inits: Vec<String> = rec
                    .fields
                    .iter()
                    .map(|f| match f.name.as_str() {
                        "id" => "id: __id".to_string(),
                        "path" => "path: path.clone()".to_string(),
                        other => other.to_string(),
                    })
                    .collect();

                let _ = writeln!(out, "\n    #[allow(dead_code)]");
                let _ = writeln!(
                    out,
                    "    pub fn __{}_published(&mut self, path: String, items: Vec<(i64, i64, i64, i64, String, String)>) -> bool {{",
                    srv.name
                );
                if !has_f("path") {
                    let _ = writeln!(out, "        let _ = &path;");
                }
                let _ = writeln!(out, "        let mut __next: KeyedList<i64, {}> = KeyedList::new();", rec.name);
                let _ = writeln!(out, "        let mut __id: i64 = 0;");
                let _ = writeln!(
                    out,
                    "        for ({p_line}, {p_col}, {p_end_line}, {p_end_col}, severity, {p_msg}) in items {{"
                );
                let _ = writeln!(out, "            if severity == \"hint\" {{ continue; }}");
                let _ = writeln!(out, "            __id += 1;");
                let _ = writeln!(
                    out,
                    "            __next.insert(__id, {} {{ {} }});",
                    rec.name,
                    field_inits.join(", ")
                );
                let _ = writeln!(out, "        }}");
                emit_list_replace(out, lname, &bit, has_derives);
                let _ = writeln!(out, "    }}");
            }
        }

        if let Some(lname) = srv.hint_list.as_deref() {
            if let Some(rec) = find_list_record(ir, lname) {
                let bit = format!("F_{}", sanitize_ident(lname).to_ascii_uppercase());
                let _ = writeln!(out, "\n    #[allow(dead_code)]");
                let _ = writeln!(out, "    pub fn __{}_hovered(&mut self, lines: Vec<String>) -> bool {{", srv.name);
                let _ = writeln!(out, "        let mut __next: KeyedList<i64, {}> = KeyedList::new();", rec.name);
                let _ = writeln!(out, "        for (i, text) in lines.into_iter().enumerate() {{");
                let _ = writeln!(out, "            let id = i as i64 + 1;");
                let _ = writeln!(out, "            __next.insert(id, {} {{ id, text }});", rec.name);
                let _ = writeln!(out, "        }}");
                emit_list_replace(out, lname, &bit, has_derives);
                let _ = writeln!(out, "    }}");
            }
        }

        if let Some(lname) = srv.paint_list.as_deref() {
            if let Some(rec) = find_list_record(ir, lname) {
                let bit = format!("F_{}", sanitize_ident(lname).to_ascii_uppercase());
                let _ = writeln!(out, "\n    #[allow(dead_code)]");
                let _ = writeln!(out, "    pub fn __{}_tokened(&mut self, lines: Vec<(i64, String)>) -> bool {{", srv.name);
                let _ = writeln!(out, "        let mut __next: KeyedList<i64, {}> = KeyedList::new();", rec.name);
                let _ = writeln!(out, "        for (id, tokens) in lines {{");
                let _ = writeln!(out, "            __next.insert(id, {} {{ id, tokens }});", rec.name);
                let _ = writeln!(out, "        }}");
                emit_list_replace(out, lname, &bit, has_derives);
                let _ = writeln!(out, "    }}");
            }
        }

        if let Some(lname) = srv.choices_list.as_deref() {
            if let Some(rec) = find_list_record(ir, lname) {
                let bit = format!("F_{}", sanitize_ident(lname).to_ascii_uppercase());
                let _ = writeln!(out, "\n    #[allow(dead_code)]");
                let _ = writeln!(out, "    pub fn __{}_completed(&mut self, items: Vec<(String, String)>) -> bool {{", srv.name);
                let _ = writeln!(out, "        let mut __next: KeyedList<i64, {}> = KeyedList::new();", rec.name);
                let _ = writeln!(out, "        for (i, (text, detail)) in items.into_iter().enumerate() {{");
                let _ = writeln!(out, "            let id = i as i64 + 1;");
                let _ = writeln!(out, "            __next.insert(id, {} {{ id, text, detail }});", rec.name);
                let _ = writeln!(out, "        }}");
                emit_list_replace(out, lname, &bit, has_derives);
                let _ = writeln!(out, "    }}");
            }
        }
    }
}

fn find_list_record<'a>(ir: &'a UiIr, list_name: &str) -> Option<&'a crate::ir::RecordSpec> {
    let list = ir.state.lists.iter().find(|l| l.name == list_name)?;
    ir.records.iter().find(|r| r.name == list.of)
}

fn emit_list_replace(out: &mut String, lname: &str, bit: &str, has_derives: bool) {
    let _ = writeln!(out, "        if self.{lname} != __next {{");
    let _ = writeln!(out, "            self.{lname} = __next;");
    if has_derives {
        let _ = writeln!(out, "            let mut dirty: u64 = {bit};");
        let _ = writeln!(out, "            dirty |= self.recompute_derives_for(dirty);");
        let _ = writeln!(out, "            self.dirty_mask |= dirty;");
    } else {
        let _ = writeln!(out, "            self.dirty_mask |= {bit};");
    }
    let _ = writeln!(out, "            return true;");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "        false");
}

/// Emit `drain_lsp` and the 50 ms `start_lsp_drain` background poll loop into `src/runtime.rs`.
pub(crate) fn emit_lsp_drain_runtime(out: &mut String, ir: &UiIr, root: &str) {
    if ir.servers.is_empty() {
        return;
    }
    let _ = writeln!(out, "/// Drain published diagnostics, hovers, tokens, and completions into `State`.");
    let _ = writeln!(out, "pub fn drain_lsp(state: &mut State) -> bool {{");
    let _ = writeln!(out, "    let mut changed = false;");
    let _ = writeln!(out, "    for p in super::lsp::take() {{");
    let _ = writeln!(
        out,
        "        let items: Vec<(i64, i64, i64, i64, String, String)> = p.items.into_iter().map(|d| (d.line, d.col, d.end_line, d.end_col, d.severity, d.message)).collect();"
    );
    let _ = writeln!(out, "        match p.server {{");
    for (idx, srv) in ir.servers.iter().enumerate() {
        if srv.problems_list.is_some() {
            let _ = writeln!(out, "            {idx} => {{ changed |= state.__{}_published(p.path, items); }}", srv.name);
        }
    }
    let _ = writeln!(out, "            _ => {{}}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}");

    if ir.servers.iter().any(|s| s.hint_list.is_some()) {
        let _ = writeln!(out, "    for h in super::lsp::take_hovers() {{");
        let _ = writeln!(out, "        match h.server {{");
        for (idx, srv) in ir.servers.iter().enumerate() {
            if srv.hint_list.is_some() {
                let _ = writeln!(out, "            {idx} => {{ changed |= state.__{}_hovered(h.lines); }}", srv.name);
            }
        }
        let _ = writeln!(out, "            _ => {{}}");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
    }

    if ir.servers.iter().any(|s| s.paint_list.is_some()) {
        let _ = writeln!(out, "    for t in super::lsp::take_tokens() {{");
        let _ = writeln!(out, "        match t.server {{");
        for (idx, srv) in ir.servers.iter().enumerate() {
            if srv.paint_list.is_some() {
                let _ = writeln!(out, "            {idx} => {{ changed |= state.__{}_tokened(t.lines); }}", srv.name);
            }
        }
        let _ = writeln!(out, "            _ => {{}}");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
    }

    if ir.servers.iter().any(|s| s.choices_list.is_some()) {
        let _ = writeln!(out, "    for c in super::lsp::take_completions() {{");
        let _ = writeln!(out, "        match c.server {{");
        for (idx, srv) in ir.servers.iter().enumerate() {
            if srv.choices_list.is_some() {
                let _ = writeln!(out, "            {idx} => {{ changed |= state.__{}_completed(c.items); }}", srv.name);
            }
        }
        let _ = writeln!(out, "            _ => {{}}");
        let _ = writeln!(out, "        }}");
        let _ = writeln!(out, "    }}");
    }

    let _ = writeln!(out, "    changed");
    let _ = writeln!(out, "}}\n");

    let _ = writeln!(out, "/// Start the 50 ms UI drain loop polling the embedded LSP client.");
    let _ = writeln!(out, "pub fn start_lsp_drain(cx: &mut gpui::Context<super::views::{root}View>) {{");
    let _ = writeln!(out, "    cx.spawn(move |this: gpui::WeakEntity<super::views::{root}View>, cx: &mut gpui::AsyncApp| {{");
    let _ = writeln!(out, "        let mut cx = cx.clone();");
    let _ = writeln!(out, "        async move {{");
    let _ = writeln!(out, "            loop {{");
    let _ = writeln!(out, "                cx.background_executor().timer(std::time::Duration::from_millis(50)).await;");
    let _ = writeln!(out, "                if this.update(&mut cx, |view, cx| {{");
    let _ = writeln!(out, "                    if drain_lsp(&mut view.state) {{");
    let _ = writeln!(out, "                        cx.notify();");
    let _ = writeln!(out, "                    }}");
    let _ = writeln!(out, "                }}).is_err() {{");
    let _ = writeln!(out, "                    break;");
    let _ = writeln!(out, "                }}");
    let _ = writeln!(out, "            }}");
    let _ = writeln!(out, "        }}");
    let _ = writeln!(out, "    }}).detach();");
    let _ = writeln!(out, "}}\n");
}

/// Emit `match effect` arms for connected LSP servers in `run_effects`.
pub(crate) fn emit_server_effect_arms(
    out: &mut String,
    ir: &UiIr,
    root: &str,
    str_actions: &[(&str, String, &str, String)],
) {
    for (idx, srv) in ir.servers.iter().enumerate() {
        let sb = srv.to_binding_spec(idx);
        for bfn in sb.fns.values() {
            let v = sb.variant_name(&bfn.name);
            let fnames: Vec<&str> = bfn.params.iter().map(|p| p.name.as_str()).collect();
            let is_blocking = matches!(bfn.name.as_str(), "definition" | "symbols");
            let returns_val = bfn.returns.is_some();
            let has_cb = returns_val && !str_actions.is_empty();
            let cb_pat = if has_cb { "then, fail: _" } else { "then: _, fail: _" };
            let pat = if fnames.is_empty() {
                cb_pat.to_string()
            } else {
                format!("{}, {cb_pat}", fnames.join(", "))
            };
            let call_expr = format!("super::{}", bfn.rust);
            let _ = writeln!(out, "            Effect::{v} {{ {pat} }} => {{");

            if is_blocking {
                let this_pat = if has_cb { "this" } else { "_this" };
                let cx_mut = if has_cb { "mut " } else { "" };
                let _ = writeln!(
                    out,
                    "                cx.spawn(move |{this_pat}: gpui::WeakEntity<super::views::{root}View>, cx: &mut gpui::AsyncApp| {{"
                );
                let _ = writeln!(out, "                    let {cx_mut}cx = cx.clone();");
                let _ = writeln!(out, "                    async move {{");
                if has_cb {
                    let _ = writeln!(out, "                        let __res = cx.background_executor().spawn(async move {{");
                    emit_str_param_borrows(out, "                            ", &bfn.params);
                    let _ = writeln!(out, "                            {call_expr}");
                    let _ = writeln!(out, "                        }}).await;");
                    let _ = writeln!(out, "                        let _ = this.update(&mut cx, |view, cx| {{");
                    emit_callback_match(out, "                            ", "then", "__res", str_actions);
                    let _ = writeln!(out, "                        }});");
                } else {
                    let _ = writeln!(out, "                        let _ = cx.background_executor().spawn(async move {{");
                    emit_str_param_borrows(out, "                            ", &bfn.params);
                    let _ = writeln!(out, "                            {call_expr}");
                    let _ = writeln!(out, "                        }}).await;");
                }
                let _ = writeln!(out, "                    }}");
                let _ = writeln!(out, "                }}).detach();");
            } else {
                emit_str_param_borrows(out, "                ", &bfn.params);
                if has_cb {
                    let _ = writeln!(out, "                let __res = {call_expr};");
                    emit_callback_match(out, "                ", "then", "__res", str_actions);
                } else if returns_val {
                    let _ = writeln!(out, "                let _ = {call_expr};");
                } else {
                    let _ = writeln!(out, "                {call_expr};");
                }
            }
            let _ = writeln!(out, "            }}");
        }
    }
}

fn emit_str_param_borrows(out: &mut String, indent: &str, params: &[crate::bindings::BindingParam]) {
    for p in params {
        if p.ty == BindingTy::String {
            let _ = writeln!(out, "{indent}let {}: &str = {}.as_str();", p.name, p.name);
        }
    }
}
