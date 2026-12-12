use crate::connected::{merge_used_effects, UsedEffect};
use crate::expr::{ExprCompiler, ExprConfig, Local};
use crate::fragments::ParsedSources;
use crate::ir::{
    ActionSpec, EventSubSpec, KeyScope, LawParam, LawSpec, SlotKind, SlotSpec, TuiIr, Ty, ViewKind,
    ViewSpec,
};
use crate::reader::{ByteRange, ParsedAction, ParsedApp, ParsedLaw};
use crate::view_compiler::ViewCompiler;
use r2r_core::diagnostic::{CompileError, Diagnostic};
use r2r_core::prism_util::ParsedFile;
use std::collections::{BTreeMap, BTreeSet};

const DEFAULT_LAW_CASES: u32 = 32;

/// Validate and compile a single-file ParsedApp into TuiIr.
pub fn analyze<'a>(parsed: &'a ParsedFile<'a>, app: &ParsedApp<'a>) -> Result<TuiIr, CompileError> {
    Analyzer { files: std::slice::from_ref(parsed), app }.run()
}

/// Validate and compile a multi-file ParsedSources + ParsedApp into TuiIr.
pub fn analyze_sources<'a>(sources: &'a ParsedSources<'a>, app: &ParsedApp<'a>) -> Result<TuiIr, CompileError> {
    Analyzer { files: &sources.files, app }.run()
}

struct Analyzer<'a, 'b> {
    files: &'a [ParsedFile<'a>],
    app: &'b ParsedApp<'a>,
}

impl<'a, 'b> Analyzer<'a, 'b> {
    fn file(&self, idx: usize) -> &'a ParsedFile<'a> {
        &self.files[idx]
    }

    fn bad_range(&self, range: ByteRange, code: &str, message: impl Into<String>) -> CompileError {
        let pf = self.file(range.file_idx);
        Diagnostic::bad(&pf.path, pf.source, range.start, range.end, code, message, None, std::iter::empty::<&str>())
    }

    fn bad_range_suggest<I, S>(&self, range: ByteRange, code: &str, message: impl Into<String>, word: &str, candidates: I) -> CompileError
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let pf = self.file(range.file_idx);
        Diagnostic::bad(&pf.path, pf.source, range.start, range.end, code, message, Some(word), candidates)
    }

    fn run(&self) -> Result<TuiIr, CompileError> {
        self.check_collisions()?;
        self.check_lists()?;

        let mut used_effects: BTreeMap<(String, String), UsedEffect> = BTreeMap::new();
        let mut compiled_slots = Vec::with_capacity(self.app.slots.len());
        for slot in &self.app.slots {
            let slot_pf = self.file(slot.range.file_idx);
            match slot.kind {
                SlotKind::Field => {
                    let default_code = match slot.default_node.as_ref() {
                        Some(dnode) => {
                            let mut e = ExprCompiler::new(slot_pf, self.app, ExprConfig::for_default(), BTreeMap::new());
                            let code = e.typed(dnode, &slot.ty)?;
                            if !e.state_reads.is_empty() {
                                return Err(e.bad(
                                    &dnode.location(),
                                    "E-TUI-STATE",
                                    "a default must be a constant expression (cannot read state)",
                                ));
                            }
                            Some(code)
                        }
                        None => None,
                    };
                    compiled_slots.push(SlotSpec {
                        name: slot.name.clone(),
                        kind: SlotKind::Field,
                        ty: slot.ty.clone(),
                        line: slot.line,
                        is_color_token: slot.is_color_token,
                        default_code,
                        derive_code: None,
                    });
                }
                SlotKind::List => {
                    compiled_slots.push(SlotSpec {
                        name: slot.name.clone(),
                        kind: SlotKind::List,
                        ty: slot.ty.clone(),
                        line: slot.line,
                        is_color_token: false,
                        default_code: None,
                        derive_code: None,
                    });
                }
                SlotKind::Derive => {
                    let Some(body_node) = slot.derive_body.as_ref() else {
                        return Err(self.bad_range(
                            slot.range,
                            "E-TUI-DERIVE",
                            format!("derive `{}` must be a single expression", slot.name),
                        ));
                    };
                    let mut e = ExprCompiler::new(slot_pf, self.app, ExprConfig::for_derive(&slot.name), BTreeMap::new());
                    let expr_node = e.body_ref_single_expr(
                        Some(body_node),
                        &body_node.location(),
                        &format!("derive `{}`", slot.name),
                    )?;
                    let code = e.typed(&expr_node, &slot.ty)?;
                    compiled_slots.push(SlotSpec {
                        name: slot.name.clone(),
                        kind: SlotKind::Derive,
                        ty: slot.ty.clone(),
                        line: slot.line,
                        is_color_token: false,
                        default_code: None,
                        derive_code: Some(code),
                    });
                }
            }
        }

        let on_start = match self.app.on_start.as_ref() {
            Some((fidx, body)) => {
                let mut e = ExprCompiler::new(self.file(*fidx), self.app, ExprConfig::for_lifecycle(), BTreeMap::new());
                let code = e.stmts_opt(Some(body))?;
                merge_used_effects(&mut used_effects, e.used_effects);
                code
            }
            None => String::new(),
        };

        let on_tick = match self.app.on_tick.as_ref() {
            Some((fidx, body)) => {
                let mut e = ExprCompiler::new(self.file(*fidx), self.app, ExprConfig::for_lifecycle(), BTreeMap::new());
                let code = e.stmts_opt(Some(body))?;
                merge_used_effects(&mut used_effects, e.used_effects);
                code
            }
            None => String::new(),
        };

        let mut compiled_actions = Vec::with_capacity(self.app.actions.len());
        for a in &self.app.actions {
            let mut locals = BTreeMap::new();
            for p in &a.params {
                locals.insert(p.name.clone(), Local { ty: p.ty.clone(), rust: p.name.clone(), mutable: false });
            }
            let mut e = ExprCompiler::new(self.file(a.range.file_idx), self.app, ExprConfig::for_action(&a.name), locals);
            let code = e.stmts_opt(a.body.as_ref())?;
            merge_used_effects(&mut used_effects, e.used_effects);
            compiled_actions.push(ActionSpec { name: a.name.clone(), params: a.params.clone(), line: a.line, code });
        }

        self.check_action_cycles()?;
        self.check_keys()?;
        let event_subs = self.compile_event_subs()?;

        let mut compiled_views = Vec::with_capacity(self.app.views.len());
        for v in &self.app.views {
            let out = ViewCompiler::new(self.file(v.range.file_idx), self.app, v).run()?;
            compiled_views.push(ViewSpec {
                name: v.name.clone(),
                snake: v.snake.clone(),
                kind: v.kind,
                props: v.props.clone(),
                line: v.line,
                code: out.code,
                children: out.children,
            });
        }

        self.check_view_cycles(&compiled_views)?;
        let root_view = self.resolve_root_view()?;
        let compiled_laws = self.compile_laws(&mut used_effects)?;

        let keys = self.app.keys.iter().map(|k| k.binding.clone()).collect();
        let scopes = self
            .app
            .scopes
            .iter()
            .map(|sc| KeyScope {
                name: sc.name.clone(),
                modal: sc.modal,
                keys: sc.keys.iter().map(|k| k.binding.clone()).collect(),
                typed: sc.typed.as_ref().map(|t| t.binding.clone()),
                line: sc.line,
            })
            .collect();
        let typed = self.app.typed.as_ref().map(|t| t.binding.clone());

        Ok(TuiIr {
            name: self.app.name.clone(),
            version: self.app.version.clone(),
            source: self.file(0).path.clone(),
            backend: self.app.backend,
            pure_dsl: self.app.pure_dsl,
            fips_strict: self.app.fips_strict,
            pqc_strict: self.app.pqc_strict,
            tick_ms: self.app.tick_ms,
            root_view,
            models: self.app.models.clone(),
            slots: compiled_slots,
            on_start,
            on_tick,
            actions: compiled_actions,
            views: compiled_views,
            keys,
            scopes,
            typed,
            laws: compiled_laws,
            bindings: self.app.bindings.clone(),
            connected: self.app.connected.clone(),
            used_effects: used_effects.into_values().collect(),
            event_subs,
        })
    }

    /// Validate `on_event` subscriptions against connected providers and action signatures.
    fn compile_event_subs(&self) -> Result<Vec<EventSubSpec>, CompileError> {
        let mut out: Vec<EventSubSpec> = Vec::new();
        for sub in &self.app.event_subs {
            let Some(act) = self.app.action(&sub.action) else {
                let names: Vec<&str> = self.app.actions.iter().map(|a| a.name.as_str()).collect();
                return Err(self.bad_range_suggest(sub.range, "E-TUI-EVENT", format!("unknown action '{}' in `on_event call:`", sub.action), &sub.action, names));
            };
            let provider = match &sub.provider {
                None => {
                    if act.params.len() != 3 || act.params.iter().any(|p| p.ty != Ty::String) {
                        return Err(self.bad_range(sub.range, "E-TUI-EVENT", format!("`on_event call: :{}` sees every provider's stream: it must take three :string parameters (source, kind, data)", sub.action)));
                    }
                    None
                }
                Some(name) => {
                    let found = self.app.connected.iter().find(|m| m.module_name.eq_ignore_ascii_case(name) || m.provider.eq_ignore_ascii_case(name));
                    let Some(cmod) = found else {
                        let mut candidates: Vec<&str> = Vec::new();
                        for m in &self.app.connected {
                            candidates.push(m.module_name.as_str());
                            candidates.push(m.provider.as_str());
                        }
                        return Err(self.bad_range_suggest(sub.range, "E-TUI-EVENT", format!("unknown provider '{name}' in `on_event from:`: connect it in the sibling compose.rbst"), name, candidates));
                    };
                    if !cmod.has_events {
                        return Err(self.bad_range(sub.range, "E-TUI-EVENT", format!("{} does not declare `events_route:` in its compose.rbst, so it has no event stream to subscribe to", cmod.module_name)));
                    }
                    if act.params.len() != 2 || act.params.iter().any(|p| p.ty != Ty::String) {
                        return Err(self.bad_range(sub.range, "E-TUI-EVENT", format!("`on_event from: :{}, call: :{}` hands it one event: `{}` must take two :string parameters (kind, data)", cmod.module_name, sub.action, sub.action)));
                    }
                    Some(cmod.provider.clone())
                }
            };
            out.push(EventSubSpec { provider, action: sub.action.clone() });
        }
        Ok(out)
    }

    fn check_collisions(&self) -> Result<(), CompileError> {
        let slot_names: BTreeSet<&str> = self.app.slots.iter().map(|s| s.name.as_str()).collect();
        for a in &self.app.actions {
            if slot_names.contains(a.name.as_str()) {
                return Err(self.bad_range(
                    a.range,
                    "E-TUI-NAME",
                    format!("`{}` is both a state slot and an action", a.name),
                ));
            }
        }
        Ok(())
    }

    fn check_lists(&self) -> Result<(), CompileError> {
        let model_names: Vec<&str> = self.app.models.iter().map(|m| m.name.as_str()).collect();
        for slot in &self.app.slots {
            if slot.kind == SlotKind::List {
                if let Ty::List(ref mname) = slot.ty {
                    if self.app.model(mname).is_none() {
                        let r = slot.list_of_range.unwrap_or(slot.range);
                        return Err(self.bad_range_suggest(
                            r,
                            "E-TUI-STATE",
                            format!("unknown model `{mname}`"),
                            mname,
                            model_names.iter().copied(),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn check_action_cycles(&self) -> Result<(), CompileError> {
        let action_names: BTreeSet<&str> = self.app.actions.iter().map(|a| a.name.as_str()).collect();
        let mut calls: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for a in &self.app.actions {
            let mut found = BTreeSet::new();
            if let Some(body) = a.body.as_ref() {
                collect_action_calls(body, &action_names, &mut found);
            }
            calls.insert(a.name.as_str(), found.into_iter().collect());
        }

        for a in &self.app.actions {
            let mut path = vec![a.name.as_str()];
            self.dfs_action_cycle(a, a.name.as_str(), &calls, &mut path)?;
        }
        Ok(())
    }

    fn dfs_action_cycle<'c>(
        &self,
        start_action: &'c ParsedAction<'a>,
        current: &'c str,
        calls: &'c BTreeMap<&str, Vec<String>>,
        path: &mut Vec<&'c str>,
    ) -> Result<(), CompileError> {
        let Some(nexts) = calls.get(current) else {
            return Ok(());
        };
        for nxt in nexts {
            if nxt == start_action.name.as_str() {
                let mut chain: Vec<&str> = path.clone();
                chain.push(nxt.as_str());
                return Err(self.bad_range(
                    start_action.range,
                    "E-TUI-CYCLE",
                    format!(
                        "action `{}` calls itself via {}",
                        start_action.name,
                        chain.join(" -> ")
                    ),
                ));
            }
            if path.contains(&nxt.as_str()) {
                continue;
            }
            path.push(nxt.as_str());
            self.dfs_action_cycle(start_action, nxt.as_str(), calls, path)?;
            path.pop();
        }
        Ok(())
    }

    fn check_keys(&self) -> Result<(), CompileError> {
        if let Some(first_scope) = self.app.scopes.first() {
            let has_focus = self
                .app
                .slot("focus")
                .is_some_and(|s| s.kind == SlotKind::Field && s.ty == Ty::String);
            if !has_focus {
                return Err(self.bad_range(
                    first_scope.range,
                    "E-TUI-KEY",
                    format!(
                        "`keys in: :{}` requires a `:string` state field `field :focus, :string`",
                        first_scope.name
                    ),
                ));
            }
        }

        let action_names: Vec<&str> = self.app.actions.iter().map(|a| a.name.as_str()).collect();
        let all_keys = self
            .app
            .keys
            .iter()
            .chain(self.app.scopes.iter().flat_map(|sc| sc.keys.iter()));

        for k in all_keys {
            let Some(a) = self.app.action(&k.binding.action) else {
                return Err(self.bad_range_suggest(
                    k.range,
                    "E-TUI-KEY",
                    format!("unknown action `{}`", k.binding.action),
                    &k.binding.action,
                    action_names.iter().copied(),
                ));
            };
            if !a.params.is_empty() {
                return Err(self.bad_range(
                    k.range,
                    "E-TUI-KEY",
                    format!(
                        "key `{}` calls `{}`, which takes {} argument(s); key actions take none",
                        k.binding.keystroke,
                        k.binding.action,
                        a.params.len()
                    ),
                ));
            }
        }

        let all_typed = self
            .app
            .typed
            .iter()
            .chain(self.app.scopes.iter().filter_map(|sc| sc.typed.as_ref()));
        for t in all_typed {
            let Some(a) = self.app.action(&t.binding.action) else {
                return Err(self.bad_range_suggest(
                    t.range,
                    "E-TUI-KEY",
                    format!("unknown action `{}`", t.binding.action),
                    &t.binding.action,
                    action_names.iter().copied(),
                ));
            };
            let ok = a.params.len() == 1 && a.params[0].ty == Ty::String;
            if !ok {
                return Err(self.bad_range(
                    t.range,
                    "E-TUI-KEY",
                    format!(
                        "`typed :{}` must name an action taking exactly one `:string` parameter",
                        t.binding.action
                    ),
                ));
            }
        }
        Ok(())
    }

    fn check_view_cycles(&self, views: &[ViewSpec]) -> Result<(), CompileError> {
        let mut state: BTreeMap<&str, u8> = BTreeMap::new(); // 1 = active, 2 = done
        let by_name: BTreeMap<&str, &ViewSpec> =
            views.iter().map(|v| (v.name.as_str(), v)).collect();
        for v in views {
            self.dfs_view_cycle(v.name.as_str(), v.name.as_str(), &by_name, &mut state)?;
        }
        Ok(())
    }

    fn dfs_view_cycle<'c>(
        &self,
        name: &'c str,
        from: &'c str,
        by_name: &BTreeMap<&'c str, &'c ViewSpec>,
        state: &mut BTreeMap<&'c str, u8>,
    ) -> Result<(), CompileError> {
        match state.get(name).copied() {
            Some(2) => return Ok(()),
            Some(1) => {
                let range = self
                    .app
                    .view(from)
                    .map(|v| v.range)
                    .unwrap_or(self.app.app_range);
                return Err(self.bad_range(
                    range,
                    "E-TUI-VIEW",
                    format!("views contain a cycle involving `{name}`"),
                ));
            }
            _ => {}
        }
        state.insert(name, 1);
        if let Some(v) = by_name.get(name) {
            for child in &v.children {
                self.dfs_view_cycle(child.as_str(), name, by_name, state)?;
            }
        }
        state.insert(name, 2);
        Ok(())
    }

    fn resolve_root_view(&self) -> Result<String, CompileError> {
        if let Some((ref name, range)) = self.app.root_view {
            let Some(v) = self.app.view(name) else {
                let vnames: Vec<&str> = self.app.views.iter().map(|v| v.name.as_str()).collect();
                return Err(self.bad_range_suggest(
                    range,
                    "E-TUI-VIEW",
                    format!("unknown root view `{name}`"),
                    name,
                    vnames,
                ));
            };
            if v.kind != ViewKind::Plain {
                return Err(self.bad_range(
                    range,
                    "E-TUI-VIEW",
                    format!("root view `{name}` cannot require `props:`"),
                ));
            }
            return Ok(v.name.clone());
        }
        let Some(first_plain) = self.app.views.iter().find(|v| v.kind == ViewKind::Plain) else {
            return Err(self.bad_range(
                self.app.app_range,
                "E-TUI-VIEW",
                "no plain root view found (declare a view without `props:` or `root :Name`)",
            ));
        };
        Ok(first_plain.name.clone())
    }

    fn compile_laws(&self, used_effects: &mut BTreeMap<(String, String), UsedEffect>) -> Result<Vec<LawSpec>, CompileError> {
        let mut out = Vec::with_capacity(self.app.laws.len());
        for law in &self.app.laws {
            out.push(self.compile_one_law(law, used_effects)?);
        }
        Ok(out)
    }

    fn compile_one_law(&self, law: &ParsedLaw<'a>, used_effects: &mut BTreeMap<(String, String), UsedEffect>) -> Result<LawSpec, CompileError> {
        let (cases, law_params) = if let Some(ref model_name) = law.forall {
            let Some(model) = self.app.model(model_name) else {
                let mnames: Vec<&str> = self.app.models.iter().map(|m| m.name.as_str()).collect();
                return Err(self.bad_range_suggest(
                    law.forall_range.unwrap_or(law.range),
                    "E-TUI-LAW",
                    format!("`forall:` names a model; `{model_name}` is not one"),
                    model_name,
                    mnames,
                ));
            };
            let cases = match law.cases {
                Some(n) if n > 0 => u32::try_from(n).unwrap_or(u32::MAX),
                Some(_) => {
                    return Err(self.bad_range(
                        law.cases_range.unwrap_or(law.range),
                        "E-TUI-LAW",
                        "`cases:` must be > 0",
                    ));
                }
                None => DEFAULT_LAW_CASES,
            };
            if law.params.is_empty() {
                return Err(self.bad_range(
                    law.range,
                    "E-TUI-LAW",
                    format!("law `{}` with `forall: :{model_name}` needs at least one block parameter", law.name),
                ));
            }
            let fnames: Vec<&str> = model.fields.iter().map(|f| f.name.as_str()).collect();
            let mut seen = BTreeSet::new();
            let mut params = Vec::with_capacity(law.params.len());
            for (pname, prange) in &law.params {
                if !seen.insert(pname.as_str()) {
                    return Err(self.bad_range(
                        *prange,
                        "E-TUI-LAW",
                        format!("duplicate law parameter `{pname}`"),
                    ));
                }
                let Some(field) = model.field(pname) else {
                    return Err(self.bad_range_suggest(
                        *prange,
                        "E-TUI-LAW",
                        format!("`{pname}` is not a field of {model_name}"),
                        pname,
                        fnames.iter().copied(),
                    ));
                };
                params.push(LawParam {
                    name: pname.clone(),
                    ty: field.ty.clone(),
                });
            }
            (cases, params)
        } else {
            if let Some(cr) = law.cases_range {
                return Err(self.bad_range(cr, "E-TUI-LAW", "`cases:` requires `forall:`"));
            }
            if !law.params.is_empty() {
                return Err(self.bad_range(
                    law.params[0].1,
                    "E-TUI-LAW",
                    "example law takes no parameters (add `forall: :Model` for property laws)",
                ));
            }
            (1, Vec::new())
        };

        let mut initial_locals = BTreeMap::new();
        for p in &law_params {
            initial_locals.insert(
                p.name.clone(),
                Local {
                    ty: p.ty.clone(),
                    rust: p.name.clone(),
                    mutable: false,
                },
            );
        }
        let mut e = ExprCompiler::new(self.file(law.range.file_idx), self.app, ExprConfig::for_law(), initial_locals);
        let Some(body_node) = law.block.body() else {
            return Err(self.bad_range(
                law.range,
                "E-TUI-LAW",
                format!("law `{}` must end in a bool expression", law.name),
            ));
        };
        let Some(stmts_node) = body_node.as_statements_node() else {
            return Err(self.bad_range(
                law.range,
                "E-TUI-LAW",
                format!("law `{}` must end in a bool expression", law.name),
            ));
        };
        let stmts: Vec<ruby_prism::Node<'a>> = stmts_node.body().iter().collect();
        let Some(last) = stmts.last() else {
            return Err(self.bad_range(
                law.range,
                "E-TUI-LAW",
                format!("law `{}` must end in a bool expression", law.name),
            ));
        };
        if let Some(last_call) = last.as_call_node() {
            if last_call.receiver().is_none() {
                let lname = String::from_utf8_lossy(last_call.name().as_slice());
                if matches!(lname.as_ref(), "press" | "tick" | "render")
                    || self.app.action(lname.as_ref()).is_some()
                {
                    return Err(e.bad(
                        &last.location(),
                        "E-TUI-LAW",
                        format!("law `{}` must end in a bool expression", law.name),
                    ));
                }
            }
        }

        e.scan_reassigned(&body_node);
        let mut step_lines = Vec::new();
        for s in &stmts[..stmts.len() - 1] {
            step_lines.push(e.stmt(s)?);
        }
        let expr_code = e.bool_expr(last)?;
        merge_used_effects(used_effects, e.used_effects);

        let mut locals = Vec::new();
        locals.push(if e.mutated_state {
            "let mut st = State::new();".to_string()
        } else {
            "let st = State::new();".to_string()
        });
        if e.used_screen {
            if step_lines.iter().any(|l| l.contains("screen = ")) {
                locals.push("let mut screen = Screen::empty();".to_string());
                locals.push("let _ = &screen;".to_string());
            } else {
                locals.push("let screen = Screen::empty();".to_string());
            }
        }
        locals.extend(step_lines);

        Ok(LawSpec {
            name: law.name.clone(),
            line: law.line,
            forall: law.forall.clone(),
            cases,
            params: law_params,
            locals,
            expr: expr_code,
        })
    }
}

fn collect_action_calls<'a>(
    node: &ruby_prism::Node<'a>,
    action_names: &BTreeSet<&str>,
    out: &mut BTreeSet<String>,
) {
    if let Some(stmts) = node.as_statements_node() {
        for s in stmts.body().iter() {
            collect_action_calls(&s, action_names, out);
        }
        return;
    }
    if let Some(call) = node.as_call_node() {
        if call.receiver().is_none() {
            let cname = String::from_utf8_lossy(call.name().as_slice());
            if action_names.contains(cname.as_ref()) {
                out.insert(cname.into_owned());
            }
        }
        if let Some(recv) = call.receiver() {
            collect_action_calls(&recv, action_names, out);
        }
        if let Some(args) = call.arguments() {
            for a in args.arguments().iter() {
                collect_action_calls(&a, action_names, out);
            }
        }
        if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
            if let Some(body) = blk.body() {
                collect_action_calls(&body, action_names, out);
            }
        }
        return;
    }
    if let Some(if_node) = node.as_if_node() {
        collect_action_calls(&if_node.predicate(), action_names, out);
        if let Some(st) = if_node.statements() {
            for s in st.body().iter() {
                collect_action_calls(&s, action_names, out);
            }
        }
        if let Some(sub) = if_node.subsequent() {
            collect_action_calls(&sub, action_names, out);
        }
        return;
    }
    if let Some(unless_node) = node.as_unless_node() {
        collect_action_calls(&unless_node.predicate(), action_names, out);
        if let Some(st) = unless_node.statements() {
            for s in st.body().iter() {
                collect_action_calls(&s, action_names, out);
            }
        }
        if let Some(els) = unless_node.else_clause() {
            if let Some(st) = els.statements() {
                for s in st.body().iter() {
                    collect_action_calls(&s, action_names, out);
                }
            }
        }
        return;
    }
    if let Some(els) = node.as_else_node() {
        if let Some(st) = els.statements() {
            for s in st.body().iter() {
                collect_action_calls(&s, action_names, out);
            }
        }
        return;
    }
    if let Some(assign) = node.as_local_variable_write_node() {
        collect_action_calls(&assign.value(), action_names, out);
        return;
    }
    if let Some(ivar) = node.as_instance_variable_write_node() {
        collect_action_calls(&ivar.value(), action_names, out);
        return;
    }
    if let Some(parens) = node.as_parentheses_node() {
        if let Some(body) = parens.body() {
            collect_action_calls(&body, action_names, out);
        }
    }
}
