use super::*;
use crate::bindings::BindingTy;
use crate::emit::state::body_mentions_ident;
use r2r_core::types::camel_to_snake;

impl<'a> Compiler<'a> {
    pub(super) fn try_emit_call_stmt(
        &mut self,
        out: &mut String,
        call: &ruby_prism::CallNode<'_>,
        indent: usize,
    ) -> bool {
        let (pad, st) = ("    ".repeat(indent), self.env.state_var);
        let (mname, args) = (
            String::from_utf8_lossy(call.name().as_slice()).into_owned(),
            call_args(call),
        );

        if let (Some(blk), Some(recv)) = (call.block().and_then(|b| b.as_block_node()), call.receiver()) {
            let var = first_block_param(&blk).unwrap_or_else(|| "_".into());
            if mname == "times" {
                let mut body = String::new();
                self.emit_block_body(&mut body, &blk, var.clone(), ExprTy::I64, indent + 1);
                let pat = if var != "_" && !body_mentions_ident(&body, &var) { "_" } else { var.as_str() };
                let _ = writeln!(out, "{pad}for {pat} in 0..(({}) as i64) {{", self.lower_expr(&recv).0);
                out.push_str(&body);
                let _ = writeln!(out, "{pad}}}");
                return true;
            }
            if mname == "each" {
                if let Some(rng) = as_range_node(&recv) {
                    let lo = rng.left().map_or_else(|| "0i64".into(), |n| self.lower_expr(&n).0);
                    let hi = rng.right().map_or_else(|| "0i64".into(), |n| self.lower_expr(&n).0);
                    let mut body = String::new();
                    self.emit_block_body(&mut body, &blk, var.clone(), ExprTy::I64, indent + 1);
                    let pat = if var != "_" && !body_mentions_ident(&body, &var) { "_" } else { var.as_str() };
                    let _ = writeln!(out, "{pad}for {pat} in ({lo}){}({hi}) {{", if rng.is_exclude_end() { ".." } else { "..=" });
                    out.push_str(&body);
                    let _ = writeln!(out, "{pad}}}");
                    return true;
                }
                if let Some((lname, rec)) = ivar_name(&recv).and_then(|l| self.list_record(&l).map(|r| (l, r))) {
                    let mut body = String::new();
                    self.emit_block_body(&mut body, &blk, var.clone(), ExprTy::Record(rec.name.clone()), indent + 1);
                    let pat = if var != "_" && !body_mentions_ident(&body, &var) { "_" } else { var.as_str() };
                    let _ = writeln!(out, "{pad}for {pat} in {st}.{lname}.values().cloned().collect::<Vec<_>>() {{");
                    out.push_str(&body);
                    let _ = writeln!(out, "{pad}}}");
                    return true;
                }
            }
        }
        if let Some(field) = mname.strip_suffix('=') {
            if !matches!(mname.as_str(), "==" | "!=" | "<=" | ">=" | "[]=")
                && args.len() == 1
                && self.try_emit_idx_field_write(out, call.receiver(), field, None, &args[0], indent)
            {
                return true;
            }
        }
        if let Some(recv) = call.receiver() {
            if let Some((lname, rec)) = ivar_name(&recv).and_then(|l| self.list_record(&l).map(|r| (l, r))) {
                let ds = self.dirty_suffix(&lname);
                match mname.as_str() {
                    "<<" | "put" | "push" if args.len() == 1 => {
                        let kf = if rec.key.is_empty() { "id" } else { rec.key.as_str() };
                        let _ = writeln!(
                            out,
                            "{pad}{{ let __r = {}; let __k = __r.{kf}.clone(); {st}.{lname}.insert(__k, __r);{ds} }}",
                            self.lower_expr(&args[0]).0
                        );
                        return true;
                    }
                    "set" | "[]=" if args.len() == 2 => {
                        let _ = writeln!(
                            out,
                            "{pad}{{ {st}.{lname}.insert({}, {});{ds} }}",
                            self.lower_expr(&args[0]).0,
                            self.lower_expr(&args[1]).0
                        );
                        return true;
                    }
                    "delete" if args.len() == 1 => {
                        let _ = writeln!(out, "{pad}{{ {st}.{lname}.remove(&({}));{ds} }}", self.lower_expr(&args[0]).0);
                        return true;
                    }
                    "clear" => {
                        let _ = writeln!(out, "{pad}{{ {st}.{lname}.clear();{ds} }}");
                        return true;
                    }
                    _ => {}
                }
            }
            if self.env.allow_effects {
                if let Some(cr) = recv.as_constant_read_node() {
                    let mod_name = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
                    if let Some(eff) = self.try_lower_effect_expr(&mod_name, &mname, &args) {
                        let _ = writeln!(out, "{pad}{st}.effects.push({eff});");
                        return true;
                    }
                }
            }
        } else {
            if self.env.allow_effects {
                if mname == "set_appearance"
                    && args.len() == 1
                    && self.env.ir.actions.iter().all(|a| a.name != "set_appearance")
                {
                    let eff = self.lower_set_appearance_effect(&args[0]);
                    let _ = writeln!(out, "{pad}{st}.effects.push({eff});");
                    return true;
                }
                if mname == "after" && args.len() >= 2 {
                    if let Some(eff) = self.try_lower_after_effect(&args) {
                        let _ = writeln!(out, "{pad}{st}.effects.push({eff});");
                        return true;
                    }
                }
                if self.try_emit_theme_stmt(out, &mname, &args, indent) {
                    return true;
                }
            }
            if self.env.law_mode {
                let lname = self.env.law_name.unwrap_or("law");
                if mname == "assert" && !args.is_empty() {
                    let _ = writeln!(out, "{pad}assert!({}, \"assertion failed in law '{lname}'\");", self.lower_expr(&args[0]).0);
                    return true;
                }
                if mname == "assert_eq" && args.len() >= 2 {
                    let _ = writeln!(
                        out,
                        "{pad}assert_eq!({}, {}, \"assert_eq failed in law '{lname}'\");",
                        self.lower_expr(&args[0]).0,
                        self.lower_expr(&args[1]).0
                    );
                    return true;
                }
                if matches!(mname.as_str(), "send" | "dispatch") && !args.is_empty() {
                    if let Some(stmt) = as_symbol_or_string(&args[0]).and_then(|a| self.lower_action_dispatch(&a, &args[1..])) {
                        let _ = writeln!(out, "{pad}{stmt}");
                        return true;
                    }
                }
            }
            if mname == "run_command" && args.len() == 1 {
                let (n, nty) = self.lower_expr(&args[0]);
                let ns = strip_outer_parens(&coerce_expr(n, &nty, &ExprTy::String)).to_string();
                if self.env.track_dirty {
                    if !self.env.ir.state.derives.is_empty() {
                        let _ = writeln!(out, "{pad}if dirty != 0 {{ dirty |= {st}.recompute_derives_for(dirty); }}");
                    }
                    let _ = writeln!(out, "{pad}{st}.run_command(&({ns})); dirty |= {st}.dirty_mask;");
                } else {
                    let _ = writeln!(out, "{pad}{st}.run_command(&({ns}));");
                }
                return true;
            }
            if let Some(stmt) = self.lower_action_dispatch(&mname, &args) {
                let _ = writeln!(out, "{pad}{stmt}");
                return true;
            }
        }
        false
    }

    pub(super) fn bind_named_fields(&mut self, spec: &[(&str, Type)], args: &[ruby_prism::Node<'_>]) -> Vec<String> {
        let (pos_idx, kw) = split_pos_kw(args);
        spec.iter()
            .enumerate()
            .map(|(i, (name, ty))| {
                let val = kw
                    .get(*name)
                    .or_else(|| pos_idx.get(i).and_then(|&pi| args.get(pi)))
                    .map_or_else(
                        || default_value_rust(ty, None),
                        |n| {
                            let (c, t) = self.lower_expr(n);
                            strip_outer_parens(&coerce_expr(c, &t, &ExprTy::from_type(ty))).to_string()
                        },
                    );
                format!("{name}: {val}")
            })
            .collect()
    }

    fn lower_action_payload(&mut self, name: &str, args: &[ruby_prism::Node<'_>]) -> Option<String> {
        let act = self.env.ir.actions.iter().find(|a| a.name == name)?;
        let vname = act.struct_name();
        if act.params.is_empty() {
            Some(format!("Action::{vname}"))
        } else {
            let spec: Vec<(&str, Type)> = act.params.iter().map(|p| (p.name.as_str(), p.ty.clone())).collect();
            Some(format!("Action::{vname} {{ {} }}", self.bind_named_fields(&spec, args).join(", ")))
        }
    }

    fn lower_action_dispatch(&mut self, name: &str, args: &[ruby_prism::Node<'_>]) -> Option<String> {
        let payload = self.lower_action_payload(name, args)?;
        let st = self.env.state_var;
        let has_derives = !self.env.ir.state.derives.is_empty();
        Some(if self.env.track_dirty {
            if has_derives {
                format!("if dirty != 0 {{ dirty |= {st}.recompute_derives_for(dirty); }} dirty |= {st}.dispatch({payload});")
            } else {
                format!("dirty |= {st}.dispatch({payload});")
            }
        } else if has_derives && !self.env.law_mode {
            format!("let _ = {st}.recompute_derives(); let _ = {st}.dispatch({payload});")
        } else {
            format!("let _ = {st}.dispatch({payload});")
        })
    }

    fn lower_set_appearance_effect(&mut self, arg: &ruby_prism::Node<'_>) -> String {
        let (raw, ty) = self.lower_expr(arg);
        let mode = coerce_expr(raw, &ty, &ExprTy::String);
        format!("Effect::SetAppearance {{ mode: {} }}", strip_outer_parens(&mode))
    }

    fn try_lower_after_effect(&mut self, args: &[ruby_prism::Node<'_>]) -> Option<String> {
        let (ms_raw, ms_ty) = self.lower_expr(&args[0]);
        let ms = strip_outer_parens(&coerce_expr(ms_raw, &ms_ty, &ExprTy::I64)).to_string();
        let payload = if let Some(arr) = args[1].as_array_node() {
            let elems: Vec<ruby_prism::Node<'_>> = arr.elements().iter().collect();
            let name = as_symbol_or_string(elems.first()?)?;
            self.lower_action_payload(&name, &elems[1..])?
        } else {
            let name = as_symbol_or_string(&args[1])?;
            self.lower_action_payload(&name, &args[2..])?
        };
        Some(format!("Effect::After {{ delay_ms: i64::max({ms}, 0), action: {payload} }}"))
    }

    fn resolve_effect_spec(&self, mod_name: &str, op_name: &str) -> Option<(String, Vec<(String, Type)>)> {
        if let Some(b) = self.env.ir.find_binding(mod_name) {
            let bfn = b.find_fn(op_name).filter(|f| f.effect)?;
            Some((b.variant_name(op_name), bfn.params.iter().map(|p| (p.name.clone(), p.ty.to_core_type())).collect()))
        } else if let Some(cm) = self.env.ir.find_connected(mod_name) {
            let op = cm.ops.get(op_name)?;
            Some((cm.variant_name(op), op.params.iter().map(|p| (p.name.clone(), p.ty.to_core_type())).collect()))
        } else if let Some(sb) = self.server_specs.iter().find(|s| s.module_name == mod_name) {
            let bfn = sb.find_fn(op_name)?;
            Some((sb.variant_name(op_name), bfn.params.iter().map(|p| (p.name.clone(), p.ty.to_core_type())).collect()))
        } else if mod_name == "Clipboard" && op_name == "write" {
            Some(("ClipboardWrite".to_string(), vec![("text".to_string(), Type::Scalar(ScalarType::String))]))
        } else if mod_name == "Clipboard" && op_name == "read" {
            Some(("ClipboardRead".to_string(), Vec::new()))
        } else {
            None
        }
    }

    fn try_lower_effect_expr(
        &mut self,
        mod_name: &str,
        op_name: &str,
        args: &[ruby_prism::Node<'_>],
    ) -> Option<String> {
        let (_, kw) = split_pos_kw(args);
        let then_val = kw
            .get("then")
            .and_then(|n| as_symbol_or_string(n))
            .map_or_else(|| "None".into(), |s| format!("Some({})", rust_string_literal(&s)));
        let fail_val = kw
            .get("fail")
            .and_then(|n| as_symbol_or_string(n))
            .map_or_else(|| "None".into(), |s| format!("Some({})", rust_string_literal(&s)));
        let (vname, spec) = self.resolve_effect_spec(mod_name, op_name)?;
        let refs: Vec<(&str, Type)> = spec.iter().map(|(n, t)| (n.as_str(), t.clone())).collect();
        let mut parts = self.bind_named_fields(&refs, args);
        parts.push(format!("then: {then_val}"));
        parts.push(format!("fail: {fail_val}"));
        Some(format!("Effect::{vname} {{ {} }}", parts.join(", ")))
    }

    fn try_lower_sent_effect_match(
        &mut self,
        mod_name: &str,
        op_name: &str,
        args: &[ruby_prism::Node<'_>],
    ) -> Option<String> {
        let (vname, spec) = self.resolve_effect_spec(mod_name, op_name)?;
        let (pos_idx, kw) = split_pos_kw(args);
        let mut pats = Vec::new();
        let mut conds = Vec::new();
        for (i, (fname, fty)) in spec.iter().enumerate() {
            let bind = format!("__ef_{i}");
            let val = kw
                .get(fname)
                .or_else(|| pos_idx.get(i).and_then(|&pi| args.get(pi)))
                .map_or_else(
                    || default_value_rust(fty, None),
                    |n| {
                        let (c, t) = self.lower_expr(n);
                        strip_outer_parens(&coerce_expr(c, &t, &ExprTy::from_type(fty))).to_string()
                    },
                );
            pats.push(format!("{fname}: {bind}"));
            conds.push(format!("*{bind} == ({val})"));
        }
        if let Some(tn) = kw.get("then") {
            let tv = as_symbol_or_string(tn)
                .map_or_else(|| "None".into(), |s| format!("Some({})", rust_string_literal(&s)));
            pats.push("then: __ef_then".to_string());
            conds.push(format!("*__ef_then == {tv}"));
        }
        if let Some(fn_node) = kw.get("fail") {
            let fv = as_symbol_or_string(fn_node)
                .map_or_else(|| "None".into(), |s| format!("Some({})", rust_string_literal(&s)));
            pats.push("fail: __ef_fail".to_string());
            conds.push(format!("*__ef_fail == {fv}"));
        }
        pats.push("..".to_string());
        let st = self.env.state_var;
        if conds.is_empty() {
            Some(format!("{st}.effects.iter().any(|__e| matches!(__e, Effect::{vname} {{ {} }}))", pats.join(", ")))
        } else {
            Some(format!(
                "{st}.effects.iter().any(|__e| matches!(__e, Effect::{vname} {{ {} }} if {}))",
                pats.join(", "),
                conds.join(" && ")
            ))
        }
    }

    fn try_lower_sent_expr(&mut self, args: &[ruby_prism::Node<'_>]) -> Option<(String, ExprTy)> {
        let st = self.env.state_var;
        if args.len() >= 2 {
            let m = as_symbol_or_string(&args[0]).unwrap_or_default();
            let op = as_symbol_or_string(&args[1]).unwrap_or_default();
            return Some((
                format!(
                    "{st}.effects.iter().any(|e| (e.module_name() == {} || e.module_snake() == {}) && e.op_name() == {})",
                    rust_string_literal(&m),
                    rust_string_literal(&camel_to_snake(&m)),
                    rust_string_literal(&op)
                ),
                ExprTy::Bool,
            ));
        }
        if args.len() == 1 {
            let inner = args[0].as_call_node()?;
            let inner_name = String::from_utf8_lossy(inner.name().as_slice()).into_owned();
            let inner_args = call_args(&inner);
            if let Some(recv) = inner.receiver() {
                let cr = recv.as_constant_read_node()?;
                let mod_name = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
                let pred = self.try_lower_sent_effect_match(&mod_name, &inner_name, &inner_args)?;
                return Some((pred, ExprTy::Bool));
            }
            if inner_name == "set_appearance" && inner_args.len() == 1 {
                let eff = self.lower_set_appearance_effect(&inner_args[0]);
                return Some((format!("{st}.effects.contains(&{eff})"), ExprTy::Bool));
            }
            if inner_name == "after" && inner_args.len() >= 2 {
                let eff = self.try_lower_after_effect(&inner_args)?;
                return Some((format!("{st}.effects.contains(&{eff})"), ExprTy::Bool));
            }
        }
        None
    }

    pub(super) fn lower_call_expr(&mut self, call: &ruby_prism::CallNode<'_>) -> (String, ExprTy) {
        let (mname, args, st) = (
            String::from_utf8_lossy(call.name().as_slice()).into_owned(),
            call_args(call),
            self.env.state_var,
        );
        let Some(recv) = call.receiver() else {
            if args.is_empty() && call.block().is_none() {
                if let Some(ty) = self.locals.get(&mname).cloned() {
                    return (if ty.is_copy() || self.ref_locals.contains(&mname) { mname } else { format!("{mname}.clone()") }, ty);
                }
            }
            if let Some(ref_fn) = match mname.as_str() {
                "__r2r_ref_left" => Some("ref_left"),
                "__r2r_ref_top" => Some("ref_top"),
                "__r2r_ref_width" => Some("ref_width"),
                "__r2r_ref_height" => Some("ref_height"),
                _ => None,
            } {
                if let Some(name) = args.first().and_then(as_symbol_or_string) {
                    return (format!("self.{ref_fn}({})", rust_string_literal(&name)), ExprTy::F64);
                }
            }
            if self.env.law_mode && mname == "sent?" {
                if let Some(res) = self.try_lower_sent_expr(&args) {
                    return res;
                }
            }
            if args.len() == 1 && matches!(mname.as_str(), "sin" | "cos" | "sqrt") {
                let arg = self.lower_expr(&args[0]).0;
                return (format!("(({arg}) as f64).{mname}()"), ExprTy::F64);
            }
            if mname == "commands_matching" && args.len() == 1 {
                let (q, qty) = self.lower_expr(&args[0]);
                let qs = strip_outer_parens(&coerce_expr(q, &qty, &ExprTy::String)).to_string();
                return (format!("{st}.commands_matching(&({qs}))"), ExprTy::String);
            }
            if mname == "run_command" && args.len() == 1 {
                let (n, nty) = self.lower_expr(&args[0]);
                let ns = strip_outer_parens(&coerce_expr(n, &nty, &ExprTy::String)).to_string();
                return (format!("{st}.run_command(&({ns}))"), ExprTy::Unit);
            }
            if mname == "contrast" && args.len() == 2 {
                let a = self.lower_expr(&args[0]).0;
                let b = self.lower_expr(&args[1]).0;
                return (format!("crate::state::__r2r_contrast(({a}) as i64, ({b}) as i64)"), ExprTy::F64);
            }
            if let Some(res) = self.lower_theme_expr(&mname, &args) {
                return res;
            }
            if let Some(h) = self.env.ir.helpers.iter().find(|h| h.name == mname) {
                let lowered: Vec<String> = h
                    .params
                    .iter()
                    .enumerate()
                    .map(|(i, (_, pt))| {
                        let raw = args.get(i).map_or_else(
                            || default_value_rust(pt, None),
                            |a| {
                                let (c, t) = self.lower_expr(a);
                                coerce_expr(c, &t, &ExprTy::from_type(pt))
                            },
                        );
                        if matches!(pt, Type::Scalar(ScalarType::String)) { format!("&({raw})") } else { raw }
                    })
                    .collect();
                return (format!("{mname}({})", lowered.join(", ")), ExprTy::from_type(&h.return_type));
            }
            return (format!("{{ /* unsupported: {} */ () }}", self.slice(&call.location()).replace("*/", "* /")), ExprTy::Unit);
        };

        if let Some(cr) = recv.as_constant_read_node() {
            let cname = String::from_utf8_lossy(cr.name().as_slice()).into_owned();
            if mname == "new" {
                if let Some(rec) = self.records.get(cname.as_str()).copied() {
                    let spec: Vec<(&str, Type)> = rec.fields.iter().map(|f| (f.name.as_str(), f.ty.clone())).collect();
                    return (format!("{cname} {{ {} }}", self.bind_named_fields(&spec, &args).join(", ")), ExprTy::Record(cname));
                }
            }
            if let Some((b, bfn)) = self.env.ir.find_binding(&cname).and_then(|b| b.find_fn(&mname).filter(|f| !f.effect).map(|f| (b, f))) {
                let lowered: Vec<String> = bfn
                    .params
                    .iter()
                    .enumerate()
                    .map(|(i, p)| {
                        let raw = args.get(i).map_or_else(
                            || default_value_rust(&p.ty.to_core_type(), None),
                            |a| {
                                let (c, t) = self.lower_expr(a);
                                coerce_expr(c, &t, &ExprTy::from_binding(&p.ty))
                            },
                        );
                        if matches!(p.ty, BindingTy::String | BindingTy::StringList) { format!("&({raw})") } else { raw }
                    })
                    .collect();
                return (
                    format!("crate::bindings::{}::{mname}({})", camel_to_snake(&b.module_name), lowered.join(", ")),
                    bfn.returns.as_ref().map_or(ExprTy::Unit, ExprTy::from_binding),
                );
            }
        }
        if let Some((lname, rec)) = ivar_name(&recv).and_then(|l| self.list_record(&l).map(|r| (l, r))) {
            if let Some(blk) = call.block().and_then(|b| b.as_block_node()) {
                let var = first_block_param(&blk).unwrap_or_else(|| "_".into());
                let (prev, was_ref) = (self.locals.insert(var.clone(), ExprTy::Record(rec.name.clone())), self.ref_locals.insert(var.clone()));
                let raw_b = blk.body().and_then(|b| b.as_statements_node()).and_then(|s| s.body().iter().last()).map_or_else(|| "true".into(), |n| self.lower_expr(&n).0);
                let body = strip_outer_parens(&raw_b).to_string();
                if was_ref { self.ref_locals.remove(&var); }
                match prev { Some(old) => { self.locals.insert(var.clone(), old); } None => { self.locals.remove(&var); } }
                match mname.as_str() {
                    "count" => return (format!("({st}.{lname}.values().filter(|&{var}| {body}).count() as i64)"), ExprTy::I64),
                    "any?" => return (format!("{st}.{lname}.values().any(|{var}| {body})"), ExprTy::Bool),
                    "all?" => return (format!("{st}.{lname}.values().all(|{var}| {body})"), ExprTy::Bool),
                    _ => {}
                }
            }
            match mname.as_str() {
                "size" | "length" => return (format!("({st}.{lname}.len() as i64)"), ExprTy::I64),
                "empty?" => return (format!("{st}.{lname}.is_empty()"), ExprTy::Bool),
                "key?" if args.len() == 1 => return (format!("{st}.{lname}.contains_key(&({}))", self.lower_expr(&args[0]).0), ExprTy::Bool),
                "[]" if args.len() == 1 => return (format!("{st}.{lname}.get(&({})).cloned().unwrap_or_default()", self.lower_expr(&args[0]).0), ExprTy::Record(rec.name.clone())),
                "keys" => return (format!("{st}.{lname}.keys().cloned().collect::<Vec<_>>()"), ExprTy::Unknown),
                _ => {}
            }
        }
        if matches!(mname.as_str(), "count" | "size" | "length") && args.is_empty() {
            if let Some(inner) = recv.as_call_node().filter(|c| c.name().as_slice() == b"chars").and_then(|c| c.receiver()) {
                return (format!("(({}).chars().count() as i64)", self.lower_expr(&inner).0), ExprTy::I64);
            }
        }
        let (rc, rty) = self.lower_expr(&recv);
        if args.is_empty() && mname == "!" { return (format!("(!({rc}))"), ExprTy::Bool); }
        if args.is_empty() && mname == "-@" { return (format!("(-({rc}))"), rty); }
        if args.len() == 1 && matches!(mname.as_str(), "+" | "-" | "*" | "/" | "%" | "==" | "!=" | "<" | "<=" | ">" | ">=") {
            let (ac, aty) = self.lower_expr(&args[0]);
            if mname == "+" && (rty == ExprTy::String || aty == ExprTy::String) {
                return (format!("format!(\"{{}}{{}}\", {rc}, {ac})"), ExprTy::String);
            }
            let (l, r, rt) = if matches!(mname.as_str(), "==" | "!=" | "<" | "<=" | ">" | ">=") {
                if rty == ExprTy::F64 || aty == ExprTy::F64 {
                    (coerce_expr(rc, &rty, &ExprTy::F64), coerce_expr(ac, &aty, &ExprTy::F64), ExprTy::Bool)
                } else {
                    (rc, coerce_expr(ac, &aty, &rty), ExprTy::Bool)
                }
            } else if rty == ExprTy::F64 || aty == ExprTy::F64 {
                (coerce_expr(rc, &rty, &ExprTy::F64), coerce_expr(ac, &aty, &ExprTy::F64), ExprTy::F64)
            } else {
                (rc, coerce_expr(ac, &aty, &rty), rty)
            };
            return (format!("(({l}) {mname} ({r}))"), rt);
        }
        if args.is_empty() && call.block().is_none() {
            if let ExprTy::Record(ref rname) = rty {
                if let Some(f) = self.records.get(rname.as_str()).and_then(|r| r.field(&mname)) {
                    let fty = ExprTy::from_type(&f.ty);
                    let base = if rc.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') { rc.clone() } else { format!("({rc})") };
                    return (if fty.is_copy() { format!("{base}.{mname}") } else { format!("{base}.{mname}.clone()") }, fty);
                }
            }
        }
        match mname.as_str() {
            "clamp" if args.len() == 2 => {
                let ((lo, lot), (hi, hit)) = (self.lower_expr(&args[0]), self.lower_expr(&args[1]));
                (format!("({rc}).clamp({}, {})", coerce_expr(lo, &lot, &rty), coerce_expr(hi, &hit, &rty)), rty)
            }
            "abs" => (format!("({rc}).abs()"), rty),
            "min" if args.len() == 1 => { let (o, ot) = self.lower_expr(&args[0]); (format!("({rc}).min({})", coerce_expr(o, &ot, &rty)), rty) }
            "max" if args.len() == 1 => { let (o, ot) = self.lower_expr(&args[0]); (format!("({rc}).max({})", coerce_expr(o, &ot, &rty)), rty) }
            "round" if args.is_empty() => (format!("((({rc}) as f64).round() as i64)"), ExprTy::I64),
            "round" if args.len() == 1 => {
                let n = self.lower_expr(&args[0]).0;
                (format!("{{ let __p = 10f64.powi(({n}) as i32); ((({rc}) as f64) * __p).round() / __p }}"), ExprTy::F64)
            }
            "floor" if args.is_empty() => (format!("((({rc}) as f64).floor() as i64)"), ExprTy::I64),
            "ceil" if args.is_empty() => (format!("((({rc}) as f64).ceil() as i64)"), ExprTy::I64),
            "to_i" => (if rty == ExprTy::String { format!("({rc}).trim().parse::<i64>().unwrap_or(0)") } else { format!("(({rc}) as i64)") }, ExprTy::I64),
            "to_f" => (if rty == ExprTy::String { format!("({rc}).trim().parse::<f64>().unwrap_or(0.0)") } else { format!("(({rc}) as f64)") }, ExprTy::F64),
            "to_s" if args.len() == 1 => {
                let b = self.lower_expr(&args[0]).0;
                (format!("crate::state::__r2r_int_to_s(({rc}) as i64, ({b}) as i64)"), ExprTy::String)
            }
            "to_s" => (format!("({rc}).to_string()"), ExprTy::String),
            "hex" if args.is_empty() => (format!("crate::state::__r2r_hex(&({rc}))"), ExprTy::I64),
            "delete_prefix" if args.len() == 1 => (format!("crate::state::__r2r_delete_prefix(&({rc}), &({}))", self.lower_expr(&args[0]).0), ExprTy::String),
            "delete_suffix" if args.len() == 1 => (format!("crate::state::__r2r_delete_suffix(&({rc}), &({}))", self.lower_expr(&args[0]).0), ExprTy::String),
            "rjust" if !args.is_empty() => {
                let w = self.lower_expr(&args[0]).0;
                let pad = args.get(1).map_or_else(|| "\" \"".into(), |a| format!("&({})", self.lower_expr(a).0));
                (format!("crate::state::__r2r_rjust(&({rc}).to_string(), ({w}) as usize, {pad})"), ExprTy::String)
            }
            "include?" if args.len() == 1 => (format!("({rc}).contains(&*({}))", self.lower_expr(&args[0]).0), ExprTy::Bool),
            "start_with?" if args.len() == 1 => (format!("({rc}).starts_with(&*({}))", self.lower_expr(&args[0]).0), ExprTy::Bool),
            "end_with?" if args.len() == 1 => (format!("({rc}).ends_with(&*({}))", self.lower_expr(&args[0]).0), ExprTy::Bool),
            "split" if args.is_empty() => (format!("({rc}).split_whitespace().map(String::from).collect::<Vec<String>>()"), ExprTy::StringList),
            "split" if args.len() == 1 => (format!("({rc}).split(&*({})).map(String::from).collect::<Vec<String>>()", self.lower_expr(&args[0]).0), ExprTy::StringList),
            "join" if args.len() <= 1 => {
                let sep = args.first().map_or_else(|| "\"\"".into(), |a| format!("&*({})", self.lower_expr(a).0));
                (format!("({rc}).join({sep})"), ExprTy::String)
            }
            "[]" if args.len() == 1 && rty == ExprTy::StringList => {
                (format!("({rc}).get(({}) as usize).cloned().unwrap_or_default()", self.lower_expr(&args[0]).0), ExprTy::String)
            }
            "empty?" => (format!("({rc}).is_empty()"), ExprTy::Bool),
            "strip" => (format!("({rc}).trim().to_string()"), ExprTy::String),
            "upcase" => (format!("({rc}).to_uppercase()"), ExprTy::String),
            "downcase" => (format!("({rc}).to_lowercase()"), ExprTy::String),
            "size" | "length" => (if rty == ExprTy::String { format!("(({rc}).chars().count() as i64)") } else { format!("(({rc}).len() as i64)") }, ExprTy::I64),
            _ => (format!("{{ /* unsupported: {} */ () }}", self.slice(&call.location()).replace("*/", "* /")), ExprTy::Unit),
        }
    }
}
