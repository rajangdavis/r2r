use super::*;
use crate::ir::{ConstSpec, FnSpec, Stmt};
use crate::reader::RawStmt;

impl<'a> Analyzer<'a> {
    pub(super) fn index_declarations(&mut self) -> Result<(), CompileError> {
        let mut global_vars = BTreeSet::new();
        for (s, loc) in self.raw.structs.iter().zip(&self.raw.struct_locs) {
            if GlslType::is_builtin_name(&s.name) {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-DUP",
                    format!("struct name `{}` conflicts with built-in type", s.name),
                ));
            }
            self.structs.insert(s.name.clone(), s.clone());
        }
        for (u, loc) in self.raw.uniforms.iter().zip(&self.raw.uniform_locs) {
            if !global_vars.insert(u.name.clone()) {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-DUP",
                    format!("name `{}` already declared", u.name),
                ));
            }
            self.uniforms.insert(u.name.clone(), u.clone());
        }
        for (v, loc) in self.raw.varyings.iter().zip(&self.raw.varying_locs) {
            if !global_vars.insert(v.name.clone()) {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-DUP",
                    format!("name `{}` already declared", v.name),
                ));
            }
            self.varyings.insert(v.name.clone(), v.clone());
        }
        for c in &self.raw.consts {
            if !global_vars.insert(c.name.clone()) {
                return Err(self.raw.bad(
                    &c.loc,
                    "E-GLSL-DUP",
                    format!("name `{}` already declared", c.name),
                ));
            }
            self.consts.insert(c.name.clone(), c);
        }
        for f in &self.raw.fns {
            if self.structs.contains_key(&f.name)
                || is_all_builtin_name(&f.name)
                || f.name == "discard"
            {
                return Err(self.raw.bad(
                    &f.loc,
                    "E-GLSL-DUP",
                    format!(
                        "function name `{}` conflicts with built-in or struct",
                        f.name
                    ),
                ));
            }
            self.fns.insert(f.name.clone(), f);
        }
        Ok(())
    }

    pub(super) fn validate_structs(&self) -> Result<(), CompileError> {
        for (idx, s) in self.raw.structs.iter().enumerate() {
            let flocs = &self.raw.struct_field_locs[idx];
            for (f, floc) in s.fields.iter().zip(flocs) {
                if super::sksl::contains_shader(&f.ty) {
                    return Err(self.raw.bad(
                        floc,
                        "E-GLSL-TYPE",
                        format!("type `image`/`shader` is only allowed on `uniform` declarations (not struct field `{}.{}`)", s.name, f.name),
                    ));
                }
                if f.ty.contains_runtime_array() {
                    return Err(self.raw.bad(
                        floc,
                        "E-GLSL-TYPE",
                        format!("runtime-sized `array(...)` is only allowed on `storage` declarations (not struct field `{}.{}`)", s.name, f.name),
                    ));
                }
                if !f.ty.is_valid(&self.structs, false) {
                    return Err(self.raw.bad(
                        floc,
                        "E-GLSL-TYPE",
                        format!(
                            "unknown type `{}` on field `{}.{}`",
                            f.ty, s.name, f.name
                        ),
                    ));
                }
            }
        }
        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        for (s, loc) in self.raw.structs.iter().zip(&self.raw.struct_locs) {
            self.dfs_struct_cycle(&s.name, loc, &mut visiting, &mut visited)?;
        }
        Ok(())
    }

    pub(super) fn dfs_struct_cycle(
        &self,
        name: &str,
        loc: &RawLoc,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
    ) -> Result<(), CompileError> {
        if visited.contains(name) {
            return Ok(());
        }
        if visiting.contains(name) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE",
                format!("cyclic struct definition involving `{name}`"),
            ));
        }
        visiting.insert(name.to_string());
        if let Some(s) = self.structs.get(name) {
            for f in &s.fields {
                let mut elem = &f.ty;
                while let GlslType::Array(inner, _) = elem {
                    elem = inner;
                }
                if let GlslType::Struct(sname) = elem {
                    if self.structs.contains_key(sname) {
                        self.dfs_struct_cycle(sname, loc, visiting, visited)?;
                    }
                }
            }
        }
        visiting.remove(name);
        visited.insert(name.to_string());
        Ok(())
    }

    pub(super) fn validate_fn_signatures(&self) -> Result<(), CompileError> {
        for f in &self.raw.fns {
            if super::sksl::contains_shader(&f.return_type) {
                return Err(self.raw.bad(
                    &f.loc,
                    "E-GLSL-TYPE",
                    format!("type `image`/`shader` is only allowed on `uniform` declarations (not return type of `fn :{}`)", f.name),
                ));
            }
            if f.return_type.contains_runtime_array() {
                return Err(self.raw.bad(
                    &f.loc,
                    "E-GLSL-TYPE",
                    format!("runtime-sized `array(...)` is only allowed on `storage` declarations (not return type of `fn :{}`)", f.name),
                ));
            }
            if !f.return_type.is_valid(&self.structs, true) {
                return Err(self.raw.bad(
                    &f.loc,
                    "E-GLSL-TYPE",
                    format!(
                        "unknown return type `{}` on `fn :{}`",
                        f.return_type, f.name
                    ),
                ));
            }
            for (p, ploc) in f.params.iter().zip(&f.param_locs) {
                if super::sksl::contains_shader(&p.ty) {
                    return Err(self.raw.bad(
                        ploc,
                        "E-GLSL-TYPE",
                        format!("type `image`/`shader` is only allowed on `uniform` declarations (not parameter `{}({}:)`)", f.name, p.name),
                    ));
                }
                if p.ty.contains_runtime_array() {
                    return Err(self.raw.bad(
                        ploc,
                        "E-GLSL-TYPE",
                        format!("runtime-sized `array(...)` is only allowed on `storage` declarations (not parameter `{}({}:)`)", f.name, p.name),
                    ));
                }
                if !p.ty.is_valid(&self.structs, false) {
                    return Err(self.raw.bad(
                        ploc,
                        "E-GLSL-TYPE",
                        format!(
                            "unknown parameter type `{}` on `{}({}:)`",
                            p.ty, f.name, p.name
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    pub(super) fn analyze_consts(&mut self) -> Result<Vec<ConstSpec>, CompileError> {
        self.stage = Stage::Const;
        self.current_fn = None;
        self.expected_return = None;
        self.scopes = vec![BTreeMap::new()];
        self.loop_depth = 0;
        self.non_uniform_depth = 0;
        self.post_non_uniform_discard = false;
        self.visible_consts.clear();

        let raw = self.raw;
        let mut out = Vec::with_capacity(raw.consts.len());
        for c in &raw.consts {
            if super::sksl::contains_shader(&c.ty) {
                return Err(self.raw.bad(
                    &c.loc,
                    "E-GLSL-TYPE",
                    format!("type `image`/`shader` is only allowed on `uniform` declarations (not `const :{}`)", c.name),
                ));
            }
            if c.ty.contains_runtime_array() {
                return Err(self.raw.bad(
                    &c.loc,
                    "E-GLSL-TYPE",
                    format!("runtime-sized `array(...)` is only allowed on `storage` declarations (not `const :{}`)", c.name),
                ));
            }
            if !c.ty.is_valid(&self.structs, false) {
                return Err(self.raw.bad(
                    &c.loc,
                    "E-GLSL-TYPE",
                    format!("unknown type `{}` on const `{}`", c.ty, c.name),
                ));
            }
            let expr_ir = self.analyze_expr(&c.expr)?;
            self.check_type_match(
                &c.expr,
                &c.expr_loc,
                &c.ty,
                &expr_ir.ty,
                &format!("const `{}`", c.name),
            )?;
            if let Some(val) = self.const_eval(&expr_ir) {
                self.const_values.insert(c.name.clone(), val);
            }
            self.visible_consts.insert(c.name.clone(), c);
            out.push(ConstSpec {
                name: c.name.clone(),
                ty: c.ty.clone(),
                expr: expr_ir,
                line: c.loc.span.line,
            });
        }
        Ok(out)
    }

    pub(super) fn analyze_fns(&mut self) -> Result<Vec<FnSpec>, CompileError> {
        self.visible_consts = self.consts.clone();
        let raw = self.raw;
        let mut out = Vec::with_capacity(raw.fns.len());
        for f in &raw.fns {
            self.stage = Stage::Fn;
            self.current_fn = Some(f.name.clone());
            self.expected_return = Some(f.return_type.clone());
            self.loop_depth = 0;
            self.non_uniform_depth = 0;
            self.post_non_uniform_discard = false;
            let mut param_scope = BTreeMap::new();
            for p in &f.params {
                param_scope.insert(
                    p.name.clone(),
                    ScopeVar {
                        kind: if p.inout {
                            VarKind::InoutParam
                        } else {
                            VarKind::Param
                        },
                        ty: p.ty.clone(),
                        positivity: Positivity::Unknown,
                        uniform: false,
                        mutated: false,
                    },
                );
            }
            self.scopes = vec![param_scope];
            let body = self.analyze_body(&f.body, &f.loc, f.return_type != GlslType::Void)?;
            out.push(FnSpec {
                name: f.name.clone(),
                params: f.params.clone(),
                return_type: f.return_type.clone(),
                body,
                line: f.loc.span.line,
            });
        }
        Ok(out)
    }

    pub(super) fn analyze_stage(
        &mut self,
        stage: Stage,
        body: &[RawStmt],
        owner_loc: &RawLoc,
        return_type: GlslType,
    ) -> Result<Vec<Stmt>, CompileError> {
        self.visible_consts = self.consts.clone();
        self.stage = stage;
        self.current_fn = None;
        let require_return = return_type != GlslType::Void;
        self.expected_return = Some(return_type);
        self.loop_depth = 0;
        self.non_uniform_depth = 0;
        self.post_non_uniform_discard = false;
        self.scopes = vec![BTreeMap::new()];
        self.analyze_body(body, owner_loc, require_return)
    }

    pub(super) fn check_recursion(&self) -> Result<(), CompileError> {
        let mut visiting = Vec::new();
        let mut visited = BTreeSet::new();
        for f in &self.raw.fns {
            self.dfs_recursion(&f.name, &mut visiting, &mut visited)?;
        }
        Ok(())
    }

    pub(super) fn dfs_recursion(
        &self,
        fn_name: &str,
        visiting: &mut Vec<String>,
        visited: &mut BTreeSet<String>,
    ) -> Result<(), CompileError> {
        if visited.contains(fn_name) {
            return Ok(());
        }
        if let Some(idx) = visiting.iter().position(|n| n == fn_name) {
            let mut cycle: Vec<&str> = visiting[idx..].iter().map(String::as_str).collect();
            cycle.push(fn_name);
            let loc = &self.fns[fn_name].loc;
            return Err(self.raw.bad(
                loc,
                "E-GLSL-RECURSION",
                format!(
                    "recursive function call detected ({}); shaders cannot recurse",
                    cycle.join(" -> ")
                ),
            ));
        }
        visiting.push(fn_name.to_string());
        if let Some(callees) = self.call_graph.get(fn_name) {
            for callee in callees {
                self.dfs_recursion(callee, visiting, visited)?;
            }
        }
        visiting.pop();
        visited.insert(fn_name.to_string());
        Ok(())
    }

    pub(super) fn propagate_deriv_usage(&mut self) {
        let mut changed = true;
        while changed {
            changed = false;
            for (caller, callees) in &self.call_graph {
                if self.fn_uses_deriv.contains(caller) {
                    continue;
                }
                if callees.iter().any(|c| self.fn_uses_deriv.contains(c)) {
                    self.fn_uses_deriv.insert(caller.clone());
                    changed = true;
                }
            }
        }
    }

    pub(super) fn propagate_discard_usage(&mut self) {
        let mut changed = true;
        while changed {
            changed = false;
            for (caller, callees) in &self.call_graph {
                if self.fn_uses_discard.contains(caller) {
                    continue;
                }
                if callees.iter().any(|c| self.fn_uses_discard.contains(c)) {
                    self.fn_uses_discard.insert(caller.clone());
                    changed = true;
                }
            }
        }
    }

    pub(super) fn check_non_uniform_deriv_calls(&self) -> Result<(), CompileError> {
        for (loc, fn_name) in &self.non_uniform_calls {
            if self.fn_uses_deriv.contains(fn_name) {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-DERIV-CONTROL",
                    format!(
                        "function `{fn_name}` uses screen-space derivatives (dFdx/dFdy/fwidth) and cannot be called inside non-uniform control flow"
                    ),
                ));
            }
        }
        for (loc, fn_name) in &self.vertex_calls {
            if self.fn_uses_deriv.contains(fn_name) {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-DERIV-CONTROL",
                    format!(
                        "function `{fn_name}` uses screen-space derivatives (dFdx/dFdy/fwidth) and cannot be called in vertex stage"
                    ),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn check_vertex_discard_calls(&self) -> Result<(), CompileError> {
        for (loc, fn_name) in &self.vertex_calls {
            if self.fn_uses_discard.contains(fn_name) {
                return Err(self.raw.bad(
                    loc,
                    "E-GLSL-DISCARD-VERTEX",
                    format!(
                        "function `{fn_name}` uses `discard` and cannot be called in vertex stage"
                    ),
                ));
            }
        }
        Ok(())
    }

    pub(super) fn is_non_uniform_control_flow(&self) -> bool {
        self.non_uniform_depth > 0 || self.post_non_uniform_discard
    }
}
