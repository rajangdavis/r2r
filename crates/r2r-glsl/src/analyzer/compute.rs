use super::*;
use crate::ir::{AssignOp, CallKind, Expr, ExprKind, Stmt, StorageSpec, VarKind};
use crate::reader::RawExpr;
use crate::types::Target;

const MAX_WORKGROUP_INVOCATIONS: u32 = 1024;

impl<'a> Analyzer<'a> {
    pub(super) fn validate_compute_decls(&mut self) -> Result<Vec<StorageSpec>, CompileError> {
        if let Some(comp) = &self.raw.compute {
            if let Some(v) = &self.raw.vertex {
                return Err(self.raw.bad(&v.loc, "E-GLSL-STAGE", "compute shader cannot declare a `vertex` stage"));
            }
            if let Some(f) = &self.raw.fragment {
                return Err(self.raw.bad(&f.loc, "E-GLSL-STAGE", "compute shader cannot declare a `fragment` stage"));
            }
            if let Some(vloc) = self.raw.varying_locs.first() {
                return Err(self.raw.bad(vloc, "E-GLSL-STAGE", "compute shader cannot declare `varying` variables"));
            }
            for t in &self.raw.targets {
                if !matches!(t, Target::Wgsl | Target::Msl) {
                    return Err(self.raw.bad(&comp.loc, "E-GLSL-TARGET", format!("compute shaders do not support target `:{}` (supported: `:wgsl`, `:msl`)", t.as_str())));
                }
            }
            let [wx, wy, wz] = comp.workgroup_size;
            let total = wx.checked_mul(wy).and_then(|v| v.checked_mul(wz));
            if wx == 0 || wy == 0 || wz == 0 || total.is_none_or(|n| n > MAX_WORKGROUP_INVOCATIONS) {
                return Err(self.raw.bad(&comp.loc, "E-GLSL-COMPUTE", format!("invalid `workgroup_size` [{wx}, {wy}, {wz}]: each dim >= 1 and x * y * z <= {MAX_WORKGROUP_INVOCATIONS}")));
            }
        } else {
            if let Some(st) = self.raw.storages.first() {
                return Err(self.raw.bad(&st.loc, "E-GLSL-STAGE", "`storage` declarations require a `compute` stage"));
            }
            if let Some(wloc) = self.raw.workgroup_locs.first() {
                return Err(self.raw.bad(wloc, "E-GLSL-STAGE", "`workgroup` declarations require a `compute` stage"));
            }
            if self.raw.targets.contains(&Target::Msl) {
                return Err(self.raw.bad(&self.raw.root_loc, "E-GLSL-TARGET", "target `:msl` currently supports `compute` shaders only"));
            }
            return Ok(Vec::new());
        }
        let mut used_names: BTreeSet<String> = self.uniforms.keys().chain(self.varyings.keys()).chain(self.consts.keys()).chain(self.structs.keys()).chain(self.fns.keys()).cloned().collect();
        for st in &self.raw.storages {
            if !used_names.insert(st.name.clone()) {
                return Err(self.raw.bad(&st.loc, "E-GLSL-DUP", format!("name `{}` already declared", st.name)));
            }
            if super::sksl::contains_shader(&st.ty) {
                return Err(self.raw.bad(&st.loc, "E-GLSL-TYPE", format!("type `image`/`shader` is not allowed on `storage :{}`", st.name)));
            }
            if self.contains_bool_type(&st.ty) || !st.ty.is_valid(&self.structs, false) {
                return Err(self.raw.bad(&st.loc, "E-GLSL-TYPE", format!("invalid storage type `{}` on `storage :{}`", st.ty, st.name)));
            }
        }
        for (wg, wloc) in self.raw.workgroups.iter().zip(&self.raw.workgroup_locs) {
            if !used_names.insert(wg.name.clone()) {
                return Err(self.raw.bad(wloc, "E-GLSL-DUP", format!("name `{}` already declared", wg.name)));
            }
            if super::sksl::contains_shader(&wg.ty) {
                return Err(self.raw.bad(wloc, "E-GLSL-TYPE", format!("type `image`/`shader` is not allowed on `workgroup :{}`", wg.name)));
            }
            if wg.ty.contains_runtime_array() {
                return Err(self.raw.bad(wloc, "E-GLSL-TYPE", format!("runtime-sized `array(...)` is only allowed on `storage` declarations, not `workgroup :{}`", wg.name)));
            }
            if !wg.ty.is_valid(&self.structs, false) {
                return Err(self.raw.bad(wloc, "E-GLSL-TYPE", format!("unknown type `{}` on `workgroup :{}`", wg.ty, wg.name)));
            }
            self.workgroups.insert(wg.name.clone(), wg.clone());
        }
        let mut used_bindings: BTreeSet<(u32, u32)> = BTreeSet::new();
        let has_uniforms = !self.raw.uniforms.is_empty();
        if has_uniforms { used_bindings.insert((0, 0)); }
        for st in &self.raw.storages {
            if let Some(b) = st.binding {
                if has_uniforms && st.group == 0 && b == 0 {
                    return Err(self.raw.bad(&st.loc, "E-GLSL-BINDING", format!("storage `{}` binding (group 0, binding 0) collides with uniform buffer", st.name)));
                }
                if !used_bindings.insert((st.group, b)) {
                    return Err(self.raw.bad(&st.loc, "E-GLSL-BINDING", format!("duplicate storage binding (group {}, binding {}) on `{}`", st.group, b, st.name)));
                }
            }
        }
        let mut resolved = Vec::with_capacity(self.raw.storages.len());
        for st in &self.raw.storages {
            let binding = match st.binding {
                Some(b) => b,
                None => {
                    let mut next = 0u32;
                    while used_bindings.contains(&(st.group, next)) {
                        next = next.checked_add(1).ok_or_else(|| self.raw.bad(&st.loc, "E-GLSL-BINDING", format!("storage binding overflow on group {}", st.group)))?;
                    }
                    used_bindings.insert((st.group, next));
                    next
                }
            };
            let spec = StorageSpec { name: st.name.clone(), ty: st.ty.clone(), access: st.access, group: st.group, binding, line: st.line };
            self.storages.insert(spec.name.clone(), spec.clone());
            resolved.push(spec);
        }
        Ok(resolved)
    }

    pub(super) fn try_resolve_compute_ident(&self, loc: &RawLoc, name: &str) -> Option<Result<Expr, CompileError>> {
        if let Some(st) = self.storages.get(name) {
            if self.stage == Stage::Compute {
                return Some(Ok(Expr::new(st.ty.clone(), ExprKind::Var { name: name.to_string(), kind: VarKind::Storage })));
            }
            let code = if self.stage == Stage::Const { "E-GLSL-CONST" } else { "E-GLSL-STAGE" };
            return Some(Err(self.raw.bad(loc, code, format!("storage `{name}` cannot be accessed directly in {}; pass values as parameters", self.stage.as_str()))));
        }
        if let Some(wg) = self.workgroups.get(name) {
            if self.stage == Stage::Compute {
                return Some(Ok(Expr::new(wg.ty.clone(), ExprKind::Var { name: name.to_string(), kind: VarKind::Workgroup })));
            }
            let code = if self.stage == Stage::Const { "E-GLSL-CONST" } else { "E-GLSL-STAGE" };
            return Some(Err(self.raw.bad(loc, code, format!("workgroup `{name}` cannot be accessed directly in {}; pass values as parameters", self.stage.as_str()))));
        }
        None
    }

    pub(super) fn try_resolve_bare_compute_call(&self, loc: &RawLoc, name: &str) -> Option<Result<Expr, CompileError>> {
        if self.storages.contains_key(name) || self.workgroups.contains_key(name) {
            return self.try_resolve_compute_ident(loc, name);
        }
        let canon = canonical_builtin(name);
        if matches!(canon, "workgroup_barrier" | "storage_barrier") {
            return Some(self.analyze_barrier_call(loc, canon, &[]));
        }
        None
    }

    pub(super) fn resolve_compute_stage_builtin(&self, loc: &RawLoc, raw_name: &str, canon: &str) -> Result<Expr, CompileError> {
        match canon {
            "global_invocation_id" | "local_invocation_id" | "workgroup_id" | "num_workgroups" => {
                Ok(Expr::new(GlslType::UVec3, ExprKind::Var { name: canon.to_string(), kind: VarKind::Builtin }))
            }
            "local_invocation_index" => Ok(Expr::new(GlslType::Uint, ExprKind::Var { name: "local_invocation_index".to_string(), kind: VarKind::Builtin })),
            _ => Err(self.raw.bad(loc, "E-GLSL-STAGE", format!("stage builtin `{raw_name}` is not available in compute; pass it as a parameter"))),
        }
    }

    pub(super) fn check_runtime_array_index(&self, idx_loc: &RawLoc, recv_ty: &GlslType, elem: &GlslType, const_idx: Option<i64>) -> Result<GlslType, CompileError> {
        if let Some(i) = const_idx {
            if i < 0 {
                return Err(self.raw.bad(idx_loc, "E-GLSL-INDEX-OOB", format!("array index {i} out of bounds for `{recv_ty}`")));
            }
        }
        Ok(elem.clone())
    }

    pub(super) fn try_analyze_compute_builtin(&mut self, loc: &RawLoc, name: &str, args: &[RawExpr]) -> Option<Result<Expr, CompileError>> {
        if matches!(name, "workgroup_barrier" | "storage_barrier") {
            return Some(self.analyze_barrier_call(loc, name, args));
        }
        if name == "array_length" {
            return Some(self.analyze_array_length_call(loc, args));
        }
        None
    }

    pub(super) fn analyze_barrier_call(&self, loc: &RawLoc, name: &str, args: &[RawExpr]) -> Result<Expr, CompileError> {
        if self.stage != Stage::Compute {
            return Err(self.raw.bad(loc, "E-GLSL-STAGE", format!("`{name}()` is only valid in `compute` stage, not in `{}`", self.stage.as_str())));
        }
        self.expect_arity(loc, name, args.len(), 0)?;
        Ok(Expr::new(GlslType::Void, ExprKind::Call { name: name.to_string(), args: Vec::new(), kind: CallKind::Builtin }))
    }

    pub(super) fn analyze_array_length_call(&mut self, loc: &RawLoc, args: &[RawExpr]) -> Result<Expr, CompileError> {
        if self.stage != Stage::Compute {
            return Err(self.raw.bad(loc, "E-GLSL-STAGE", format!("`array_length()` is only valid in `compute` stage, not in `{}`", self.stage.as_str())));
        }
        self.expect_arity(loc, "array_length", args.len(), 1)?;
        let arg_ir = self.analyze_expr(&args[0])?;
        if !matches!(&arg_ir.kind, ExprKind::Var { kind: VarKind::Storage, .. }) || !arg_ir.ty.is_runtime_array() {
            return Err(self.raw.bad(args[0].loc(), "E-GLSL-TYPE-MISMATCH", format!("`array_length()` expects a runtime-sized `storage` buffer (`array(T)`), got `{}`", arg_ir.ty)));
        }
        Ok(Expr::new(GlslType::Uint, ExprKind::Call { name: "array_length".to_string(), args: vec![arg_ir], kind: CallKind::Builtin }))
    }

    pub(super) fn try_resolve_assignable_compute_var(&self, loc: &RawLoc, name: &str) -> Option<Result<Expr, CompileError>> {
        if let Some(st) = self.storages.get(name) {
            if self.stage != Stage::Compute {
                return Some(Err(self.raw.bad(loc, "E-GLSL-STAGE", format!("storage `{name}` cannot be accessed directly in {}", self.stage.as_str()))));
            }
            if st.access != StorageAccess::ReadWrite {
                return Some(Err(self.raw.bad(loc, "E-GLSL-IMMUTABLE", format!("cannot write to read-only storage buffer `{name}`"))));
            }
            if st.ty.is_runtime_array() {
                return Some(Err(self.raw.bad(loc, "E-GLSL-IMMUTABLE", format!("cannot overwrite entire runtime-sized storage buffer `{name}`"))));
            }
            return Some(Ok(Expr::new(st.ty.clone(), ExprKind::Var { name: name.to_string(), kind: VarKind::Storage })));
        }
        if let Some(wg) = self.workgroups.get(name) {
            if self.stage != Stage::Compute {
                return Some(Err(self.raw.bad(loc, "E-GLSL-STAGE", format!("workgroup `{name}` cannot be accessed directly in {}", self.stage.as_str()))));
            }
            return Some(Ok(Expr::new(wg.ty.clone(), ExprKind::Var { name: name.to_string(), kind: VarKind::Workgroup })));
        }
        None
    }

    pub(super) fn try_analyze_compute_local_write(&self, name: &str, value: &RawExpr, val_ir: &Expr, loc: &RawLoc) -> Option<Result<Stmt, CompileError>> {
        let target = match self.try_resolve_assignable_compute_var(loc, name)? {
            Ok(t) => t,
            Err(e) => return Some(Err(e)),
        };
        if let Err(e) = self.check_type_match(value, value.loc(), &target.ty, &val_ir.ty, &format!("assignment to `{name}`")) {
            return Some(Err(e));
        }
        Some(Ok(Stmt::Assign { target, op: AssignOp::Assign, value: val_ir.clone() }))
    }

    pub(super) fn ensure_mutable_compute_lvalue(&self, loc: &RawLoc, name: &str, kind: VarKind) -> Result<(), CompileError> {
        if self.stage != Stage::Compute {
            return Err(self.raw.bad(loc, "E-GLSL-IMMUTABLE", format!("cannot mutate `{name}` outside compute stage")));
        }
        if kind == VarKind::Workgroup {
            return Ok(());
        }
        if self.storages.get(name).is_some_and(|s| s.access == StorageAccess::ReadWrite) {
            return Ok(());
        }
        Err(self.raw.bad(loc, "E-GLSL-IMMUTABLE", format!("cannot write to read-only storage buffer `{name}`")))
    }

    fn contains_bool_type(&self, ty: &GlslType) -> bool {
        match ty {
            t if t.is_bool_like() => true,
            GlslType::Array(elem, _) | GlslType::RuntimeArray(elem) => self.contains_bool_type(elem),
            GlslType::Struct(name) => self
                .structs
                .get(name)
                .is_some_and(|st| st.fields.iter().any(|f| self.contains_bool_type(&f.ty))),
            _ => false,
        }
    }

    pub(super) fn check_compute_forbidden_calls(&self) -> Result<(), CompileError> {
        for (loc, fn_name) in &self.compute_calls {
            if self.fn_uses_discard.contains(fn_name) {
                return Err(self.raw.bad(loc, "E-GLSL-STAGE", format!("function `{fn_name}` uses `discard` and cannot be called in compute stage")));
            }
            if self.fn_uses_deriv.contains(fn_name) {
                return Err(self.raw.bad(loc, "E-GLSL-DERIV-CONTROL", format!("function `{fn_name}` uses screen-space derivatives (dFdx/dFdy/fwidth) and cannot be called in compute stage")));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{compile, GlslType, StorageAccess, Target};

    #[test]
    fn compiles_full_compute_shader_with_auto_bindings() {
        let src = r#"
shader "vec_add" do
  target :wgsl, :msl
  uniform :u_scale, :float
  storage :inp, array(:float), access: :read
  storage :out, array(:float), access: :read_write
  workgroup :tile, array(:float, 64)
  fn :mul_add, a: :float, b: :float, returns: :float do a * b end
  compute workgroup_size: [64, 1, 1] do
    idx = global_invocation_id.x
    lid = local_invocation_index
    n = array_length(inp)
    if idx < n
      tile[lid] = mul_add(inp[idx], u_scale)
      workgroup_barrier()
      storage_barrier()
      out[idx] = tile[lid] + float(workgroup_id.x + num_workgroups.x + local_invocation_id.x)
    end
  end
end"#;
        let ir = compile("vec_add.rbst", src).expect("compute shader should compile");
        assert!(ir.is_compute());
        assert_eq!(ir.targets, vec![Target::Wgsl, Target::Msl]);
        assert_eq!((ir.storages[0].binding, ir.storages[0].access), (1, StorageAccess::Read));
        assert_eq!(ir.storages[0].ty, GlslType::RuntimeArray(Box::new(GlslType::Float)));
        assert_eq!((ir.storages[1].binding, ir.storages[1].access), (2, StorageAccess::ReadWrite));
        assert_eq!(ir.workgroups.len(), 1);
        assert_eq!(ir.compute.as_ref().unwrap().workgroup_size, [64, 1, 1]);
    }

    #[test]
    fn defaults_compute_target_to_wgsl_and_binding_zero_without_uniforms() {
        let src = r#"shader "fill" do
  storage :dst, array(:uint), access: :read_write
  compute workgroup_size: 32 do
    i = global_id.x
    if i < arrayLength(dst) then dst[i] = local_id.x end
  end
end"#;
        let ir = compile("fill.rbst", src).expect("should compile");
        assert_eq!(ir.targets, vec![Target::Wgsl]);
        assert_eq!(ir.storages[0].binding, 0);
        assert_eq!(ir.compute.as_ref().unwrap().workgroup_size, [32, 1, 1]);
    }

    #[test]
    fn rejects_invalid_compute_constructs() {
        let cases = [
            ("E-GLSL-IMMUTABLE", r#"shader "ro" do storage :a, array(:float), access: :read; compute workgroup_size: [1] do a[0] = 1.0 end end"#),
            ("E-GLSL-BINDING", r#"shader "col" do uniform :u, :float; storage :a, array(:float), binding: 0; compute workgroup_size: [1] do end end"#),
            ("E-GLSL-BINDING", r#"shader "dup" do storage :a, array(:float), binding: 1; storage :b, array(:float), binding: 1; compute workgroup_size: [1] do end end"#),
            ("E-GLSL-TARGET", r#"shader "badt" do target :glsl_es300; compute workgroup_size: [1] do end end"#),
            ("E-GLSL-TARGET", r#"shader "mslgfx" do target :msl; fragment do vec4(1.0) end end"#),
            ("E-GLSL-STAGE", r#"shader "mix" do fragment do vec4(1.0) end; compute workgroup_size: [1] do end end"#),
            ("E-GLSL-STAGE", r#"shader "stgfx" do storage :a, array(:float); fragment do vec4(1.0) end end"#),
            ("E-GLSL-COMPUTE", r#"shader "big" do compute workgroup_size: [32, 32, 2] do end end"#),
            ("E-GLSL-TYPE", r#"shader "wg_rt" do workgroup :w, array(:float); compute workgroup_size: [1] do end end"#),
            ("E-GLSL-TYPE", r#"shader "st_rt" do struct :S do field :x, array(:float) end; compute workgroup_size: [1] do end end"#),
            ("E-GLSL-INDEX-OOB", r#"shader "neg" do storage :a, array(:float); compute workgroup_size: [1] do x = a[-1] end end"#),
            ("E-GLSL-STAGE", r#"shader "disc" do compute workgroup_size: [1] do discard end end"#),
            ("E-GLSL-STAGE", r#"shader "fndisc" do fn :kill do discard end; compute workgroup_size: [1] do kill() end end"#),
            ("E-GLSL-DERIV-CONTROL", r#"shader "df" do compute workgroup_size: [1] do x = dFdx(1.0) end end"#),
            ("E-GLSL-STAGE", r#"shader "fn_st" do storage :a, array(:float); fn :f, returns: :float do a[0] end; compute workgroup_size: [1] do end end"#),
            ("E-GLSL-TYPE-MISMATCH", r#"shader "al" do workgroup :w, array(:float, 4); compute workgroup_size: [1] do n = array_length(w) end end"#),
            ("E-GLSL-STAGE", r#"shader "bar" do fragment do workgroup_barrier(); vec4(1.0) end end"#),
        ];
        for (expected_code, src) in cases {
            let err = compile("bad.rbst", src).expect_err(&format!("expected {expected_code} for: {src}"));
            assert!(err.to_string().contains(expected_code), "expected {expected_code}, got: {err}");
        }
    }
}
