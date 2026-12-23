use super::*;
use crate::ir::{CallKind, Expr, ExprKind};
use crate::reader::RawExpr;
use crate::types::Target;

/// Returns true if `ty` is `GlslType::Shader` or an array containing it.
pub(super) fn contains_shader(ty: &GlslType) -> bool {
    match ty {
        GlslType::Shader => true,
        GlslType::Array(elem, _) | GlslType::RuntimeArray(elem) => contains_shader(elem),
        _ => false,
    }
}

impl<'a> Analyzer<'a> {
    pub(super) fn validate_sksl_targets(&self) -> Result<(), CompileError> {
        if self.raw.is_fragment {
            return Ok(());
        }
        let valid_shader_target = !self.raw.targets.is_empty()
            && (self.raw.targets.iter().all(|t| *t == Target::Sksl)
                || self.raw.targets.iter().all(|t| *t == Target::GlslEs300));
        if valid_shader_target {
            return Ok(());
        }
        for (u, loc) in self.raw.uniforms.iter().zip(&self.raw.uniform_locs) {
            if u.ty.is_shader() {
                let msg = if self.raw.targets.contains(&Target::Sksl) {
                    format!(
                        "uniform `{}` of type `image`/`shader` requires `target :sksl` only (remove `:glsl_es300`/`:wgsl`)",
                        u.name
                    )
                } else {
                    format!(
                        "uniform `{}` of type `image`/`shader` requires `target :sksl` or `target :glsl_es300`",
                        u.name
                    )
                };
                return Err(self.raw.bad(loc, "E-GLSL-SKSL-ONLY", msg));
            }
        }
        Ok(())
    }

    pub(super) fn check_assignable_local(
        &self,
        name: &str,
        loc: &RawLoc,
        ty: &GlslType,
    ) -> Result<(), CompileError> {
        if *ty == GlslType::Void {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE-MISMATCH",
                format!("cannot assign `void` expression to `{name}`"),
            ));
        }
        if contains_shader(ty) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE",
                format!(
                    "cannot assign `image`/`shader` value to local variable `{name}`; `image`/`shader` is only allowed on `uniform` declarations"
                ),
            ));
        }
        if ty.contains_runtime_array() {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE",
                format!(
                    "cannot assign runtime-sized `array(...)` buffer to local variable `{name}`"
                ),
            ));
        }
        Ok(())
    }

    pub(super) fn check_array_elem_type(
        &self,
        loc: &RawLoc,
        ty: &GlslType,
    ) -> Result<(), CompileError> {
        if *ty == GlslType::Void {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE",
                "array element type cannot be `void`",
            ));
        }
        if contains_shader(ty) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE",
                "array element type cannot be `image`/`shader`",
            ));
        }
        if ty.contains_runtime_array() {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE",
                "array element type cannot be runtime-sized `array(...)`",
            ));
        }
        Ok(())
    }

    pub(super) fn reject_sksl_bitwise(
        &self,
        loc: &RawLoc,
        feature: &str,
    ) -> Result<(), CompileError> {
        if self.raw.targets.contains(&Target::Sksl) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-SKSL-BITWISE",
                format!(
                    "{feature} is not supported when targeting `:sksl` (SkSL lacks portable integer bitwise operations)"
                ),
            ));
        }
        Ok(())
    }

    pub(super) fn check_non_shader_op(
        &self,
        loc: &RawLoc,
        ty: &GlslType,
        op_s: &str,
    ) -> Result<(), CompileError> {
        if ty.is_shader() {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-TYPE-MISMATCH",
                format!("operator `{op_s}` cannot be applied to `image`/`shader` uniform"),
            ));
        }
        Ok(())
    }

    pub(super) fn analyze_sample_call(
        &mut self,
        loc: &RawLoc,
        args: &[RawExpr],
    ) -> Result<Expr, CompileError> {
        if matches!(self.stage, Stage::Const | Stage::Vertex | Stage::Compute) {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-STAGE",
                format!(
                    "`sample` is only valid in fragment shaders and helper functions, not in `{}`",
                    self.stage.as_str()
                ),
            ));
        }
        if args.len() != 2 {
            return Err(self.raw.bad(
                loc,
                "E-GLSL-ARITY",
                format!("`sample` expects 2 arguments (shader, vec2), got {}", args.len()),
            ));
        }
        let sh_ir = self.analyze_expr(&args[0])?;
        let coord_ir = self.analyze_expr(&args[1])?;
        if !sh_ir.ty.is_shader() {
            return Err(self.raw.bad(
                args[0].loc(),
                "E-GLSL-TYPE-MISMATCH",
                format!(
                    "`sample` first argument must be an `image`/`shader` uniform, got `{}`",
                    sh_ir.ty
                ),
            ));
        }
        if coord_ir.ty != GlslType::Vec2 {
            return Err(self.raw.bad(
                args[1].loc(),
                "E-GLSL-TYPE-MISMATCH",
                format!(
                    "`sample` second argument must be `vec2`, got `{}`",
                    coord_ir.ty
                ),
            ));
        }
        Ok(Expr::new(
            GlslType::Vec4,
            ExprKind::Call {
                name: "sample".to_string(),
                args: vec![sh_ir, coord_ir],
                kind: CallKind::Builtin,
            },
        ))
    }
}
