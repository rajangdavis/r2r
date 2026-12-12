use crate::ir::StructSpec;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;

/// Shader floating-point / integer precision qualifier for GLSL ES 3.00.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Precision {
    Highp,
    Mediump,
}

impl Precision {
    pub fn as_str(self) -> &'static str {
        match self {
            Precision::Highp => "highp",
            Precision::Mediump => "mediump",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "highp" => Some(Precision::Highp),
            "mediump" => Some(Precision::Mediump),
            _ => None,
        }
    }
}

impl fmt::Display for Precision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Supported shader emission targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    GlslEs300,
    Wgsl,
    Sksl,
    Msl,
}

impl Target {
    pub fn as_str(self) -> &'static str {
        match self {
            Target::GlslEs300 => "glsl_es300",
            Target::Wgsl => "wgsl",
            Target::Sksl => "sksl",
            Target::Msl => "msl",
        }
    }

    pub fn from_name(s: &str) -> Option<Self> {
        match s {
            "glsl_es300" => Some(Target::GlslEs300),
            "wgsl" => Some(Target::Wgsl),
            "sksl" => Some(Target::Sksl),
            "msl" => Some(Target::Msl),
            _ => None,
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Strict shader type system matching `GlslDsl::Types`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GlslType {
    Float,
    Int,
    Uint,
    Bool,
    Void,
    Vec2,
    Vec3,
    Vec4,
    IVec2,
    IVec3,
    IVec4,
    UVec2,
    UVec3,
    UVec4,
    BVec2,
    BVec3,
    BVec4,
    Mat2,
    Mat3,
    Mat4,
    Shader,
    Struct(String),
    Array(Box<GlslType>, usize),
    RuntimeArray(Box<GlslType>),
}

pub const SWIZZLE_SETS: &[&str] = &["xyzw", "rgba", "stpq"];

impl GlslType {
    /// Parse a built-in type name (does not resolve user-defined structs).
    pub fn from_builtin(name: &str) -> Option<Self> {
        match name {
            "float" => Some(GlslType::Float),
            "int" => Some(GlslType::Int),
            "uint" => Some(GlslType::Uint),
            "bool" => Some(GlslType::Bool),
            "void" => Some(GlslType::Void),
            "vec2" => Some(GlslType::Vec2),
            "vec3" => Some(GlslType::Vec3),
            "vec4" => Some(GlslType::Vec4),
            "ivec2" => Some(GlslType::IVec2),
            "ivec3" => Some(GlslType::IVec3),
            "ivec4" => Some(GlslType::IVec4),
            "uvec2" => Some(GlslType::UVec2),
            "uvec3" => Some(GlslType::UVec3),
            "uvec4" => Some(GlslType::UVec4),
            "bvec2" => Some(GlslType::BVec2),
            "bvec3" => Some(GlslType::BVec3),
            "bvec4" => Some(GlslType::BVec4),
            "mat2" => Some(GlslType::Mat2),
            "mat3" => Some(GlslType::Mat3),
            "mat4" => Some(GlslType::Mat4),
            "image" | "shader" => Some(GlslType::Shader),
            _ => None,
        }
    }

    pub fn is_builtin_name(name: &str) -> bool {
        Self::from_builtin(name).is_some()
    }

    pub fn is_scalar(&self) -> bool {
        matches!(
            self,
            GlslType::Float | GlslType::Int | GlslType::Uint | GlslType::Bool | GlslType::Void
        )
    }

    pub fn is_non_void_scalar(&self) -> bool {
        matches!(
            self,
            GlslType::Float | GlslType::Int | GlslType::Uint | GlslType::Bool
        )
    }

    pub fn is_numeric_scalar(&self) -> bool {
        matches!(self, GlslType::Float | GlslType::Int | GlslType::Uint)
    }

    pub fn is_vector(&self) -> bool {
        self.vec_info().is_some()
    }

    pub fn is_matrix(&self) -> bool {
        matches!(self, GlslType::Mat2 | GlslType::Mat3 | GlslType::Mat4)
    }

    pub fn is_array(&self) -> bool {
        matches!(self, GlslType::Array(_, _))
    }

    pub fn is_runtime_array(&self) -> bool {
        matches!(self, GlslType::RuntimeArray(_))
    }

    pub fn contains_runtime_array(&self) -> bool {
        match self {
            GlslType::RuntimeArray(_) => true,
            GlslType::Array(elem, _) => elem.contains_runtime_array(),
            _ => false,
        }
    }

    pub fn is_shader(&self) -> bool {
        matches!(self, GlslType::Shader)
    }

    pub fn is_uniform_type(&self) -> bool {
        matches!(
            self,
            GlslType::Float
                | GlslType::Int
                | GlslType::Uint
                | GlslType::Bool
                | GlslType::Vec2
                | GlslType::Vec3
                | GlslType::Vec4
                | GlslType::IVec2
                | GlslType::IVec3
                | GlslType::IVec4
                | GlslType::UVec2
                | GlslType::UVec3
                | GlslType::UVec4
                | GlslType::Mat2
                | GlslType::Mat3
                | GlslType::Mat4
                | GlslType::Shader
        )
    }

    pub fn is_varying_type(&self) -> bool {
        matches!(
            self,
            GlslType::Float
                | GlslType::Int
                | GlslType::Uint
                | GlslType::Vec2
                | GlslType::Vec3
                | GlslType::Vec4
                | GlslType::IVec2
                | GlslType::IVec3
                | GlslType::IVec4
                | GlslType::UVec2
                | GlslType::UVec3
                | GlslType::UVec4
        )
    }

    pub fn is_numeric(&self) -> bool {
        self.is_numeric_scalar()
            || self.is_float_like()
            || self.is_int_like()
            || self.is_uint_like()
            || self.is_matrix()
    }

    pub fn is_float_like(&self) -> bool {
        matches!(
            self,
            GlslType::Float | GlslType::Vec2 | GlslType::Vec3 | GlslType::Vec4
        )
    }

    pub fn is_int_like(&self) -> bool {
        matches!(
            self,
            GlslType::Int | GlslType::IVec2 | GlslType::IVec3 | GlslType::IVec4
        )
    }

    pub fn is_uint_like(&self) -> bool {
        matches!(
            self,
            GlslType::Uint | GlslType::UVec2 | GlslType::UVec3 | GlslType::UVec4
        )
    }

    pub fn is_bool_like(&self) -> bool {
        matches!(
            self,
            GlslType::Bool | GlslType::BVec2 | GlslType::BVec3 | GlslType::BVec4
        )
    }

    pub fn vec_info(&self) -> Option<(GlslType, usize)> {
        match self {
            GlslType::Vec2 => Some((GlslType::Float, 2)),
            GlslType::Vec3 => Some((GlslType::Float, 3)),
            GlslType::Vec4 => Some((GlslType::Float, 4)),
            GlslType::IVec2 => Some((GlslType::Int, 2)),
            GlslType::IVec3 => Some((GlslType::Int, 3)),
            GlslType::IVec4 => Some((GlslType::Int, 4)),
            GlslType::UVec2 => Some((GlslType::Uint, 2)),
            GlslType::UVec3 => Some((GlslType::Uint, 3)),
            GlslType::UVec4 => Some((GlslType::Uint, 4)),
            GlslType::BVec2 => Some((GlslType::Bool, 2)),
            GlslType::BVec3 => Some((GlslType::Bool, 3)),
            GlslType::BVec4 => Some((GlslType::Bool, 4)),
            _ => None,
        }
    }

    pub fn vec_dim(&self) -> Option<usize> {
        self.vec_info().map(|(_, d)| d)
    }

    pub fn vec_elem(&self) -> Option<GlslType> {
        self.vec_info().map(|(e, _)| e)
    }

    pub fn vec_of(elem: &GlslType, dim: usize) -> Option<GlslType> {
        if dim == 1 && elem.is_non_void_scalar() {
            return Some(elem.clone());
        }
        match (elem, dim) {
            (GlslType::Float, 2) => Some(GlslType::Vec2),
            (GlslType::Float, 3) => Some(GlslType::Vec3),
            (GlslType::Float, 4) => Some(GlslType::Vec4),
            (GlslType::Int, 2) => Some(GlslType::IVec2),
            (GlslType::Int, 3) => Some(GlslType::IVec3),
            (GlslType::Int, 4) => Some(GlslType::IVec4),
            (GlslType::Uint, 2) => Some(GlslType::UVec2),
            (GlslType::Uint, 3) => Some(GlslType::UVec3),
            (GlslType::Uint, 4) => Some(GlslType::UVec4),
            (GlslType::Bool, 2) => Some(GlslType::BVec2),
            (GlslType::Bool, 3) => Some(GlslType::BVec3),
            (GlslType::Bool, 4) => Some(GlslType::BVec4),
            _ => None,
        }
    }

    pub fn mat_dim(&self) -> Option<usize> {
        match self {
            GlslType::Mat2 => Some(2),
            GlslType::Mat3 => Some(3),
            GlslType::Mat4 => Some(4),
            _ => None,
        }
    }

    pub fn mat_col_type(&self) -> Option<GlslType> {
        match self {
            GlslType::Mat2 => Some(GlslType::Vec2),
            GlslType::Mat3 => Some(GlslType::Vec3),
            GlslType::Mat4 => Some(GlslType::Vec4),
            _ => None,
        }
    }

    pub fn scalar_of(&self) -> Option<GlslType> {
        if self.is_non_void_scalar() {
            Some(self.clone())
        } else if let Some(elem) = self.vec_elem() {
            Some(elem)
        } else if self.is_matrix() {
            Some(GlslType::Float)
        } else {
            None
        }
    }

    pub fn component_count(&self) -> Option<usize> {
        if self.is_non_void_scalar() {
            Some(1)
        } else if let Some(d) = self.vec_dim() {
            Some(d)
        } else if let Some(d) = self.mat_dim() {
            Some(d * d)
        } else {
            None
        }
    }

    pub fn is_valid(&self, structs: &BTreeMap<String, StructSpec>, allow_void: bool) -> bool {
        match self {
            GlslType::Void => allow_void,
            GlslType::Shader => false,
            GlslType::Struct(name) => structs.contains_key(name),
            GlslType::Array(elem, size) => {
                *size > 0 && !elem.contains_runtime_array() && elem.is_valid(structs, false)
            }
            GlslType::RuntimeArray(elem) => {
                !elem.contains_runtime_array()
                    && !matches!(**elem, GlslType::Void | GlslType::Shader)
                    && !elem.is_bool_like()
                    && elem.is_valid(structs, false)
            }
            _ => true,
        }
    }

    /// GLSL ES 3.00 type syntax (e.g. `vec3`, `vec4[13]`).
    pub fn glsl_name(&self) -> String {
        match self {
            GlslType::Float => "float".to_string(),
            GlslType::Int => "int".to_string(),
            GlslType::Uint => "uint".to_string(),
            GlslType::Bool => "bool".to_string(),
            GlslType::Void => "void".to_string(),
            GlslType::Vec2 => "vec2".to_string(),
            GlslType::Vec3 => "vec3".to_string(),
            GlslType::Vec4 => "vec4".to_string(),
            GlslType::IVec2 => "ivec2".to_string(),
            GlslType::IVec3 => "ivec3".to_string(),
            GlslType::IVec4 => "ivec4".to_string(),
            GlslType::UVec2 => "uvec2".to_string(),
            GlslType::UVec3 => "uvec3".to_string(),
            GlslType::UVec4 => "uvec4".to_string(),
            GlslType::BVec2 => "bvec2".to_string(),
            GlslType::BVec3 => "bvec3".to_string(),
            GlslType::BVec4 => "bvec4".to_string(),
            GlslType::Mat2 => "mat2".to_string(),
            GlslType::Mat3 => "mat3".to_string(),
            GlslType::Mat4 => "mat4".to_string(),
            GlslType::Shader => "sampler2D".to_string(),
            GlslType::Struct(name) => name.clone(),
            GlslType::Array(elem, size) => format!("{}[{size}]", elem.glsl_name()),
            GlslType::RuntimeArray(elem) => format!("{}[]", elem.glsl_name()),
        }
    }

    /// DSL display name (matches Ruby `IR::ArrayType#to_s` and Symbol `#to_s`).
    pub fn dsl_name(&self) -> String {
        match self {
            GlslType::Array(elem, size) => format!("array({}, {size})", elem.dsl_name()),
            GlslType::RuntimeArray(elem) => format!("array({})", elem.dsl_name()),
            GlslType::Shader => "shader".to_string(),
            _ => self.glsl_name(),
        }
    }

    /// WGSL type syntax (e.g. `f32`, `vec3<f32>`, `array<vec4<f32>, 13>`).
    pub fn wgsl_name(&self) -> String {
        match self {
            GlslType::Float => "f32".to_string(),
            GlslType::Int => "i32".to_string(),
            GlslType::Uint => "u32".to_string(),
            GlslType::Bool => "bool".to_string(),
            GlslType::Void => "void".to_string(),
            GlslType::Vec2 => "vec2<f32>".to_string(),
            GlslType::Vec3 => "vec3<f32>".to_string(),
            GlslType::Vec4 => "vec4<f32>".to_string(),
            GlslType::IVec2 => "vec2<i32>".to_string(),
            GlslType::IVec3 => "vec3<i32>".to_string(),
            GlslType::IVec4 => "vec4<i32>".to_string(),
            GlslType::UVec2 => "vec2<u32>".to_string(),
            GlslType::UVec3 => "vec3<u32>".to_string(),
            GlslType::UVec4 => "vec4<u32>".to_string(),
            GlslType::BVec2 => "vec2<bool>".to_string(),
            GlslType::BVec3 => "vec3<bool>".to_string(),
            GlslType::BVec4 => "vec4<bool>".to_string(),
            GlslType::Mat2 => "mat2x2<f32>".to_string(),
            GlslType::Mat3 => "mat3x3<f32>".to_string(),
            GlslType::Mat4 => "mat4x4<f32>".to_string(),
            GlslType::Shader => "texture_2d<f32>".to_string(),
            GlslType::Struct(name) => name.clone(),
            GlslType::Array(elem, size) => format!("array<{}, {size}>", elem.wgsl_name()),
            GlslType::RuntimeArray(elem) => format!("array<{}>", elem.wgsl_name()),
        }
    }

    /// WGSL uniform struct field type (`bool` is stored as `u32` for host-shareability).
    pub fn wgsl_uniform_name(&self) -> String {
        if matches!(self, GlslType::Bool) {
            "u32".to_string()
        } else {
            self.wgsl_name()
        }
    }

    /// Suffix used for specialized WGSL helper names (`f32`, `vec2`, `vec3`, etc.).
    pub fn wgsl_helper_suffix(&self) -> String {
        match self {
            GlslType::Float => "f32".to_string(),
            GlslType::Int => "i32".to_string(),
            GlslType::Uint => "u32".to_string(),
            _ => self.glsl_name(),
        }
    }

    /// Rust `#[repr(C)]` uniform buffer field type.
    pub fn rust_uniform_type(&self) -> Option<&'static str> {
        match self {
            GlslType::Float => Some("f32"),
            GlslType::Int => Some("i32"),
            GlslType::Uint | GlslType::Bool => Some("u32"),
            GlslType::Vec2 => Some("[f32; 2]"),
            GlslType::Vec3 => Some("[f32; 3]"),
            GlslType::Vec4 => Some("[f32; 4]"),
            GlslType::IVec2 => Some("[i32; 2]"),
            GlslType::IVec3 => Some("[i32; 3]"),
            GlslType::IVec4 => Some("[i32; 4]"),
            GlslType::UVec2 => Some("[u32; 2]"),
            GlslType::UVec3 => Some("[u32; 3]"),
            GlslType::UVec4 => Some("[u32; 4]"),
            GlslType::Mat2 => Some("[[f32; 2]; 2]"),
            GlslType::Mat3 => Some("[[f32; 4]; 3]"),
            GlslType::Mat4 => Some("[[f32; 4]; 4]"),
            _ => None,
        }
    }
}

impl fmt::Display for GlslType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.dsl_name())
    }
}

pub fn round_up(align: usize, offset: usize) -> usize {
    if offset == 0 || align == 0 {
        return 0;
    }
    offset.div_ceil(align) * align
}

/// WGSL / std140 host-shareable alignment in bytes.
pub fn wgsl_align(ty: &GlslType, structs: &BTreeMap<String, StructSpec>) -> usize {
    match ty {
        GlslType::Float | GlslType::Int | GlslType::Uint | GlslType::Bool => 4,
        GlslType::Vec2 | GlslType::IVec2 | GlslType::UVec2 | GlslType::BVec2 | GlslType::Mat2 => 8,
        GlslType::Vec3
        | GlslType::IVec3
        | GlslType::UVec3
        | GlslType::BVec3
        | GlslType::Vec4
        | GlslType::IVec4
        | GlslType::UVec4
        | GlslType::BVec4
        | GlslType::Mat3
        | GlslType::Mat4 => 16,
        GlslType::Array(elem, _) => round_up(16, wgsl_align(elem, structs)),
        GlslType::RuntimeArray(elem) => wgsl_align(elem, structs),
        GlslType::Struct(name) => structs
            .get(name)
            .and_then(|s| s.fields.iter().map(|f| wgsl_align(&f.ty, structs)).max())
            .unwrap_or(4),
        GlslType::Void | GlslType::Shader => 4,
    }
}

/// WGSL / std140 host-shareable byte size.
pub fn wgsl_size(ty: &GlslType, structs: &BTreeMap<String, StructSpec>) -> usize {
    match ty {
        GlslType::Float | GlslType::Int | GlslType::Uint | GlslType::Bool => 4,
        GlslType::Vec2 | GlslType::IVec2 | GlslType::UVec2 | GlslType::BVec2 => 8,
        GlslType::Vec3 | GlslType::IVec3 | GlslType::UVec3 | GlslType::BVec3 => 12,
        GlslType::Vec4 | GlslType::IVec4 | GlslType::UVec4 | GlslType::BVec4 => 16,
        GlslType::Mat2 => 16,
        GlslType::Mat3 => 48,
        GlslType::Mat4 => 64,
        GlslType::Array(elem, size) => round_up(16, wgsl_size(elem, structs)) * size,
        GlslType::RuntimeArray(_) => 0,
        GlslType::Struct(name) => {
            if let Some(s) = structs.get(name) {
                let mut offset = 0;
                let mut max_align = 4;
                for f in &s.fields {
                    let a = wgsl_align(&f.ty, structs);
                    let sz = wgsl_size(&f.ty, structs);
                    if a > max_align {
                        max_align = a;
                    }
                    offset = round_up(a, offset) + sz;
                }
                round_up(max_align, offset)
            } else {
                0
            }
        }
        GlslType::Void | GlslType::Shader => 0,
    }
}

/// One laid-out field inside a WGSL/std140 uniform buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniformLayoutField {
    pub name: String,
    pub ty: GlslType,
    pub offset: usize,
    pub size: usize,
    pub align: usize,
}

/// Full WGSL/std140 uniform buffer layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniformLayout {
    pub fields: Vec<UniformLayoutField>,
    pub size: usize,
    pub align: usize,
}

pub fn layout_uniforms(
    uniforms: &[crate::ir::UniformSpec],
    structs: &BTreeMap<String, StructSpec>,
) -> UniformLayout {
    let mut offset = 0;
    let mut max_align = 16;
    let mut fields = Vec::with_capacity(uniforms.len());
    for u in uniforms {
        if u.ty.is_shader() {
            continue;
        }
        let a = wgsl_align(&u.ty, structs);
        let s = wgsl_size(&u.ty, structs);
        if a > max_align {
            max_align = a;
        }
        offset = round_up(a, offset);
        fields.push(UniformLayoutField {
            name: u.name.clone(),
            ty: u.ty.clone(),
            offset,
            size: s,
            align: a,
        });
        offset += s;
    }
    let total = if fields.is_empty() {
        0
    } else {
        round_up(16, offset)
    };
    UniformLayout {
        fields,
        size: total,
        align: max_align,
    }
}

/// Resolve a GLSL/WGSL vector swizzle string (`xyzw` / `rgba` / `stpq`, 1..4 chars).
pub fn resolve_swizzle(
    vec_type: &GlslType,
    swizzle: &str,
    lvalue: bool,
) -> Result<GlslType, String> {
    let Some((elem, dim)) = vec_type.vec_info() else {
        return Err(format!("cannot swizzle non-vector type `{vec_type}`"));
    };
    let len = swizzle.chars().count();
    if len == 0 || len > 4 {
        return Err(format!(
            "swizzle `.{swizzle}` must have 1 to 4 components"
        ));
    }
    let first = swizzle.chars().next().unwrap();
    let Some(set) = SWIZZLE_SETS.iter().copied().find(|s| s.contains(first)) else {
        return Err(format!(
            "invalid swizzle component `{first}` in `.{swizzle}`"
        ));
    };

    let mut seen = Vec::with_capacity(len);
    for ch in swizzle.chars() {
        match set.find(ch) {
            None => {
                if SWIZZLE_SETS.iter().any(|other| other.contains(ch)) {
                    return Err(format!(
                        "cannot mix swizzle sets in `.{swizzle}` (use only xyzw, rgba, or stpq)"
                    ));
                }
                return Err(format!(
                    "invalid swizzle component `{ch}` in `.{swizzle}`"
                ));
            }
            Some(idx) => {
                if idx >= dim {
                    return Err(format!(
                        "swizzle component `{ch}` out of range for `{vec_type}` (has {dim} components)"
                    ));
                }
                if lvalue && seen.contains(&ch) {
                    return Err(format!(
                        "duplicate swizzle component in assignment target `.{swizzle}`"
                    ));
                }
                seen.push(ch);
            }
        }
    }

    GlslType::vec_of(&elem, len)
        .ok_or_else(|| format!("invalid swizzle `.{swizzle}` on `{vec_type}`"))
}
