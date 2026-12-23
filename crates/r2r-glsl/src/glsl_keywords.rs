use crate::types::GlslType;
use std::borrow::Cow;

pub(crate) fn is_glsl_es300_keyword(name: &str) -> bool {
    matches!(
        name,
        "const" | "uniform" | "buffer" | "shared" | "coherent" | "volatile" | "restrict"
            | "readonly" | "writeonly" | "layout" | "centroid" | "flat" | "smooth"
            | "noperspective" | "patch" | "sample" | "break" | "continue" | "do" | "for"
            | "while" | "switch" | "case" | "default" | "if" | "else" | "subroutine"
            | "in" | "out" | "inout" | "true" | "false" | "invariant" | "precise"
            | "discard" | "return" | "struct" | "void" | "precision" | "highp" | "mediump"
            | "lowp" | "attribute" | "varying" | "common" | "partition" | "active" | "asm"
            | "class" | "union" | "enum" | "typedef" | "template" | "this" | "resource"
            | "atomic_uint" | "goto" | "inline" | "noinline" | "public" | "static"
            | "extern" | "external" | "interface" | "long" | "short" | "double" | "half"
            | "fixed" | "unsigned" | "superp" | "input" | "output"
            | "float" | "int" | "uint" | "bool"
            | "vec2" | "vec3" | "vec4" | "ivec2" | "ivec3" | "ivec4"
            | "uvec2" | "uvec3" | "uvec4" | "bvec2" | "bvec3" | "bvec4"
            | "hvec2" | "hvec3" | "hvec4" | "dvec2" | "dvec3" | "dvec4"
            | "fvec2" | "fvec3" | "fvec4"
            | "mat2" | "mat3" | "mat4"
            | "mat2x2" | "mat2x3" | "mat2x4" | "mat3x2" | "mat3x3" | "mat3x4"
            | "mat4x2" | "mat4x3" | "mat4x4"
            | "dmat2" | "dmat3" | "dmat4"
            | "dmat2x2" | "dmat2x3" | "dmat2x4" | "dmat3x2" | "dmat3x3" | "dmat3x4"
            | "dmat4x2" | "dmat4x3" | "dmat4x4"
            | "sampler1D" | "sampler2D" | "sampler3D" | "samplerCube"
            | "sampler1DShadow" | "sampler2DShadow" | "samplerCubeShadow"
            | "sampler1DArray" | "sampler2DArray"
            | "sampler1DArrayShadow" | "sampler2DArrayShadow"
            | "isampler1D" | "isampler2D" | "isampler3D" | "isamplerCube"
            | "isampler1DArray" | "isampler2DArray"
            | "usampler1D" | "usampler2D" | "usampler3D" | "usamplerCube"
            | "usampler1DArray" | "usampler2DArray"
            | "sampler2DRect" | "sampler2DRectShadow" | "sampler3DRect"
            | "isampler2DRect" | "usampler2DRect"
            | "samplerBuffer" | "isamplerBuffer" | "usamplerBuffer"
            | "sampler2DMS" | "isampler2DMS" | "usampler2DMS"
            | "sampler2DMSArray" | "isampler2DMSArray" | "usampler2DMSArray"
            | "image1D" | "image2D" | "image3D" | "imageCube"
            | "iimage1D" | "iimage2D" | "iimage3D" | "iimageCube"
            | "uimage1D" | "uimage2D" | "uimage3D" | "uimageCube"
            | "image1DArray" | "image2DArray" | "iimage1DArray" | "iimage2DArray"
            | "uimage1DArray" | "uimage2DArray"
            | "imageBuffer" | "iimageBuffer" | "uimageBuffer"
            | "filter" | "sizeof" | "cast" | "namespace" | "using"
    )
}

pub(crate) fn glsl_ident(name: &str) -> Cow<'_, str> {
    if is_glsl_es300_keyword(name) || name.starts_with("r2r_kw_") {
        Cow::Owned(format!("r2r_kw_{name}"))
    } else {
        Cow::Borrowed(name)
    }
}

pub(crate) fn glsl_type_name(ty: &GlslType) -> String {
    match ty {
        GlslType::Struct(name) => glsl_ident(name).into_owned(),
        GlslType::Array(elem, size) => format!("{}[{size}]", glsl_type_name(elem)),
        GlslType::RuntimeArray(elem) => format!("{}[]", glsl_type_name(elem)),
        other => other.glsl_name(),
    }
}

pub(crate) fn decl_type_and_name(ty: &GlslType, name: &str) -> String {
    let ident = glsl_ident(name);
    if let GlslType::Array(elem, size) = ty {
        format!("{} {ident}[{size}]", glsl_type_name(elem))
    } else {
        format!("{} {ident}", glsl_type_name(ty))
    }
}

pub(crate) fn decl_abi_type_and_name(ty: &GlslType, name: &str) -> String {
    if let GlslType::Array(elem, size) = ty {
        format!("{} {name}[{size}]", glsl_type_name(elem))
    } else {
        format!("{} {name}", glsl_type_name(ty))
    }
}
