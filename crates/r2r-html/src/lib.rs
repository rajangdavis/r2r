pub mod disk;
pub mod emit;
pub mod emit_helpers;
pub mod emit_locales;
pub mod emit_map;
pub mod emit_stream;
pub mod emit_tags;
pub mod ir;
pub mod locales;
pub mod lower_ir;
pub mod reader;
pub mod reflect;
pub mod template;
pub mod template_block_tags;
pub mod template_tags;

pub use disk::load_views_from_dir;
pub use emit::{emit_crate, emit_views_rs};
pub use emit_stream::{analyze_linear_stream_loops, LinearStreamLoop};
pub use ir::{
    ir_uses_active_storage_helpers, ir_uses_rails_signed_helpers, ir_uses_sanitizer,
    sanitize_ident, AttrSegment, BlockTagAttr, BlockTagKind, HtmlIr, HtmlOptions, LayoutChoice,
    LayoutSpec, LocalSpec, LocaleCatalog, PartialSpec, SignedHelperKind, TagAttr, TagAttrValue,
    TemplateNode, ViewSpec,
};
pub use lower_ir::{lower_html_ir, lower_to_ir};
pub use locales::{
    load_locales_from_dir, parse_locale_yaml, resolve_translation_key, validate_locales,
};
pub use reader::read_html;
pub use reflect::build_reflection;
pub use template::{
    collect_referenced_vars, is_valid_var_path, parse_template, split_parent_prefix, var_root,
    verify_render_locals,
};

use r2r_core::diagnostic::CompileError;
use r2r_core::domain::Domain;
use r2r_core::profile::Profiler;
use r2r_core::reflect::ReflectionTable;
use std::collections::BTreeMap;

/// Native Rust HTML template domain (`views` root keyword, domain `web`).
#[derive(Debug, Default, Clone, Copy)]
pub struct HtmlDomain;

impl Domain for HtmlDomain {
    fn root_keyword(&self) -> &'static str {
        "views"
    }

    fn domain(&self) -> &'static str {
        "web"
    }

    fn name(&self) -> &'static str {
        "r2r-html"
    }

    fn check(&self, path: &str, source: &str) -> Result<(), CompileError> {
        read_html(path, source).map(|_| ())
    }

    fn emit(&self, path: &str, source: &str) -> Result<BTreeMap<String, String>, CompileError> {
        let ir = read_html(path, source)?;
        Ok(emit_crate(&ir))
    }

    fn compile_check(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<ReflectionTable, CompileError> {
        let ir = profiler.time("read_html", || read_html(path, source))?;
        Ok(profiler.time("build_reflection", || build_reflection(&ir)))
    }

    fn compile_emit(
        &self,
        path: &str,
        source: &str,
        profiler: &mut Profiler,
    ) -> Result<(ReflectionTable, BTreeMap<String, String>), CompileError> {
        let ir = profiler.time("read_html", || read_html(path, source))?;
        let reflection = profiler.time("build_reflection", || build_reflection(&ir));
        let files = profiler.time("emit_crate", || emit_crate(&ir));
        Ok((reflection, files))
    }
}
