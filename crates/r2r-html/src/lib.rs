pub mod disk;
pub mod emit;
pub mod emit_map;
pub mod ir;
pub mod reader;
pub mod reflect;
pub mod template;

pub use disk::load_views_from_dir;
pub use emit::{emit_crate, emit_views_rs};
pub use ir::{
    sanitize_ident, HtmlIr, HtmlOptions, LayoutChoice, LayoutSpec, LocalSpec, PartialSpec,
    TemplateNode, ViewSpec,
};
pub use reader::read_html;
pub use reflect::build_reflection;
pub use template::{collect_referenced_vars, parse_template, verify_render_locals};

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
