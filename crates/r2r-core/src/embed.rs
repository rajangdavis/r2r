//! Compile-time `embed_file "rel/path", as: :sym` support with containment and size caps.

use crate::body::rust_string_literal;
use crate::diagnostic::{CompileError, Diagnostic, LineIndex, Span};
use crate::fragments::resolve_contained_file;
use crate::fs_util::validate_rel_path;
use crate::prism_util::{as_string, as_symbol_or_string, loc_byte_range, node_span, DslCall};
use crate::types::{is_rust_kw, is_snake};
use std::path::Path;

/// Maximum size (4 MiB) allowed for a single compile-time embedded file.
pub const MAX_EMBEDDED_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Parsed `embed_file "rel/path", as: :sym` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmbeddedFileSpec {
    pub path: String,
    pub as_name: String,
    pub content: Option<String>,
    pub span: Span,
}

/// Returns the Rust constant identifier for an embedded file symbol (e.g. `EMBEDDED_SCHEMA`).
pub fn embedded_file_const(as_name: &str) -> String {
    let mut out = String::from("EMBEDDED_");
    for ch in as_name.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push('_');
        }
    }
    out
}

fn embed_err(
    file_path: &str,
    source: &str,
    loc: &ruby_prism::Location<'_>,
    msg: impl Into<String>,
) -> CompileError {
    let (s, e) = loc_byte_range(source, loc);
    Diagnostic::bad(
        file_path,
        source,
        s,
        e,
        "E-EMBED",
        msg,
        None,
        std::iter::empty::<&str>(),
    )
}

/// Parses and validates an `embed_file "rel/path", as: :sym` DSL directive.
pub fn parse_embed_file_call(
    file_path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
) -> Result<EmbeddedFileSpec, CompileError> {
    if call.name != "embed_file" {
        return Err(embed_err(
            file_path,
            source,
            &call.loc,
            format!("expected `embed_file`, got `{}`", call.name),
        ));
    }
    if call.block.is_some() {
        return Err(embed_err(
            file_path,
            source,
            &call.loc,
            "`embed_file` does not accept a block",
        ));
    }
    if call.pos.len() != 1 {
        return Err(embed_err(
            file_path,
            source,
            &call.loc,
            "`embed_file` expects one relative path string and `as: :symbol`",
        ));
    }
    let Some(rel) = as_string(&call.pos[0]) else {
        return Err(embed_err(
            file_path,
            source,
            &call.pos[0].location(),
            "`embed_file` path must be a string literal",
        ));
    };
    if let Err(reason) = validate_rel_path(&rel) {
        return Err(embed_err(
            file_path,
            source,
            &call.pos[0].location(),
            format!("invalid `embed_file` path `{rel}`: {reason}"),
        ));
    }

    let mut as_name: Option<String> = None;
    for (k, kloc, val) in &call.kw {
        if k != "as" {
            return Err(embed_err(
                file_path,
                source,
                kloc,
                format!("unknown keyword `{k}:` on `embed_file`; expected `as:`"),
            ));
        }
        let Some(sym) = as_symbol_or_string(val) else {
            return Err(embed_err(
                file_path,
                source,
                &val.location(),
                "`embed_file` `as:` must be a snake_case symbol literal",
            ));
        };
        if !is_snake(&sym) || is_rust_kw(&sym) {
            return Err(embed_err(
                file_path,
                source,
                &val.location(),
                format!(
                    "invalid `embed_file` symbol `{sym}`: must be ASCII snake_case and not a Rust keyword"
                ),
            ));
        }
        as_name = Some(sym);
    }

    let Some(as_name) = as_name else {
        return Err(embed_err(
            file_path,
            source,
            &call.loc,
            "`embed_file` requires `as: :symbol`",
        ));
    };

    let span = node_span(index, source, &call.loc);
    Ok(EmbeddedFileSpec {
        path: rel,
        as_name,
        content: None,
        span,
    })
}

/// Loads all `specs` from `base_dir` with canonical symlink containment and a 4 MiB cap.
pub fn load_embedded_files(
    base_dir: &Path,
    specs: &mut [EmbeddedFileSpec],
    file_path: &str,
) -> Result<(), CompileError> {
    for spec in specs.iter_mut() {
        if let Err(reason) = validate_rel_path(&spec.path) {
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                file_path,
                spec.span,
                "E-EMBED",
                format!("invalid `embed_file` path `{}`: {reason}", spec.path),
            )));
        }
        let (_full, canon) =
            resolve_contained_file(base_dir, file_path, &spec.path, "E-EMBED", "embedded file")?;
        let meta = std::fs::metadata(&canon).map_err(|e| {
            CompileError::from_diagnostic(Diagnostic::at(
                file_path,
                spec.span,
                "E-EMBED",
                format!("failed to stat embedded file `{}`: {e}", spec.path),
            ))
        })?;
        if meta.len() > MAX_EMBEDDED_FILE_BYTES {
            return Err(CompileError::from_diagnostic(Diagnostic::at(
                file_path,
                spec.span,
                "E-EMBED",
                format!(
                    "embedded file `{}` is {} bytes, exceeding 4 MiB limit ({MAX_EMBEDDED_FILE_BYTES} bytes)",
                    spec.path,
                    meta.len()
                ),
            )));
        }
        let text = std::fs::read_to_string(&canon).map_err(|e| {
            CompileError::from_diagnostic(Diagnostic::at(
                file_path,
                spec.span,
                "E-EMBED",
                format!("failed to read UTF-8 embedded file `{}`: {e}", spec.path),
            ))
        })?;
        spec.content = Some(text);
    }
    Ok(())
}


/// Loads one `spec` from `unit_dir`, falling back to `app_root` when a nested fragment
/// references a project-root asset path (both strictly contained via `resolve_contained_file`).
pub fn load_embedded_file_with_fallback(
    unit_dir: &Path,
    app_root: Option<&Path>,
    spec: &mut EmbeddedFileSpec,
    file_path: &str,
) -> Result<(), CompileError> {
    if let Err(first_err) = load_embedded_files(unit_dir, std::slice::from_mut(spec), file_path) {
        if let Some(root) = app_root {
            if root != unit_dir && std::fs::symlink_metadata(unit_dir.join(&spec.path)).is_err() {
                return load_embedded_files(root, std::slice::from_mut(spec), file_path);
            }
        }
        return Err(first_err);
    }
    Ok(())
}

/// Emits `pub(crate) const EMBEDDED_<SYM>: &str = "...";` declarations for all specs.
pub fn emit_embedded_file_consts(specs: &[EmbeddedFileSpec]) -> String {
    let mut out = String::new();
    for spec in specs {
        let const_name = embedded_file_const(&spec.as_name);
        let lit = rust_string_literal(spec.content.as_deref().unwrap_or(""));
        out.push_str(&format!(
            "#[allow(dead_code)]\npub(crate) const {const_name}: &str = {lit};\n"
        ));
    }
    out
}
