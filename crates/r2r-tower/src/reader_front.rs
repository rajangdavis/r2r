use crate::ir::{LayerKind, TowerLayerSpec};
use crate::reader::{bad_loc, err_at_line, parse_bounded_int, require_kind};
use r2r_core::diagnostic::CompileError;
use r2r_core::prism_util;
use std::collections::BTreeMap;

pub(crate) fn parse_front_option(
    path: &str,
    source: &str,
    kind: LayerKind,
    key: &str,
    kloc: &ruby_prism::Location<'_>,
    vnode: &ruby_prism::Node<'_>,
    options: &mut BTreeMap<String, String>,
) -> Result<(), CompileError> {
    require_kind(path, source, kloc, key, kind, &[LayerKind::Front])?;
    match key {
        "cache_mb" | "max_request_body" => {
            let n = parse_bounded_int(path, source, vnode, key, 0)?;
            options.insert(key.to_string(), n.to_string());
        }
        "enabled" => {
            let value = match prism_util::as_bool(vnode) {
                Some(flag) => flag.to_string(),
                None => {
                    let name = prism_util::as_symbol_or_string(vnode)
                        .filter(|raw| !raw.trim().is_empty())
                        .ok_or_else(|| bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`enabled:` expects a boolean or a setting symbol such as `:front`"))?;
                    format!("setting:{}", name.trim())
                }
            };
            options.insert(key.to_string(), value);
        }
        "sendfile_root" => {
            let s = prism_util::as_string(vnode).ok_or_else(|| {
                bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`sendfile_root:` expects a directory path string")
            })?;
            if s.trim().is_empty() {
                return Err(bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`sendfile_root:` cannot be empty"));
            }
            if s.contains('\0') {
                return Err(bad_loc(path, source, &vnode.location(), "E-LAYER-OPT", "`sendfile_root:` cannot contain NUL bytes"));
            }
            options.insert(key.to_string(), s);
        }
        _ => unreachable!(),
    }
    Ok(())
}

pub(crate) fn validate_front_bounds(path: &str, layer: &TowerLayerSpec) -> Result<(), CompileError> {
    if let Some(raw) = layer.options.get("max_request_body") {
        let n: i64 = raw.parse().map_err(|_| {
            err_at_line(path, layer.line, "E-LAYER-OPT", "`max_request_body:` must be an integer")
        })?;
        if n < 0 {
            return Err(err_at_line(path, layer.line, "E-LAYER-OPT", "`max_request_body:` must be >= 0"));
        }
    }
    if let Some(root) = layer.options.get("sendfile_root") {
        if root.trim().is_empty() {
            return Err(err_at_line(path, layer.line, "E-LAYER-OPT", "`sendfile_root:` cannot be empty"));
        }
        if root.contains('\0') {
            return Err(err_at_line(path, layer.line, "E-LAYER-OPT", "`sendfile_root:` cannot contain NUL bytes"));
        }
    }
    Ok(())
}
