use crate::ir::AxumIr;
use crate::ir_t6::{
    CacheBackend, CacheConfig, MailInboxMode, MirrorMode, StorageBackend, StorageConfig,
    TelemetryConfig, MAX_DIRECT_UPLOAD_TTL_SECS,
};
use crate::reader::decl::{bad_loc, bad_suggest};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_tower::{LayerKind, TowerLayerSpec};
use std::collections::BTreeMap;
use std::path::Path;

fn has_ctrl_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_env_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

fn is_valid_service_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        && !s.as_bytes()[0].is_ascii_digit()
}

fn has_parent_traversal(path: &str) -> bool {
    path.split(['/', '\\']).any(|seg| seg == "..")
}

/// Parse `storage :local | :s3 | :gcs | :<service>, ...`.
pub fn parse_storage_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    if ir.t6.storage.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-STORAGE-DUP", "duplicate `storage` declaration"));
    }
    if call.block.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-SYNTAX", "`storage` does not accept a block"));
    }
    let raw = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-STORAGE-BACKEND", "`storage` requires a backend symbol (`:local`, `:s3`, or `:gcs`)")
    })?;
    if !is_valid_service_name(&raw) {
        return Err(bad_suggest(
            path, source, &call.pos[0].location(), "E-STORAGE-BACKEND",
            format!("unknown storage backend `{raw}`"),
            &raw, ["local", "s3", "gcs"],
        ));
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    let lower = raw.to_ascii_lowercase();
    let mut cfg = match StorageBackend::from_dsl(&lower) {
        Some(b) if b != StorageBackend::Mirror => {
            let mut c = StorageConfig::default_for(b, line);
            c.active_service = Some(lower);
            c
        }
        _ => {
            let mut c = StorageConfig::default_for(StorageBackend::Local, line);
            c.active_service = Some(raw.clone());
            c.requires_yaml = true;
            c
        }
    };
    let mut inline_opt_loc: Option<&ruby_prism::Location<'_>> = None;

    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "root" => {
                if !cfg.requires_yaml && cfg.backend != StorageBackend::Local {
                    return Err(bad_loc(path, source, kloc, "E-STORAGE-OPT", "`root:` is only valid for `storage :local`"));
                }
                let root = prism_util::as_string(val).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`root:` expects a non-empty path string")
                })?;
                if root.trim().is_empty() || has_ctrl_or_nul(&root) || has_parent_traversal(&root) {
                    return Err(bad_loc(
                        path, source, &val.location(), "E-STORAGE-ROOT",
                        format!("invalid storage `root:` path `{root}`: must be non-empty and free of `..` traversal"),
                    ));
                }
                cfg.root = root;
                inline_opt_loc = Some(kloc);
            }
            "bucket_env" | "region_env" | "endpoint_env" => {
                if !cfg.requires_yaml && !cfg.backend.is_sigv4() {
                    return Err(bad_loc(path, source, kloc, "E-STORAGE-OPT", format!("`{k}:` is only valid for `:s3` or `:gcs`")));
                }
                let env = prism_util::as_string(val).filter(|s| is_valid_env_name(s)).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", format!("`{k}:` expects a valid environment variable name"))
                })?;
                match k.as_str() {
                    "bucket_env" => cfg.bucket_env = env,
                    "region_env" => cfg.region_env = env,
                    _ => cfg.endpoint_env = env,
                }
                inline_opt_loc = Some(kloc);
            }
            "max_bytes" => {
                let n = prism_util::as_i64(val).filter(|&n| n > 0).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`max_bytes:` expects a positive integer")
                })?;
                cfg.max_bytes = n as usize;
            }
            "config" => {
                let rel = prism_util::as_string(val).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`config:` expects a relative path string")
                })?;
                if rel.trim().is_empty() || has_ctrl_or_nul(&rel) || has_parent_traversal(&rel) || Path::new(&rel).is_absolute() {
                    return Err(bad_loc(
                        path, source, &val.location(), "E-STORAGE-OPT",
                        format!("invalid `config:` path `{rel}`: must be a relative path without `..` traversal"),
                    ));
                }
                cfg.config_path = Some(rel);
                cfg.requires_yaml = true;
            }
            "direct_uploads" => {
                cfg.direct_uploads = prism_util::as_bool(val).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`direct_uploads:` expects a boolean")
                })?;
            }
            "direct_upload_ttl" => {
                let max_ttl = MAX_DIRECT_UPLOAD_TTL_SECS as i64;
                let n = prism_util::as_i64(val).filter(|&n| (1..=max_ttl).contains(&n)).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", format!("`direct_upload_ttl:` expects an integer in 1..={MAX_DIRECT_UPLOAD_TTL_SECS}"))
                })?;
                cfg.direct_upload_ttl_secs = n as u64;
            }
            "analyzers" => {
                cfg.analyzers = prism_util::as_bool(val).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`analyzers:` expects a boolean")
                })?;
            }
            "mirror_mode" => {
                let mode = prism_util::as_symbol_or_string(val)
                    .and_then(|s| MirrorMode::from_dsl(&s))
                    .ok_or_else(|| {
                        bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`mirror_mode:` expects `:strict` or `:best_effort`")
                    })?;
                cfg.mirror_mode = mode;
                cfg.mirror_mode_overridden = true;
            }
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-STORAGE-OPT",
                    format!("unknown `storage` option `{other}:`"),
                    other,
                    ["root", "bucket_env", "region_env", "endpoint_env", "max_bytes", "config", "direct_uploads", "direct_upload_ttl", "analyzers", "mirror_mode"],
                ));
            }
        }
    }
    if cfg.requires_yaml {
        if let Some(kloc) = inline_opt_loc {
            return Err(bad_loc(
                path, source, kloc, "E-STORAGE-OPT",
                "inline backend options (`root:`, `bucket_env:`, `region_env:`, `endpoint_env:`) cannot be combined with YAML-backed storage",
            ));
        }
    }

    ir.t6.storage = Some(cfg);
    Ok(())
}

/// Parse `cache :memory | :sqlite | :mysql | :postgres, ...`.
pub fn parse_cache_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    if ir.t6.cache.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-CACHE-DUP", "duplicate `cache` declaration"));
    }
    if call.block.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-SYNTAX", "`cache` does not accept a block"));
    }
    let raw = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-CACHE-BACKEND", "`cache` requires a backend symbol (`:memory`, `:sqlite`, `:mysql`, or `:postgres`)")
    })?;
    let backend = CacheBackend::from_dsl(&raw).ok_or_else(|| {
        bad_suggest(
            path, source, &call.pos[0].location(), "E-CACHE-BACKEND",
            format!("unknown cache backend `{raw}`"),
            &raw, ["memory", "sqlite", "mysql", "postgres"],
        )
    })?;
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    let mut cfg = CacheConfig::default_for(backend, line);

    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "default_ttl" | "ttl" => {
                let n = prism_util::as_i64(val).filter(|&n| n > 0).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-CACHE-OPT", "`default_ttl:` expects a positive integer (seconds)")
                })?;
                cfg.default_ttl_secs = n as u64;
            }
            "max_entries" => {
                let n = prism_util::as_i64(val).filter(|&n| n > 0).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-CACHE-OPT", "`max_entries:` expects a positive integer")
                })?;
                cfg.max_entries = n as usize;
            }
            "namespace" => {
                let ns = prism_util::as_string(val).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-CACHE-OPT", "`namespace:` expects a string")
                })?;
                if has_ctrl_or_nul(&ns) || ns.len() > 128 || (!ns.is_empty() && ns.trim().is_empty()) {
                    return Err(bad_loc(
                        path, source, &val.location(), "E-CACHE-OPT",
                        "`namespace:` must be <= 128 bytes without control characters or whitespace-only text",
                    ));
                }
                cfg.namespace = ns;
            }
            "race_condition_ttl" => {
                let n = prism_util::as_i64(val).filter(|&n| n >= 0).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-CACHE-OPT", "`race_condition_ttl:` expects a non-negative integer (seconds)")
                })?;
                cfg.race_condition_ttl_secs = n as u64;
            }
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-CACHE-OPT",
                    format!("unknown `cache` option `{other}:`"),
                    other, ["default_ttl", "max_entries", "namespace", "race_condition_ttl"],
                ));
            }
        }
    }

    ir.t6.cache = Some(cfg);
    Ok(())
}

/// Parse `mail_inbox :dev | :off`.
pub fn parse_mail_inbox_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    if ir.t6.mail_inbox.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-MAIL-INBOX-DUP", "duplicate `mail_inbox` declaration"));
    }
    if call.block.is_some() || !call.kw.is_empty() {
        return Err(bad_loc(path, source, &call.loc, "E-SYNTAX", "`mail_inbox` takes a single mode (`:dev` or `:off`)"));
    }
    let arg = call.pos.first().ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-MAIL-INBOX", "`mail_inbox` requires `:dev` or `:off`")
    })?;
    let mode = if let Some(b) = prism_util::as_bool(arg) {
        if b { MailInboxMode::Dev } else { MailInboxMode::Off }
    } else if let Some(raw) = prism_util::as_symbol_or_string(arg) {
        MailInboxMode::from_dsl(&raw).ok_or_else(|| {
            bad_suggest(
                path, source, &arg.location(), "E-MAIL-INBOX",
                format!("unknown `mail_inbox` mode `{raw}`"),
                &raw, ["dev", "off"],
            )
        })?
    } else {
        return Err(bad_loc(path, source, &arg.location(), "E-MAIL-INBOX", "`mail_inbox` expects `:dev` or `:off`"));
    };
    ir.t6.mail_inbox = Some(mode);
    Ok(())
}

/// Parse `telemetry :otel, service: "my_app", request_id: true`.
pub fn parse_telemetry_call(
    path: &str,
    source: &str,
    call: &DslCall<'_>,
    index: &LineIndex,
    ir: &mut AxumIr,
) -> Result<(), CompileError> {
    if ir.t6.telemetry.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-TELEMETRY-DUP", "duplicate `telemetry` declaration"));
    }
    if call.block.is_some() {
        return Err(bad_loc(path, source, &call.loc, "E-SYNTAX", "`telemetry` does not accept a block"));
    }
    let raw = call.pos.first().and_then(prism_util::as_symbol_or_string).ok_or_else(|| {
        bad_loc(path, source, &call.loc, "E-TELEMETRY", "`telemetry` requires `:otel`")
    })?;
    if !raw.eq_ignore_ascii_case("otel") {
        return Err(bad_suggest(
            path, source, &call.pos[0].location(), "E-TELEMETRY",
            format!("unknown telemetry backend `{raw}` (expected `:otel`)"),
            &raw, ["otel"],
        ));
    }
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    let mut cfg = TelemetryConfig {
        otel: true,
        request_id: true,
        service_name: None,
        collector: false,
        collector_mount: None,
        collector_fail_closed: true,
        line,
    };
    let mut explicit_allow_prod: Option<bool> = None;
    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "service" | "service_name" => {
                let s = prism_util::as_string(val).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-TELEMETRY-OPT", "`service:` expects a non-empty string")
                })?;
                if s.trim().is_empty() || has_ctrl_or_nul(&s) {
                    return Err(bad_loc(path, source, &val.location(), "E-TELEMETRY-OPT", "`service:` must be a non-empty printable string"));
                }
                cfg.service_name = Some(s);
            }
            "request_id" => {
                cfg.request_id = prism_util::as_bool(val).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-TELEMETRY-OPT", "`request_id:` expects a boolean")
                })?;
            }
            "collector" => {
                if let Some(b) = prism_util::as_bool(val) {
                    cfg.collector = b;
                    if b {
                        cfg.collector_fail_closed = true;
                    }
                } else if let Some(sym) = prism_util::as_symbol(val) {
                    if sym == "standalone" {
                        cfg.collector = true;
                        cfg.collector_fail_closed = false;
                    } else {
                        return Err(bad_suggest(
                            path, source, &val.location(), "E-TELEMETRY-OPT",
                            format!("unknown `collector:` mode `:{sym}` (expected boolean, `:standalone`, or mount path)"),
                            &sym, ["standalone"],
                        ));
                    }
                } else if let Some(s) = prism_util::as_string(val) {
                    if !s.starts_with('/') || has_ctrl_or_nul(&s) {
                        return Err(bad_loc(
                            path, source, &val.location(), "E-TELEMETRY-OPT",
                            "`collector:` mount path must start with `/` and contain no control characters",
                        ));
                    }
                    cfg.collector = true;
                    cfg.collector_mount = Some(s);
                    cfg.collector_fail_closed = true;
                } else {
                    return Err(bad_loc(
                        path, source, &val.location(), "E-TELEMETRY-OPT",
                        "`collector:` expects a boolean, `:standalone`, or a mount path starting with `/`",
                    ));
                }
            }
            "mount" => {
                let s = prism_util::as_string(val).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-TELEMETRY-OPT", "`mount:` expects a path string starting with `/`")
                })?;
                if !s.starts_with('/') || has_ctrl_or_nul(&s) {
                    return Err(bad_loc(
                        path, source, &val.location(), "E-TELEMETRY-OPT",
                        "`mount:` must start with `/` and contain no control characters",
                    ));
                }
                cfg.collector_mount = Some(s);
            }
            "allow_prod" => {
                let b = prism_util::as_bool(val).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-TELEMETRY-OPT", "`allow_prod:` expects a boolean")
                })?;
                explicit_allow_prod = Some(b);
            }
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-TELEMETRY-OPT",
                    format!("unknown `telemetry` option `{other}:`"),
                    other, ["service", "request_id", "collector", "mount", "allow_prod"],
                ));
            }
        }
    }
    if let Some(allow_prod) = explicit_allow_prod {
        cfg.collector_fail_closed = !allow_prod;
    }

    if !ir.layers.iter().any(|l| l.kind == LayerKind::Trace) {
        ir.layers.push(TowerLayerSpec {
            kind: LayerKind::Trace,
            line,
            options: BTreeMap::new(),
        });
    }
    if cfg.request_id && !ir.layers.iter().any(|l| l.kind == LayerKind::RequestId) {
        ir.layers.push(TowerLayerSpec {
            kind: LayerKind::RequestId,
            line,
            options: BTreeMap::new(),
        });
    }
    ir.t6.telemetry = Some(cfg);
    Ok(())
}
