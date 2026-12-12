use crate::ir::AxumIr;
use crate::ir_t6::{
    CacheBackend, CacheConfig, MailInboxMode, StorageBackend, StorageConfig, TelemetryConfig,
    DEFAULT_CACHE_MAX_ENTRIES, DEFAULT_CACHE_TTL_SECS,
};
use crate::reader::decl::{bad_loc, bad_suggest};
use r2r_core::diagnostic::{CompileError, LineIndex};
use r2r_core::prism_util::{self, DslCall};
use r2r_tower::{LayerKind, TowerLayerSpec};
use std::collections::BTreeMap;

fn has_ctrl_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

fn is_valid_env_name(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && !s.as_bytes()[0].is_ascii_digit()
}

fn has_parent_traversal(path: &str) -> bool {
    path.split(['/', '\\']).any(|seg| seg == "..")
}

/// Parse `storage :local | :s3 | :gcs, ...`.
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
    let backend = StorageBackend::from_dsl(&raw).ok_or_else(|| {
        bad_suggest(
            path, source, &call.pos[0].location(), "E-STORAGE-BACKEND",
            format!("unknown storage backend `{raw}`"),
            &raw, ["local", "s3", "gcs"],
        )
    })?;
    let line = prism_util::node_token_span(index, source, &call.loc).line;
    let mut cfg = StorageConfig::default_for(backend, line);

    for (k, kloc, val) in &call.kw {
        match k.as_str() {
            "root" => {
                if backend != StorageBackend::Local {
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
            }
            "bucket_env" => {
                if !backend.is_sigv4() {
                    return Err(bad_loc(path, source, kloc, "E-STORAGE-OPT", "`bucket_env:` is only valid for `:s3` or `:gcs`"));
                }
                let env = prism_util::as_string(val).filter(|s| is_valid_env_name(s)).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`bucket_env:` expects a valid environment variable name")
                })?;
                cfg.bucket_env = env;
            }
            "region_env" => {
                if !backend.is_sigv4() {
                    return Err(bad_loc(path, source, kloc, "E-STORAGE-OPT", "`region_env:` is only valid for `:s3` or `:gcs`"));
                }
                let env = prism_util::as_string(val).filter(|s| is_valid_env_name(s)).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`region_env:` expects a valid environment variable name")
                })?;
                cfg.region_env = env;
            }
            "endpoint_env" => {
                if !backend.is_sigv4() {
                    return Err(bad_loc(path, source, kloc, "E-STORAGE-OPT", "`endpoint_env:` is only valid for `:s3` or `:gcs`"));
                }
                let env = prism_util::as_string(val).filter(|s| is_valid_env_name(s)).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`endpoint_env:` expects a valid environment variable name")
                })?;
                cfg.endpoint_env = env;
            }
            "max_bytes" => {
                let n = prism_util::as_i64(val).filter(|&n| n > 0).ok_or_else(|| {
                    bad_loc(path, source, &val.location(), "E-STORAGE-OPT", "`max_bytes:` expects a positive integer")
                })?;
                cfg.max_bytes = n as usize;
            }
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-STORAGE-OPT",
                    format!("unknown `storage` option `{other}:`"),
                    other, ["root", "bucket_env", "region_env", "endpoint_env", "max_bytes"],
                ));
            }
        }
    }

    ir.t6.storage = Some(cfg);
    Ok(())
}

/// Parse `cache :memory | :sqlite | :mysql | :postgres, default_ttl: 60, max_entries: 1024`.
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
    let mut cfg = CacheConfig {
        backend,
        default_ttl_secs: DEFAULT_CACHE_TTL_SECS,
        max_entries: DEFAULT_CACHE_MAX_ENTRIES,
        line,
    };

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
            other => {
                return Err(bad_suggest(
                    path, source, kloc, "E-CACHE-OPT",
                    format!("unknown `cache` option `{other}:`"),
                    other, ["default_ttl", "max_entries"],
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
