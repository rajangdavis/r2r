//! Compile-time parser and validator for `config/storage.yml`.

use crate::ir::AxumIr;
use crate::ir_t6::{MirrorMode, StorageBackend, StorageConfig, StorageServiceSpec};
use r2r_core::diagnostic::{CompileError, Diagnostic, Span, MAX_FIXES};
use r2r_core::suggest;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
fn err_at(path: &str, line: usize, code: &str, msg: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::at(path, Span { line, col: 1, end_line: line, end_col: 1 }, code, msg))
}

fn err_suggest<'a>(path: &str, line: usize, code: &str, base: String, word: &str, cands: impl IntoIterator<Item = &'a str>) -> CompileError {
    let near = suggest::nearest_n(word, cands, MAX_FIXES);
    let mut msg = base;
    if !near.is_empty() {
        let joined = near.iter().map(|n| format!("`{n}`")).collect::<Vec<_>>().join(" or ");
        msg.push_str(&format!("; did you mean {joined}?"));
    }
    let mut err = err_at(path, line, code, msg);
    err.suggestions = near;
    err
}
fn is_valid_env(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && !s.as_bytes()[0].is_ascii_digit()
}

fn is_valid_svc(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') && !s.as_bytes()[0].is_ascii_digit()
}
fn unquote(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) { &t[1..t.len() - 1] } else { t }
}

fn strip_comment(line: &str) -> &str {
    let b = line.as_bytes();
    let (mut sq, mut dq, mut erb, mut i) = (false, false, false, 0);
    while i < b.len() {
        if !sq && !dq && i + 1 < b.len() && b[i] == b'<' && b[i + 1] == b'%' { erb = true; i += 2; continue; }
        if erb && i + 1 < b.len() && b[i] == b'%' && b[i + 1] == b'>' { erb = false; i += 2; continue; }
        if !erb {
            if b[i] == b'\'' && !dq { sq = !sq; }
            else if b[i] == b'"' && !sq { dq = !dq; }
            else if b[i] == b'#' && !sq && !dq && (i == 0 || b[i - 1].is_ascii_whitespace()) { return &line[..i]; }
        }
        i += 1;
    }
    line
}

fn extract_env_ref(raw: &str, path: &str, line: usize) -> Result<String, CompileError> {
    let inner = unquote(raw).trim();
    let var = if let Some(rest) = inner.strip_prefix("${").and_then(|r| r.strip_suffix('}')) {
        rest.trim()
    } else if let Some(erb) = inner.strip_prefix("<%=").and_then(|r| r.strip_suffix("%>")) {
        let expr = erb.trim();
        if let Some(arg) = expr.strip_prefix("ENV[").and_then(|r| r.strip_suffix(']')) { unquote(arg) }
        else if let Some(arg) = expr.strip_prefix("ENV.fetch(").and_then(|r| r.strip_suffix(')')) {
            if arg.contains(',') { return Err(err_at(path, line, "E-STORAGE-YAML", format!("unsupported ERB default in `{raw}`"))); }
            unquote(arg)
        } else { return Err(err_at(path, line, "E-STORAGE-YAML", format!("arbitrary ERB `{raw}` is forbidden in `storage.yml`"))); }
    } else {
        return Err(err_at(path, line, "E-STORAGE-YAML", format!("expected static env reference (`ENV[\"VAR\"]`, `ENV.fetch(\"VAR\")`, or `${{VAR}}`), got `{raw}`")));
    };
    if !is_valid_env(var) { return Err(err_at(path, line, "E-STORAGE-YAML", format!("invalid environment variable `{var}`"))); }
    Ok(var.to_string())
}
#[derive(Default)]
struct RawService {
    name: String, backend: Option<StorageBackend>, root: Option<String>,
    bucket_env: Option<String>, region_env: Option<String>, endpoint_env: Option<String>,
    primary: Option<String>, mirrors: Vec<String>, mirror_mode: MirrorMode,
}

fn parse_storage_yaml(yaml_path: &str, content: &str) -> Result<BTreeMap<String, StorageServiceSpec>, CompileError> {
    let (mut raw_list, mut seen, mut cur, mut mirrors_indent) = (Vec::new(), BTreeSet::new(), None::<RawService>, None::<usize>);
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.starts_with('\t') { return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", "tabs are not allowed for YAML indentation")); }
        let clean = strip_comment(raw_line);
        let trimmed = clean.trim();
        if trimmed.is_empty() || trimmed == "---" { continue; }
        let indent = clean.len() - clean.trim_start_matches(' ').len();
        if indent == 0 {
            if let Some(prev) = cur.take() { raw_list.push(prev); }
            mirrors_indent = None;
            let Some((k, v)) = trimmed.split_once(':') else {
                return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("expected `<service>:` section header, got `{trimmed}`")));
            };
            let name = unquote(k).trim().to_string();
            if !v.trim().is_empty() || !is_valid_svc(&name) { return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("invalid storage service `{trimmed}`"))); }
            if !seen.insert(name.clone()) { return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("duplicate storage service `{name}`"))); }
            cur = Some(RawService { name, ..Default::default() });
            continue;
        }
        let Some(ref mut svc) = cur else { return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", "indented entry outside a storage service section")); };
        if let Some(m_ind) = mirrors_indent {
            if indent >= m_ind && (trimmed == "-" || trimmed.starts_with("- ")) {
                let item = unquote(trimmed.trim_start_matches('-').trim());
                if !is_valid_svc(item) { return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("invalid mirror service `{item}`"))); }
                svc.mirrors.push(item.to_string());
                continue;
            }
            mirrors_indent = None;
        }
        let Some((k_raw, v_raw)) = trimmed.split_once(':') else {
            return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("expected `key: value`, got `{trimmed}`")));
        };
        let (key, val) = (k_raw.trim(), v_raw.trim());
        match key {
            "service" => svc.backend = Some(StorageBackend::from_dsl(unquote(val)).ok_or_else(|| err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("unknown `service:` `{val}`")))?),
            "root" => {
                let r = unquote(val);
                if r.contains("<%") || r.contains("%>") {
                    return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("ERB is forbidden in `root:` `{r}`; use a plain relative path")));
                }
                if r.trim().is_empty() || r.bytes().any(|b| b < 0x20 || b == 0x7f) || r.split(['/', '\\']).any(|s| s == "..") {
                    return Err(err_at(yaml_path, line_no, "E-STORAGE-ROOT", format!("invalid `root:` `{r}`")));
                }
                svc.root = Some(r.to_string());
            }
            "bucket_env" | "region_env" | "endpoint_env" => {
                let env = unquote(val);
                if !is_valid_env(env) { return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("invalid env var `{env}`"))); }
                match key { "bucket_env" => svc.bucket_env = Some(env.to_string()), "region_env" => svc.region_env = Some(env.to_string()), _ => svc.endpoint_env = Some(env.to_string()) }
            }
            "bucket" | "region" | "endpoint" => {
                let env = extract_env_ref(val, yaml_path, line_no)?;
                match key { "bucket" => svc.bucket_env = Some(env), "region" => svc.region_env = Some(env), _ => svc.endpoint_env = Some(env) }
            }
            "primary" => {
                let p = unquote(val);
                if !is_valid_svc(p) { return Err(err_at(yaml_path, line_no, "E-STORAGE-MIRROR-PRIMARY", format!("invalid `primary:` `{p}`"))); }
                svc.primary = Some(p.to_string());
            }
            "mirrors" if val.is_empty() => mirrors_indent = Some(indent),
            "mirrors" if val.starts_with('[') && val.ends_with(']') => {
                for item in val[1..val.len() - 1].split(',').map(unquote) {
                    if !is_valid_svc(item) { return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("invalid mirror item `{item}`"))); }
                    svc.mirrors.push(item.to_string());
                }
            }
            "mirrors" => return Err(err_at(yaml_path, line_no, "E-STORAGE-YAML", "`mirrors:` expects a YAML list or `[a, b]`")),
            "mirror_mode" => svc.mirror_mode = MirrorMode::from_dsl(unquote(val)).ok_or_else(|| err_at(yaml_path, line_no, "E-STORAGE-YAML", format!("invalid `mirror_mode:` `{val}`")))?,
            _ => if val.contains("<%") || val.contains("%>") { let _ = extract_env_ref(val, yaml_path, line_no)?; }
        }
    }
    if let Some(prev) = cur.take() { raw_list.push(prev); }
    let mut services = BTreeMap::new();
    for raw in raw_list {
        let backend = raw.backend.ok_or_else(|| err_at(yaml_path, 1, "E-STORAGE-YAML", format!("service `{}` is missing `service:`", raw.name)))?;
        if backend != StorageBackend::Mirror && (raw.primary.is_some() || !raw.mirrors.is_empty()) {
            return Err(err_at(yaml_path, 1, "E-STORAGE-YAML", format!("non-mirror service `{}` cannot declare `primary:` or `mirrors:`", raw.name)));
        }
        let def = StorageConfig::default_for(backend, 1);
        services.insert(raw.name.clone(), StorageServiceSpec {
            name: raw.name, backend, root: raw.root.unwrap_or(def.root),
            bucket_env: raw.bucket_env.unwrap_or(def.bucket_env), region_env: raw.region_env.unwrap_or(def.region_env),
            endpoint_env: raw.endpoint_env.unwrap_or(def.endpoint_env), primary: raw.primary, mirrors: raw.mirrors, mirror_mode: raw.mirror_mode,
        });
    }
    validate_mirror_graph(yaml_path, &services)?;
    Ok(services)
}
fn validate_mirror_graph(yaml_path: &str, services: &BTreeMap<String, StorageServiceSpec>) -> Result<(), CompileError> {
    let names: Vec<&str> = services.keys().map(String::as_str).collect();
    for svc in services.values() {
        if svc.backend != StorageBackend::Mirror { continue; }
        let Some(ref pri) = svc.primary else { return Err(err_at(yaml_path, 1, "E-STORAGE-MIRROR-PRIMARY", format!("mirror `{}` must declare `primary:`", svc.name))); };
        if !services.contains_key(pri) { return Err(err_suggest(yaml_path, 1, "E-STORAGE-MIRROR-PRIMARY", format!("mirror `{}` primary `{pri}` is not defined", svc.name), pri, names.iter().copied())); }
        if svc.mirrors.is_empty() { return Err(err_at(yaml_path, 1, "E-STORAGE-MIRROR-EMPTY", format!("mirror `{}` must declare `mirrors:`", svc.name))); }
        for m in &svc.mirrors {
            if !services.contains_key(m) { return Err(err_suggest(yaml_path, 1, "E-STORAGE-SERVICE", format!("mirror `{}` references unknown service `{m}`", svc.name), m, names.iter().copied())); }
        }
    }
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for name in services.keys() { dfs_cycle(yaml_path, name, services, &mut state)?; }
    Ok(())
}

fn dfs_cycle<'a>(yaml_path: &str, node: &'a str, services: &'a BTreeMap<String, StorageServiceSpec>, state: &mut BTreeMap<&'a str, u8>) -> Result<(), CompileError> {
    match state.get(node).copied() { Some(2) => return Ok(()), Some(1) => return Err(err_at(yaml_path, 1, "E-STORAGE-MIRROR-CYCLE", format!("cycle detected in storage mirror `{node}`"))), _ => {} }
    state.insert(node, 1);
    if let Some(svc) = services.get(node) {
        for dep in svc.primary.iter().chain(svc.mirrors.iter()) { dfs_cycle(yaml_path, dep.as_str(), services, state)?; }
    }
    state.insert(node, 2);
    Ok(())
}
fn resolve_yaml_file(source_path: &str, app_root: Option<&Path>, cfg: &StorageConfig) -> Result<Option<PathBuf>, CompileError> {
    let (rel, required) = match cfg.config_path.as_deref() { Some(p) => (p, true), None => ("config/storage.yml", false) };
    let Some(root) = app_root else { return if required { Err(err_at(source_path, cfg.line, "E-STORAGE-YAML", format!("storage config `{rel}` not found"))) } else { Ok(None) }; };
    let candidate = root.join(rel);
    if !candidate.is_file() { return if required { Err(err_at(source_path, cfg.line, "E-STORAGE-YAML", format!("storage config `{rel}` not found"))) } else { Ok(None) }; }
    let canon_root = std::fs::canonicalize(root).map_err(|e| err_at(source_path, cfg.line, "E-STORAGE-YAML", format!("cannot resolve root: {e}")))?;
    let canon_file = std::fs::canonicalize(&candidate).map_err(|e| err_at(source_path, cfg.line, "E-STORAGE-YAML", format!("cannot resolve `{rel}`: {e}")))?;
    if !canon_file.starts_with(&canon_root) { return Err(err_at(source_path, cfg.line, "E-STORAGE-YAML", format!("storage config `{rel}` escapes project root"))); }
    Ok(Some(canon_file))
}

/// Load and validate `config/storage.yml` (when present or required) into `ir.t6.storage`.
pub fn hydrate_storage_config(source_path: &str, app_root: Option<&Path>, ir: &mut AxumIr) -> Result<(), CompileError> {
    let Some(cfg) = ir.t6.storage.as_mut() else { return Ok(()); };
    let Some(yaml_file) = resolve_yaml_file(source_path, app_root, cfg)? else {
        if !cfg.requires_yaml { return Ok(()); }
        let name = cfg.active_service.as_deref().unwrap_or("unknown");
        return Err(err_suggest(source_path, cfg.line, "E-STORAGE-BACKEND", format!("unknown storage backend `{name}`"), name, ["local", "s3", "gcs"]));
    };
    let yaml_label = yaml_file.to_string_lossy().into_owned();
    let content = std::fs::read_to_string(&yaml_file).map_err(|e| err_at(source_path, cfg.line, "E-STORAGE-YAML", format!("failed to read `{yaml_label}`: {e}")))?;
    let mut services = parse_storage_yaml(&yaml_label, &content)?;
    let active_name = cfg.active_service.clone().unwrap_or_else(|| cfg.backend.as_str().to_string());
    if let Some(svc) = services.get_mut(&active_name) {
        cfg.backend = svc.backend;
        cfg.root = svc.root.clone();
        cfg.bucket_env = svc.bucket_env.clone();
        cfg.region_env = svc.region_env.clone();
        cfg.endpoint_env = svc.endpoint_env.clone();
        if cfg.mirror_mode_overridden { svc.mirror_mode = cfg.mirror_mode; } else { cfg.mirror_mode = svc.mirror_mode; }
    } else if cfg.requires_yaml || cfg.config_path.is_some() {
        let names: Vec<&str> = services.keys().map(String::as_str).collect();
        return Err(err_suggest(source_path, cfg.line, "E-STORAGE-SERVICE", format!("storage service `{active_name}` not found in `{yaml_label}`"), &active_name, names));
    } else {
        services.insert(active_name.clone(), StorageServiceSpec {
            name: active_name, backend: cfg.backend, root: cfg.root.clone(), bucket_env: cfg.bucket_env.clone(),
            region_env: cfg.region_env.clone(), endpoint_env: cfg.endpoint_env.clone(), primary: None, mirrors: Vec::new(), mirror_mode: cfg.mirror_mode,
        });
    }
    cfg.services = services;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rails_erb_env_and_mirror_graph_and_rejects_bad_configs() {
        let yml = "local:\n  service: Disk\n  root: storage/dev\ns3_pri:\n  service: S3\n  bucket: <%= ENV.fetch(\"PRI_BKT\") %>\n  region: ${PRI_REG}\ngcs_bak:\n  service: GCS\n  bucket: <%= ENV['BAK_BKT'] %>\nprod:\n  service: Mirror\n  primary: s3_pri\n  mirrors:\n    - gcs_bak\n  mirror_mode: best_effort\n";
        let svcs = parse_storage_yaml("storage.yml", yml).unwrap();
        assert_eq!(svcs["s3_pri"].bucket_env, "PRI_BKT");
        assert_eq!(svcs["s3_pri"].region_env, "PRI_REG");
        assert_eq!(svcs["gcs_bak"].bucket_env, "BAK_BKT");
        assert_eq!(svcs["prod"].mirror_mode, MirrorMode::BestEffort);
        let bad = [
            ("E-STORAGE-YAML", "s:\n  service: S3\n  bucket: <%= system('id') %>\n"),
            ("E-STORAGE-MIRROR-PRIMARY", "m:\n  service: Mirror\n  primary: nope\n  mirrors: [a]\na:\n  service: Disk\n"),
            ("E-STORAGE-MIRROR-EMPTY", "m:\n  service: Mirror\n  primary: a\na:\n  service: Disk\n"),
            ("E-STORAGE-MIRROR-CYCLE", "a:\n  service: Mirror\n  primary: b\n  mirrors: [b]\nb:\n  service: Mirror\n  primary: a\n  mirrors: [a]\n"),
        ];
        for (code, src) in bad {
            let msg = parse_storage_yaml("storage.yml", src).unwrap_err().to_string();
            assert!(msg.contains(code), "expected {code} in {msg}");
        }
    }
}
