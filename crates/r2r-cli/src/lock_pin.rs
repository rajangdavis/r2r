use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

#[derive(Debug, Clone)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    dependencies: Vec<(String, Option<String>)>,
}

/// Honor `R2R_LOCK=<path>` by writing a Cargo.lock tailored to the emitted `Cargo.toml`.
/// Fails closed if `Cargo.toml` is present and any direct dependency cannot be pinned or lacks a registry checksum.
pub(crate) fn apply_r2r_lock(files: &mut BTreeMap<String, String>) -> Result<(), String> {
    let Some(lock_path) = std::env::var("R2R_LOCK")
        .ok()
        .filter(|v| !v.trim().is_empty())
    else {
        return Ok(());
    };
    apply_r2r_lock_from_path(files, std::path::Path::new(lock_path.trim()))
}

pub(crate) fn apply_r2r_lock_from_path(
    files: &mut BTreeMap<String, String>,
    lock_path: &std::path::Path,
) -> Result<(), String> {
    let raw_lock = std::fs::read_to_string(lock_path)
        .map_err(|e| format!("failed to read R2R_LOCK `{}`: {e}", lock_path.display()))?;
    let pinned = match files.get("Cargo.toml") {
        Some(manifest) => pin_lock_for_manifest(manifest, &raw_lock).ok_or_else(|| {
            format!(
                "R2R_LOCK `{}` failed closed: cannot pin all direct dependencies and registry checksums for emitted Cargo.toml",
                lock_path.display()
            )
        })?,
        None => raw_lock,
    };
    files.insert("Cargo.lock".to_string(), pinned);
    Ok(())
}

/// Trim a vetted Cargo.lock down to the exact transitive closure of `manifest_toml`.
pub(crate) fn pin_lock_for_manifest(manifest_toml: &str, vetted_lock: &str) -> Option<String> {
    let (pkg_name, pkg_version, direct_deps) = parse_manifest(manifest_toml)?;
    let mut all = parse_lock_packages(vetted_lock);
    if all.is_empty() {
        return None;
    }

    // Prune optional transitive deps enabled only by server/MCP features not present in this manifest.
    let has_axum = direct_deps.contains_key("axum");
    let has_rmcp = direct_deps.contains_key("rmcp");
    let has_chrono = direct_deps.contains_key("chrono");
    let tokio_spec = direct_deps.get("tokio").map(String::as_str).unwrap_or("");
    let tokio_full = tokio_spec.contains("\"full\"");
    let tokio_signal = tokio_full || tokio_spec.contains("\"signal\"");
    let tokio_parking_lot = tokio_full || tokio_spec.contains("\"parking_lot\"");
    let tokio_macros = tokio_full || tokio_spec.contains("\"macros\"");
    for pkg in &mut all {
        match pkg.name.as_str() {
            "tokio" if direct_deps.contains_key("tokio") => {
                pkg.dependencies.retain(|(dep, _)| {
                    (dep != "signal-hook-registry" || tokio_signal)
                        && (dep != "parking_lot" || tokio_parking_lot)
                        && (dep != "tokio-macros" || tokio_macros)
                });
            }
            "hyper" if !has_axum => {
                pkg.dependencies.retain(|(dep, _)| dep != "httpdate");
            }
            "schemars" if !has_rmcp && !has_chrono => {
                pkg.dependencies.retain(|(dep, _)| dep != "chrono");
            }
            _ => {}
        }
    }

    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, pkg) in all.iter().enumerate() {
        by_name.entry(pkg.name.clone()).or_default().push(idx);
    }
    for indices in by_name.values_mut() {
        indices.sort_by(|&a, &b| cmp_semver(&all[a].version, &all[b].version));
    }

    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut root_dep_indices: Vec<usize> = Vec::new();

    for (dep_name, dep_spec) in &direct_deps {
        let req_ver = extract_dep_version(dep_spec);
        let prefer_path = Some(dep_spec.contains("path"));
        let idx = select_pkg_index(&all, &by_name, dep_name, req_ver.as_deref(), prefer_path)?;
        root_dep_indices.push(idx);
        if visited.insert(idx) {
            queue.push_back(idx);
        }
    }

    while let Some(idx) = queue.pop_front() {
        for (dep_name, dep_ver) in &all[idx].dependencies {
            if let Some(next_idx) =
                select_pkg_index(&all, &by_name, dep_name, dep_ver.as_deref(), None)
            {
                if visited.insert(next_idx) {
                    queue.push_back(next_idx);
                }
            }
        }
    }

    for &idx in &visited {
        let pkg = &all[idx];
        let is_registry = pkg.source.as_deref().is_some_and(|s| s.starts_with("registry+"));
        if is_registry && pkg.checksum.as_deref().is_none_or(|c| c.trim().is_empty()) {
            return None;
        }
    }

    let mut name_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for &idx in &visited {
        *name_counts.entry(all[idx].name.as_str()).or_insert(0) += 1;
    }

    let mut ordered: Vec<(String, String, Option<usize>)> = visited
        .iter()
        .map(|&idx| (all[idx].name.clone(), all[idx].version.clone(), Some(idx)))
        .collect();
    ordered.push((pkg_name.clone(), pkg_version.clone(), None));
    ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| cmp_semver(&a.1, &b.1)));

    let mut out = String::from(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n",
    );

    for (_name, _ver, maybe_idx) in ordered {
        out.push_str("\n[[package]]\n");
        match maybe_idx {
            None => {
                let _ = writeln!(out, "name = \"{pkg_name}\"");
                let _ = writeln!(out, "version = \"{pkg_version}\"");
                if !root_dep_indices.is_empty() {
                    let mut labels: Vec<String> = root_dep_indices
                        .iter()
                        .map(|&i| format_dep_label(&all[i], &name_counts))
                        .collect();
                    labels.sort();
                    labels.dedup();
                    out.push_str("dependencies = [\n");
                    for label in labels {
                        let _ = writeln!(out, " \"{label}\",");
                    }
                    out.push_str("]\n");
                }
            }
            Some(idx) => {
                let pkg = &all[idx];
                let _ = writeln!(out, "name = \"{}\"", pkg.name);
                let _ = writeln!(out, "version = \"{}\"", pkg.version);
                if let Some(ref src) = pkg.source {
                    let _ = writeln!(out, "source = \"{src}\"");
                }
                if let Some(ref cs) = pkg.checksum {
                    let _ = writeln!(out, "checksum = \"{cs}\"");
                }
                if !pkg.dependencies.is_empty() {
                    let mut labels: Vec<String> = pkg
                        .dependencies
                        .iter()
                        .filter_map(|(dn, dv)| {
                            select_pkg_index(&all, &by_name, dn, dv.as_deref(), None)
                                .filter(|ni| visited.contains(ni))
                                .map(|ni| format_dep_label(&all[ni], &name_counts))
                        })
                        .collect();
                    labels.sort();
                    labels.dedup();
                    if !labels.is_empty() {
                        out.push_str("dependencies = [\n");
                        for label in labels {
                            let _ = writeln!(out, " \"{label}\",");
                        }
                        out.push_str("]\n");
                    }
                }
            }
        }
    }

    Some(out)
}

fn format_dep_label(pkg: &LockPackage, name_counts: &BTreeMap<&str, usize>) -> String {
    if name_counts.get(pkg.name.as_str()).copied().unwrap_or(0) > 1 {
        format!("{} {}", pkg.name, pkg.version)
    } else {
        pkg.name.clone()
    }
}

fn select_pkg_index(
    all: &[LockPackage],
    by_name: &BTreeMap<String, Vec<usize>>,
    name: &str,
    req_ver: Option<&str>,
    prefer_path: Option<bool>,
) -> Option<usize> {
    let candidates = by_name.get(name)?;
    let filtered: Vec<usize> = match prefer_path {
        Some(true) => candidates.iter().copied().filter(|&i| all[i].source.is_none()).collect(),
        Some(false) => candidates.iter().copied().filter(|&i| all[i].source.is_some()).collect(),
        None => Vec::new(),
    };
    let pool: &[usize] = if filtered.is_empty() { candidates } else { &filtered };
    if let Some(raw_req) = req_ver {
        let cleaned = raw_req.trim_start_matches(['=', '^', '~']);
        if let Some(&exact) = pool.iter().find(|&&i| all[i].version == cleaned) {
            return Some(exact);
        }
        let prefix_dot = format!("{cleaned}.");
        if let Some(&matched) = pool
            .iter()
            .rev()
            .find(|&&i| all[i].version.starts_with(&prefix_dot))
        {
            return Some(matched);
        }
        if let Some(&compat) = pool
            .iter()
            .rev()
            .find(|&&i| is_caret_compatible(cleaned, &all[i].version))
        {
            return Some(compat);
        }
        return None;
    }
    pool.last().copied()
}

fn is_caret_compatible(req: &str, ver: &str) -> bool {
    let parse_nums = |s: &str| -> Option<(u64, u64, u64)> {
        let core = s.split('-').next().unwrap_or(s);
        let mut parts = core.split('.');
        let maj = parts.next()?.parse().ok()?;
        let min = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let pat = parts.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        Some((maj, min, pat))
    };
    let (Some(r), Some(v)) = (parse_nums(req), parse_nums(ver)) else {
        return false;
    };
    if r.0 > 0 {
        v.0 == r.0 && v >= r
    } else if r.1 > 0 {
        v.0 == 0 && v.1 == r.1 && v >= r
    } else {
        v == r
    }
}

fn cmp_semver(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| -> (u64, u64, u64, String) {
        let (core, pre) = s.split_once('-').unwrap_or((s, ""));
        let mut it = core.split('.');
        let maj = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let min = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let pat = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        (maj, min, pat, pre.to_string())
    };
    parse(a).cmp(&parse(b))
}

fn parse_manifest(toml: &str) -> Option<(String, String, BTreeMap<String, String>)> {
    let mut section = 0u8; // 1 = package, 2 = dependencies
    let mut name = String::new();
    let mut version = String::new();
    let mut deps = BTreeMap::new();
    for raw in toml.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            section = match line {
                "[package]" => 1,
                "[dependencies]" => 2,
                _ => 0,
            };
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let (k, v) = (k.trim(), v.trim());
        match section {
            1 if k == "name" => name = unquote(v).unwrap_or_default(),
            1 if k == "version" => version = unquote(v).unwrap_or_default(),
            2 if !k.is_empty() => {
                deps.insert(k.to_string(), v.to_string());
            }
            _ => {}
        }
    }
    if name.is_empty() || version.is_empty() {
        return None;
    }
    Some((name, version, deps))
}

fn extract_dep_version(spec: &str) -> Option<String> {
    let s = spec.trim();
    if let Some(q) = unquote(s) {
        return Some(q);
    }
    let idx = s.find("version")?;
    let rest = &s[idx + 7..];
    let eq = rest.find('=')?;
    let after = rest[eq + 1..].trim_start();
    let start = after.strip_prefix('"')?;
    let end = start.find('"')?;
    Some(start[..end].to_string())
}

fn unquote(s: &str) -> Option<String> {
    s.strip_prefix('"')?.strip_suffix('"').map(str::to_string)
}

fn parse_lock_packages(lock: &str) -> Vec<LockPackage> {
    let mut pkgs = Vec::new();
    let mut blocks = lock.split("[[package]]\n");
    let _header = blocks.next();
    for block in blocks {
        let mut name = String::new();
        let mut version = String::new();
        let mut source = None;
        let mut checksum = None;
        let mut dependencies = Vec::new();
        let mut in_deps = false;

        for raw in block.lines() {
            let line = raw.trim();
            if line.is_empty() {
                in_deps = false;
                continue;
            }
            if in_deps {
                if line == "]" {
                    in_deps = false;
                    continue;
                }
                let trimmed = line.trim_end_matches(',');
                if let Some(label) = unquote(trimmed) {
                    let mut parts = label.split_whitespace();
                    let dn = parts.next().unwrap_or_default().to_string();
                    let dv = parts.next().map(str::to_string);
                    if !dn.is_empty() {
                        dependencies.push((dn, dv));
                    }
                }
                continue;
            }
            if let Some(v) = line.strip_prefix("name = ").and_then(unquote) {
                name = v;
            } else if let Some(v) = line.strip_prefix("version = ").and_then(unquote) {
                version = v;
            } else if let Some(v) = line.strip_prefix("source = ").and_then(unquote) {
                source = Some(v);
            } else if let Some(v) = line.strip_prefix("checksum = ").and_then(unquote) {
                checksum = Some(v);
            } else if line == "dependencies = [" {
                in_deps = true;
            }
        }
        if !name.is_empty() && !version.is_empty() {
            pkgs.push(LockPackage {
                name,
                version,
                source,
                checksum,
                dependencies,
            });
        }
    }
    pkgs
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_VETTED: &str = r#"# This file is automatically @generated by Cargo.
version = 4

[[package]]
name = "alpha"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaa"
dependencies = [
 "beta",
]

[[package]]
name = "beta"
version = "2.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbbb"

[[package]]
name = "gamma"
version = "0.5.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "cccc"
"#;

    #[test]
    fn pins_subset_manifest_from_superset_vetted_lock() {
        let manifest = r#"[package]
name = "demo_app"
version = "0.1.0"
edition = "2021"

[dependencies]
alpha = "1"
"#;
        let pinned = pin_lock_for_manifest(manifest, SAMPLE_VETTED).expect("pin ok");
        assert!(pinned.contains("name = \"demo_app\""));
        assert!(pinned.contains("name = \"alpha\""));
        assert!(pinned.contains("name = \"beta\""));
        assert!(!pinned.contains("name = \"gamma\""));
    }

    #[test]
    fn preserves_path_dependencies_without_source_field() {
        let vetted = format!(
            "{SAMPLE_VETTED}\n[[package]]\nname = \"local-text\"\nversion = \"0.1.0\"\n"
        );
        let manifest = r#"[package]
name = "demo_app"
version = "0.1.0"
edition = "2021"

[dependencies]
alpha = "1"
local-text = { path = "../local-text" }
"#;
        let pinned = pin_lock_for_manifest(manifest, &vetted).expect("pin ok");
        assert!(pinned.contains("name = \"local-text\""));
        assert!(!pinned.contains("name = \"gamma\""));
    }

    #[test]
    fn apply_r2r_lock_fails_closed_on_unresolvable_direct_dep_or_missing_checksum() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let lock_path = std::env::temp_dir().join(format!("r2r_lock_fail_{}_{nanos}.lock", std::process::id()));
        std::fs::write(&lock_path, SAMPLE_VETTED).expect("write temp lock");

        let missing_dep_manifest = r#"[package]
name = "demo_app"
version = "0.1.0"
edition = "2021"

[dependencies]
nonexistent-crate = "1.0"
"#;
        let mut files = BTreeMap::from([("Cargo.toml".to_string(), missing_dep_manifest.to_string())]);
        let err = apply_r2r_lock_from_path(&mut files, &lock_path)
            .expect_err("missing direct dep must fail closed instead of falling back to raw lock");
        assert!(err.contains("failed closed"), "err={err}");
        assert!(!files.contains_key("Cargo.lock"), "must not write fallback Cargo.lock on error");
        let _ = std::fs::remove_file(&lock_path);

        let no_cs_lock = r#"version = 4

[[package]]
name = "alpha"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let ok_manifest = r#"[package]
name = "demo_app"
version = "0.1.0"
edition = "2021"

[dependencies]
alpha = "1"
"#;
        assert!(pin_lock_for_manifest(ok_manifest, no_cs_lock).is_none());
        assert!(pin_lock_for_manifest(ok_manifest, "").is_none());
    }
}
