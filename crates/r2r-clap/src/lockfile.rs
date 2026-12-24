use crate::emit;
use crate::laws;
use crate::schema::CliIr;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

/// Vetted `Cargo.lock` resolving all default emitter dependencies (`clap`, `regex`, `proptest`, etc.).
pub const VETTED_LOCK: &str = include_str!("../vetted/Cargo.lock");

#[derive(Debug, Clone)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
    /// Each dependency reference as `(name, optional_version)`.
    dependencies: Vec<(String, Option<String>)>,
}

fn parse_vetted_packages() -> Vec<LockPackage> {
    let mut pkgs = Vec::new();
    let mut blocks = VETTED_LOCK.split("[[package]]\n");
    let _header = blocks.next();

    for block in blocks {
        let mut name = String::new();
        let mut version = String::new();
        let mut source = None;
        let mut checksum = None;
        let mut dependencies = Vec::new();
        let mut in_deps = false;

        for line in block.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                in_deps = false;
                continue;
            }
            if in_deps {
                if trimmed == "]" {
                    in_deps = false;
                    continue;
                }
                if let Some(raw) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix("\",")) {
                    dependencies.push(parse_dep_label(raw));
                } else if let Some(raw) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                    dependencies.push(parse_dep_label(raw));
                }
                continue;
            }
            if let Some(v) = parse_kv_str(trimmed, "name") {
                name = v;
            } else if let Some(v) = parse_kv_str(trimmed, "version") {
                version = v;
            } else if let Some(v) = parse_kv_str(trimmed, "source") {
                source = Some(v);
            } else if let Some(v) = parse_kv_str(trimmed, "checksum") {
                checksum = Some(v);
            } else if trimmed == "dependencies = [" {
                in_deps = true;
            }
        }

        // Skip the synthetic root placeholder package (`clap_dsl_vetted`, which has no `source`).
        if !name.is_empty() && source.is_some() {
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

fn parse_kv_str(line: &str, key: &str) -> Option<String> {
    let rest = line.strip_prefix(key)?.strip_prefix(" = \"")?;
    let val = rest.strip_suffix('"')?;
    Some(val.to_string())
}

fn parse_dep_label(raw: &str) -> (String, Option<String>) {
    let mut parts = raw.split_whitespace();
    let name = parts.next().unwrap_or_default().to_string();
    let ver = parts.next().map(|s| s.to_string());
    (name, ver)
}

/// Set of all registry crate names present in the vetted `Cargo.lock`.
pub fn vetted_names() -> BTreeSet<String> {
    parse_vetted_packages()
        .into_iter()
        .map(|p| p.name)
        .collect()
}

/// Returns `true` iff every crate declared by `ir` is covered by `VETTED_LOCK`.
pub fn is_pinned(ir: &CliIr) -> bool {
    if ir.uses_sqlite_runtime || ir.sql.is_some() || ir.uses_http_client {
        return false;
    }
    if ir.crates.is_empty() {
        return true;
    }
    let names = vetted_names();
    ir.crates.iter().all(|c| names.contains(&c.name))
}

/// Trim `VETTED_LOCK` down to the exact transitive dependency closure of `ir` and insert the
/// emitted root package, formatted in canonical Cargo v4 `Cargo.lock` order.
/// Returns `None` if any `rust_crate` in `ir` is not in `VETTED_LOCK`.
pub fn pin(ir: &CliIr) -> Option<String> {
    if ir.uses_sqlite_runtime || ir.sql.is_some() || ir.uses_http_client {
        return None;
    }
    let all = parse_vetted_packages();
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, pkg) in all.iter().enumerate() {
        by_name.entry(pkg.name.clone()).or_default().push(idx);
    }

    // Collect root dependencies matching `emit::cargo_toml(ir)`.
    let mut root_dep_names: Vec<(String, Option<String>)> = Vec::new();
    if !ir.direct_parser {
        root_dep_names.push(("clap".to_string(), None));
    }
    if ir.uses_memchr() && !ir.crates.iter().any(|c| c.name == "memchr") {
        root_dep_names.push(("memchr".to_string(), None));
    }
    if ir.uses_aho_corasick() && !ir.crates.iter().any(|c| c.name == "aho-corasick") {
        root_dep_names.push(("aho-corasick".to_string(), None));
    }
    if !ir.regexes.is_empty() || ir.uses_runtime_regex() {
        root_dep_names.push(("regex".to_string(), None));
    }
    if laws::needs_proptest(ir) {
        root_dep_names.push(("proptest".to_string(), None));
    }
    for c in &ir.crates {
        if !by_name.contains_key(&c.name) {
            return None;
        }
        root_dep_names.push((c.name.clone(), None));
    }

    // Resolve each dependency to concrete `(name, version)` index in `all` via BFS.
    let resolve = |dep_name: &str, dep_ver: Option<&str>| -> Option<usize> {
        let candidates = by_name.get(dep_name)?;
        if let Some(v) = dep_ver {
            candidates
                .iter()
                .copied()
                .find(|&i| all[i].version == v)
                .or_else(|| candidates.first().copied())
        } else {
            candidates
                .iter()
                .copied()
                .max_by_key(|&i| version_sort_key(&all[i].version))
        }
    };

    let mut visited: BTreeSet<usize> = BTreeSet::new();
    let mut queue: VecDeque<usize> = VecDeque::new();
    let mut resolved_root_deps: Vec<(String, Option<String>)> = Vec::new();

    for (dname, dver) in &root_dep_names {
        let idx = resolve(dname, dver.as_deref())?;
        resolved_root_deps.push((all[idx].name.clone(), Some(all[idx].version.clone())));
        if visited.insert(idx) {
            queue.push_back(idx);
        }
    }

    while let Some(idx) = queue.pop_front() {
        for (dname, dver) in &all[idx].dependencies {
            if let Some(child_idx) = resolve(dname, dver.as_deref()) {
                if visited.insert(child_idx) {
                    queue.push_back(child_idx);
                }
            }
        }
    }

    // Build final package list: included registry packages + emitted root crate.
    let mut final_pkgs: Vec<LockPackage> = visited.iter().map(|&i| all[i].clone()).collect();
    final_pkgs.push(LockPackage {
        name: ir.name.clone(),
        version: ir.version.clone(),
        source: None,
        checksum: None,
        dependencies: resolved_root_deps,
    });

    // Count occurrences of each package name in the trimmed set so Cargo v4 dependency labels
    // omit versions for unique names (e.g. `"syn 3.0.10"` -> `"syn"` when only one `syn` remains).
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for pkg in &final_pkgs {
        *name_counts.entry(pkg.name.clone()).or_insert(0) += 1;
    }

    // Canonical Cargo sort order: by `(name, semver)`.
    final_pkgs.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| version_sort_key(&a.version).cmp(&version_sort_key(&b.version)))
    });

    let mut out = String::from(
        "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n",
    );

    for pkg in &final_pkgs {
        out.push_str("\n[[package]]\n");
        out.push_str(&format!("name = \"{}\"\n", pkg.name));
        out.push_str(&format!("version = \"{}\"\n", pkg.version));
        if let Some(ref src) = pkg.source {
            out.push_str(&format!("source = \"{src}\"\n"));
        }
        if let Some(ref cksum) = pkg.checksum {
            out.push_str(&format!("checksum = \"{cksum}\"\n"));
        }
        if !pkg.dependencies.is_empty() {
            let mut labels: Vec<String> = pkg
                .dependencies
                .iter()
                .map(|(dname, dver)| {
                    if name_counts.get(dname).copied().unwrap_or(0) > 1 {
                        if let Some(v) = dver {
                            format!("{dname} {v}")
                        } else if let Some(idx) = resolve(dname, None) {
                            format!("{dname} {}", all[idx].version)
                        } else {
                            dname.clone()
                        }
                    } else {
                        dname.clone()
                    }
                })
                .collect();
            labels.sort();
            labels.dedup();
            out.push_str("dependencies = [\n");
            for label in labels {
                out.push_str(&format!(" \"{label}\",\n"));
            }
            out.push_str("]\n");
        }
    }

    Some(out)
}

fn version_sort_key(v: &str) -> (u64, u64, u64, String) {
    let (core, rest) = match v.split_once('-') {
        Some((c, r)) => (c, format!("0-{r}")),
        None => (v, "1".to_string()),
    };
    let mut nums = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    let major = nums.next().unwrap_or(0);
    let minor = nums.next().unwrap_or(0);
    let patch = nums.next().unwrap_or(0);
    (major, minor, patch, rest)
}

/// Write an emitted CLI crate (`Cargo.toml`, `src/main.rs`, and pinned `Cargo.lock` if vetted)
/// to `out_dir`, only overwriting files whose content changed so Cargo preserves incremental mtimes.
/// Returns `true` if a vetted `Cargo.lock` was written.
pub fn emit_crate(ir: &CliIr, out_dir: &Path) -> std::io::Result<bool> {
    let emitted = emit::files(ir);
    let pinned = emitted.contains_key("Cargo.lock");
    r2r_core::write_emitted_files(out_dir, &emitted)?;
    Ok(pinned)
}
