use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Vetted Cargo.lock resolving the default r2r-rmcp dependency set
/// (rmcp =3.10.0, serde, serde_json, schemars, tokio, anyhow, axum, regex).
pub const VETTED_LOCK: &str = include_str!("../vetted/Cargo.lock");

#[derive(Debug, Clone)]
struct LockPackage {
    name: String,
    version: String,
    source: Option<String>,
    checksum: Option<String>,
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
                } else if let Some(raw) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"'))
                {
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

/// Set of all registry crate names present in the vetted Cargo.lock.
pub fn vetted_names() -> BTreeSet<String> {
    parse_vetted_packages()
        .into_iter()
        .map(|p| p.name)
        .collect()
}

/// Trim VETTED_LOCK down to the exact transitive dependency closure of dep_names
/// and insert the emitted root package in canonical Cargo v4 Cargo.lock format.
/// Returns None if any crate in dep_names is absent from VETTED_LOCK.
pub fn pin(pkg_name: &str, version: &str, dep_names: &[&str]) -> Option<String> {
    pin_for_rmcp(pkg_name, version, dep_names, dep_names.contains(&"axum"), false)
}

/// Trim VETTED_LOCK down to the exact transitive dependency closure of dep_names,
/// pruning rmcp's HTTP-only and elicitation-only optional dependencies according
/// to the active feature set so cargo --locked succeeds offline.
pub fn pin_for_rmcp(
    pkg_name: &str,
    version: &str,
    dep_names: &[&str],
    is_http: bool,
    uses_elicit: bool,
) -> Option<String> {
    if dep_names.contains(&"rusqlite") {
        return None;
    }
    let mut all = parse_vetted_packages();
    const HTTP_ONLY_RMCP_DEPS: &[&str] = &[
        "async-trait",
        "bytes",
        "http",
        "http-body",
        "http-body-util",
        "rand",
        "sse-stream",
        "tokio-stream",
        "tower-service",
    ];
    for pkg in &mut all {
        if pkg.name == "rmcp" {
            if !is_http {
                pkg.dependencies
                    .retain(|(d, _)| !HTTP_ONLY_RMCP_DEPS.contains(&d.as_str()));
            }
            if !uses_elicit {
                pkg.dependencies.retain(|(d, _)| d != "url");
            }
        } else if pkg.name == "getrandom" {
            if !is_http && !dep_names.contains(&"rand") {
                pkg.dependencies.retain(|(d, _)| d != "rand_core");
            }
            if pkg.version.starts_with("0.2.") && !dep_names.contains(&"jsonwebtoken") {
                pkg.dependencies.retain(|(d, _)| d != "js-sys" && d != "wasm-bindgen");
            }
        }
    }
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, pkg) in all.iter().enumerate() {
        by_name.entry(pkg.name.clone()).or_default().push(idx);
    }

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

    for &dname in dep_names {
        let preferred_ver = if dname == "base64" { Some("0.22.1") } else { None };
        let idx = resolve(dname, preferred_ver)?;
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

    let mut final_pkgs: Vec<LockPackage> = visited.iter().map(|&i| all[i].clone()).collect();
    final_pkgs.push(LockPackage {
        name: pkg_name.to_string(),
        version: version.to_string(),
        source: None,
        checksum: None,
        dependencies: resolved_root_deps,
    });

    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for pkg in &final_pkgs {
        *name_counts.entry(pkg.name.clone()).or_insert(0) += 1;
    }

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
