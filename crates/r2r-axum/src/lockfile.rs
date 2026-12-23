use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Vetted `Cargo.lock` resolving the default `r2r-axum` dependency set
/// (`axum`, `tokio`, `serde`, `serde_json`, `tower`, `flate2`) and vetted optional crates.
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

/// Trim `VETTED_LOCK` down to the exact transitive dependency closure of `dep_names`
/// and insert the emitted root package in canonical Cargo v4 `Cargo.lock` format.
/// Returns `None` if any crate in `dep_names` is absent from `VETTED_LOCK`.
pub fn pin(pkg_name: &str, version: &str, dep_names: &[&str]) -> Option<String> {
    pin_with_tokio_io(pkg_name, version, dep_names, false)
}

/// Like [`pin`], additionally recording `tokio -> bytes` when `tokio` enables `io-util`.
pub fn pin_with_tokio_io(
    pkg_name: &str,
    version: &str,
    dep_names: &[&str],
    tokio_io_util: bool,
) -> Option<String> {
    let specs: Vec<(&str, &str)> = dep_names
        .iter()
        .map(|&name| {
            let spec = if name == "base64" { "\"0.22\"" } else { "*" };
            (name, spec)
        })
        .collect();
    pin_with_dep_specs(pkg_name, version, &specs, tokio_io_util)
}

/// Trim `VETTED_LOCK` down to the exact transitive dependency closure of `dep_specs`
/// (matching each `Cargo.toml` dependency spec's semver requirement to the highest
/// compatible version in `VETTED_LOCK`) and emit canonical Cargo v4 `Cargo.lock`.
/// Returns `None` if any crate in `dep_specs` has no compatible version in `VETTED_LOCK`.
pub fn pin_with_dep_specs(
    pkg_name: &str,
    version: &str,
    dep_specs: &[(&str, &str)],
    tokio_io_util: bool,
) -> Option<String> {
    let mut all = parse_vetted_packages();
    let has_dep = |name: &str| dep_specs.iter().any(|(n, _)| *n == name);
    let axum_ws_active = dep_specs
        .iter()
        .any(|(n, spec)| *n == "axum" && spec.contains("\"ws\""));
    if tokio_io_util || has_dep("sqlx") || axum_ws_active || has_dep("reqwest") {
        for pkg in &mut all {
            if pkg.name == "tokio" && !pkg.dependencies.iter().any(|(n, _)| n == "bytes") {
                pkg.dependencies.push(("bytes".to_string(), None));
            }
        }
    }
    let sqlx_pg = dep_specs.iter().any(|(n, s)| *n == "sqlx" && (s.contains("postgres") || *s == "*"));
    let sqlx_my = dep_specs.iter().any(|(n, s)| *n == "sqlx" && (s.contains("mysql") || *s == "*"));
    if has_dep("sqlx") {
        for pkg in &mut all {
            if pkg.name == "bitflags" && !pkg.dependencies.iter().any(|(n, _)| n == "serde_core") {
                pkg.dependencies.push(("serde_core".to_string(), None));
            } else if pkg.name == "futures-util" {
                for extra in ["futures-io", "futures-sink", "memchr"] {
                    if !pkg.dependencies.iter().any(|(n, _)| n == extra) {
                        pkg.dependencies.push((extra.to_string(), None));
                    }
                }
            } else if matches!(pkg.name.as_str(), "sqlx" | "sqlx-macros-core") {
                pkg.dependencies.retain(|(n, _)| (sqlx_pg || n != "sqlx-postgres") && (sqlx_my || n != "sqlx-mysql"));
            }
        }
    }
    if axum_ws_active {
        for pkg in &mut all {
            if pkg.name == "axum" {
                for (dep, ver) in [("base64", Some("0.22.1")), ("sha1", Some("0.10.7")), ("tokio-tungstenite", None)] {
                    if !pkg.dependencies.iter().any(|(n, _)| n == dep) {
                        pkg.dependencies.push((dep.to_string(), ver.map(str::to_string)));
                    }
                }
            } else if pkg.name == "futures-util" && !pkg.dependencies.iter().any(|(n, _)| n == "futures-sink") {
                pkg.dependencies.push(("futures-sink".to_string(), None));
            }
        }
    }
    if has_dep("rusqlite") {
        for pkg in &mut all {
            if pkg.name == "hashbrown"
                && pkg.version == "0.17.2"
                && !pkg.dependencies.iter().any(|(n, _)| n == "foldhash")
            {
                pkg.dependencies.push(("foldhash".to_string(), None));
            }
        }
    }
    let serde_derive_active = dep_specs
        .iter()
        .any(|(n, spec)| *n == "serde" && (spec.contains("derive") || *spec == "*"));
    if !serde_derive_active {
        for pkg in &mut all {
            if pkg.name == "serde" {
                pkg.dependencies.retain(|(n, _)| n != "serde_derive");
            }
        }
    }
    let aws_fips = dep_specs.iter().any(|(n, s)| *n == "aws-lc-rs" && s.contains("fips"));
    let rustls_ring = dep_specs.iter().any(|(n, s)| *n == "rustls" && s.contains("ring")) || has_dep("sqlx") || has_dep("reqwest");
    let rustls_aws = has_dep("aws-lc-rs") || dep_specs.iter().any(|(n, s)| *n == "rustls" && (s.contains("aws-lc-rs") || s.contains("fips") || *s == "*"));
    let rustls_log = dep_specs.iter().any(|(n, s)| *n == "rustls" && (s.contains("logging") || *s == "*"));
    for pkg in &mut all {
        match pkg.name.as_str() {
            "getrandom" if pkg.version == "0.4.3" => pkg.dependencies.retain(|(n, _)| (has_dep("rand") || has_dep("rand_core") || has_dep("reqwest") || sqlx_pg || n != "rand_core") && (has_dep("reqwest") || has_dep("scraper") || has_dep("wasm-bindgen-futures") || (n != "js-sys" && n != "wasm-bindgen"))),
            "digest" if pkg.version == "0.10.7" && !has_dep("hmac") && !has_dep("pbkdf2") && !has_dep("sqlx") && !has_dep("argon2") => pkg.dependencies.retain(|(n, _)| n != "subtle"),
            "digest" if pkg.version == "0.11.3" && !sqlx_pg => pkg.dependencies.retain(|(n, _)| n != "ctutils"),
            "ctutils" => pkg.dependencies.retain(|(n, _)| n != "subtle"),
            "rand_core" if pkg.version == "0.6.4" && !has_dep("scraper") && !has_dep("rand") && !has_dep("rand_core") => pkg.dependencies.retain(|(n, _)| n != "getrandom"),
            "aws-lc-rs" if !aws_fips => pkg.dependencies.retain(|(n, _)| n != "aws-lc-fips-sys"),
            "rustls" => pkg.dependencies.retain(|(n, _)| (rustls_ring || n != "ring") && (rustls_aws || n != "aws-lc-rs") && (rustls_log || n != "log")),
            "rustls-webpki" => pkg.dependencies.retain(|(n, _)| rustls_aws || n != "aws-lc-rs"),
            _ => {}
        }
    }
    if has_dep("reqwest") {
        let push_dep = |deps: &mut Vec<(String, Option<String>)>, n: &str, v: Option<&str>| {
            if !deps.iter().any(|(x, _)| x == n) { deps.push((n.to_string(), v.map(str::to_string))); }
        };
        for pkg in &mut all {
            match pkg.name.as_str() {
                "hyper" => push_dep(&mut pkg.dependencies, "want", None),
                "sync_wrapper" => push_dep(&mut pkg.dependencies, "futures-core", None),
                "rustls-pki-types" => push_dep(&mut pkg.dependencies, "web-time", None),
                "getrandom" if pkg.version.starts_with("0.2.") => { push_dep(&mut pkg.dependencies, "js-sys", None); push_dep(&mut pkg.dependencies, "wasm-bindgen", None); }
                "hyper-util" => { push_dep(&mut pkg.dependencies, "base64", Some("0.23.1")); for e in ["futures-channel", "futures-util", "httparse", "ipnet", "libc", "percent-encoding", "socket2", "tracing"] { push_dep(&mut pkg.dependencies, e, None); } }
                "tower-http" if !has_dep("tower-http") => pkg.dependencies.retain(|(n, _)| matches!(n.as_str(), "bitflags" | "bytes" | "futures-util" | "http" | "http-body" | "pin-project-lite" | "tower" | "tower-layer" | "tower-service" | "url")),
                "tracing" if !has_dep("tracing") => pkg.dependencies.retain(|(n, _)| matches!(n.as_str(), "pin-project-lite" | "tracing-core")),
                _ => {}
            }
        }
    }
    if !has_dep("wasm-bindgen-futures") && !has_dep("reqwest") && !sqlx_pg {
        for pkg in &mut all {
            if pkg.name == "js-sys" {
                pkg.dependencies.retain(|(n, _)| n != "futures-util");
            }
        }
    }
    let fu_sink = has_dep("sqlx") || axum_ws_active || dep_specs.iter().any(|(n, s)| *n == "futures-util" && s.contains("sink"));
    for pkg in &mut all {
        match pkg.name.as_str() {
            "tokio" if !(tokio_io_util || has_dep("sqlx") || axum_ws_active || has_dep("reqwest")) => pkg.dependencies.retain(|(n, _)| n != "bytes"),
            "cc" if !rustls_aws => pkg.dependencies.retain(|(n, _)| n != "jobserver" && n != "libc"),
            "bitflags" if !sqlx_my => pkg.dependencies.retain(|(n, _)| n != "serde_core"),
            "smallvec" if !sqlx_pg => pkg.dependencies.retain(|(n, _)| n != "serde"),
            "either" if !has_dep("sqlx") => pkg.dependencies.retain(|(n, _)| n != "serde"),
            "sqlx-core" if !sqlx_pg => pkg.dependencies.retain(|(n, _)| n != "serde_json"),
            "futures-channel" if !sqlx_pg => pkg.dependencies.retain(|(n, _)| n != "futures-sink"),
            "futures-util" => pkg.dependencies.retain(|(n, _)| (has_dep("sqlx") || (n != "futures-io" && n != "memchr")) && (fu_sink || n != "futures-sink")),
            _ => {}
        }
    }

    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, pkg) in all.iter().enumerate() {
        by_name.entry(pkg.name.clone()).or_default().push(idx);
    }

    let resolve_semver = |dep_name: &str, req: &str| -> Option<usize> {
        let candidates = by_name.get(dep_name)?;
        candidates
            .iter()
            .copied()
            .filter(|&i| matches_semver(&all[i].version, req))
            .max_by_key(|&i| version_sort_key(&all[i].version))
    };

    let resolve_edge = |dep_name: &str, dep_ver: Option<&str>| -> Option<usize> {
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

    for &(dname, dspec) in dep_specs {
        let req = extract_semver_req(dspec);
        let idx = resolve_semver(dname, req)?;
        resolved_root_deps.push((all[idx].name.clone(), Some(all[idx].version.clone())));
        if visited.insert(idx) {
            queue.push_back(idx);
        }
    }

    while let Some(idx) = queue.pop_front() {
        for (dname, dver) in &all[idx].dependencies {
            if let Some(child_idx) = resolve_edge(dname, dver.as_deref()) {
                if visited.insert(child_idx) {
                    queue.push_back(child_idx);
                }
            }
        }
    }

    let mut visited_by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for &idx in &visited {
        visited_by_name
            .entry(all[idx].name.clone())
            .or_default()
            .push(idx);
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
                        } else if let Some(cands) = visited_by_name.get(dname) {
                            if let Some(&idx) = cands
                                .iter()
                                .max_by_key(|&&i| version_sort_key(&all[i].version))
                            {
                                format!("{dname} {}", all[idx].version)
                            } else {
                                dname.clone()
                            }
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

fn extract_semver_req(spec: &str) -> &str {
    let trimmed = spec.trim();
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.trim();
    }
    if let Some(idx) = trimmed.find("version") {
        let after = trimmed[idx + "version".len()..].trim_start();
        if let Some(after_eq) = after.strip_prefix('=') {
            let after_eq = after_eq.trim_start();
            if let Some(rest) = after_eq.strip_prefix('"') {
                if let Some(end_q) = rest.find('"') {
                    return rest[..end_q].trim();
                }
            }
        }
    }
    trimmed
}

fn matches_semver(pkg_ver: &str, req: &str) -> bool {
    let req = req.trim();
    if req.is_empty() || req == "*" {
        return true;
    }
    if let Some(exact) = req.strip_prefix('=') {
        return pkg_ver == exact.trim();
    }
    let req = req.strip_prefix('^').unwrap_or(req).trim();
    if pkg_ver.contains('-') && !req.contains('-') {
        return false;
    }
    let (pmaj, pmin, ppat, _) = version_sort_key(pkg_ver);
    let req_core = req.split('-').next().unwrap_or(req);
    let parts: Vec<u64> = req_core
        .split('.')
        .filter(|s| !s.is_empty())
        .filter_map(|p| p.parse::<u64>().ok())
        .collect();
    match parts.as_slice() {
        [] => true,
        [maj] => pmaj == *maj,
        [0, min] => pmaj == 0 && pmin == *min,
        [maj, min] => pmaj == *maj && pmin >= *min,
        [0, 0, pat, ..] => pmaj == 0 && pmin == 0 && ppat == *pat,
        [0, min, pat, ..] => pmaj == 0 && pmin == *min && ppat >= *pat,
        [maj, min, pat, ..] => pmaj == *maj && (pmin, ppat) >= (*min, *pat),
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_022_resolves_to_0221_not_0231() {
        let lock = pin_with_dep_specs(
            "b64_app",
            "0.1.0",
            &[("base64", "\"0.22\"")],
            false,
        )
        .expect("base64 0.22 must resolve");
        assert!(lock.contains("name = \"base64\"\nversion = \"0.22.1\""));
        assert!(!lock.contains("version = \"0.23.1\""));
    }

    #[test]
    fn pin_with_dep_specs_ammonia_scraper_regex_base64_disambiguates() {
        let lock = pin_with_dep_specs(
            "html_app",
            "0.1.0",
            &[
                ("ammonia", "\"4\""),
                (
                    "scraper",
                    "{ version = \"0.20\", features = [\"deterministic\"] }",
                ),
                ("regex", "\"1\""),
                ("base64", "\"0.22\""),
            ],
            false,
        )
        .expect("ammonia + scraper + regex + base64 must resolve");
        assert!(lock.starts_with(
            "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n"
        ));
        assert!(lock.contains("name = \"ammonia\"\nversion = \"4.2.5\""));
        assert!(lock.contains("name = \"scraper\"\nversion = \"0.20.0\""));
        assert!(lock.contains("name = \"regex\"\nversion = \"1.13.2\""));
        assert!(lock.contains("name = \"base64\"\nversion = \"0.22.1\""));
        assert!(lock.contains("name = \"html5ever\"\nversion = \"0.27.0\""));
        assert!(lock.contains("name = \"html5ever\"\nversion = \"0.40.1\""));
        assert!(lock.contains(" \"html5ever 0.27.0\","));
        assert!(lock.contains(" \"html5ever 0.40.1\","));
        assert!(lock.contains("name = \"indexmap\""));

        let base = std::env::temp_dir().join(format!("r2r_axum_cp3_lock_meta_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src")).unwrap();
        std::fs::write(
            base.join("Cargo.toml"),
            [
                "[package]",
                "name = \"html_app\"",
                "version = \"0.1.0\"",
                "edition = \"2024\"",
                "",
                "[workspace]",
                "",
                "[dependencies]",
                "ammonia = \"4\"",
                "scraper = { version = \"0.20\", features = [\"deterministic\"] }",
                "regex = \"1\"",
                "base64 = \"0.22\"",
            ]
            .join("\n")
                + "\n",
        )
        .unwrap();
        std::fs::write(base.join("Cargo.lock"), &lock).unwrap();
        std::fs::write(base.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        assert_metadata_locked(&base, &lock);
    }

    fn assert_metadata_locked(base: &std::path::Path, lock: &str) {
        let out = run_metadata(&base.join("Cargo.toml"), true);
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).into_owned();
            let _ = run_metadata(&base.join("Cargo.toml"), false);
            let actual = std::fs::read_to_string(base.join("Cargo.lock")).unwrap_or_default();
            let a_pkgs: BTreeMap<&str, &str> = lock.split("[[package]]\n").skip(1).filter_map(|b| Some((b.lines().take(2).collect::<Vec<_>>().join(" ").leak() as &str, b))).collect();
            let b_pkgs: BTreeMap<&str, &str> = actual.split("[[package]]\n").skip(1).filter_map(|b| Some((b.lines().take(2).collect::<Vec<_>>().join(" ").leak() as &str, b))).collect();
            let mut diffs = Vec::new();
            for (k, v) in &b_pkgs {
                if a_pkgs.get(k) != Some(v) {
                    diffs.push(format!("=== DIFF {k} ===\n--- pinned ---\n{}\n+++ cargo +++\n{v}", a_pkgs.get(k).copied().unwrap_or("<missing>")));
                }
            }
            for k in a_pkgs.keys() {
                if !b_pkgs.contains_key(k) { diffs.push(format!("=== EXTRA IN PINNED {k} ===")); }
            }
            let _ = std::fs::remove_dir_all(base);
            panic!("cargo metadata --locked failed:\n{err}\n{}", diffs.join("\n"));
        }
        let _ = std::fs::remove_dir_all(base);
    }

    fn run_metadata(manifest: &std::path::Path, locked: bool) -> std::process::Output {
        let run = |offline: bool| {
            let mut cmd = std::process::Command::new("cargo");
            cmd.args(["metadata", "--format-version", "1"]);
            if locked { cmd.arg("--locked"); }
            if offline { cmd.arg("--offline"); }
            cmd.arg("--manifest-path").arg(manifest).output().expect("cargo metadata should execute")
        };
        let out = run(true);
        let err = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() && ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"].iter().any(|p| err.contains(p)) {
            return run(false);
        }
        out
    }

    #[test]
    fn pin_with_dep_specs_axum_ws_and_bcrypt_metadata_offline() {
        let lock = pin_with_dep_specs(
            "cable_app",
            "0.1.0",
            &[
                ("axum", "{ version = \"0.8\", default-features = false, features = [\"http1\", \"tokio\", \"query\", \"json\", \"ws\"] }"),
                ("tokio", "{ version = \"1\", features = [\"macros\", \"net\", \"rt-multi-thread\", \"signal\", \"sync\", \"time\"] }"),
                ("bcrypt", "\"0.17\""),
                ("ring", "\"0.17\""),
                ("base64", "\"0.22\""),
            ],
            false,
        ).expect("axum ws + bcrypt + ring + base64 must resolve");
        assert!(lock.contains("name = \"tokio-tungstenite\"\n"));
        assert!(lock.contains("name = \"futures-sink\"\n"));
        assert!(lock.contains("name = \"bcrypt\"\nversion = \"0.17.1\""));
        assert!(lock.contains("name = \"sha1\"\nversion = \"0.10.7\""));
        let base = std::env::temp_dir().join(format!("r2r_axum_cp4_lock_ws_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("src")).unwrap();
        let toml = concat!(
            "[package]\nname = \"cable_app\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n\n[dependencies]\n",
            "axum = { version = \"0.8\", default-features = false, features = [\"http1\", \"tokio\", \"query\", \"json\", \"ws\"] }\n",
            "tokio = { version = \"1\", features = [\"macros\", \"net\", \"rt-multi-thread\", \"signal\", \"sync\", \"time\"] }\n",
            "bcrypt = \"0.17\"\nring = \"0.17\"\nbase64 = \"0.22\"\n"
        );
        std::fs::write(base.join("Cargo.toml"), toml).unwrap();
        std::fs::write(base.join("Cargo.lock"), &lock).unwrap();
        std::fs::write(base.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        assert_metadata_locked(&base, &lock);
    }

    #[test]
    fn pin_with_dep_specs_rejects_unmatched_semver_and_unknown_crate() {
        for (c, v) in [("base64", "\"0.99\""), ("ammonia", "\"5\""), ("not_a_vetted_crate", "\"1\"")] { assert!(pin_with_dep_specs("bad", "0.1.0", &[(c, v)], false).is_none()); }
    }
}
