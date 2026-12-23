use super::policy::{find_banned_crate, is_approved_fips_provider, normalize_crate_name};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

fn parse_toml_quoted_value(rhs: &str) -> Option<String> {
    let s = rhs.trim_start();
    let quote = s.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let mut out = String::new();
    let mut chars = s[1..].chars();
    while let Some(ch) = chars.next() {
        if quote == b'"' && ch == '\\' {
            if let Some(esc) = chars.next() {
                out.push(esc);
            }
            continue;
        }
        if ch as u32 == u32::from(quote) {
            return Some(out);
        }
        out.push(ch);
    }
    None
}

fn strip_toml_comment(line: &str) -> &str {
    let (mut in_d, mut in_s, mut esc) = (false, false, false);
    for (idx, ch) in line.char_indices() {
        if in_d {
            if esc { esc = false; } else if ch == '\\' { esc = true; } else if ch == '"' { in_d = false; }
        } else if in_s {
            if ch == '\'' { in_s = false; }
        } else {
            match ch {
                '"' => in_d = true,
                '\'' => in_s = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn unquote_toml_key(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn extract_inline_package_rename(rhs: &str) -> Option<String> {
    let trimmed = rhs.trim();
    if !trimmed.starts_with('{') {
        return None;
    }
    let inner = trimmed.strip_prefix('{').and_then(|s| s.rsplit_once('}').map(|(b, _)| b)).unwrap_or(trimmed);
    for entry in inner.split(',') {
        if let Some((k, v)) = entry.split_once('=') {
            if k.trim() == "package" {
                return parse_toml_quoted_value(v);
            }
        }
    }
    None
}

fn match_dep_subtable(header: &str, include_dev_and_ws: bool) -> Option<String> {
    let prefixes: &[&str] = if include_dev_and_ws {
        &["dependencies.", "dev-dependencies.", "build-dependencies.", "workspace.dependencies."]
    } else {
        &["dependencies.", "build-dependencies."]
    };
    for prefix in prefixes {
        if let Some(rest) = header.strip_prefix(prefix) {
            return Some(unquote_toml_key(rest.split('.').next().unwrap_or(rest)));
        }
    }
    if header.starts_with("target.") {
        let markers: &[&str] = if include_dev_and_ws {
            &[".dependencies.", ".dev-dependencies.", ".build-dependencies."]
        } else {
            &[".dependencies.", ".build-dependencies."]
        };
        for marker in markers {
            if let Some((_, rest)) = header.split_once(marker) {
                return Some(unquote_toml_key(rest.split('.').next().unwrap_or(rest)));
            }
        }
    }
    None
}

fn is_dep_section_header(header: &str, include_dev_and_ws: bool) -> bool {
    if matches!(header, "dependencies" | "build-dependencies")
        || (include_dev_and_ws && matches!(header, "dev-dependencies" | "workspace.dependencies"))
    {
        return true;
    }
    if header.starts_with("target.") {
        if header.ends_with(".dependencies") || header.ends_with(".build-dependencies") {
            return include_dev_and_ws || !header.ends_with(".dev-dependencies");
        }
        return include_dev_and_ws && header.ends_with(".dev-dependencies");
    }
    false
}

fn extract_cargo_toml_deps_inner(toml_content: &str, include_dev_and_ws: bool) -> Vec<String> {
    let mut deps = Vec::new();
    let mut seen = BTreeSet::new();
    let mut in_dep_section = false;
    let mut pending_subtable: Option<(String, Option<String>)> = None;
    let mut push_dep = |name: String| {
        if !name.is_empty() && seen.insert(name.clone()) {
            deps.push(name);
        }
    };
    let flush_sub = |pending: &mut Option<(String, Option<String>)>, push: &mut dyn FnMut(String)| {
        if let Some((alias, real_pkg)) = pending.take() {
            if include_dev_and_ws {
                push(alias);
                if let Some(real) = real_pkg { push(real); }
            } else {
                push(real_pkg.unwrap_or(alias));
            }
        }
    };
    for raw_line in toml_content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            flush_sub(&mut pending_subtable, &mut push_dep);
            let header = line.trim_start_matches('[').trim_end_matches(']').trim();
            in_dep_section = is_dep_section_header(header, include_dev_and_ws);
            if !in_dep_section {
                pending_subtable = match_dep_subtable(header, include_dev_and_ws).map(|d| (d, None));
            }
            continue;
        }
        if let Some((_, ref mut real_pkg)) = pending_subtable {
            if let Some((lhs, rhs)) = line.split_once('=') {
                if lhs.trim() == "package" {
                    if let Some(pkg) = parse_toml_quoted_value(rhs) { *real_pkg = Some(pkg); }
                }
            }
            continue;
        }
        if !in_dep_section { continue; }
        if let Some((lhs, rhs)) = line.split_once('=') {
            let dep_name = unquote_toml_key(lhs.trim().split('.').next().unwrap_or("").trim());
            let renamed = extract_inline_package_rename(rhs);
            if include_dev_and_ws {
                push_dep(dep_name);
                if let Some(real_pkg) = renamed { push_dep(real_pkg); }
            } else {
                push_dep(renamed.unwrap_or(dep_name));
            }
        }
    }
    flush_sub(&mut pending_subtable, &mut push_dep);
    deps
}

/// Extracts all dependency crate names declared in a `Cargo.toml` file.
pub fn extract_cargo_toml_deps(toml_content: &str) -> Vec<String> {
    extract_cargo_toml_deps_inner(toml_content, true)
}

/// Extracts ONLY runtime and build dependency crate names from a `Cargo.toml` file
/// (excluding `[dev-dependencies]`, `[target.*.dev-dependencies]`, and `[workspace.dependencies]`).
pub fn extract_cargo_toml_runtime_deps(toml_content: &str) -> Vec<String> {
    extract_cargo_toml_deps_inner(toml_content, false)
}

pub(crate) fn extract_cargo_toml_package_name(toml_content: &str) -> Option<String> {
    let mut in_package = false;
    for raw_line in toml_content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() { continue; }
        if line.starts_with('[') && line.ends_with(']') {
            in_package = line.trim_start_matches('[').trim_end_matches(']').trim() == "package";
            continue;
        }
        if in_package {
            if let Some((lhs, rhs)) = line.split_once('=') {
                if lhs.trim() == "name" {
                    return parse_toml_quoted_value(rhs).map(|n| normalize_crate_name(&n));
                }
            }
        }
    }
    None
}

/// A single FIPS 140-3 violation discovered during crate or lockfile auditing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAuditFinding {
    pub crate_name: String,
    pub version: Option<String>,
    pub reason: String,
    pub alternative: String,
}

/// Summary of auditing a `Cargo.lock` dependency graph against FIPS 140-3 policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FipsCryptoAudit {
    pub passed: bool,
    pub packages_scanned: usize,
    pub approved_providers: Vec<String>,
    pub violations: Vec<CryptoAuditFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LockPackage {
    pub(crate) name: String,
    pub(crate) version: String,
    pub(crate) dependencies: Vec<String>,
}

/// Parsed `Cargo.lock` package dependency graph reusable across FIPS and PQC audits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoLockGraph {
    packages: Vec<LockPackage>,
}

fn parse_dep_array_segment(segment: &str, out: &mut Vec<String>) -> bool {
    let bytes = segment.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                let mut val = String::new();
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 1;
                        if let Some(ch) = segment[i..].chars().next() {
                            val.push(ch);
                            i += ch.len_utf8();
                        }
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else if let Some(ch) = segment[i..].chars().next() {
                        val.push(ch);
                        i += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                if let Some(crate_name) = val.split_whitespace().next() {
                    if !crate_name.is_empty() { out.push(crate_name.to_string()); }
                }
            }
            b']' => return true,
            b'#' => break,
            _ => i += 1,
        }
    }
    false
}

impl CargoLockGraph {
    /// Parses a `Cargo.lock` document once into a reusable package graph.
    pub fn parse(lock_content: &str) -> Self {
        let mut packages = Vec::new();
        let (mut in_pkg, mut in_deps) = (false, false);
        let (mut cur_name, mut cur_ver): (Option<String>, Option<String>) = (None, None);
        let mut cur_deps: Vec<String> = Vec::new();
        let flush = |pkgs: &mut Vec<LockPackage>, name: &mut Option<String>, ver: &mut Option<String>, deps: &mut Vec<String>| {
            if let Some(n) = name.take() {
                pkgs.push(LockPackage { name: n, version: ver.take().unwrap_or_default(), dependencies: std::mem::take(deps) });
            } else {
                *ver = None;
                deps.clear();
            }
        };
        for raw_line in lock_content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') { continue; }
            if in_deps {
                if parse_dep_array_segment(line, &mut cur_deps) { in_deps = false; }
                continue;
            }
            if line == "[[package]]" {
                flush(&mut packages, &mut cur_name, &mut cur_ver, &mut cur_deps);
                in_pkg = true;
                continue;
            }
            if line.starts_with('[') {
                flush(&mut packages, &mut cur_name, &mut cur_ver, &mut cur_deps);
                in_pkg = false;
                continue;
            }
            if !in_pkg { continue; }
            if let Some((lhs, rhs)) = line.split_once('=') {
                match lhs.trim() {
                    "name" => cur_name = parse_toml_quoted_value(rhs),
                    "version" => cur_ver = parse_toml_quoted_value(rhs),
                    "dependencies" => {
                        if let Some(idx) = rhs.find('[') {
                            in_deps = !parse_dep_array_segment(&rhs[idx + 1..], &mut cur_deps);
                        }
                    }
                    _ => {}
                }
            }
        }
        flush(&mut packages, &mut cur_name, &mut cur_ver, &mut cur_deps);
        Self { packages }
    }

    /// Returns all `(name, version)` pairs in lockfile order.
    pub fn all_packages(&self) -> Vec<(String, String)> {
        self.packages.iter().map(|p| (p.name.clone(), p.version.clone())).collect()
    }

    /// Computes the transitive runtime/build closure reachable from `cargo_tomls`.
    /// Falls back fail-closed to all lockfile packages when `cargo_tomls` is empty,
    /// declares no runtime deps, or the lockfile lacks dependency edges.
    pub fn runtime_closure(&self, cargo_tomls: &[&str]) -> Vec<(String, String)> {
        if cargo_tomls.is_empty() {
            return self.all_packages();
        }
        let mut root_deps: BTreeSet<String> = BTreeSet::new();
        let mut local_runtime_deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for &toml in cargo_tomls {
            let runtime_deps: Vec<String> = extract_cargo_toml_runtime_deps(toml)
                .into_iter().map(|d| normalize_crate_name(&d)).collect();
            root_deps.extend(runtime_deps.iter().cloned());
            if let Some(pkg_name) = extract_cargo_toml_package_name(toml) {
                local_runtime_deps.entry(pkg_name).or_default().extend(runtime_deps);
            }
        }
        if root_deps.is_empty() || !self.packages.iter().any(|p| !p.dependencies.is_empty()) {
            return self.all_packages();
        }
        let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, pkg) in self.packages.iter().enumerate() {
            by_name.entry(normalize_crate_name(&pkg.name)).or_default().push(idx);
        }
        let webpki_weak_ring_inactive = !root_deps.contains("rustls-webpki")
            && by_name.get("rustls").is_some_and(|idxs| {
                !idxs.is_empty()
                    && idxs.iter().all(|&i| {
                        !self.packages[i]
                            .dependencies
                            .iter()
                            .any(|d| normalize_crate_name(d) == "ring")
                    })
            });
        let mut webpki_has_non_rustls_parent = false;
        let mut skipped_webpki_ring = false;
        let mut queue: VecDeque<String> = root_deps.into_iter().collect();
        let mut visited_names: BTreeSet<String> = BTreeSet::new();
        let mut visited_indices: BTreeSet<usize> = BTreeSet::new();
        while let Some(norm_name) = queue.pop_front() {
            if !visited_names.insert(norm_name.clone()) { continue; }
            if let Some(indices) = by_name.get(&norm_name) {
                for &idx in indices {
                    visited_indices.insert(idx);
                    if let Some(local_deps) = local_runtime_deps.get(&norm_name) {
                        for dep in local_deps {
                            if dep == "rustls-webpki" && norm_name != "rustls" {
                                webpki_has_non_rustls_parent = true;
                                if skipped_webpki_ring && !visited_names.contains("ring") {
                                    queue.push_back("ring".to_string());
                                }
                            }
                            if !visited_names.contains(dep) { queue.push_back(dep.clone()); }
                        }
                    } else {
                        for dep in &self.packages[idx].dependencies {
                            let dep_norm = normalize_crate_name(dep);
                            if dep_norm == "rustls-webpki" && norm_name != "rustls" {
                                webpki_has_non_rustls_parent = true;
                                if skipped_webpki_ring && !visited_names.contains("ring") {
                                    queue.push_back("ring".to_string());
                                }
                            }
                            let skip_weak_ring = webpki_weak_ring_inactive
                                && !webpki_has_non_rustls_parent
                                && norm_name == "rustls-webpki"
                                && dep_norm == "ring"
                                && self.packages[idx]
                                    .dependencies
                                    .iter()
                                    .any(|d| normalize_crate_name(d) == "aws-lc-rs");
                            if skip_weak_ring {
                                skipped_webpki_ring = true;
                            } else if !visited_names.contains(&dep_norm) {
                                queue.push_back(dep_norm);
                            }
                        }
                    }
                }
            }
        }
        if visited_indices.is_empty() {
            return self.all_packages();
        }
        visited_indices.into_iter().map(|i| (self.packages[i].name.clone(), self.packages[i].version.clone())).collect()
    }
}

/// Extracts `(name, version)` pairs from `[[package]]` entries in a `Cargo.lock` file.
pub fn extract_cargo_lock_packages(lock_content: &str) -> Vec<(String, String)> {
    CargoLockGraph::parse(lock_content).all_packages()
}

pub(crate) fn audit_packages_with<F, B>(
    packages: &[(String, String)],
    is_approved: fn(&str) -> bool,
    find_banned: fn(&str) -> Option<B>,
    make_finding: fn(String, Option<String>, B) -> F,
) -> (usize, Vec<String>, Vec<F>) {
    let mut approved = BTreeSet::new();
    let mut violations: BTreeMap<(String, Option<String>), F> = BTreeMap::new();
    for (name, version) in packages {
        if is_approved(name) { approved.insert(name.clone()); }
        if let Some(banned) = find_banned(name) {
            let ver = if version.is_empty() { None } else { Some(version.clone()) };
            violations.entry((name.clone(), ver.clone())).or_insert_with(|| make_finding(name.clone(), ver, banned));
        }
    }
    (packages.len(), approved.into_iter().collect(), violations.into_values().collect())
}

pub(crate) fn audit_fips_packages(packages: &[(String, String)]) -> FipsCryptoAudit {
    let (packages_scanned, approved_providers, violations) = audit_packages_with(
        packages,
        is_approved_fips_provider,
        find_banned_crate,
        |crate_name, version, b| CryptoAuditFinding {
            crate_name, version, reason: b.reason.to_string(), alternative: b.alternative.to_string(),
        },
    );
    FipsCryptoAudit { passed: violations.is_empty(), packages_scanned, approved_providers, violations }
}

/// Audits all packages in a `Cargo.lock` file against [`super::BANNED_NON_FIPS_CRATES`].
pub fn audit_cargo_lock(lock_content: &str) -> FipsCryptoAudit {
    audit_fips_packages(&CargoLockGraph::parse(lock_content).all_packages())
}

pub(crate) fn resolve_runtime_lockfile_packages(lock_content: &str, cargo_tomls: &[&str]) -> Vec<(String, String)> {
    CargoLockGraph::parse(lock_content).runtime_closure(cargo_tomls)
}

/// Audits ONLY the transitive runtime/build dependency closure in `Cargo.lock`.
pub fn audit_cargo_lock_runtime(lock_content: &str, cargo_tomls: &[&str]) -> FipsCryptoAudit {
    audit_fips_packages(&resolve_runtime_lockfile_packages(lock_content, cargo_tomls))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_lock_parser_and_auditor_detect_providers_and_violations() {
        let lock = "# lock\nversion = 3\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.12.0\"\n[[package]]\nname = \"rustls\"\nversion = \"0.23.19\"\n[[package]]\nname = \"blake3\"\nversion = \"1.5.5\"\n[[package]]\nname = \"md-5\"\nversion = \"0.10.6\"\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.12.0\"\n";
        let pkgs = extract_cargo_lock_packages(lock);
        assert_eq!(pkgs.len(), 5);
        assert_eq!(pkgs[0], ("aws-lc-rs".to_string(), "1.12.0".to_string()));
        let audit = audit_cargo_lock(lock);
        assert!(!audit.passed);
        assert_eq!(audit.packages_scanned, 5);
        assert_eq!(audit.approved_providers, vec!["aws-lc-rs".to_string(), "rustls".to_string()]);
        assert_eq!(audit.violations.len(), 2);
        assert_eq!(audit.violations[0].crate_name, "blake3");
        assert_eq!(audit.violations[0].version.as_deref(), Some("1.5.5"));
        assert_eq!(audit.violations[1].crate_name, "md-5");
    }

    #[test]
    fn cargo_toml_dep_parser_handles_sections_workspace_and_renames() {
        let toml = "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n[dependencies]\n# comment\nserde = \"1.0\"\ned25519_dalek = { version = \"2\", features = [\"rand_core\"] }\nmy_hash = { package = \"blake3\", version = \"1.5\" }\naws-lc-rs.workspace = true\n[dev-dependencies]\nfastrand = \"2\"\n[build-dependencies]\nring = \"0.17\"\n[workspace.dependencies]\nsha1 = \"0.10\"\n[dependencies.md5]\nversion = \"0.7\"\n[profile.release]\nlto = true\n";
        let deps = extract_cargo_toml_deps(toml);
        for expected in ["serde", "ed25519_dalek", "my_hash", "blake3", "aws-lc-rs", "fastrand", "ring", "sha1", "md5"] {
            assert!(deps.iter().any(|d| d == expected), "expected dep {expected} in {deps:?}");
        }
        assert!(!deps.iter().any(|d| d == "name" || d == "lto"));
    }

    #[test]
    fn runtime_dep_parser_excludes_dev_and_workspace_and_resolves_package_rename() {
        let toml = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nclap = { version = \"4\", features = [\"derive\"] }\nmy_tls = { package = \"rustls\", version = \"0.23\" }\nserde.workspace = true\n[build-dependencies]\ncc = \"1\"\n[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n[target.'cfg(unix)'.dev-dependencies]\nfastrand = \"2\"\n[dev-dependencies]\nproptest = \"1\"\n[workspace.dependencies]\nchacha20 = \"0.9\"\n";
        assert_eq!(extract_cargo_toml_runtime_deps(toml), vec!["clap", "rustls", "serde", "cc", "libc"]);
    }

    #[test]
    fn runtime_lockfile_audit_allows_dev_only_proptest_and_catches_transitive_runtime_ring() {
        let dev_toml = "[package]\nname = \"calc\"\nversion = \"0.1.0\"\n[dependencies]\nclap = \"4.5\"\n[dev-dependencies]\nproptest = \"1.5\"\n";
        let lock_dev = "version = 3\n[[package]]\nname = \"calc\"\nversion = \"0.1.0\"\ndependencies = [\"clap 4.5.0\", \"proptest\"]\n[[package]]\nname = \"clap\"\nversion = \"4.5.0\"\ndependencies = [\"clap_builder\"]\n[[package]]\nname = \"clap_builder\"\nversion = \"4.5.0\"\n[[package]]\nname = \"proptest\"\nversion = \"1.5.0\"\ndependencies = [\"chacha20 0.9.1\", \"fastrand\"]\n[[package]]\nname = \"chacha20\"\nversion = \"0.9.1\"\n[[package]]\nname = \"fastrand\"\nversion = \"2.1.0\"\n";
        let clean = audit_cargo_lock_runtime(lock_dev, &[dev_toml]);
        assert!(clean.passed && clean.violations.is_empty() && clean.packages_scanned == 2);

        let tls_toml = "[package]\nname = \"svc\"\nversion = \"0.1.0\"\n[dependencies]\nmy_tls = \"0.1\"\n";
        let lock_ring = "version = 3\n[[package]]\nname = \"svc\"\nversion = \"0.1.0\"\ndependencies = [\"my_tls\"]\n[[package]]\nname = \"my_tls\"\nversion = \"0.1.0\"\ndependencies = [\"ring 0.17.8\"]\n[[package]]\nname = \"ring\"\nversion = \"0.17.8\"\n";
        let failed = audit_cargo_lock_runtime(lock_ring, &[tls_toml]);
        assert!(!failed.passed && failed.packages_scanned == 2 && failed.violations.len() == 1 && failed.violations[0].crate_name == "ring");

        let minimal = "[[package]]\nname = \"chacha20poly1305\"\nversion = \"0.10.1\"\n";
        let synthetic = audit_cargo_lock_runtime(minimal, &[dev_toml]);
        assert!(!synthetic.passed && synthetic.violations.len() == 1 && synthetic.violations[0].crate_name == "chacha20poly1305");
    }

    #[test]
    fn runtime_lockfile_audit_handles_rustls_webpki_weak_ring_artifact() {
        let app_rustls = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nrustls = \"0.23\"\naws-lc-rs = \"1\"\n";
        let lock_weak_artifact = "version = 3\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"rustls\", \"aws-lc-rs\"]\n[[package]]\nname = \"rustls\"\nversion = \"0.23.37\"\ndependencies = [\"aws-lc-rs\", \"rustls-webpki\"]\n[[package]]\nname = \"rustls-webpki\"\nversion = \"0.103.17\"\ndependencies = [\"aws-lc-rs\", \"ring\"]\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.20.0\"\n[[package]]\nname = \"ring\"\nversion = \"0.17.14\"\n";
        let pass = audit_cargo_lock_runtime(lock_weak_artifact, &[app_rustls]);
        assert!(pass.passed && pass.violations.is_empty(), "weak ring artifact should pass: {:?}", pass.violations);

        let lock_rustls_ring = "version = 3\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"rustls\", \"aws-lc-rs\"]\n[[package]]\nname = \"rustls\"\nversion = \"0.23.37\"\ndependencies = [\"aws-lc-rs\", \"ring\", \"rustls-webpki\"]\n[[package]]\nname = \"rustls-webpki\"\nversion = \"0.103.17\"\ndependencies = [\"aws-lc-rs\", \"ring\"]\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.20.0\"\n[[package]]\nname = \"ring\"\nversion = \"0.17.14\"\n";
        let fail_rustls_ring = audit_cargo_lock_runtime(lock_rustls_ring, &[app_rustls]);
        assert!(!fail_rustls_ring.passed && fail_rustls_ring.violations.iter().any(|v| v.crate_name == "ring"));

        let app_direct_webpki = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nrustls = \"0.23\"\nrustls-webpki = \"0.103\"\naws-lc-rs = \"1\"\n";
        let fail_direct_webpki = audit_cargo_lock_runtime(lock_weak_artifact, &[app_direct_webpki]);
        assert!(!fail_direct_webpki.passed && fail_direct_webpki.violations.iter().any(|v| v.crate_name == "ring"));

        let lock_webpki_only_ring = "version = 3\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"rustls\"]\n[[package]]\nname = \"rustls\"\nversion = \"0.23.37\"\ndependencies = [\"rustls-webpki\"]\n[[package]]\nname = \"rustls-webpki\"\nversion = \"0.103.17\"\ndependencies = [\"ring\"]\n[[package]]\nname = \"ring\"\nversion = \"0.17.14\"\n";
        let fail_only_ring = audit_cargo_lock_runtime(lock_webpki_only_ring, &[app_rustls]);
        assert!(!fail_only_ring.passed && fail_only_ring.violations.iter().any(|v| v.crate_name == "ring"));

        let app_third_party = "[package]\nname = \"app\"\nversion = \"0.1.0\"\n[dependencies]\nrustls = \"0.23\"\naws-lc-rs = \"1\"\nthird-party = \"0.1\"\n";
        let lock_third_party_webpki = "version = 3\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"rustls\", \"aws-lc-rs\", \"third-party\"]\n[[package]]\nname = \"rustls\"\nversion = \"0.23.37\"\ndependencies = [\"aws-lc-rs\", \"rustls-webpki\"]\n[[package]]\nname = \"third-party\"\nversion = \"0.1.0\"\ndependencies = [\"rustls-webpki\"]\n[[package]]\nname = \"rustls-webpki\"\nversion = \"0.103.17\"\ndependencies = [\"aws-lc-rs\", \"ring\"]\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.20.0\"\n[[package]]\nname = \"ring\"\nversion = \"0.17.14\"\n";
        let fail_third_party_webpki = audit_cargo_lock_runtime(lock_third_party_webpki, &[app_third_party]);
        assert!(!fail_third_party_webpki.passed && fail_third_party_webpki.violations.iter().any(|v| v.crate_name == "ring"));

        let lock_third_party_ring = "version = 3\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"rustls\", \"aws-lc-rs\", \"third-party\"]\n[[package]]\nname = \"rustls\"\nversion = \"0.23.37\"\ndependencies = [\"aws-lc-rs\", \"rustls-webpki\"]\n[[package]]\nname = \"third-party\"\nversion = \"0.1.0\"\ndependencies = [\"ring\"]\n[[package]]\nname = \"rustls-webpki\"\nversion = \"0.103.17\"\ndependencies = [\"aws-lc-rs\", \"ring\"]\n[[package]]\nname = \"aws-lc-rs\"\nversion = \"1.20.0\"\n[[package]]\nname = \"ring\"\nversion = \"0.17.14\"\n";
        let fail_third_party_ring = audit_cargo_lock_runtime(lock_third_party_ring, &[app_third_party]);
        assert!(!fail_third_party_ring.passed && fail_third_party_ring.violations.iter().any(|v| v.crate_name == "ring"));
    }
}
