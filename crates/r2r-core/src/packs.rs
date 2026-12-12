//! Pack DAG validation and strict cross-pack encapsulation checks.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Declarative manifest describing one application pack.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PackManifest {
    pub name: String,
    pub owns_tables: Vec<String>,
    pub depends_on: Vec<String>,
    pub exports: Vec<String>,
    pub mount_prefix: Option<String>,
    pub line: usize,
}

/// Classification of a cross-module reference checked against pack boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PackRefKind {
    SymbolRead,
    TableRead,
    TableWrite,
}

/// Recorded reference from a caller to a pack-owned table or symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackAccess {
    pub caller_pack: Option<String>,
    pub caller_label: String,
    pub target_pack: Option<String>,
    pub target_name: String,
    #[serde(default)]
    pub target_symbol: Option<String>,
    pub kind: PackRefKind,
    pub line: usize,
}

/// Symbol defined inside a pack.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackSymbol {
    pub pack: String,
    pub name: String,
    pub line: usize,
}

/// Structured pack DAG or encapsulation violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackViolation {
    pub code: &'static str,
    pub line: usize,
    pub message: String,
}

fn push_err(out: &mut Vec<PackViolation>, code: &'static str, line: usize, message: String) {
    out.push(PackViolation { code, line, message });
}

fn is_valid_pack_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn normalize_mount_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let stripped = trimmed.trim_end_matches('/');
    if stripped.is_empty() { "/".into() } else { stripped.into() }
}

/// Infer the owning pack name from a path containing a `packs/<name>/...` segment.
pub fn infer_pack_from_path(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    let segs: Vec<&str> = normalized.split('/').collect();
    if segs.contains(&"..") {
        return None;
    }
    let idx = segs.iter().position(|s| *s == "packs")?;
    let name = *segs.get(idx + 1)?;
    (idx + 2 < segs.len() && is_valid_pack_name(name)).then(|| name.to_string())
}

/// Validate pack names, uniqueness, dependencies, DAG acyclicity, table
/// ownership exclusivity, and normalized `mount_prefix` uniqueness.
pub fn validate_pack_graph(packs: &[PackManifest]) -> Result<(), Vec<PackViolation>> {
    let mut errs = Vec::new();
    let mut declared: BTreeMap<&str, &PackManifest> = BTreeMap::new();
    for pack in packs {
        if !is_valid_pack_name(&pack.name) {
            push_err(&mut errs, "PACK_INVALID_NAME", pack.line, format!("invalid pack name '{}': expected [a-z][a-z0-9_]*", pack.name));
        } else if declared.contains_key(pack.name.as_str()) {
            push_err(&mut errs, "PACK_DUPLICATE", pack.line, format!("duplicate pack '{}'", pack.name));
        } else {
            declared.insert(pack.name.as_str(), pack);
        }
    }

    let (mut table_owners, mut mount_owners, mut adj) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for (&name, &pack) in &declared {
        let mut deps = BTreeSet::new();
        for dep in &pack.depends_on {
            if dep == name {
                push_err(&mut errs, "PACK_SELF_DEP", pack.line, format!("pack '{name}' cannot depend on itself"));
            } else if !declared.contains_key(dep.as_str()) {
                push_err(&mut errs, "PACK_UNKNOWN_DEP", pack.line, format!("pack '{name}' depends on unknown pack '{dep}'"));
            } else {
                deps.insert(dep.as_str());
            }
        }
        adj.insert(name, (pack.line, deps));

        for table in &pack.owns_tables {
            if let Some(&prev) = table_owners.get(table.as_str()) {
                if prev != name {
                    push_err(&mut errs, "PACK_TABLE_CONFLICT", pack.line, format!("table '{table}' is owned by both pack '{prev}' and pack '{name}'"));
                }
            } else {
                table_owners.insert(table.as_str(), name);
            }
        }
        if let Some(norm) = pack.mount_prefix.as_deref().map(normalize_mount_prefix).filter(|s| !s.is_empty()) {
            if let Some(&prev) = mount_owners.get(&norm) {
                if prev != name {
                    push_err(&mut errs, "PACK_MOUNT_CONFLICT", pack.line, format!("mount_prefix '{norm}' conflicts between pack '{prev}' and pack '{name}'"));
                }
            } else {
                mount_owners.insert(norm, name);
            }
        }
    }

    let (mut state, mut stack, mut seen) = (BTreeMap::new(), Vec::new(), BTreeSet::new());
    for &node in adj.keys() {
        if state.get(node).copied().unwrap_or(0) == 0 {
            dfs_cycle(node, &adj, &mut state, &mut stack, &mut seen, &mut errs);
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

fn dfs_cycle<'a>(
    node: &'a str,
    adj: &BTreeMap<&'a str, (usize, BTreeSet<&'a str>)>,
    state: &mut BTreeMap<&'a str, u8>,
    stack: &mut Vec<&'a str>,
    seen: &mut BTreeSet<Vec<&'a str>>,
    errs: &mut Vec<PackViolation>,
) {
    state.insert(node, 1);
    stack.push(node);
    if let Some((_, deps)) = adj.get(node) {
        for &dep in deps {
            match state.get(dep).copied().unwrap_or(0) {
                0 => dfs_cycle(dep, adj, state, stack, seen, errs),
                1 => if let Some(pos) = stack.iter().position(|&n| n == dep) {
                    let slice = &stack[pos..];
                    let min_i = slice.iter().enumerate().min_by_key(|(_, n)| *n).map(|(i, _)| i).unwrap_or(0);
                    let canon: Vec<&str> = slice[min_i..].iter().chain(&slice[..min_i]).copied().collect();
                    if seen.insert(canon.clone()) {
                        let line = adj.get(canon[0]).map(|(l, _)| *l).unwrap_or(0);
                        let chain: Vec<&str> = canon.iter().copied().chain([canon[0]]).collect();
                        push_err(errs, "PACK_CYCLE", line, format!("pack dependency cycle: {}", chain.join(" -> ")));
                    }
                },
                _ => {}
            }
        }
    }
    stack.pop();
    state.insert(node, 2);
}

/// Return pack names in dependencies-first topological order with deterministic
/// lexicographical tie-breaking.
pub fn topological_order(packs: &[PackManifest]) -> Result<Vec<String>, Vec<PackViolation>> {
    validate_pack_graph(packs)?;
    let (mut in_deg, mut dependents) = (BTreeMap::<&str, usize>::new(), BTreeMap::<&str, BTreeSet<&str>>::new());
    for pack in packs {
        let name = pack.name.as_str();
        let deps: BTreeSet<&str> = pack.depends_on.iter().map(String::as_str).collect();
        in_deg.insert(name, deps.len());
        dependents.entry(name).or_default();
        for dep in deps {
            dependents.entry(dep).or_default().insert(name);
        }
    }
    let mut ready: BTreeSet<&str> = in_deg.iter().filter_map(|(&n, &d)| (d == 0).then_some(n)).collect();
    let mut order = Vec::with_capacity(packs.len());
    while let Some(name) = ready.pop_first() {
        order.push(name.to_string());
        for &child in dependents.get(name).into_iter().flatten() {
            if let Some(deg) = in_deg.get_mut(child) {
                *deg -= 1;
                if *deg == 0 {
                    ready.insert(child);
                }
            }
        }
    }
    Ok(order)
}

fn strip_pack_prefix<'a>(pack_name: &str, name: &'a str) -> &'a str {
    name.split_once("::").and_then(|(p, r)| p.eq_ignore_ascii_case(pack_name).then_some(r)).unwrap_or(name)
}

fn lookup_pack<'a>(candidate: &str, packs: &BTreeMap<&'a str, &'a PackManifest>) -> Option<&'a str> {
    packs.get_key_value(candidate).map(|(&k, _)| k)
        .or_else(|| packs.keys().find(|k| k.eq_ignore_ascii_case(candidate)).copied())
}

fn pack_exports(pack: &PackManifest, raw: &str, bare: &str) -> bool {
    pack.exports.iter().any(|e| e == raw || e == bare || strip_pack_prefix(&pack.name, e) == bare)
}

fn resolve_symbol<'a>(
    access: &'a PackAccess,
    packs: &BTreeMap<&'a str, &'a PackManifest>,
    sym_owners: &BTreeMap<&'a str, Vec<&'a str>>,
) -> Option<(&'a str, &'a str)> {
    if let Some((pfx, rest)) = access.target_name.split_once("::") {
        if let Some(p) = lookup_pack(pfx, packs) {
            return Some((p, rest));
        }
    }
    if let Some(p) = access.target_pack.as_deref().and_then(|tp| lookup_pack(tp, packs)) {
        return Some((p, strip_pack_prefix(p, &access.target_name)));
    }
    let owners = sym_owners.get(access.target_name.as_str())?;
    if let Some(caller) = access.caller_pack.as_deref().filter(|c| owners.contains(c)) {
        return Some((caller, access.target_name.as_str()));
    }
    owners.first().copied().map(|o| (o, access.target_name.as_str()))
}

fn check_dep(
    access: &PackAccess,
    owner: &str,
    packs: &BTreeMap<&str, &PackManifest>,
    errs: &mut Vec<PackViolation>,
) {
    if let Some(caller) = access.caller_pack.as_deref() {
        if !packs.get(caller).is_some_and(|m| m.depends_on.iter().any(|d| d == owner)) {
            push_err(errs, "PACK_DEP_MISSING", access.line, format!(
                "{} in pack '{}' accesses '{}' in pack '{}', which is not listed in depends_on",
                access.caller_label, caller, access.target_name, owner
            ));
        }
    }
}

/// Enforce strict pack encapsulation across table writes, table reads, and
/// symbol reads.
pub fn validate_pack_accesses(
    packs: &[PackManifest],
    symbols: &[PackSymbol],
    accesses: &[PackAccess],
) -> Result<(), Vec<PackViolation>> {
    let (mut pack_by_name, mut table_owner) = (BTreeMap::new(), BTreeMap::new());
    let mut sym_owners: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for pack in packs {
        pack_by_name.insert(pack.name.as_str(), pack);
        for table in &pack.owns_tables {
            table_owner.entry(table.as_str()).or_insert(pack.name.as_str());
        }
    }
    for sym in symbols {
        let owners = sym_owners.entry(sym.name.as_str()).or_default();
        if !owners.contains(&sym.pack.as_str()) {
            owners.push(sym.pack.as_str());
        }
    }

    let mut errs = Vec::new();
    for access in accesses {
        match access.kind {
            PackRefKind::TableWrite => {
                let Some(&owner) = table_owner.get(access.target_name.as_str()) else { continue };
                if access.caller_pack.as_deref() == Some(owner) { continue; }
                push_err(&mut errs, "PACK_TABLE_WRITE_DENIED", access.line, format!(
                    "{} cannot mutate table '{}' owned by pack '{}'; call an exported service of '{}' instead",
                    access.caller_label, access.target_name, owner, owner
                ));
            }
            PackRefKind::TableRead => {
                let Some(&owner) = table_owner.get(access.target_name.as_str()) else { continue };
                if access.caller_pack.as_deref() == Some(owner) { continue; }
                check_dep(access, owner, &pack_by_name, &mut errs);
                let Some(&m) = pack_by_name.get(owner) else { continue };
                let ok = pack_exports(m, &access.target_name, &access.target_name)
                    || access.target_symbol.as_deref().is_some_and(|s| pack_exports(m, s, strip_pack_prefix(owner, s)));
                if !ok {
                    push_err(&mut errs, "PACK_PRIVATE_SYMBOL", access.line, format!(
                        "{} cannot read table '{}' owned by pack '{}'; export it from '{}' first",
                        access.caller_label, access.target_name, owner, owner
                    ));
                }
            }
            PackRefKind::SymbolRead => {
                let Some((owner, bare)) = resolve_symbol(access, &pack_by_name, &sym_owners) else { continue };
                if access.caller_pack.as_deref() == Some(owner) { continue; }
                check_dep(access, owner, &pack_by_name, &mut errs);
                let Some(&m) = pack_by_name.get(owner) else { continue };
                if !pack_exports(m, &access.target_name, bare) {
                    push_err(&mut errs, "PACK_PRIVATE_SYMBOL", access.line, format!(
                        "{} cannot access private symbol '{}' in pack '{}'; add '{}' to exports of '{}'",
                        access.caller_label, bare, owner, bare, owner
                    ));
                }
            }
        }
    }
    if errs.is_empty() { Ok(()) } else { Err(errs) }
}

/// Format violations as newline-separated `path:line: [CODE] message` lines.
pub fn format_violations(path: &str, violations: &[PackViolation]) -> String {
    violations
        .iter()
        .map(|v| format!("{path}:{}: [{}] {}", v.line, v.code, v.message))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pack(name: &str, deps: &[&str], tables: &[&str], exports: &[&str]) -> PackManifest {
        PackManifest {
            name: name.into(),
            owns_tables: tables.iter().map(|s| (*s).into()).collect(),
            depends_on: deps.iter().map(|s| (*s).into()).collect(),
            exports: exports.iter().map(|s| (*s).into()).collect(),
            mount_prefix: None,
            line: 1,
        }
    }

    fn access(
        caller_pack: Option<&str>, caller_label: &str, target_name: &str,
        target_symbol: Option<&str>, kind: PackRefKind, line: usize,
    ) -> PackAccess {
        PackAccess {
            caller_pack: caller_pack.map(str::to_string), caller_label: caller_label.into(),
            target_pack: None, target_name: target_name.into(),
            target_symbol: target_symbol.map(str::to_string), kind, line,
        }
    }

    fn sym(pack: &str, name: &str, line: usize) -> PackSymbol {
        PackSymbol { pack: pack.into(), name: name.into(), line }
    }

    #[test]
    fn infer_pack_from_path_cases() {
        assert_eq!(infer_pack_from_path("packs/billing/models.rb").as_deref(), Some("billing"));
        assert_eq!(infer_pack_from_path("packs\\billing_v2\\app.rb").as_deref(), Some("billing_v2"));
        assert_eq!(infer_pack_from_path("/srv/app/packs/accounts/users.rb").as_deref(), Some("accounts"));
        assert_eq!(infer_pack_from_path("nested/dir/packs/core/a/b.rb").as_deref(), Some("core"));
        for bad in [
            "app/models/user.rb", "my_packs/billing/models.rb", "packs/billing",
            "packs/Billing/models.rb", "packs/2fast/models.rb", "packs/../secret.rb",
            "packs/billing/../../etc/passwd",
        ] {
            assert_eq!(infer_pack_from_path(bad), None, "{bad}");
        }
    }

    #[test]
    fn valid_dag_and_deterministic_topological_order() {
        let packs = vec![
            pack("billing", &["accounts", "core"], &["invoices"], &["Invoice"]),
            pack("analytics", &["core"], &["events"], &[]),
            pack("accounts", &["core"], &["users"], &["User"]),
            pack("core", &[], &[], &[]),
        ];
        assert_eq!(topological_order(&packs).unwrap(), vec!["core", "accounts", "analytics", "billing"]);
    }

    #[test]
    fn detects_two_and_three_node_cycles() {
        let two = vec![pack("billing", &["accounts"], &[], &[]), pack("accounts", &["billing"], &[], &[])];
        let e2 = validate_pack_graph(&two).unwrap_err();
        assert_eq!(e2.len(), 1);
        assert_eq!(e2[0].code, "PACK_CYCLE");
        assert!(e2[0].message.contains("accounts -> billing -> accounts"), "{}", e2[0].message);

        let three = vec![pack("a", &["b"], &[], &[]), pack("b", &["c"], &[], &[]), pack("c", &["a"], &[], &[])];
        let e3 = validate_pack_graph(&three).unwrap_err();
        assert_eq!(e3.len(), 1);
        assert_eq!(e3[0].code, "PACK_CYCLE");
        assert!(e3[0].message.contains("a -> b -> c -> a"), "{}", e3[0].message);
    }

    #[test]
    fn refuses_invalid_duplicate_self_unknown_table_and_mount_conflicts() {
        let mut a = pack("accounts", &[], &["users"], &[]);
        a.mount_prefix = Some("/api/".into());
        let mut b = pack("billing", &["billing", "ghost"], &["users"], &[]);
        b.mount_prefix = Some("/api".into());
        let mut c = pack("root_a", &[], &[], &[]);
        c.mount_prefix = Some("/".into());
        let mut d = pack("root_b", &[], &[], &[]);
        d.mount_prefix = Some("///".into());
        let packs = vec![pack("BadName", &[], &[], &[]), a, b, pack("accounts", &[], &[], &[]), c, d];
        let errs = validate_pack_graph(&packs).unwrap_err();
        let codes: Vec<&str> = errs.iter().map(|e| e.code).collect();
        for req in ["PACK_INVALID_NAME", "PACK_DUPLICATE", "PACK_SELF_DEP", "PACK_UNKNOWN_DEP"] {
            assert!(codes.contains(&req), "missing {req} in {codes:?}");
        }
        let tbl = errs.iter().find(|e| e.code == "PACK_TABLE_CONFLICT").unwrap();
        assert!(tbl.message.contains("users") && tbl.message.contains("accounts") && tbl.message.contains("billing"));
        assert_eq!(errs.iter().filter(|e| e.code == "PACK_MOUNT_CONFLICT").count(), 2);
    }

    #[test]
    fn strict_table_write_and_read_encapsulation() {
        let packs = vec![
            pack("billing", &[], &["invoices"], &["Invoice"]),
            pack("reporting", &["billing"], &[], &[]),
            pack("shipping", &[], &[], &[]),
        ];
        let ok = vec![
            access(Some("billing"), "Billing::Issue", "invoices", Some("Invoice"), PackRefKind::TableWrite, 10),
            access(Some("reporting"), "Reporting::Summary", "invoices", Some("Invoice"), PackRefKind::TableRead, 12),
        ];
        assert!(validate_pack_accesses(&packs, &[], &ok).is_ok());

        let bad = vec![
            access(Some("reporting"), "Reporting::Void", "invoices", Some("Invoice"), PackRefKind::TableWrite, 20),
            access(None, "App::Admin", "invoices", Some("Invoice"), PackRefKind::TableWrite, 25),
            access(Some("shipping"), "Shipping::Check", "invoices", Some("Invoice"), PackRefKind::TableRead, 30),
            access(Some("reporting"), "Reporting::Raw", "invoices", Some("PrivateLedger"), PackRefKind::TableRead, 35),
        ];
        let codes: Vec<(usize, &str)> = validate_pack_accesses(&packs, &[], &bad)
            .unwrap_err().into_iter().map(|e| (e.line, e.code)).collect();
        assert_eq!(codes, vec![
            (20, "PACK_TABLE_WRITE_DENIED"), (25, "PACK_TABLE_WRITE_DENIED"),
            (30, "PACK_DEP_MISSING"), (35, "PACK_PRIVATE_SYMBOL"),
        ]);
    }

    #[test]
    fn strict_symbol_read_and_formatting() {
        let packs = vec![
            pack("billing", &[], &["invoices"], &["Invoice"]),
            pack("reporting", &["billing"], &[], &[]),
            pack("shipping", &[], &[], &[]),
        ];
        let symbols = vec![
            sym("billing", "Invoice", 1), sym("billing", "LedgerEntry", 2),
            sym("billing", "Helper", 3), sym("shipping", "Helper", 4),
        ];
        let ok = vec![
            access(Some("reporting"), "Reporting::Job", "Billing::Invoice", None, PackRefKind::SymbolRead, 5),
            access(None, "App::Home", "Invoice", None, PackRefKind::SymbolRead, 6),
            access(Some("shipping"), "Shipping::Track", "Helper", None, PackRefKind::SymbolRead, 7),
        ];
        assert!(validate_pack_accesses(&packs, &symbols, &ok).is_ok());

        let bad = vec![
            access(Some("reporting"), "Reporting::Job", "LedgerEntry", None, PackRefKind::SymbolRead, 11),
            access(Some("shipping"), "Shipping::Job", "Invoice", None, PackRefKind::SymbolRead, 12),
            access(None, "App::Home", "LedgerEntry", None, PackRefKind::SymbolRead, 13),
        ];
        let errs = validate_pack_accesses(&packs, &symbols, &bad).unwrap_err();
        let codes: Vec<(usize, &str)> = errs.iter().map(|e| (e.line, e.code)).collect();
        assert_eq!(codes, vec![
            (11, "PACK_PRIVATE_SYMBOL"), (12, "PACK_DEP_MISSING"), (13, "PACK_PRIVATE_SYMBOL"),
        ]);
        let formatted = format_violations("app.rb", &errs);
        assert!(formatted.starts_with("app.rb:11: [PACK_PRIVATE_SYMBOL] "));
        assert_eq!(formatted.lines().count(), 3);
    }
}
