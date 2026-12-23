#![forbid(unsafe_code)]

//! Live Red / Amber / Green proof, effect, and boundary-lock status for `r2r lsp`.
//!
//! Surfaces CodeLens, InlayHint, enriched Hover, and non-blocking boundary drift
//! diagnostics for Neovim (`vim.lsp`), VS Code, and Emacs (`eglot`/`lsp-mode`).

use super::lsp_codec::{normalize_lsp_range, utf8_col_to_utf16};
use super::lsp_workspace::is_rbst;
use r2r_compose::{
    analyze_with_policy, build_boundary_lock_with_context, discover_lock_context,
    read as read_compose, verify_against_lock, verify_self_digest, BoundaryLock,
};
use r2r_core::r2r_laws::{sha256_hex, CtReceipt, KaniRunStatus};
use r2r_core::{
    emit_kani_from_reflection, BuildManifest, CompilePolicy, Diagnostic, DomainRegistry, Effect,
    ReflectionTable, Severity,
};
use r2r_ir::{eval_module_laws, ir_digest, optimize_and_analyze, EvalConfig, DEFAULT_LAW_SEED};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

const LSP_LAW_FUEL: u64 = 50_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum TrustLevel { Green, Amber, Red }

impl TrustLevel {
    pub(super) fn badge(self) -> &'static str {
        match self {
            Self::Green => "[GREEN]",
            Self::Amber => "[AMBER]",
            Self::Red => "[RED]",
        }
    }
}

#[derive(Debug, Clone)]
struct StatusItem { line: u32, level: TrustLevel, short_badge: String, title: String, markdown_detail: String }

#[derive(Default)]
struct ProofCache { kani_proved: bool, anneal_proved: bool, ct_receipt_valid: bool }

struct LawEvalInfo { passed: bool, cases: u64, failure: Option<String> }

enum BoundaryStatus {
    NotCompose,
    Missing,
    Verified { fp: String },
    Error { code: &'static str, message: String },
    CompileFailed,
}

pub(super) fn extend_capabilities(mut caps: Value) -> Value {
    caps["codeLensProvider"] = json!({ "resolveProvider": false });
    caps["inlayHintProvider"] = json!(true);
    caps
}

fn spec_dir_of(path: &Path) -> &Path {
    path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."))
}

fn find_root_line(text: &str, root_kw: Option<&str>) -> u32 {
    let Some(kw) = root_kw else { return 0; };
    for (idx, line) in text.lines().enumerate() {
        let t = line.trim_start();
        if !t.is_empty() && !t.starts_with('#') && t.starts_with(kw) { return idx as u32; }
    }
    0
}

fn find_law_line(text: &str, law_name: &str) -> u32 {
    let (sym, quoted) = (format!("law :{law_name}"), format!("law \"{law_name}\""));
    for (idx, line) in text.lines().enumerate() {
        if line.contains(&sym) || line.contains(&quoted) { return idx as u32; }
    }
    0
}

fn line_end_utf16(text: &str, line0: u32) -> u32 {
    let line = text.split('\n').nth(line0 as usize).map(|l| l.strip_suffix('\r').unwrap_or(l)).unwrap_or("");
    utf8_col_to_utf16(line, line.chars().count())
}

fn format_effects(effects: &[Effect]) -> String {
    let mut uniq = BTreeSet::new();
    let dedup: Vec<String> = effects.iter().filter(|e| !matches!(e, Effect::Pure)).map(|e| match e {
        Effect::Secret => "SECRET".to_string(),
        Effect::ConstantTime => "CONSTANT_TIME".to_string(),
        Effect::DbRead | Effect::DbWrite => "DB".to_string(),
        _ => e.to_string().to_ascii_uppercase(),
    }).filter(|s| uniq.insert(s.clone())).collect();
    if dedup.is_empty() { "pure".to_string() } else { dedup.join(", ") }
}

fn check_compose_boundary(root: &Path, source: &str) -> BoundaryStatus {
    if DomainRegistry::detect_root(source).ok().flatten().as_deref() != Some("compose") {
        return BoundaryStatus::NotCompose;
    }
    let spec_dir = spec_dir_of(root);
    let lock_path = spec_dir.join("boundary.lock");
    if !lock_path.is_file() { return BoundaryStatus::Missing; }
    let raw = match fs::read_to_string(&lock_path) {
        Ok(s) => s,
        Err(e) => return BoundaryStatus::Error { code: "E-BOUNDARY-LOCK", message: format!("failed to read boundary.lock: {e}") },
    };
    let pinned: BoundaryLock = match serde_json::from_str(&raw) {
        Ok(l) => l,
        Err(e) => return BoundaryStatus::Error { code: "E-BOUNDARY-LOCK", message: format!("invalid boundary.lock JSON: {e}") },
    };
    if let Err(e) = verify_self_digest(&pinned) {
        return BoundaryStatus::Error { code: "E-BOUNDARY-LOCK", message: e.to_string() };
    }
    let Ok(ir) = read_compose(&root.to_string_lossy(), source) else { return BoundaryStatus::CompileFailed; };
    let mut ir_no_lock = ir.clone();
    ir_no_lock.path.clear();
    let Ok(analyzed) = analyze_with_policy(&ir_no_lock, &CompilePolicy::default()) else {
        return BoundaryStatus::CompileFailed;
    };
    let ctx = match discover_lock_context(spec_dir) {
        Ok(c) => c,
        Err(e) => return BoundaryStatus::Error { code: "E-BOUNDARY-LOCK", message: e.to_string() },
    };
    let expected = build_boundary_lock_with_context(&ir, &analyzed.links, &ctx);
    match verify_against_lock(&expected, &raw) {
        Ok(()) => BoundaryStatus::Verified { fp: pinned.compose_fp },
        Err(e) => {
            let is_drift = e.diagnostics.iter().any(|d| d.code.as_deref() == Some("E-COMPOSE-BOUNDARY-DRIFT"));
            let code = if is_drift { "E-COMPOSE-BOUNDARY-DRIFT" } else { "E-BOUNDARY-LOCK" };
            BoundaryStatus::Error { code, message: e.to_string() }
        }
    }
}

pub(super) fn boundary_diagnostics(root: &Path, source: &str) -> Vec<Value> {
    match check_compose_boundary(root, source) {
        BoundaryStatus::Error { code, message } => {
            let line = find_root_line(source, Some("compose"));
            let (sl, sc, el, ec) = normalize_lsp_range(line, 0, line, 80);
            vec![json!({
                "range": { "start": { "line": sl, "character": sc }, "end": { "line": el, "character": ec } },
                "severity": 1, "code": code, "source": "r2r-boundary", "message": message
            })]
        }
        _ => Vec::new(),
    }
}

fn load_proof_cache(spec_dir: &Path, refl: Option<&ReflectionTable>, ir_sha256: Option<&str>) -> ProofCache {
    let mut cache = ProofCache::default();
    if let Ok(raw) = fs::read_to_string(spec_dir.join("ct-receipt.json")) {
        if let Ok(r) = CtReceipt::from_json(&raw) {
            cache.ct_receipt_valid = r.all_ct_passed && r.all_dse_passed;
        }
    }
    let unit_name = refl.map(|r| r.unit_name.as_str()).filter(|s| !s.is_empty()).unwrap_or("app");
    for cand in [spec_dir.join("build").join(unit_name).join("r2r-manifest.json"), spec_dir.join("r2r-manifest.json")] {
        let Ok(raw) = fs::read_to_string(&cand) else { continue; };
        let Ok(m) = serde_json::from_str::<BuildManifest>(&raw) else { continue; };
        if m.verify_self_digest().is_err() { continue; }
        if let Some(exp) = ir_sha256 {
            if m.ir_sha256.as_deref() != Some(exp) { continue; }
        } else if let Some(r) = refl {
            if m.schema_fp != r.schema_fp { continue; }
        } else {
            continue;
        }
        if let Some(pcc) = m.pcc_ledger {
            if let Some(k) = pcc.kani {
                let expected_sha = refl.map(|r| sha256_hex(emit_kani_from_reflection(r).as_bytes()));
                if k.status == KaniRunStatus::Proved.as_str() && expected_sha.is_none_or(|s| k.harness_sha256 == s) {
                    cache.kani_proved = true;
                }
            }
            if pcc.anneal.is_some_and(|a| a.untainted && a.status == "verified") { cache.anneal_proved = true; }
        }
        break;
    }
    cache
}

fn evaluate_core_laws(path: &Path, text: &str, root_kw: Option<&str>) -> (Option<String>, BTreeMap<String, LawEvalInfo>) {
    let mut map = BTreeMap::new();
    if root_kw != Some("core") { return (None, map); }
    let Ok(module) = r2r_zero_dsl::lower_to_ir(&path.to_string_lossy(), text) else { return (None, map); };
    let mut ir_copy = module.clone();
    let _ = optimize_and_analyze(&mut ir_copy);
    let ir_sha = Some(ir_digest(&ir_copy).sha256);
    if module.laws.is_empty() { return (ir_sha, map); }
    let cfg = EvalConfig { fuel: LSP_LAW_FUEL, ..EvalConfig::default() };
    let report = eval_module_laws(&module, DEFAULT_LAW_SEED, None, &cfg);
    for law in report.laws {
        let failure = law.failure.map(|f| {
            let args = f.shrunk_args.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(", ");
            match f.error { Some(e) => format!("{e}; counterexample: {args}"), None => format!("counterexample: {args}") }
        });
        map.insert(law.name, LawEvalInfo { passed: law.passed, cases: u64::from(law.cases_tested), failure });
    }
    (ir_sha, map)
}

fn errors_on_line<'a>(diags: &'a [Diagnostic], line0: u32) -> Vec<&'a Diagnostic> {
    diags.iter().filter(|d| d.severity == Severity::Error && d.span.is_some_and(|s| s.line.saturating_sub(1) as u32 == line0)).collect()
}

fn make_item(line: u32, level: TrustLevel, body: &str, detail: String) -> StatusItem {
    let short_badge = format!("{} {body}", level.badge());
    StatusItem { line, level, title: short_badge.clone(), short_badge, markdown_detail: detail }
}

fn law_item(line: u32, name: &str, cases: u64, eval: Option<&LawEvalInfo>, line_errs: &[&Diagnostic], has_proof: bool, has_escape: bool) -> StatusItem {
    if !line_errs.is_empty() {
        make_item(line, TrustLevel::Red, "compile error", format!("- **{}** `law :{name}`: {}", TrustLevel::Red.badge(), line_errs[0].message))
    } else if let Some(ev) = eval.filter(|e| !e.passed) {
        let why = ev.failure.as_deref().unwrap_or("counterexample found");
        make_item(line, TrustLevel::Red, "Tier-0 law failed", format!("- **{}** `law :{name}` failed Tier-0 evaluation ({why})", TrustLevel::Red.badge()))
    } else if let Some(ev) = eval.filter(|e| e.passed) {
        if has_proof && !has_escape {
            make_item(line, TrustLevel::Green, "proved · Tier-0 pass", format!("- **{}** `law :{name}` formally proved and Tier-0 checked ({} cases)", TrustLevel::Green.badge(), ev.cases))
        } else {
            make_item(line, TrustLevel::Amber, &format!("Tier-0 pass ({} cases) · unproved", ev.cases), format!("- **{}** `law :{name}` passed {} Tier-0 cases; no cached Kani/PCC proof receipt on disk", TrustLevel::Amber.badge(), ev.cases))
        }
    } else if has_proof && !has_escape {
        make_item(line, TrustLevel::Green, "proved · cached receipt", format!("- **{}** `law :{name}` formally proved via cached Kani/PCC receipt", TrustLevel::Green.badge()))
    } else {
        make_item(line, TrustLevel::Amber, "unverified · no Tier-0/formal proof", format!("- **{}** `law :{name}` ({cases} declared cases) has not been Tier-0 evaluated or formally proved", TrustLevel::Amber.badge()))
    }
}

fn compute_items(path: &Path, text: &str, refl: Option<&ReflectionTable>, diags: &[Diagnostic]) -> Vec<StatusItem> {
    if !is_rbst(path) || text.trim().is_empty() { return Vec::new(); }
    let root_kw = DomainRegistry::detect_root(text).ok().flatten();
    let header_line = find_root_line(text, root_kw.as_deref());
    let (ir_sha, law_evals) = evaluate_core_laws(path, text, root_kw.as_deref());
    let cache = load_proof_cache(spec_dir_of(path), refl, ir_sha.as_deref());
    let boundary = check_compose_boundary(path, text);
    let has_rust_items = refl.is_some_and(|r| r.rust_items_count > 0 || !r.externs.is_empty() || !r.crates.is_empty());
    let has_escape = has_rust_items || refl.is_some_and(|r| !r.pure_dsl);
    let has_formal_proof = cache.kani_proved || cache.anneal_proved;
    let any_error = diags.iter().any(|d| d.severity == Severity::Error);

    let mut items = Vec::new();
    let mut covered_lines = BTreeSet::new();
    if let Some(r) = refl {
        for law in &r.laws {
            let line = if law.line > 0 { law.line.saturating_sub(1) as u32 } else { find_law_line(text, &law.name) };
            if line != header_line && covered_lines.insert(line) {
                let errs = errors_on_line(diags, line);
                items.push(law_item(line, &law.name, u64::from(law.cases), law_evals.get(&law.name), &errs, has_formal_proof, has_escape));
            }
        }
    } else {
        for (name, ev) in &law_evals {
            let line = find_law_line(text, name);
            if line != header_line && covered_lines.insert(line) {
                let errs = errors_on_line(diags, line);
                items.push(law_item(line, name, ev.cases, Some(ev), &errs, has_formal_proof, has_escape));
            }
        }
    }

    let mut any_secret_missing_ct = false;
    if let Some(r) = refl {
        let fns = r.entrypoints.iter().map(|e| (e.line, &e.name, e.effects.as_slice()))
            .chain(r.helpers.iter().map(|h| (h.line, &h.name, h.effects.as_slice())));
        for (line1, name, effs) in fns {
            let has_secret = effs.iter().any(|e| matches!(e, Effect::Secret | Effect::ConstantTime));
            if has_secret && !cache.ct_receipt_valid { any_secret_missing_ct = true; }
            if line1 == 0 { continue; }
            let line = line1.saturating_sub(1) as u32;
            if line == header_line || !covered_lines.insert(line) { continue; }
            let line_errs = errors_on_line(diags, line);
            let eff_label = format_effects(effs);
            let item = if !line_errs.is_empty() {
                make_item(line, TrustLevel::Red, "error", format!("- **{}** `{name}`: {}", TrustLevel::Red.badge(), line_errs[0].message))
            } else if has_secret && !cache.ct_receipt_valid {
                any_secret_missing_ct = true;
                make_item(line, TrustLevel::Amber, &format!("effects: {eff_label} · no ct-receipt"), format!("- **{}** `{name}` carries `{eff_label}` without a verified `ct-receipt.json`", TrustLevel::Amber.badge()))
            } else if has_escape {
                make_item(line, TrustLevel::Amber, "escape hatch present", format!("- **{}** `{name}` lives in a unit with Rust escape hatches", TrustLevel::Amber.badge()))
            } else if eff_label == "pure" {
                make_item(line, TrustLevel::Green, "pure", format!("- **{}** `{name}` is pure DSL (`set :rust, :none`)", TrustLevel::Green.badge()))
            } else {
                make_item(line, TrustLevel::Green, &format!("effects: {eff_label} · clean"), format!("- **{}** `{name}` effects: `{eff_label}` (verified)", TrustLevel::Green.badge()))
            };
            items.push(item);
        }
    }

    let any_law_failed = items.iter().any(|i| i.level == TrustLevel::Red) || law_evals.values().any(|e| !e.passed);
    let any_law_unproved = (!law_evals.is_empty() || refl.is_some_and(|r| !r.laws.is_empty())) && !has_formal_proof;
    let header_item = match &boundary {
        BoundaryStatus::Error { code, message } => make_item(header_line, TrustLevel::Red, &format!("{code} · boundary.lock invalid"), format!("- **{}** `{code}`: {message}", TrustLevel::Red.badge())),
        _ if any_error || any_law_failed => {
            let msg = diags.iter().find(|d| d.severity == Severity::Error).map(|d| d.message.as_str()).unwrap_or("failing Tier-0 law");
            make_item(header_line, TrustLevel::Red, "verification failed", format!("- **{}** Unit check failed: {msg}", TrustLevel::Red.badge()))
        }
        BoundaryStatus::Missing => make_item(header_line, TrustLevel::Amber, "boundary.lock missing — run r2r lock", format!("- **{}** Sibling `boundary.lock` is missing; run `r2r lock` to pin compose boundaries", TrustLevel::Amber.badge())),
        BoundaryStatus::Verified { fp } if !has_rust_items => make_item(header_line, TrustLevel::Green, "boundary.lock v2 verified", format!("- **{}** `boundary.lock` v2 verified (`{fp}`)", TrustLevel::Green.badge())),
        _ if has_escape => make_item(header_line, TrustLevel::Amber, "escape hatch present · unproved", format!("- **{}** Unit uses Rust escape hatches (`pure_dsl=false`)", TrustLevel::Amber.badge())),
        _ if any_secret_missing_ct => make_item(header_line, TrustLevel::Amber, "effects: SECRET · no ct-receipt", format!("- **{}** Secret/CT effects present without a verified `ct-receipt.json`", TrustLevel::Amber.badge())),
        _ if any_law_unproved => {
            let cases: u64 = law_evals.values().map(|e| e.cases).sum();
            make_item(header_line, TrustLevel::Amber, &format!("Tier-0 pass ({cases} cases) · unproved"), format!("- **{}** Tier-0 laws passed ({cases} cases), unproved (no formal Kani/PCC receipt)", TrustLevel::Amber.badge()))
        }

        _ if has_formal_proof && !law_evals.is_empty() => make_item(header_line, TrustLevel::Green, "proved · Tier-0 pass", format!("- **{}** Unit formally proved and Tier-0 checked", TrustLevel::Green.badge())),
        _ => make_item(header_line, TrustLevel::Green, "pure", format!("- **{}** Pure DSL unit with zero unproved obligations", TrustLevel::Green.badge())),
    };
    items.push(header_item);
    items.sort_by_key(|i| i.line);
    items
}

pub(super) fn code_lenses(path: &Path, text: &str, refl: Option<&ReflectionTable>, diags: &[Diagnostic]) -> Value {
    Value::Array(compute_items(path, text, refl, diags).into_iter().map(|it| json!({
        "range": { "start": { "line": it.line, "character": 0 }, "end": { "line": it.line, "character": 0 } },
        "command": { "title": it.title, "command": "" }
    })).collect())
}

pub(super) fn inlay_hints(path: &Path, text: &str, refl: Option<&ReflectionTable>, diags: &[Diagnostic], params: &Value) -> Value {
    let (min_line, max_line) = match params.get("range") {
        Some(r) if r.is_object() => (
            r.get("start").and_then(|p| p.get("line")).and_then(Value::as_u64).unwrap_or(0) as u32,
            r.get("end").and_then(|p| p.get("line")).and_then(Value::as_u64).unwrap_or(u64::from(u32::MAX)) as u32,
        ),
        _ => (0, u32::MAX),
    };
    Value::Array(compute_items(path, text, refl, diags).into_iter().filter(|it| it.line >= min_line && it.line <= max_line).map(|it| json!({
        "position": { "line": it.line, "character": line_end_utf16(text, it.line) },
        "label": format!(" {}", it.short_badge),
        "paddingLeft": true,
        "tooltip": { "kind": "markdown", "value": it.markdown_detail }
    })).collect())
}

pub(super) fn enrich_hover(mut base_hover: Value, path: &Path, text: &str, refl: Option<&ReflectionTable>, diags: &[Diagnostic], params: &Value) -> Value {
    if !is_rbst(path) { return base_hover; }
    let line = params.get("position").and_then(|p| p.get("line")).and_then(Value::as_u64).unwrap_or(0) as u32;
    let items = compute_items(path, text, refl, diags);
    let exact = items.iter().find(|it| it.line == line);
    if let Some(existing) = base_hover.get("contents").and_then(|c| c.get("value")).and_then(Value::as_str) {
        if let Some(it) = exact.or_else(|| items.first()) {
            base_hover["contents"]["value"] = Value::String(format!("{existing}\n\n---\n### Proof & Effect Status\n{}", it.markdown_detail));
        }
        return base_hover;
    }
    if let Some(it) = exact {
        return json!({ "contents": { "kind": "markdown", "value": format!("### Proof & Effect Status\n{}", it.markdown_detail) } });
    }
    Value::Null
}
