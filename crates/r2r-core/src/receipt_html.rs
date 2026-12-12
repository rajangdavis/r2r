use crate::manifest::BuildManifest;
use crate::reflect::Effect;
use std::fmt::Write as _;

fn escape_html(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders a deterministic, zero-JS, zero-external-URL, print-ready HTML5
/// verifiable capability receipt for `manifest`.
pub fn render(manifest: &BuildManifest) -> String {
    let unit = if manifest.unit_name.is_empty() { "<unnamed>" } else { &manifest.unit_name };
    let ver = if manifest.unit_version.is_empty() { "-" } else { &manifest.unit_version };
    let effs: Vec<Effect> = if manifest.unit_effects.is_empty() {
        vec![Effect::Pure]
    } else {
        manifest.unit_effects.clone()
    };
    let unverified = !manifest.policy.pure_dsl
        || effs.contains(&Effect::Extern)
        || manifest.lockfile_audit.as_ref().is_some_and(|a| !a.passed)
        || manifest.pqc_lockfile_audit.as_ref().is_some_and(|a| !a.passed)
        || manifest.pcc_ledger.as_ref().is_some_and(|l| l.has_unverified_anneal_failure());
    let badge_label = if unverified { "UNVERIFIED" } else { "VERIFIED" };
    let badge_class = if unverified { "badge unverified" } else { "badge verified" };
    let flag = |present: bool| if present { "YES" } else if unverified { "UNVERIFIED" } else { "NO" };

    let effects_text = effs.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ");
    let passes_text = if manifest.invariants_passed.is_empty() {
        "none".to_string()
    } else {
        manifest.invariants_passed.join(", ")
    };
    let escapes_text = if manifest.policy.pure_dsl { "0" } else { "unrestricted" };

    let mut html = String::with_capacity(4096);
    let _ = writeln!(html, "<!DOCTYPE html>");
    let _ = writeln!(html, "<html lang=\"en\">");
    let _ = writeln!(html, "<head>");
    let _ = writeln!(html, "<meta charset=\"utf-8\">");
    let _ = writeln!(html, "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    let _ = writeln!(html, "<title>r2r Capability Receipt - {}</title>", escape_html(unit));
    let _ = writeln!(html, "<style>");
    let _ = writeln!(html, ":root {{ --fg: #111827; --muted: #374151; --bg: #ffffff; --panel: #f9fafb; --border: #d1d5db; --ok-bg: #065f46; --bad-bg: #991b1b; }}");
    let _ = writeln!(html, "* {{ box-sizing: border-box; }}");
    let _ = writeln!(html, "body {{ margin: 0; padding: 24px; font-family: ui-sans-serif, system-ui, -apple-system, sans-serif; color: var(--fg); background: var(--bg); line-height: 1.5; }}");
    let _ = writeln!(html, "main {{ max-width: 920px; margin: 0 auto; }}");
    let _ = writeln!(html, "header {{ display: flex; justify-content: space-between; align-items: baseline; border-bottom: 2px solid var(--fg); padding-bottom: 12px; margin-bottom: 20px; gap: 12px; flex-wrap: wrap; }}");
    let _ = writeln!(html, "h1 {{ font-size: 1.35rem; margin: 0; }}");
    let _ = writeln!(html, "h2 {{ font-size: 1rem; margin: 20px 0 8px; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}");
    let _ = writeln!(html, ".badge {{ display: inline-block; padding: 4px 10px; font-weight: 700; font-size: 0.85rem; color: #ffffff; border-radius: 4px; letter-spacing: 0.05em; }}");
    let _ = writeln!(html, ".badge.verified {{ background: var(--ok-bg); }}");
    let _ = writeln!(html, ".badge.unverified {{ background: var(--bad-bg); }}");
    let _ = writeln!(html, ".grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; background: var(--panel); border: 1px solid var(--border); padding: 12px; border-radius: 6px; }}");
    let _ = writeln!(html, ".kv dt {{ font-size: 0.78rem; color: var(--muted); text-transform: uppercase; }}");
    let _ = writeln!(html, ".kv dd {{ margin: 0; font-weight: 600; word-break: break-word; }}");
    let _ = writeln!(html, ".pcc-ledger {{ margin-top: 20px; }}");
    let _ = writeln!(html, ".pcc-block {{ background: var(--panel); border: 1px solid var(--border); padding: 12px; margin-top: 10px; border-radius: 6px; }}");
    let _ = writeln!(html, ".pcc-block h3 {{ margin: 0 0 8px; font-size: 0.95rem; display: flex; align-items: center; gap: 8px; }}");
    let _ = writeln!(html, ".pcc-badge {{ display: inline-block; padding: 2px 8px; font-weight: 700; font-size: 0.78rem; border-radius: 4px; letter-spacing: 0.04em; }}");
    let _ = writeln!(html, ".pcc-block dl {{ display: grid; grid-template-columns: minmax(160px, 220px) 1fr; gap: 6px 14px; margin: 0; }}");
    let _ = writeln!(html, ".pcc-block dt {{ font-size: 0.78rem; color: var(--muted); text-transform: uppercase; }}");
    let _ = writeln!(html, ".pcc-block dd {{ margin: 0; font-weight: 600; word-break: break-word; }}");
    let _ = writeln!(html, "table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 0.9rem; }}");
    let _ = writeln!(html, "th, td {{ border: 1px solid var(--border); padding: 6px 8px; text-align: left; vertical-align: top; }}");
    let _ = writeln!(html, "th {{ background: var(--panel); font-weight: 700; }}");
    let _ = writeln!(html, "code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85em; word-break: break-all; }}");
    let _ = writeln!(html, "@media print {{ body {{ padding: 0; }} main {{ max-width: none; }} .badge, .pcc-badge {{ -webkit-print-color-adjust: exact; print-color-adjust: exact; }} }}");
    let _ = writeln!(html, "</style>");
    let _ = writeln!(html, "</head>");
    let _ = writeln!(html, "<body><main>");
    let _ = writeln!(
        html,
        "<header><h1>r2r Verifiable Capability Receipt: {} v{}</h1><span class=\"{badge_class}\">{badge_label}</span></header>",
        escape_html(unit),
        escape_html(ver)
    );

    let _ = writeln!(html, "<section><h2>Unit Metadata</h2><dl class=\"grid\">");
    for (k, v) in [
        ("Compiler", manifest.compiler.as_str()),
        ("Domain", manifest.domain.as_str()),
        ("Root Keyword", manifest.root_keyword.as_str()),
        ("Source", manifest.source.as_str()),
        ("Schema FP", manifest.schema_fp.as_str()),
        ("r2r Version", manifest.r2r_version.as_str()),
    ] {
        let _ = writeln!(html, "<div class=\"kv\"><dt>{}</dt><dd><code>{}</code></dd></div>", escape_html(k), escape_html(v));
    }
    let _ = writeln!(html, "</dl></section>");

    let _ = writeln!(html, "<section><h2>Policy &amp; Capabilities</h2><table>");
    let _ = writeln!(html, "<thead><tr><th>Check</th><th>Value</th></tr></thead><tbody>");
    let rows = [
        ("pure_dsl", manifest.policy.pure_dsl.to_string()),
        ("fips_strict", manifest.policy.fips_strict.to_string()),
        ("pqc_strict", manifest.policy.pqc_strict.to_string()),
        ("forbid_vacuous_laws", manifest.policy.forbid_vacuous_laws.to_string()),
        ("effects", effects_text),
        ("network", flag(effs.contains(&Effect::Net)).to_string()),
        ("filesystem_io", flag(effs.contains(&Effect::Io)).to_string()),
        ("db_write", flag(effs.contains(&Effect::DbWrite)).to_string()),
        ("crypto", flag(effs.contains(&Effect::Crypto)).to_string()),
        ("proc", flag(effs.contains(&Effect::Proc)).to_string()),
        ("unvetted_rust_escapes", escapes_text.to_string()),
        ("invariants_passed", passes_text),
    ];
    for (k, v) in rows {
        let _ = writeln!(html, "<tr><td>{}</td><td><code>{}</code></td></tr>", escape_html(k), escape_html(&v));
    }
    if !manifest.crypto_symbols.is_empty() {
        let _ = writeln!(html, "<tr><td>crypto_symbols</td><td><code>{}</code></td></tr>", escape_html(&manifest.crypto_symbols.join(", ")));
    }
    let _ = writeln!(html, "</tbody></table></section>");

    let _ = writeln!(html, "<section><h2>Verification Laws Witness</h2><dl class=\"grid\">");
    let _ = writeln!(html, "<div class=\"kv\"><dt>Total Laws</dt><dd>{}</dd></div>", manifest.laws_witness.total_laws);
    let _ = writeln!(html, "<div class=\"kv\"><dt>Property Laws</dt><dd>{}</dd></div>", manifest.laws_witness.property_laws);
    let _ = writeln!(html, "<div class=\"kv\"><dt>Total Cases</dt><dd>{}</dd></div>", manifest.laws_witness.total_cases);
    let _ = writeln!(html, "<div class=\"kv\"><dt>Non-Vacuous</dt><dd>{}</dd></div>", manifest.laws_witness.non_vacuous);
    let _ = writeln!(html, "</dl></section>");

    if let Some(ledger) = &manifest.pcc_ledger {
        html.push_str(&ledger.render_html_section());
    }

    if let Some(budget) = &manifest.resource_budget {
        let _ = writeln!(html, "<section><h2>Resource Budget</h2><dl class=\"grid\">");
        if let Some(kb) = budget.max_binary_kb {
            let _ = writeln!(html, "<div class=\"kv\"><dt>Max Binary (KB)</dt><dd>{kb}</dd></div>");
        }
        if let Some(mb) = budget.max_rss_mb {
            let _ = writeln!(html, "<div class=\"kv\"><dt>Max RSS (MB)</dt><dd>{mb}</dd></div>");
        }
        if let Some(ms) = budget.max_p99_ms {
            let _ = writeln!(html, "<div class=\"kv\"><dt>Max p99 (ms)</dt><dd>{ms}</dd></div>");
        }
        let _ = writeln!(html, "</dl></section>");
    }

    let _ = writeln!(html, "<section><h2>Artifacts ({})</h2><table>", manifest.artifacts.len());
    let _ = writeln!(html, "<thead><tr><th>Path</th><th>Bytes</th><th>Multi-Digests</th></tr></thead><tbody>");
    for art in &manifest.artifacts {
        let digest_cell = if art.digests.is_empty() {
            format!("sha256:{}", art.sha256)
        } else {
            art.digests
                .iter()
                .map(|(alg, hex)| format!("{alg}:{hex}"))
                .collect::<Vec<_>>()
                .join(" | ")
        };
        let _ = writeln!(html, "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>", escape_html(&art.path), art.bytes, escape_html(&digest_cell));
    }
    let _ = writeln!(html, "</tbody></table></section>");
    let _ = writeln!(html, "</main></body></html>");
    html
}
