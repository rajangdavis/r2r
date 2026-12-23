//! Auto-discovering consumer binary CT & anti-DSE verification and receipt builder.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use crate::epistemic::CtReceipt;
use crate::pcc_ledger::sha256_hex;

use super::{
    find_objdump, parse_symbol_header, verify_anti_dse_zeroize, verify_branchless_ct, Arch,
    CtBranchPolicy, CtDisasmReport, DseDisasmReport,
};

const DEFAULT_EXCLUSIONS: &[&str] = &[
    "Spectre/transient execution",
    "physical power/EM side channels",
    "OS swap/kernel buffers",
];

const INTERNAL_PATH_FRAGMENTS: &[&str] = &[
    "std::",
    "core::",
    "alloc::",
    "ring::",
    "subtle::",
    "zeroize::",
    "__rust_",
];

/// Options controlling consumer-binary CT & anti-DSE auditing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsumerBinaryCtOptions {
    pub explicit_symbols: Vec<String>,
    pub target_triple: Option<String>,
    pub require_dse: bool,
}

/// Verification policy classification for a discovered binary symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiscoveredSymbolKind {
    FixedCt,
    SliceCt,
    HexCt,
    AntiDseZeroize,
}

impl DiscoveredSymbolKind {
    pub fn branch_policy(self) -> Option<CtBranchPolicy> {
        match self {
            Self::FixedCt => Some(CtBranchPolicy {
                max_forward_cond_branches: 0,
                max_backward_cond_branches: 1,
                forbid_cond_branch_inside_loop: true,
            }),
            Self::HexCt => Some(CtBranchPolicy {
                max_forward_cond_branches: 1,
                max_backward_cond_branches: 2,
                forbid_cond_branch_inside_loop: true,
            }),
            Self::SliceCt => Some(CtBranchPolicy {
                max_forward_cond_branches: 3,
                max_backward_cond_branches: 2,
                forbid_cond_branch_inside_loop: true,
            }),
            Self::AntiDseZeroize => None,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::FixedCt => "branchless_ct:fixed",
            Self::SliceCt => "branchless_ct:slice",
            Self::HexCt => "branchless_ct:hex",
            Self::AntiDseZeroize => "anti_dse_zeroize",
        }
    }
}

/// A symbol discovered in demangled disassembly for CT or anti-DSE auditing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredSymbol {
    pub full_name: String,
    pub short_name: String,
    pub kind: DiscoveredSymbolKind,
}

/// Parse `llvm-objdump -R` or GNU `objdump -R` dynamic relocation records into `offset -> symbol`.
pub fn parse_dynamic_relocs(raw: &str) -> BTreeMap<u64, String> {
    let mut relocs = BTreeMap::new();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(off_raw) = parts.next() else { continue };
        let Some(_reloc_type) = parts.next() else { continue };
        let Some(sym_raw) = parts.next() else { continue };
        let off_hex = off_raw
            .strip_prefix("0x")
            .or_else(|| off_raw.strip_prefix("0X"))
            .unwrap_or(off_raw);
        if off_hex.is_empty() || !off_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(offset) = u64::from_str_radix(off_hex, 16) else { continue };
        if sym_raw.starts_with("*ABS*") {
            continue;
        }
        let sym = sym_raw
            .trim_start_matches('*')
            .split('@')
            .next()
            .unwrap_or("")
            .trim();
        if !sym.is_empty() {
            relocs.insert(offset, sym.to_string());
        }
    }
    relocs
}

/// Parse ELF `RELATIVE` dynamic relocations (`*ABS*+0x<target>`) into `got_offset -> target_addr`.
pub fn parse_relative_relocs(raw: &str) -> BTreeMap<u64, u64> {
    let mut relocs = BTreeMap::new();
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(off_raw) = parts.next() else { continue };
        let Some(reloc_type) = parts.next() else { continue };
        let Some(sym_raw) = parts.next() else { continue };
        if !reloc_type.ends_with("RELATIVE") {
            continue;
        }
        let Some(target_raw) = sym_raw.strip_prefix("*ABS*+") else {
            continue;
        };
        let off_hex = off_raw
            .strip_prefix("0x")
            .or_else(|| off_raw.strip_prefix("0X"))
            .unwrap_or(off_raw);
        let target_hex = target_raw
            .strip_prefix("0x")
            .or_else(|| target_raw.strip_prefix("0X"))
            .unwrap_or(target_raw);
        if off_hex.is_empty()
            || target_hex.is_empty()
            || !off_hex.bytes().all(|b| b.is_ascii_hexdigit())
            || !target_hex.bytes().all(|b| b.is_ascii_hexdigit())
        {
            continue;
        }
        if let (Ok(offset), Ok(target)) = (
            u64::from_str_radix(off_hex, 16),
            u64::from_str_radix(target_hex, 16),
        ) {
            relocs.insert(offset, target);
        }
    }
    relocs
}

/// Extract `<addr> <sym>:` header addresses from disassembly into `addr -> sym`.
pub fn parse_disasm_symbol_addrs(disasm: &str) -> BTreeMap<u64, String> {
    let mut syms = BTreeMap::new();
    for line in disasm.lines() {
        let Some(sym) = parse_symbol_header(line) else { continue };
        let trimmed = line.trim();
        let Some(lt) = trimmed.find('<') else { continue };
        let addr_raw = trimmed[..lt].trim();
        let hex = addr_raw
            .strip_prefix("0x")
            .or_else(|| addr_raw.strip_prefix("0X"))
            .unwrap_or(addr_raw);
        if let Ok(addr) = u64::from_str_radix(hex, 16) {
            syms.insert(addr, sym.to_string());
        }
    }
    syms
}

fn parse_symtab_addrs(raw: &str) -> BTreeMap<u64, String> {
    let mut syms = BTreeMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some(first_ws) = trimmed.find(char::is_whitespace) else { continue };
        let addr_raw = &trimmed[..first_ws];
        let addr_hex = addr_raw
            .strip_prefix("0x")
            .or_else(|| addr_raw.strip_prefix("0X"))
            .unwrap_or(addr_raw);
        if addr_hex.is_empty() || !addr_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let Ok(addr) = u64::from_str_radix(addr_hex, 16) else { continue };
        if addr == 0 {
            continue;
        }
        let rest = trimmed[first_ws..].trim_start();
        if rest.contains("*UND*") || rest.contains("*ABS*") {
            continue;
        }
        let mut after_size: Option<&str> = None;
        let mut scan = rest;
        while !scan.is_empty() {
            let tok_end = scan.find(char::is_whitespace).unwrap_or(scan.len());
            let tok = &scan[..tok_end];
            let tail = scan[tok_end..].trim_start();
            if tok.len() >= 4 && tok.bytes().all(|b| b.is_ascii_hexdigit()) && !tail.is_empty() {
                after_size = Some(tail);
                break;
            }
            scan = tail;
        }
        let Some(mut sym) = after_size else { continue };
        for vis in [".hidden", ".protected", ".internal"] {
            if let Some(s) = sym.strip_prefix(vis) {
                if s.starts_with(char::is_whitespace) {
                    sym = s.trim_start();
                }
            }
        }
        let sym = sym.trim();
        if sym.is_empty() || sym.starts_with('$') || sym.starts_with('.') {
            continue;
        }
        let is_func = rest.split_whitespace().any(|t| t == "F");
        if is_func || !syms.contains_key(&addr) {
            syms.insert(addr, sym.to_string());
        }
    }
    syms
}

fn read_symtab_addrs(tool: &str, bin: &Path) -> BTreeMap<u64, String> {
    let attempts: [&[&str]; 3] = [&["-t", "--demangle"], &["-t", "-C"], &["-t"]];
    for flags in attempts {
        let Ok(out) = Command::new(tool).args(flags).arg(bin).output() else {
            continue;
        };
        if !out.status.success() {
            continue;
        }
        let parsed = parse_symtab_addrs(&String::from_utf8_lossy(&out.stdout));
        if !parsed.is_empty() {
            return parsed;
        }
    }
    BTreeMap::new()
}

/// Read ELF dynamic and PIE relative GOT relocations, resolving `*ABS*+0xADDR` via `full_disasm` or `<tool> -t`.
pub fn resolve_all_got_relocs(
    tool: &str,
    bin: &Path,
    full_disasm: Option<&str>,
) -> BTreeMap<u64, String> {
    let Ok(out) = Command::new(tool).args(["-R"]).arg(bin).output() else {
        return BTreeMap::new();
    };
    if !out.status.success() {
        return BTreeMap::new();
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let mut relocs = parse_dynamic_relocs(&raw);
    let rel_targets = parse_relative_relocs(&raw);
    if !rel_targets.is_empty() {
        let addr_to_sym = match full_disasm {
            Some(disasm) => parse_disasm_symbol_addrs(disasm),
            None => read_symtab_addrs(tool, bin),
        };
        for (got_addr, target_addr) in rel_targets {
            if let Some(sym) = addr_to_sym.get(&target_addr) {
                relocs.insert(got_addr, sym.clone());
            }
        }
    }
    relocs
}

/// Read ELF dynamic relocations via `<tool> -R <bin>`, returning empty on unsupported formats.
pub fn read_dynamic_relocs(tool: &str, bin: &Path) -> BTreeMap<u64, String> {
    let Ok(out) = Command::new(tool).args(["-R"]).arg(bin).output() else {
        return BTreeMap::new();
    };
    if !out.status.success() {
        return BTreeMap::new();
    }
    parse_dynamic_relocs(&String::from_utf8_lossy(&out.stdout))
}

/// Rewrite `# 0x<hex> ...` comments matching dynamic relocation offsets to `# 0x<hex> <{sym}>`.
pub fn annotate_got_relocs(disasm: &str, relocs: &BTreeMap<u64, String>) -> String {
    if relocs.is_empty() {
        return disasm.to_string();
    }
    let mut out = String::with_capacity(disasm.len());
    for line in disasm.split_inclusive('\n') {
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        if let Some(hash_pos) = body.rfind("# ") {
            let after = body[hash_pos + 2..].trim_start();
            let tok = after.split_whitespace().next().unwrap_or("");
            let hex = tok
                .strip_prefix("0x")
                .or_else(|| tok.strip_prefix("0X"))
                .unwrap_or(tok);
            if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                if let Ok(addr) = u64::from_str_radix(hex, 16) {
                    if let Some(sym) = relocs.get(&addr) {
                        out.push_str(&body[..hash_pos]);
                        out.push_str(&format!("# 0x{addr:x} <{sym}>"));
                        out.push_str(nl);
                        continue;
                    }
                }
            }
        }
        out.push_str(line);
    }
    out
}

/// Disassemble `bin` with demangling enabled (trying `--demangle`, `-C`, then `-d`).
pub fn disassemble_binary_demangled(bin: &Path) -> Result<String, String> {
    let tool = find_objdump().ok_or_else(|| {
        "no objdump tool available (checked R2R_OBJDUMP, llvm-objdump*, rust-objdump, objdump)"
            .to_string()
    })?;
    let attempts: [&[&str]; 3] = [&["-d", "--demangle"], &["-d", "-C"], &["-d"]];
    let mut last_err = String::new();
    for flags in attempts {
        let out = Command::new(&tool)
            .args(flags)
            .arg(bin)
            .output()
            .map_err(|e| format!("failed to run {tool}: {e}"))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            last_err = if stderr.is_empty() {
                format!("{tool} {:?} exited with {}", flags, out.status)
            } else {
                stderr
            };
            continue;
        }
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if stdout.trim().is_empty() {
            last_err = format!("{tool} {:?} produced empty disassembly", flags);
            continue;
        }
        let relocs = resolve_all_got_relocs(&tool, bin, Some(&stdout));
        return Ok(annotate_got_relocs(&stdout, &relocs));
    }
    Err(format!(
        "failed to disassemble {}: {last_err}",
        bin.display()
    ))
}

/// Strip a trailing Rust disambiguator hash suffix (`::h[0-9a-f]{16}`).
fn strip_rust_hash(sym: &str) -> &str {
    if sym.len() >= 19 {
        let split_at = sym.len() - 19;
        if &sym[split_at..split_at + 3] == "::h"
            && sym[split_at + 3..].bytes().all(|b| b.is_ascii_hexdigit())
        {
            return &sym[..split_at];
        }
    }
    sym
}

/// Strip balanced generic `<...>` argument lists from a demangled symbol name.
fn strip_generics(sym: &str) -> String {
    let mut out = String::with_capacity(sym.len());
    let mut depth = 0usize;
    for ch in sym.chars() {
        match ch {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Extract the base function segment after stripping Rust hash and generics.
fn extract_short_name(full_name: &str) -> String {
    let no_hash = strip_rust_hash(full_name.trim());
    let no_gen = strip_generics(no_hash);
    let clean = no_gen.trim().trim_end_matches("::");
    clean
        .rsplit("::")
        .next()
        .unwrap_or(clean)
        .trim()
        .to_string()
}

fn is_internal_runtime_symbol(full_name: &str, short_name: &str) -> bool {
    if full_name.contains("@plt") {
        return true;
    }
    if INTERNAL_PATH_FRAGMENTS.iter().any(|frag| full_name.contains(frag)) {
        return true;
    }
    let short_base = short_name.strip_prefix('_').unwrap_or(short_name);
    matches!(short_base, "memcpy" | "memmove" | "memset" | "bcmp")
}

fn classify_auto_symbol(short_name: &str) -> Option<DiscoveredSymbolKind> {
    let base = short_name.strip_prefix('_').unwrap_or(short_name);
    match base {
        "ct_eq_32" | "hex_nibble_ct" | "r2r_ct_eq_32" | "r2r_ct_hex_decode_32" => {
            Some(DiscoveredSymbolKind::FixedCt)
        }
        "hex_decode_fixed_bytes" => Some(DiscoveredSymbolKind::HexCt),
        "ct_eq" | "ct_eq_bytes" | "r2r_ct_eq" | "r2r_ct_eq_slice" => {
            Some(DiscoveredSymbolKind::SliceCt)
        }
        "scrub_bytes"
        | "scrub_u32s"
        | "r2r_dse_zeroize"
        | "r2r_dse_zeroize_bytes"
        | "zeroize_bytes" => Some(DiscoveredSymbolKind::AntiDseZeroize),
        _ => None,
    }
}

fn classify_explicit_symbol(short_name: &str) -> DiscoveredSymbolKind {
    if let Some(kind) = classify_auto_symbol(short_name) {
        return kind;
    }
    let base = short_name.strip_prefix('_').unwrap_or(short_name);
    if base == "secret_drop" || base.contains("zeroize") || base.contains("scrub") {
        DiscoveredSymbolKind::AntiDseZeroize
    } else {
        DiscoveredSymbolKind::FixedCt
    }
}

fn explicit_symbol_matches(full_name: &str, short_name: &str, requested: &str) -> bool {
    let req = requested.trim();
    if req.is_empty() {
        return false;
    }
    if full_name == req || full_name == format!("_{req}") {
        return true;
    }
    let no_hash = strip_rust_hash(full_name);
    if no_hash == req || no_hash.ends_with(&format!("::{req}")) {
        return true;
    }
    let no_gen = strip_generics(no_hash);
    let no_gen_clean = no_gen.trim().trim_end_matches("::");
    if no_gen_clean == req || no_gen_clean.ends_with(&format!("::{req}")) {
        return true;
    }
    short_name == req || short_name.strip_prefix('_') == Some(req)
}

/// Discover auditable CT and anti-DSE symbols from demangled `objdump` output.
pub fn discover_ct_symbols(
    full_disasm: &str,
    explicit_symbols: &[String],
) -> Result<Vec<DiscoveredSymbol>, String> {
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut seen_headers = BTreeSet::new();
    for line in full_disasm.lines() {
        let Some(raw_name) = parse_symbol_header(line) else {
            continue;
        };
        if seen_headers.insert(raw_name.to_string()) {
            headers.push((raw_name.to_string(), extract_short_name(raw_name)));
        }
    }

    let mut discovered: Vec<DiscoveredSymbol> = Vec::new();
    let mut seen_out = BTreeSet::new();

    if !explicit_symbols.is_empty() {
        for req in explicit_symbols {
            let trimmed = req.trim();
            if trimmed.is_empty() {
                return Err("explicit symbol filter must not contain empty names".to_string());
            }
            let mut matched = false;
            for (full_name, short_name) in &headers {
                if explicit_symbol_matches(full_name, short_name, trimmed) {
                    matched = true;
                    if seen_out.insert(full_name.clone()) {
                        discovered.push(DiscoveredSymbol {
                            full_name: full_name.clone(),
                            short_name: short_name.clone(),
                            kind: classify_explicit_symbol(short_name),
                        });
                    }
                }
            }
            if !matched {
                return Err(format!(
                    "explicitly requested symbol `{trimmed}` not found in binary disassembly \
                     (binary may be stripped; rebuild with strip = false)"
                ));
            }
        }
        discovered.sort_by(|a, b| a.full_name.cmp(&b.full_name));
        return Ok(discovered);
    }

    for (full_name, short_name) in headers {
        if is_internal_runtime_symbol(&full_name, &short_name) {
            continue;
        }
        if let Some(kind) = classify_auto_symbol(&short_name) {
            if seen_out.insert(full_name.clone()) {
                discovered.push(DiscoveredSymbol {
                    full_name,
                    short_name,
                    kind,
                });
            }
        }
    }

    if discovered.is_empty() {
        return Err(
            "no auditable constant-time or anti-DSE symbols discovered in disassembly; \
             binary may be stripped or lack vetted CT symbols — rebuild with `strip = false` \
             or pass `--symbol <name>`"
                .to_string(),
        );
    }
    discovered.sort_by(|a, b| a.full_name.cmp(&b.full_name));
    Ok(discovered)
}

fn default_target_triple(arch: Arch) -> String {
    let arch_prefix = match arch {
        Arch::X86_64 => "x86_64",
        Arch::AArch64 => "aarch64",
    };
    if cfg!(target_os = "macos") {
        format!("{arch_prefix}-apple-darwin")
    } else {
        format!("{arch_prefix}-unknown-linux-gnu")
    }
}

/// Verify all discovered CT & anti-DSE symbols in `full_disasm` and emit a digest-bound `CtReceipt`.
pub fn verify_consumer_binary_disasm(
    target_label: &str,
    binary_bytes: &[u8],
    full_disasm: &str,
    opts: &ConsumerBinaryCtOptions,
) -> Result<CtReceipt, String> {
    if binary_bytes.is_empty() {
        return Err(format!("binary `{target_label}` is empty (0 bytes)"));
    }
    let arch = Arch::detect_from_disasm(full_disasm).ok_or_else(|| {
        format!("unable to detect supported architecture (x86_64/aarch64) for `{target_label}`")
    })?;
    let arch_str = match arch {
        Arch::X86_64 => "x86_64",
        Arch::AArch64 => "aarch64",
    };
    let target_triple = opts
        .target_triple
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| default_target_triple(arch));

    let symbols = discover_ct_symbols(full_disasm, &opts.explicit_symbols)?;
    let mut ct_reports: Vec<CtDisasmReport> = Vec::new();
    let mut dse_reports: Vec<DseDisasmReport> = Vec::new();
    let mut vetted_ct_primitives: BTreeMap<String, String> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();

    for sym in &symbols {
        match sym.kind.branch_policy() {
            Some(policy) => match verify_branchless_ct(full_disasm, &sym.full_name, arch, policy) {
                Ok(report) => {
                    if report.var_time_div_insns > 0 {
                        failures.push(format!(
                            "CT violation in `{}`: {} variable-time division instruction(s)",
                            sym.full_name, report.var_time_div_insns
                        ));
                    } else {
                        vetted_ct_primitives
                            .insert(sym.full_name.clone(), sym.kind.label().to_string());
                        ct_reports.push(report);
                    }
                }
                Err(err) => failures.push(err),
            },
            None => match verify_anti_dse_zeroize(full_disasm, &sym.full_name, arch) {
                Ok(report) => {
                    vetted_ct_primitives
                        .insert(sym.full_name.clone(), sym.kind.label().to_string());
                    dse_reports.push(report);
                }
                Err(err) => failures.push(err),
            },
        }
    }

    if !failures.is_empty() {
        return Err(format!(
            "consumer binary CT/anti-DSE verification failed for `{target_label}` ({} failure(s)):\n{}",
            failures.len(),
            failures.join("\n")
        ));
    }

    if opts.require_dse && dse_reports.is_empty() {
        return Err(format!(
            "consumer binary `{target_label}` has no verified anti-DSE zeroization symbols (require_dse=true)"
        ));
    }

    let binary_sha256 = sha256_hex(binary_bytes);
    let exclusions: Vec<String> = DEFAULT_EXCLUSIONS.iter().map(|s| (*s).to_string()).collect();
    let all_ct_passed = !ct_reports.is_empty();
    let all_dse_passed = !dse_reports.is_empty();

    let receipt = CtReceipt::new(
        target_label,
        arch_str,
        binary_sha256,
        target_triple,
        exclusions,
        ct_reports,
        dse_reports,
        vetted_ct_primitives,
        all_ct_passed,
        all_dse_passed,
    );
    receipt.verify_self_digest()?;
    Ok(receipt)
}

/// Read `bin`, disassemble it with demangling, and verify all CT & anti-DSE symbols.
pub fn verify_consumer_binary(
    bin: &Path,
    opts: &ConsumerBinaryCtOptions,
) -> Result<CtReceipt, String> {
    let bytes = std::fs::read(bin)
        .map_err(|e| format!("failed to read consumer binary `{}`: {e}", bin.display()))?;
    let disasm = disassemble_binary_demangled(bin)?;
    verify_consumer_binary_disasm(&bin.display().to_string(), &bytes, &disasm, opts)
}
