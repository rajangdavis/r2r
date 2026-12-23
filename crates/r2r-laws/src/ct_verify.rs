//! Pure-Rust post-LLVM constant-time disassembly, anti-DSE zeroize,
//! Valgrind client-request, Binsec/Rel script, and planted-fault verification.

#[path = "ct_verify_binsec.rs"]
mod ct_verify_binsec;
pub use ct_verify_binsec::*;

#[path = "ct_verify_binary.rs"]
mod ct_verify_binary;
pub use ct_verify_binary::*;

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;

/// Target CPU architecture supported by disassembly verifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arch {
    X86_64,
    AArch64,
}

impl Arch {
    /// Return the current host architecture if supported.
    pub fn host() -> Option<Self> {
        #[cfg(target_arch = "x86_64")]
        { Some(Self::X86_64) }
        #[cfg(target_arch = "aarch64")]
        { Some(Self::AArch64) }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        { None }
    }

    /// Detect target architecture from objdump headers or instruction patterns.
    pub fn detect_from_disasm(disasm: &str) -> Option<Self> {
        let low = disasm.to_ascii_lowercase();
        if low.contains("elf64-x86-64") || low.contains("x86-64") || low.contains("x86_64") {
            return Some(Self::X86_64);
        }
        if low.contains("aarch64") || low.contains("arm64") {
            return Some(Self::AArch64);
        }
        for line in low.lines() {
            let t = line.trim();
            if ["retq", "movq", "xorl", "%rdi", "%rax", "dword ptr", "qword ptr", "byte ptr", "stosb"]
                .iter().any(|k| t.contains(k))
            {
                return Some(Self::X86_64);
            }
            if ["xzr", "wzr", "cbz ", "cbnz ", "b.eq", "b.ne", "stp ", "ldp "]
                .iter().any(|k| t.contains(k))
            {
                return Some(Self::AArch64);
            }
        }
        None
    }
}

/// Return `true` when environment variable `name` is `1`, `true`, or `yes`.
pub fn env_flag_enabled(name: &str) -> bool {
    std::env::var(name)
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

/// Locate a working `objdump` binary (`R2R_OBJDUMP` first, then standard tools).
pub fn find_objdump() -> Option<String> {
    if let Ok(custom) = std::env::var("R2R_OBJDUMP") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() && tool_responds_to_version(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    [
        "llvm-objdump", "llvm-objdump-19", "llvm-objdump-18", "llvm-objdump-17",
        "llvm-objdump-16", "llvm-objdump-15", "llvm-objdump-14", "rust-objdump", "objdump",
    ]
    .into_iter()
    .find(|cand| tool_responds_to_version(cand))
    .map(str::to_string)
}

/// Locate a working `valgrind` binary (`R2R_VALGRIND` first, then `valgrind`).
pub fn find_valgrind() -> Option<String> {
    if let Ok(custom) = std::env::var("R2R_VALGRIND") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() && tool_responds_to_version(trimmed) {
            return Some(trimmed.to_string());
        }
    }
    tool_responds_to_version("valgrind").then(|| "valgrind".to_string())
}

fn tool_responds_to_version(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

/// Disassemble `symbol` from `bin` and extract its exact instruction block.
pub fn disassemble_symbol(bin: &Path, symbol: &str) -> Result<String, String> {
    let tool = find_objdump().ok_or_else(|| {
        "no objdump tool available (checked R2R_OBJDUMP, llvm-objdump*, rust-objdump, objdump)".to_string()
    })?;
    let attempts = [
        vec!["-d".to_string(), format!("--disassemble={symbol}")],
        vec!["-d".to_string(), format!("--disassemble=_{symbol}")],
        vec!["-d".to_string()],
    ];
    let mut last_err = String::new();
    for args in attempts {
        let out = Command::new(&tool).args(&args).arg(bin).output()
            .map_err(|e| format!("failed to run {tool}: {e}"))?;
        if !out.status.success() {
            last_err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            continue;
        }
        match extract_symbol_block(&String::from_utf8_lossy(&out.stdout), symbol) {
            Ok(block) => {
                let relocs = resolve_all_got_relocs(&tool, bin, None);
                return Ok(annotate_got_relocs(&block, &relocs));
            }
            Err(e) => last_err = e,
        }
    }
    Err(format!("failed to disassemble symbol `{symbol}` from {}: {last_err}", bin.display()))
}

/// Extract the `<symbol>:` or `<_symbol>:` block from objdump output, failing if empty.
pub fn extract_symbol_block(full_disasm: &str, symbol: &str) -> Result<String, String> {
    let prefixed = format!("_{symbol}");
    let mut collecting = false;
    let mut block = String::new();
    for line in full_disasm.lines() {
        if let Some(name) = parse_symbol_header(line) {
            if collecting { break; }
            if name == symbol || name == prefixed { collecting = true; }
        }
        if collecting {
            block.push_str(line);
            block.push('\n');
        }
    }
    if !collecting {
        return Err(format!("symbol `{symbol}` not found in disassembly"));
    }
    if parse_instructions(&block).is_empty() {
        return Err(format!("symbol `{symbol}` has 0 instructions"));
    }
    Ok(block)
}

pub(super) fn parse_symbol_header(line: &str) -> Option<&str> {
    let without_colon = line.trim().strip_suffix(">:")?;
    let lt = without_colon.find('<')?;
    let addr = without_colon[..lt].trim();
    let hex = addr.strip_prefix("0x").or_else(|| addr.strip_prefix("0X")).unwrap_or(addr);
    if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let sym = &without_colon[lt + 1..];
    (!sym.is_empty()).then_some(sym)
}

pub(super) struct Insn {
    pub(super) pc: u64,
    pub(super) mnemonic: String,
    pub(super) operands: String,
}

pub(super) fn parse_instructions(block: &str) -> Vec<Insn> {
    block.lines().filter_map(parse_instruction_line).collect()
}

fn parse_instruction_line(line: &str) -> Option<Insn> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.ends_with(">:") { return None; }
    let (addr_part, rest) = trimmed.split_once(':')?;
    let addr_hex = addr_part.trim().strip_prefix("0x").unwrap_or(addr_part.trim());
    if addr_hex.is_empty() || !addr_hex.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    let pc = u64::from_str_radix(addr_hex, 16).ok()?;
    let mut tokens: Vec<&str> = rest.split_whitespace().collect();
    let mut idx = 0usize;
    while idx < tokens.len() && is_raw_encoding_token(tokens[idx], tokens.get(idx + 1).copied()) {
        idx += 1;
    }
    if idx >= tokens.len() { return None; }
    if matches!(tokens[idx].to_ascii_lowercase().as_str(), "rep" | "repe" | "repz" | "repne" | "repnz" | "lock")
        && idx + 1 < tokens.len()
    {
        let prefix = tokens.remove(idx).to_ascii_lowercase();
        let op = tokens[idx].to_ascii_lowercase();
        return Some(Insn { pc, mnemonic: format!("{prefix} {op}"), operands: tokens[idx + 1..].join(" ") });
    }
    Some(Insn { pc, mnemonic: tokens[idx].to_ascii_lowercase(), operands: tokens[idx + 1..].join(" ") })
}

fn is_raw_encoding_token(tok: &str, next: Option<&str>) -> bool {
    if !tok.bytes().all(|b| b.is_ascii_hexdigit()) { return false; }
    if tok.eq_ignore_ascii_case("dc") {
        if let Some(n) = next {
            let clean = n.trim_end_matches(',').to_ascii_lowercase();
            if matches!(clean.as_str(), "zva" | "civac" | "cvac" | "cvau" | "ivac" | "isw" | "csw" | "cisw") {
                return false;
            }
        }
    }
    matches!(tok.len(), 2 | 4 | 8 | 16)
}

/// Branch policy for constant-time disassembly verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CtBranchPolicy {
    pub max_forward_cond_branches: usize,
    pub max_backward_cond_branches: usize,
    pub forbid_cond_branch_inside_loop: bool,
}

/// Summary of verified constant-time disassembly properties.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CtDisasmReport {
    pub symbol: String,
    pub instruction_count: usize,
    pub forward_cond_branches: usize,
    pub backward_cond_branches: usize,
    pub in_loop_cond_branches: usize,
    #[serde(default)]
    pub var_time_div_insns: usize,
}

/// Verify that `symbol` in `disasm` obeys `policy` on `arch`.
pub fn verify_branchless_ct(
    disasm: &str,
    symbol: &str,
    arch: Arch,
    policy: CtBranchPolicy,
) -> Result<CtDisasmReport, String> {
    let block = extract_symbol_block(disasm, symbol)?;
    let insns = parse_instructions(&block);
    if insns.is_empty() { return Err(format!("symbol `{symbol}` has 0 instructions")); }
    let min_pc = insns[0].pc;
    let max_pc = insns[insns.len() - 1].pc;
    let mut forward_conds: Vec<(u64, u64)> = Vec::new();
    let mut backward_cond_pcs: Vec<u64> = Vec::new();
    let mut cond_loop_ranges: Vec<(u64, u64)> = Vec::new();
    let mut uncond_loop_ranges: Vec<(u64, u64)> = Vec::new();
    let mut backward_cond_branches = 0usize;
    let mut var_time_div_insns = 0usize;
    let mut rip_got_regs: Vec<String> = Vec::new();
    for insn in &insns {
        if let Some(reg) = x86_rip_got_load_reg(insn, arch) {
            if is_got_barrier_label(&insn.operands) {
                if !rip_got_regs.contains(&reg) { rip_got_regs.push(reg); }
            } else {
                rip_got_regs.retain(|r| r != &reg);
            }
        } else if let Some(clob) = x86_dest_reg_for_got(insn, arch) {
            rip_got_regs.retain(|r| r != &clob);
        }
        if is_indirect_control_flow(insn, arch, &rip_got_regs) {
            return Err(format!("CT violation in `{symbol}`: indirect control flow `{} {}` at 0x{:x} [{}]", insn.mnemonic, insn.operands, insn.pc, format_insn_preview(&insns)));
        }
        if is_loop_or_jcxz(&insn.mnemonic, arch) {
            return Err(format!("CT violation in `{symbol}`: variable-time loop/cxz branch `{}` at 0x{:x}", insn.mnemonic, insn.pc));
        }
        if is_bitscan_insn(&insn.mnemonic, arch) {
            return Err(format!("CT violation in `{symbol}`: variable-latency bit-scan `{}` at 0x{:x}", insn.mnemonic, insn.pc));
        }
        if is_var_time_div(&insn.mnemonic, arch) {
            var_time_div_insns += 1;
        }
        if is_call_mnemonic(&insn.mnemonic, arch) {
            let is_got_barrier = is_rip_got_call(insn, arch, &rip_got_regs) && is_got_barrier_label(&insn.operands);
            if !is_got_barrier && !is_allowlisted_ct_callee(&insn.operands) {
                return Err(format!("CT violation in `{symbol}`: non-allowlisted call `{} {}` at 0x{:x} [{}]", insn.mnemonic, insn.operands, insn.pc, format_insn_preview(&insns)));
            }
            if arch == Arch::X86_64 {
                rip_got_regs.retain(|r| matches!(r.as_str(), "bx" | "bp" | "sp" | "r12" | "r13" | "r14" | "r15"));
            }
            continue;
        }
        if is_uncond_jump(&insn.mnemonic, arch) {
            if !is_intra_function_jump(insn, symbol, min_pc, max_pc) {
                if !is_allowlisted_ct_callee(&insn.operands) {
                    return Err(format!("CT violation in `{symbol}`: non-allowlisted external jump `{} {}` at 0x{:x}", insn.mnemonic, insn.operands, insn.pc));
                }
                continue;
            }
            if let Some(target) = parse_branch_target(&insn.operands) {
                if target <= insn.pc {
                    uncond_loop_ranges.push((target, insn.pc));
                }
            }
            continue;
        }
        if is_cond_branch(&insn.mnemonic, arch) {
            let target = parse_branch_target(&insn.operands).ok_or_else(|| {
                format!("unparseable branch target for `{}` at 0x{:x} in `{symbol}`", insn.mnemonic, insn.pc)
            })?;
            if target <= insn.pc {
                backward_cond_branches += 1;
                cond_loop_ranges.push((target, insn.pc));
                backward_cond_pcs.push(insn.pc);
            } else {
                forward_conds.push((insn.pc, target));
            }
        }
    }
    let mut paired_loop_exits: Vec<u64> = Vec::new();
    for &(start, end) in &uncond_loop_ranges {
        backward_cond_branches += 1;
        if let Some(&(f_pc, _)) = forward_conds.iter().find(|&&(f_pc, f_target)| {
            start <= f_pc && f_pc < end && f_target >= end && !has_mem_load_in_range(&insns, start, f_pc, arch)
        }) {
            paired_loop_exits.push(f_pc);
        }
    }
    let mut all_loop_ranges = cond_loop_ranges.clone();
    all_loop_ranges.extend_from_slice(&uncond_loop_ranges);
    for insn in &insns {
        if is_scaled_table_load(insn, arch)
            && !all_loop_ranges.iter().any(|&(start, end)| start <= insn.pc && insn.pc <= end)
        {
            return Err(format!("CT violation in `{symbol}`: indexed table load outside loop `{} {}` at 0x{:x}", insn.mnemonic, insn.operands, insn.pc));
        }
    }
    let unpaired_forwards: Vec<u64> = forward_conds.iter()
        .filter(|&&(pc, _)| !paired_loop_exits.contains(&pc))
        .map(|&(pc, _)| pc)
        .collect();
    let forward_cond_branches = unpaired_forwards.len();
    let in_loop_cond_branches = unpaired_forwards.iter().chain(backward_cond_pcs.iter())
        .filter(|&&pc| all_loop_ranges.iter().any(|&(start, end)| start <= pc && pc < end))
        .count();
    if policy.forbid_cond_branch_inside_loop && in_loop_cond_branches > 0 {
        return Err(format!("CT violation in `{symbol}`: {in_loop_cond_branches} conditional branch(es) inside loop"));
    }
    if forward_cond_branches > policy.max_forward_cond_branches {
        return Err(format!("CT violation in `{symbol}`: {forward_cond_branches} forward conditional branch(es) > max {}", policy.max_forward_cond_branches));
    }
    if backward_cond_branches > policy.max_backward_cond_branches {
        return Err(format!("CT violation in `{symbol}`: {backward_cond_branches} backward conditional branch(es) > max {}", policy.max_backward_cond_branches));
    }
    if var_time_div_insns > 0 {
        return Err(format!("CT violation in `{symbol}`: {var_time_div_insns} variable-latency division instruction(s)"));
    }
    Ok(CtDisasmReport {
        symbol: symbol.to_string(),
        instruction_count: insns.len(),
        forward_cond_branches,
        backward_cond_branches,
        in_loop_cond_branches,
        var_time_div_insns,
    })
}

pub(super) fn x86_rip_got_load_reg(insn: &Insn, arch: Arch) -> Option<String> {
    if arch != Arch::X86_64 || !matches!(insn.mnemonic.as_str(), "mov" | "movq") { return None; }
    let clean = insn.operands.split('#').next().unwrap_or(&insn.operands);
    let (first, second) = split_two_operands(clean)?;
    let low_first = first.to_ascii_lowercase();
    let low_second = second.to_ascii_lowercase();
    if low_first.contains("(%rip)") {
        return canonical_x86_reg_name(second);
    }
    if low_second.contains("[rip") {
        return canonical_x86_reg_name(first);
    }
    None
}

pub(super) fn x86_dest_reg_for_got(insn: &Insn, arch: Arch) -> Option<String> {
    if arch != Arch::X86_64 { return None; }
    let clean = insn.operands.split('#').next().unwrap_or(&insn.operands);
    let (first, second) = split_two_operands(clean)?;
    if first.starts_with('%') || second.starts_with('%') || first.starts_with('$') {
        (!second.contains('(')).then(|| canonical_x86_reg_name(second)).flatten()
    } else {
        (!first.contains('[')).then(|| canonical_x86_reg_name(first)).flatten()
    }
}

pub(super) fn canonical_x86_reg_name(tok: &str) -> Option<String> {
    let low = tok.trim().trim_start_matches('%').to_ascii_lowercase();
    match low.as_str() {
        "rax" | "eax" => Some("ax".into()), "rbx" | "ebx" => Some("bx".into()),
        "rcx" | "ecx" => Some("cx".into()), "rdx" | "edx" => Some("dx".into()),
        "rsi" | "esi" => Some("si".into()), "rdi" | "edi" => Some("di".into()),
        "rbp" | "ebp" => Some("bp".into()), "rsp" | "esp" => Some("sp".into()),
        _ => low.strip_prefix('r').and_then(|r| r.trim_end_matches(['d', 'w', 'b']).parse::<u8>().ok())
            .filter(|n| (8..=15).contains(n)).map(|n| format!("r{n}")),
    }
}

fn is_rip_got_call(insn: &Insn, arch: Arch, rip_got_regs: &[String]) -> bool {
    if arch != Arch::X86_64 || !matches!(insn.mnemonic.as_str(), "call" | "callq") { return false; }
    let before_comment = insn.operands.split('#').next().unwrap_or(&insn.operands).trim();
    let target = before_comment.strip_prefix('*').unwrap_or(before_comment).trim();
    let low = target.to_ascii_lowercase();
    low.contains("(%rip)") || low.contains("[rip")
        || canonical_x86_reg_name(target).is_some_and(|r| rip_got_regs.contains(&r))
}

fn is_got_barrier_label(operands: &str) -> bool {
    if let Some(lt) = operands.find('<') {
        let sym = operands[lt + 1..].split('>').next().unwrap_or("").to_ascii_lowercase();
        sym.starts_with("_dynamic") || is_allowlisted_ct_callee(&sym)
    } else {
        true
    }
}

fn is_indirect_control_flow(insn: &Insn, arch: Arch, rip_got_regs: &[String]) -> bool {
    let op = insn.operands.trim();
    match arch {
        Arch::X86_64 => {
            if matches!(insn.mnemonic.as_str(), "jmp" | "jmpq") {
                return op.starts_with('*') || op.contains('[') || op.contains('(') || parse_branch_target(op).is_none();
            }
            if matches!(insn.mnemonic.as_str(), "call" | "callq") {
                if is_rip_got_call(insn, arch, rip_got_regs) {
                    return false;
                }
                return op.starts_with('*') || op.contains('[') || op.contains('(') || parse_branch_target(op).is_none();
            }
            false
        }
        Arch::AArch64 => matches!(
            insn.mnemonic.as_str(),
            "br" | "blr" | "braa" | "brab" | "blraa" | "blrab" | "braaz" | "brabz" | "blraaz" | "blrabz"
        ),
    }
}

fn is_loop_or_jcxz(mnemonic: &str, arch: Arch) -> bool {
    arch == Arch::X86_64 && matches!(
        mnemonic,
        "loop" | "loope" | "loopz" | "loopne" | "loopnz" | "jcxz" | "jecxz" | "jrcxz"
    )
}

fn is_bitscan_insn(mnemonic: &str, arch: Arch) -> bool {
    arch == Arch::X86_64 && matches!(mnemonic, "bsf" | "bsfl" | "bsfq" | "bsfw" | "bsr" | "bsrl" | "bsrq" | "bsrw")
}

pub(super) fn is_call_mnemonic(mnemonic: &str, arch: Arch) -> bool {
    match arch {
        Arch::X86_64 => matches!(mnemonic, "call" | "callq"),
        Arch::AArch64 => matches!(mnemonic, "bl" | "blr"),
    }
}

pub(super) fn is_uncond_jump(mnemonic: &str, arch: Arch) -> bool {
    match arch {
        Arch::X86_64 => matches!(mnemonic, "jmp" | "jmpq"),
        Arch::AArch64 => matches!(mnemonic, "b" | "b.al"),
    }
}

pub(super) fn is_intra_function_jump(insn: &Insn, symbol: &str, min_pc: u64, max_pc: u64) -> bool {
    if let Some(lt) = insn.operands.find('<') {
        let sym_part = insn.operands[lt + 1..].rsplit_once('>').map(|(s, _)| s).unwrap_or("");
        let base_sym = sym_part.rsplit_once("+0x").map(|(s, _)| s).unwrap_or(sym_part);
        if base_sym != symbol && base_sym != format!("_{symbol}") {
            return false;
        }
    }
    parse_branch_target(&insn.operands).is_some_and(|t| t >= min_pc && t <= max_pc)
}

fn format_insn_preview(insns: &[Insn]) -> String {
    let preview: Vec<String> = insns
        .iter()
        .take(32)
        .map(|i| {
            if i.operands.is_empty() {
                i.mnemonic.clone()
            } else {
                format!("{} {}", i.mnemonic, i.operands)
            }
        })
        .collect();
    preview.join("; ")
}

fn is_allowlisted_ct_callee(operands: &str) -> bool {
    let low = operands.to_ascii_lowercase();
    [
        "ct_eq", "ct_ne", "constanttimeeq", "subtle", "zeroize", "explicit_bzero",
        "scrub_bytes", "scrub_u32s", "compiler_fence", "black_box", "read_volatile",
        "volatile_load", "core::ptr::read_volatile", "hex_nibble_ct",
        "format_hex32", "hex_decode_fixed", "core::panicking", "panic_bounds_check",
        "slice_index_len_fail", "rust_begin_unwind", "__stack_chk_fail",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn has_mem_load_in_range(insns: &[Insn], start_pc: u64, end_pc: u64, arch: Arch) -> bool {
    insns.iter().any(|i| i.pc >= start_pc && i.pc < end_pc && is_mem_load_insn(i, arch))
}

fn is_mem_load_insn(insn: &Insn, arch: Arch) -> bool {
    let m = insn.mnemonic.as_str();
    if m == "lea" || m == "leaq" { return false; }
    match arch {
        Arch::X86_64 => {
            if let Some((first, second)) = split_two_operands(&insn.operands) {
                second.contains('[') || first.contains('(')
            } else {
                false
            }
        }
        Arch::AArch64 => m.starts_with("ldr") || m.starts_with("ldur") || m == "ldp" || m.starts_with("ld1"),
    }
}

fn is_scaled_table_load(insn: &Insn, arch: Arch) -> bool {
    if !is_mem_load_insn(insn, arch) { return false; }
    let low = insn.operands.to_ascii_lowercase();
    if low.contains("[rsp") || low.contains("[rbp") || low.contains("[rip")
        || low.contains("(%rsp") || low.contains("(%rbp") || low.contains("(%rip")
    {
        return false;
    }
    match arch {
        Arch::X86_64 => ["*2", "*4", "*8", ",2)", ",4)", ",8)"].iter().any(|pat| low.contains(pat)),
        Arch::AArch64 => low.contains("lsl #") || low.contains("uxtw #") || low.contains("sxtw #"),
    }
}

fn is_var_time_div(mnemonic: &str, arch: Arch) -> bool {
    match arch {
        Arch::X86_64 => matches!(
            mnemonic,
            "div" | "idiv" | "divb" | "divw" | "divl" | "divq" | "idivb" | "idivw" | "idivl" | "idivq"
                | "divss" | "divsd" | "divps" | "divpd" | "vdivss" | "vdivsd" | "vdivps" | "vdivpd"
        ),
        Arch::AArch64 => matches!(mnemonic, "udiv" | "sdiv" | "fdiv"),
    }
}

pub(super) fn is_cond_branch(mnemonic: &str, arch: Arch) -> bool {
    match arch {
        Arch::X86_64 => matches!(
            mnemonic,
            "je" | "jz" | "jne" | "jnz" | "ja" | "jae" | "jb" | "jbe" | "jg" | "jge"
                | "jl" | "jle" | "js" | "jns" | "jo" | "jno" | "jp" | "jnp" | "jpe" | "jpo"
                | "jc" | "jnc" | "jna" | "jnae" | "jnb" | "jnbe" | "jng" | "jnge" | "jnl" | "jnle"
        ),
        Arch::AArch64 => {
            matches!(mnemonic, "cbz" | "cbnz" | "tbz" | "tbnz")
                || (mnemonic.starts_with("b.") && mnemonic != "b.al")
        }
    }
}

pub(super) fn parse_branch_target(operands: &str) -> Option<u64> {
    let before_sym = operands.split('<').next().unwrap_or(operands);
    for raw in before_sym.split(|c: char| c.is_whitespace() || c == ',').rev() {
        if raw.is_empty() || raw.starts_with('#') { continue; }
        let hex = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")).unwrap_or(raw);
        if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            if let Ok(addr) = u64::from_str_radix(hex, 16) { return Some(addr); }
        }
    }
    None
}

pub(super) fn split_two_operands(operands: &str) -> Option<(&str, &str)> {
    let mut depth = 0usize;
    for (idx, ch) in operands.char_indices() {
        match ch {
            '(' | '[' => depth += 1,
            ')' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => return Some((operands[..idx].trim(), operands[idx + 1..].trim())),
            _ => {}
        }
    }
    None
}
