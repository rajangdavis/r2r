//! Valgrind client-request emitter, Binsec/Rel script emitters, and planted-fault mutators.

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use serde::{Deserialize, Serialize};
use super::{
    canonical_x86_reg_name, extract_symbol_block, find_valgrind, is_call_mnemonic,
    is_cond_branch, is_intra_function_jump, is_uncond_jump, parse_branch_target,
    parse_instructions, split_two_operands, x86_dest_reg_for_got, x86_rip_got_load_reg, Arch,
    Insn,
};

/// Emit Rust source implementing Valgrind `MAKE_MEM_UNDEFINED` / `MAKE_MEM_DEFINED` requests.
pub fn emit_valgrind_client_request_rs() -> &'static str {
    concat!(
        "const VG_USERREQ__MAKE_MEM_UNDEFINED: usize = 0x4d43_0001usize;\n",
        "const VG_USERREQ__MAKE_MEM_DEFINED: usize = 0x4d43_0002usize;\n\n",
        "#[allow(dead_code)]\npub fn make_mem_undefined(ptr: *const u8, len: usize) {\n",
        "    vg_client_request(VG_USERREQ__MAKE_MEM_UNDEFINED, ptr, len);\n}\n\n",
        "#[allow(dead_code)]\npub fn make_mem_defined(ptr: *const u8, len: usize) {\n",
        "    vg_client_request(VG_USERREQ__MAKE_MEM_DEFINED, ptr, len);\n}\n\n",
        "#[cfg(target_arch = \"x86_64\")]\nfn vg_client_request(request: usize, ptr: *const u8, len: usize) {\n",
        "    let args: [usize; 6] = [request, ptr as usize, len, 0, 0, 0];\n    let _res: usize;\n",
        "    unsafe {\n        core::arch::asm!(\n",
        "            \"rol rdi, 3\", \"rol rdi, 13\", \"rol rdi, 61\", \"rol rdi, 51\", \"xchg rbx, rbx\",\n",
        "            in(\"rax\") args.as_ptr(), inout(\"rdx\") 0usize => _res, options(nostack),\n        );\n    }\n",
        "    let _ = _res;\n}\n\n",
        "#[cfg(target_arch = \"aarch64\")]\nfn vg_client_request(request: usize, ptr: *const u8, len: usize) {\n",
        "    let args: [usize; 6] = [request, ptr as usize, len, 0, 0, 0];\n    let _res: usize;\n",
        "    unsafe {\n        core::arch::asm!(\n",
        "            \"ror x12, x12, #3\", \"ror x12, x12, #13\", \"ror x12, x12, #51\", \"ror x12, x12, #61\", \"orr x10, x10, x10\",\n",
        "            in(\"x4\") args.as_ptr(), inout(\"x3\") 0usize => _res, options(nostack),\n        );\n    }\n",
        "    let _ = _res;\n}\n\n",
        "#[cfg(not(any(target_arch = \"x86_64\", target_arch = \"aarch64\")))]\n",
        "fn vg_client_request(_request: usize, ptr: *const u8, len: usize) { let _ = (ptr, len); }\n"
    )
}

/// Execute `bin` under Valgrind memcheck to detect secret-dependent branches or indices.
pub fn run_valgrind_ct(bin: &Path, args: &[&str]) -> Result<String, String> {
    let vg = find_valgrind().ok_or_else(|| "valgrind not found (checked R2R_VALGRIND and valgrind)".to_string())?;
    let out = Command::new(&vg)
        .args(["--error-exitcode=99", "--track-origins=yes", "--leak-check=no"])
        .arg(bin).args(args).output().map_err(|e| format!("failed to run {vg}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success()
        || stderr.contains("Conditional jump or move depends on uninitialised value")
        || stderr.contains("Use of uninitialised value")
    {
        return Err(format!("valgrind CT check failed for {} (status={}):\n{stderr}", bin.display(), out.status));
    }
    Ok(format!("{stdout}{stderr}"))
}

/// Emit a single-entry Binsec/Rel `-checkct` script for Target A with accurate ABI & secret taint.
pub fn emit_binsec_target_a_ini(symbol: &str, buf_len: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Binsec/Rel -checkct script for Target A (<{symbol}>)");
    let _ = writeln!(out, "starting from <{symbol}>");
    let _ = writeln!(out, "rsp<64> := 0x0020_0000");
    let _ = writeln!(out, "rdi<64> := 0x0010_0000");
    let _ = writeln!(out, "rsi<64> := 0x0010_1000");
    if symbol.contains("format_hex") {
        let _ = writeln!(out, "@[rsp, 8] := 0xdead_beef");
        let _ = writeln!(out, "secret global @[0x0010_0000, {buf_len}]");
    } else {
        let _ = writeln!(out, "rdx<64> := {buf_len}");
        let _ = writeln!(out, "@[rsp, 8] := 0xdead_beef");
        let _ = writeln!(out, "secret global @[0x0010_0000, {buf_len}], @[0x0010_1000, {buf_len}]");
    }
    let _ = writeln!(out, "halt at 0xdead_beef");
    let _ = writeln!(out, "explore all");
    out
}

/// Emit a single-entry Binsec/Rel `-checkct` script for Target B with accurate ABI & secret taint.
pub fn emit_binsec_target_b_ini(symbol: &str, buf_len: usize) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Binsec/Rel -checkct script for Target B (<{symbol}>)");
    let _ = writeln!(out, "starting from <{symbol}>");
    let _ = writeln!(out, "rsp<64> := 0x0020_0000");
    if symbol.contains("csrf_ct_eq") {
        let _ = writeln!(out, "rdi<64> := 0x0010_0000");
        let _ = writeln!(out, "rsi<64> := {buf_len}");
        let _ = writeln!(out, "rdx<64> := 0x0010_1000");
        let _ = writeln!(out, "rcx<64> := {buf_len}");
        let _ = writeln!(out, "@[rsp, 8] := 0xdead_beef");
        let _ = writeln!(out, "secret global @[0x0010_0000, {buf_len}], @[0x0010_1000, {buf_len}]");
    } else if symbol.contains("hex_decode") {
        let _ = writeln!(out, "rdi<64> := 0x0010_0000");
        let _ = writeln!(out, "rsi<64> := 0x0010_1000");
        let _ = writeln!(out, "@[rsp, 8] := 0xdead_beef");
        let _ = writeln!(out, "secret global @[0x0010_0000, {buf_len}]");
    } else {
        let _ = writeln!(out, "rdi<64> := 0x0010_0000");
        let _ = writeln!(out, "rsi<64> := 0x0010_1000");
        let _ = writeln!(out, "rdx<64> := {buf_len}");
        let _ = writeln!(out, "@[rsp, 8] := 0xdead_beef");
        let _ = writeln!(out, "secret global @[0x0010_0000, {buf_len}], @[0x0010_1000, {buf_len}]");
    }
    let _ = writeln!(out, "halt at 0xdead_beef");
    let _ = writeln!(out, "explore all");
    out
}

/// Inject a planted constant-time early-return fault, failing closed if unchanged.
pub fn mutate_inject_ct_early_return(src: &str, needle: &str, replacement: &str) -> Result<String, String> {
    apply_planted_mutation(src, needle, replacement)
}

/// Strip a zeroize wipe as a planted anti-DSE fault, failing closed if unchanged.
pub fn mutate_strip_zeroize_wipe(src: &str, needle: &str, replacement: &str) -> Result<String, String> {
    apply_planted_mutation(src, needle, replacement)
}

fn apply_planted_mutation(src: &str, needle: &str, replacement: &str) -> Result<String, String> {
    if needle.is_empty() { return Err("planted mutation needle must not be empty".to_string()); }
    if !src.contains(needle) { return Err(format!("planted mutation needle not found: {needle}")); }
    let mutated = src.replacen(needle, replacement, 1);
    if mutated == src { return Err("planted mutation produced identical source".to_string()); }
    Ok(mutated)
}

/// Summary of anti-DSE zeroization evidence found in disassembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DseDisasmReport {
    pub symbol: String,
    pub instruction_count: usize,
    pub zero_store_evidence: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallKind { ExplicitZeroize, VerifiedMemsetZero, CompilerFence, DeallocCleanup, OtherCall }

/// Verify that `symbol` in `disasm` retains post-use zeroization / volatile-wipe instructions.
pub fn verify_anti_dse_zeroize(disasm: &str, symbol: &str, arch: Arch) -> Result<DseDisasmReport, String> {
    let block = extract_symbol_block(disasm, symbol)?;
    let insns = parse_instructions(&block);
    if insns.is_empty() { return Err(format!("symbol `{symbol}` has 0 instructions")); }
    let (min_pc, max_pc) = (insns[0].pc, insns[insns.len() - 1].pc);
    let has_fp = match arch { Arch::X86_64 => has_x86_frame_pointer(&insns), Arch::AArch64 => has_aarch64_frame_pointer(&insns) };
    let (mut explicit_zeroize_calls, mut trailing_zero_stores, mut nonstack_zero_stores) = (0usize, 0usize, 0usize);
    let (mut stack_clobber_pending, mut seen_dealloc_cleanup, mut strong_buffer_wipe) = (false, false, false);
    let mut x86_zero_regs: Vec<String> = Vec::new();
    let (mut arm_zero_vecs, mut arm_zero_gprs): (Vec<u8>, Vec<u8>) = (Vec::new(), Vec::new());
    let mut rip_sym_regs: Vec<(String, String)> = Vec::new();
    for (idx, insn) in insns.iter().enumerate() {
        if is_in_cold_trap_tail(&insns, idx, arch, symbol, min_pc, max_pc, &rip_sym_regs) {
            break;
        }
        let is_call = is_call_mnemonic(&insn.mnemonic, arch)
            || (is_uncond_jump(&insn.mnemonic, arch) && !is_intra_function_jump(insn, symbol, min_pc, max_pc));
        if is_call {
            match classify_dse_call(insn, arch, &x86_zero_regs, &arm_zero_gprs, &rip_sym_regs) {
                CallKind::ExplicitZeroize => { explicit_zeroize_calls += 1; strong_buffer_wipe = true; }
                CallKind::VerifiedMemsetZero => { trailing_zero_stores += 1; nonstack_zero_stores += 1; stack_clobber_pending = false; strong_buffer_wipe = true; }
                CallKind::CompilerFence => {}
                CallKind::DeallocCleanup => { seen_dealloc_cleanup = true; if nonstack_zero_stores > 0 { stack_clobber_pending = false; } }
                CallKind::OtherCall => { trailing_zero_stores = 0; nonstack_zero_stores = 0; stack_clobber_pending = false; strong_buffer_wipe = false; }
            }
            clobber_caller_saved(arch, &mut x86_zero_regs, &mut arm_zero_vecs, &mut arm_zero_gprs);
            if arch == Arch::X86_64 {
                rip_sym_regs.retain(|(r, _)| matches!(r.as_str(), "bx" | "bp" | "sp" | "r12" | "r13" | "r14" | "r15"));
            }
            continue;
        }
        match arch {
            Arch::X86_64 => {
                update_rip_sym_regs(insn, arch, &mut rip_sym_regs);
                if let Some(reg) = x86_zeroed_reg(insn) {
                    if !x86_zero_regs.contains(&reg) { x86_zero_regs.push(reg); }
                } else if let Some((src_reg, dst_reg)) = x86_reg_copy_src_dst(insn) {
                    if x86_zero_regs.contains(&src_reg) {
                        if !x86_zero_regs.contains(&dst_reg) { x86_zero_regs.push(dst_reg); }
                    } else {
                        x86_zero_regs.retain(|r| r != &dst_reg);
                    }
                } else if let Some(clobbered) = x86_clobbered_reg(insn) {
                    x86_zero_regs.retain(|r| r != &clobbered);
                }
                if is_x86_stos(&insn.mnemonic) || is_x86_imm_zero_store(insn)
                    || x86_mem_store_src_reg(insn).is_some_and(|r| x86_zero_regs.contains(&r))
                {
                    trailing_zero_stores += 1;
                    if is_x86_stos(&insn.mnemonic) || !is_x86_stack_mem_op(&insn.operands, has_fp) {
                        nonstack_zero_stores += 1;
                        stack_clobber_pending = false;
                        if is_x86_strong_buffer_wipe(insn) { strong_buffer_wipe = true; }
                    }
                } else if is_x86_nonzero_mem_store(insn, &x86_zero_regs) {
                    trailing_zero_stores = 0;
                    if is_x86_stack_mem_op(&insn.operands, has_fp) {
                        if nonstack_zero_stores > 0 { stack_clobber_pending = true; }
                    } else {
                        nonstack_zero_stores = 0; stack_clobber_pending = false; strong_buffer_wipe = false;
                    }
                }
            }
            Arch::AArch64 => {
                if let Some(v) = aarch64_zeroed_vec(insn) {
                    if !arm_zero_vecs.contains(&v) { arm_zero_vecs.push(v); }
                } else {
                    for clob in aarch64_clobbered_vecs(insn) { arm_zero_vecs.retain(|&v| v != clob); }
                }
                if let Some(g) = aarch64_zeroed_gpr(insn) {
                    if !arm_zero_gprs.contains(&g) { arm_zero_gprs.push(g); }
                } else {
                    for clob in aarch64_clobbered_gprs(insn) { arm_zero_gprs.retain(|&g| g != clob); }
                }
                if is_aarch64_gpr_zero_store(insn, &arm_zero_gprs)
                    || (insn.mnemonic == "dc" && insn.operands.to_ascii_lowercase().contains("zva"))
                    || aarch64_vec_store_uses_zero(insn, &arm_zero_vecs)
                {
                    let n = if insn.mnemonic == "stp" { 2 } else { 1 };
                    trailing_zero_stores += n;
                    if !is_aarch64_stack_mem_op(&insn.operands, has_fp) {
                        nonstack_zero_stores += n;
                        stack_clobber_pending = false;
                        if is_aarch64_strong_buffer_wipe(insn, &arm_zero_vecs) { strong_buffer_wipe = true; }
                    }
                } else if is_aarch64_nonzero_mem_store(insn) {
                    trailing_zero_stores = 0;
                    if is_aarch64_stack_mem_op(&insn.operands, has_fp) {
                        if nonstack_zero_stores > 0 { stack_clobber_pending = true; }
                    } else {
                        nonstack_zero_stores = 0; stack_clobber_pending = false; strong_buffer_wipe = false;
                    }
                }
            }
        }
    }
    if stack_clobber_pending { nonstack_zero_stores = 0; }
    let mut zero_store_evidence = explicit_zeroize_calls + trailing_zero_stores.max(nonstack_zero_stores);
    if seen_dealloc_cleanup && explicit_zeroize_calls == 0 && !strong_buffer_wipe && nonstack_zero_stores <= 2 {
        zero_store_evidence = 0;
    }
    if zero_store_evidence == 0 {
        let preview: Vec<String> = insns.iter().take(32).map(|i| {
            if i.operands.is_empty() { i.mnemonic.clone() } else { format!("{} {}", i.mnemonic, i.operands) }
        }).collect();
        return Err(format!(
            "anti-DSE violation in `{symbol}`: no surviving post-use zeroization evidence in {} instructions [{}]",
            insns.len(), preview.join("; ")
        ));
    }
    Ok(DseDisasmReport { symbol: symbol.to_string(), instruction_count: insns.len(), zero_store_evidence })
}

fn update_rip_sym_regs(insn: &Insn, arch: Arch, regs: &mut Vec<(String, String)>) {
    if let Some(reg) = x86_rip_got_load_reg(insn, arch) {
        let sym = insn.operands.split('<').nth(1).and_then(|s| s.split('>').next()).unwrap_or("").to_ascii_lowercase();
        regs.retain(|(r, _)| r != &reg);
        if !sym.is_empty() { regs.push((reg, sym)); }
    } else if let Some(clob) = x86_dest_reg_for_got(insn, arch) {
        regs.retain(|(r, _)| r != &clob);
    }
}

fn resolved_callee_low(insn: &Insn, arch: Arch, rip_sym_regs: &[(String, String)]) -> String {
    let low = insn.operands.to_ascii_lowercase();
    if arch == Arch::X86_64 {
        let target = strip_objdump_comment(&insn.operands).trim_start_matches('*').trim();
        if let Some(sym) = canonical_x86_reg_name(target)
            .and_then(|r| rip_sym_regs.iter().find(|(k, _)| k == &r).map(|(_, s)| s.clone()))
        {
            return sym;
        }
    }
    low
}

fn is_panic_or_abort_callee(low: &str) -> bool {
    [
        "panic", "abort", "bounds_check", "overflow", "unwrap_failed", "slice_index", "slice_start_index",
        "slice_end_index", "slice_error_fail", "expect_failed", "assert_failed", "alloc_error",
        "rust_begin_unwind", "unwind_resume", "__stack_chk_fail",
    ]
    .iter()
    .any(|kw| low.contains(kw))
}

fn is_dealloc_cleanup_callee(low: &str) -> bool {
    ["__rust_dealloc", "dealloc", "free", "drop_in_place", "drop_glue", "dying_next"].iter().any(|kw| low.contains(kw))
}

fn is_return_mnemonic(m: &str, arch: Arch) -> bool {
    match arch { Arch::X86_64 => matches!(m, "ret" | "retq"), Arch::AArch64 => matches!(m, "ret" | "retaa" | "retab") }
}

fn is_external_tail_jump(insn: &Insn, arch: Arch, symbol: &str, min_pc: u64, max_pc: u64) -> bool {
    if !is_uncond_jump(&insn.mnemonic, arch) || is_intra_function_jump(insn, symbol, min_pc, max_pc) { return false; }
    if arch != Arch::X86_64 { return parse_branch_target(&insn.operands).is_some(); }
    let low = strip_objdump_comment(&insn.operands).to_ascii_lowercase();
    low.contains("(%rip)") || low.contains("[rip")
        || (!low.starts_with('*') && !low.contains('[') && !low.contains('(') && parse_branch_target(&low).is_some())
}

fn is_in_cold_trap_tail(
    insns: &[Insn], idx: usize, arch: Arch, symbol: &str, min_pc: u64, max_pc: u64, rip_sym_regs: &[(String, String)],
) -> bool {
    let has_prior_exit = insns[..idx].iter().any(|i| {
        is_return_mnemonic(&i.mnemonic, arch)
            || (is_external_tail_jump(i, arch, symbol, min_pc, max_pc) && !is_panic_or_abort_callee(&i.operands.to_ascii_lowercase()))
    });
    if !has_prior_exit { return false; }
    let tail_start_pc = insns[idx].pc;
    let mut tail_rip = rip_sym_regs.to_vec();
    let (mut has_trap, mut has_panic) = (false, false);
    for i in &insns[idx..] {
        let m = i.mnemonic.as_str();
        if is_return_mnemonic(m, arch) || matches!(m, "syscall" | "sysenter" | "svc") { return false; }
        if arch == Arch::AArch64 && matches!(m, "br" | "braa" | "brab" | "braaz" | "brabz") { return false; }
        update_rip_sym_regs(i, arch, &mut tail_rip);
        if is_call_mnemonic(m, arch) {
            let callee = resolved_callee_low(i, arch, &tail_rip);
            if is_panic_or_abort_callee(&callee) {
                has_panic = true;
            } else if !is_dealloc_cleanup_callee(&callee) {
                return false;
            }
            if arch == Arch::X86_64 { tail_rip.retain(|(r, _)| matches!(r.as_str(), "bx" | "bp" | "sp" | "r12" | "r13" | "r14" | "r15")); }
        } else if is_uncond_jump(m, arch) {
            if is_intra_function_jump(i, symbol, min_pc, max_pc) {
                if !parse_branch_target(&i.operands).is_some_and(|t| t >= tail_start_pc && t <= max_pc) { return false; }
            } else if is_external_tail_jump(i, arch, symbol, min_pc, max_pc)
                && is_panic_or_abort_callee(&resolved_callee_low(i, arch, &tail_rip))
            {
                has_panic = true;
            } else {
                return false;
            }
        } else if is_cond_branch(m, arch) && !parse_branch_target(&i.operands).is_some_and(|t| t >= tail_start_pc && t <= max_pc) {
            return false;
        } else if (arch == Arch::X86_64 && matches!(m, "ud2" | "int3")) || (arch == Arch::AArch64 && matches!(m, "brk" | "udf")) {
            has_trap = true;
        }
    }
    has_trap || has_panic
}

fn has_x86_frame_pointer(insns: &[Insn]) -> bool {
    insns.iter().any(|i| {
        let m = i.mnemonic.as_str();
        matches!(m, "enter" | "enterq" | "enterl" | "enterw")
            || (matches!(m, "mov" | "movq" | "movl") && x86_reg_copy_src_dst(i).is_some_and(|(s, d)| s == "sp" && d == "bp"))
            || (matches!(m, "lea" | "leaq" | "leal") && split_two_operands(strip_objdump_comment(&i.operands)).is_some_and(|(a, b)| {
                (canonical_x86_reg(a).as_deref() == Some("bp") && is_x86_stack_mem_op(b, false))
                    || (canonical_x86_reg(b).as_deref() == Some("bp") && is_x86_stack_mem_op(a, false))
            }))
    })
}

fn has_aarch64_frame_pointer(insns: &[Insn]) -> bool {
    insns.iter().any(|i| {
        let mut ops = i.operands.split(',').map(|s| s.trim().to_ascii_lowercase());
        matches!(i.mnemonic.as_str(), "mov" | "add" | "sub")
            && matches!(ops.next().as_deref(), Some("x29" | "fp"))
            && matches!(ops.next().as_deref(), Some("sp"))
    })
}

fn is_x86_stack_mem_op(operands: &str, has_fp: bool) -> bool {
    let clean = strip_objdump_comment(operands).to_ascii_lowercase();
    let mem = if let Some((_, r)) = clean.split_once('[') { r.split(']').next().unwrap_or(r) }
        else if let Some((_, r)) = clean.split_once('(') { r.split(')').next().unwrap_or(r) }
        else { return false; };
    mem.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| matches!(tok, "rsp" | "esp") || (has_fp && matches!(tok, "rbp" | "ebp")))
}

fn is_aarch64_stack_mem_op(operands: &str, has_fp: bool) -> bool {
    let clean = operands.split("//").next().unwrap_or(operands).to_ascii_lowercase();
    let Some((_, r)) = clean.split_once('[') else { return false; };
    r.split(']').next().unwrap_or(r).split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .any(|tok| matches!(tok, "sp" | "wsp") || (has_fp && matches!(tok, "x29" | "fp")))
}

fn classify_dse_call(insn: &Insn, arch: Arch, x86_zero_regs: &[String], arm_zero_gprs: &[u8], rip_sym_regs: &[(String, String)]) -> CallKind {
    let low = resolved_callee_low(insn, arch, rip_sym_regs);
    if ["zeroize", "write_volatile", "explicit_bzero", "scrub_bytes", "scrub_u32s"].iter().any(|kw| low.contains(kw)) {
        return CallKind::ExplicitZeroize;
    }
    if low.contains("memset") || low.contains("write_bytes") {
        let zero_fill = match arch { Arch::X86_64 => x86_zero_regs.iter().any(|r| r == "si"), Arch::AArch64 => arm_zero_gprs.contains(&1) };
        return if zero_fill { CallKind::VerifiedMemsetZero } else { CallKind::OtherCall };
    }
    if low.contains("compiler_fence") { return CallKind::CompilerFence; }
    if is_dealloc_cleanup_callee(&low) { return CallKind::DeallocCleanup; }
    CallKind::OtherCall
}

fn clobber_caller_saved(arch: Arch, x86: &mut Vec<String>, arm_vecs: &mut Vec<u8>, arm_gprs: &mut Vec<u8>) {
    match arch {
        Arch::X86_64 => x86.retain(|r| matches!(r.as_str(), "bx" | "bp" | "sp" | "r12" | "r13" | "r14" | "r15")),
        Arch::AArch64 => { arm_vecs.retain(|v| (8..=15).contains(v)); arm_gprs.retain(|g| (19..=28).contains(g)); }
    }
}

fn is_x86_stos(mnemonic: &str) -> bool {
    matches!(mnemonic.rsplit(' ').next().unwrap_or(mnemonic), "stosb" | "stosw" | "stosl" | "stosq")
}

fn strip_objdump_comment(operands: &str) -> &str {
    operands.split('#').next().unwrap_or(operands).trim()
}

fn is_x86_store_mnemonic(mnemonic: &str) -> bool {
    is_x86_stos(mnemonic) || matches!(
        mnemonic,
        "mov" | "movb" | "movw" | "movl" | "movq" | "movups" | "movaps" | "movdqu" | "movdqa"
            | "vmovups" | "vmovaps" | "vmovdqu" | "vmovdqa" | "movntdq" | "movnti" | "movd" | "vmovd" | "vmovq" | "xchg" | "cmpxchg"
    )
}

fn is_x86_imm_zero_store(insn: &Insn) -> bool {
    if !matches!(insn.mnemonic.as_str(), "mov" | "movb" | "movw" | "movl" | "movq") { return false; }
    let Some((first, second)) = split_two_operands(strip_objdump_comment(&insn.operands)) else { return false; };
    (first.contains('[') && matches!(second, "0" | "0x0")) || (second.contains('(') && matches!(first, "$0" | "$0x0"))
}

fn is_x86_nonzero_mem_store(insn: &Insn, x86_zero_regs: &[String]) -> bool {
    if !is_x86_store_mnemonic(&insn.mnemonic) { return false; }
    if let Some((first, second)) = split_two_operands(strip_objdump_comment(&insn.operands)) {
        let (intel_store, att_store) = (first.contains('[') && !second.contains('['), second.contains('(') && !first.contains('('));
        if !intel_store && !att_store { return false; }
        let src = if intel_store { second } else { first };
        if matches!(src, "0" | "0x0" | "$0" | "$0x0") { return false; }
        return !canonical_x86_reg(src).is_some_and(|r| x86_zero_regs.contains(&r));
    }
    false
}

fn canonical_x86_reg(tok: &str) -> Option<String> {
    let low = tok.trim().trim_start_matches('%').to_ascii_lowercase();
    let gpr = match low.as_str() {
        "rax" | "eax" | "ax" | "al" | "ah" => Some("ax"), "rbx" | "ebx" | "bx" | "bl" | "bh" => Some("bx"),
        "rcx" | "ecx" | "cx" | "cl" | "ch" => Some("cx"), "rdx" | "edx" | "dx" | "dl" | "dh" => Some("dx"),
        "rsi" | "esi" | "si" | "sil" => Some("si"), "rdi" | "edi" | "di" | "dil" => Some("di"),
        "rbp" | "ebp" | "bp" | "bpl" => Some("bp"), "rsp" | "esp" | "sp" | "spl" => Some("sp"),
        _ => None,
    };
    if let Some(name) = gpr { return Some(name.to_string()); }
    for prefix in ["xmm", "ymm", "zmm"] {
        if let Some(n) = low.strip_prefix(prefix).and_then(|r| r.parse::<u8>().ok()) { return Some(format!("vec{n}")); }
    }
    low.strip_prefix('r').and_then(|r| r.trim_end_matches(['d', 'w', 'b']).parse::<u8>().ok())
        .filter(|n| (8..=15).contains(n)).map(|n| format!("r{n}"))
}

fn x86_zeroed_reg(insn: &Insn) -> Option<String> {
    let m = insn.mnemonic.as_str();
    let clean = strip_objdump_comment(&insn.operands);
    if matches!(m, "vpxor" | "vxorps" | "vxorpd") {
        let parts: Vec<&str> = clean.split(',').map(str::trim).collect();
        if parts.len() == 3 {
            if parts[1].eq_ignore_ascii_case(parts[2]) { return canonical_x86_reg(parts[0]); }
            if parts[0].eq_ignore_ascii_case(parts[1]) { return canonical_x86_reg(parts[2]); }
        }
        return None;
    }
    if matches!(m, "xorps" | "pxor" | "xorpd" | "xor" | "xorl" | "xorq" | "xorb" | "xorw") {
        let (a, b) = split_two_operands(clean)?;
        return a.eq_ignore_ascii_case(b).then(|| canonical_x86_reg(a)).flatten();
    }
    if matches!(m, "mov" | "movl" | "movq" | "movb" | "movw") {
        let (a, b) = split_two_operands(clean)?;
        if matches!(b, "0" | "0x0") { return canonical_x86_reg(a); }
        if matches!(a, "$0" | "$0x0") { return canonical_x86_reg(b); }
    }
    None
}

fn x86_reg_copy_src_dst(insn: &Insn) -> Option<(String, String)> {
    if !matches!(insn.mnemonic.as_str(), "mov" | "movb" | "movw" | "movl" | "movq" | "movzx" | "movzbl" | "movaps" | "movups" | "movdqa" | "movdqu") {
        return None;
    }
    let (first, second) = split_two_operands(strip_objdump_comment(&insn.operands))?;
    if first.contains('[') || first.contains('(') || second.contains('[') || second.contains('(') { return None; }
    let (src, dst) = if first.starts_with('%') || second.starts_with('%') { (first, second) } else { (second, first) };
    Some((canonical_x86_reg(src)?, canonical_x86_reg(dst)?))
}

fn x86_clobbered_reg(insn: &Insn) -> Option<String> {
    if !matches!(
        insn.mnemonic.as_str(),
        "mov" | "movb" | "movw" | "movl" | "movq" | "movzx" | "movzbl" | "lea" | "leaq"
            | "add" | "addq" | "addl" | "sub" | "subq" | "subl" | "or" | "orl" | "orq"
            | "and" | "andl" | "andq" | "pop" | "popq" | "inc" | "dec"
            | "movaps" | "movups" | "movdqa" | "movdqu" | "vmovaps" | "vmovups" | "movd" | "vmovd" | "vmovq"
    ) { return None; }
    let clean = strip_objdump_comment(&insn.operands);
    if let Some((first, second)) = split_two_operands(clean) {
        if first.starts_with('%') || second.starts_with('%') || first.starts_with('$') {
            return (!second.contains('(')).then(|| canonical_x86_reg(second)).flatten();
        }
        return (!first.contains('[')).then(|| canonical_x86_reg(first)).flatten();
    }
    canonical_x86_reg(clean)
}

fn x86_mem_store_src_reg(insn: &Insn) -> Option<String> {
    if !matches!(
        insn.mnemonic.as_str(),
        "mov" | "movb" | "movw" | "movl" | "movq" | "movups" | "movaps" | "movdqu" | "movdqa"
            | "vmovups" | "vmovaps" | "vmovdqu" | "vmovdqa" | "movntdq" | "movnti" | "movd" | "vmovd" | "vmovq"
    ) { return None; }
    let (first, second) = split_two_operands(strip_objdump_comment(&insn.operands))?;
    if first.contains('[') && !second.contains('[') { canonical_x86_reg(second) }
    else if second.contains('(') && !first.contains('(') { canonical_x86_reg(first) }
    else { None }
}

fn is_aarch64_gpr_zero_store(insn: &Insn, zero_gprs: &[u8]) -> bool {
    if !matches!(insn.mnemonic.as_str(), "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" | "stp") { return false; }
    let low = insn.operands.to_ascii_lowercase();
    let Some((before, _)) = low.split_once('[') else { return false; };
    let mut toks = before.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty());
    let is_z = |t: &str| matches!(t, "xzr" | "wzr") || aarch64_gpr_idx(t).is_some_and(|i| zero_gprs.contains(&i));
    toks.next().is_some_and(|f| is_z(f) && toks.all(is_z))
}

fn is_aarch64_nonzero_mem_store(insn: &Insn) -> bool {
    if !matches!(insn.mnemonic.as_str(), "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" | "stp" | "st1" | "stlr") { return false; }
    let low = insn.operands.to_ascii_lowercase();
    low.contains('[') && !(low.contains("[sp, #-") && low.contains("]!"))
}

fn aarch64_vec_idx(tok: &str) -> Option<u8> {
    let base = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    let mut chars = base.split('.').next().unwrap_or(&base).chars();
    matches!(chars.next()?, 'v' | 'q' | 'd' | 's' | 'h' | 'b').then(|| chars.as_str().parse::<u8>().ok()).flatten().filter(|&i| i < 32)
}

fn aarch64_gpr_idx(tok: &str) -> Option<u8> {
    let base = tok.trim().trim_end_matches(',').to_ascii_lowercase();
    let mut chars = base.chars();
    matches!(chars.next()?, 'x' | 'w').then(|| chars.as_str().parse::<u8>().ok()).flatten().filter(|&i| i <= 30)
}

fn aarch64_zeroed_vec(insn: &Insn) -> Option<u8> {
    let parts: Vec<&str> = insn.operands.split(',').map(str::trim).collect();
    match insn.mnemonic.as_str() {
        "movi" if parts.len() >= 2 && matches!(parts[1], "#0" | "#0x0" | "0" | "0x0") => aarch64_vec_idx(parts[0]),
        "eor" if parts.len() == 3 && parts[1].eq_ignore_ascii_case(parts[2]) => aarch64_vec_idx(parts[0]),
        "dup" if parts.len() == 2 && matches!(parts[1].to_ascii_lowercase().as_str(), "wzr" | "xzr") => aarch64_vec_idx(parts[0]),
        _ => None,
    }
}

fn aarch64_zeroed_gpr(insn: &Insn) -> Option<u8> {
    let parts: Vec<&str> = insn.operands.split(',').map(str::trim).collect();
    match insn.mnemonic.as_str() {
        "mov" | "movz" if parts.len() == 2 && matches!(parts[1].to_ascii_lowercase().as_str(), "wzr" | "xzr" | "#0" | "#0x0" | "0" | "0x0") => aarch64_gpr_idx(parts[0]),
        "eor" if parts.len() == 3 && parts[1].eq_ignore_ascii_case(parts[2]) => aarch64_gpr_idx(parts[0]),
        _ => None,
    }
}

fn aarch64_clobbered_vecs(insn: &Insn) -> Vec<u8> {
    if matches!(insn.mnemonic.as_str(), "str" | "stur" | "stp" | "st1" | "stlr" | "cmp" | "fcmp" | "fcmpe" | "tst") { return Vec::new(); }
    let count = if insn.mnemonic == "ldp" { 2 } else { 1 };
    insn.operands.split(',').map(str::trim).take(count).filter_map(aarch64_vec_idx).collect()
}

fn aarch64_clobbered_gprs(insn: &Insn) -> Vec<u8> {
    if matches!(insn.mnemonic.as_str(), "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" | "stp" | "st1" | "stlr" | "cmp" | "cmn" | "tst" | "cbz" | "cbnz" | "tbz" | "tbnz") { return Vec::new(); }
    let count = if insn.mnemonic == "ldp" { 2 } else { 1 };
    insn.operands.split(',').map(str::trim).take(count).filter_map(aarch64_gpr_idx).collect()
}

fn aarch64_vec_store_uses_zero(insn: &Insn, zero_vecs: &[u8]) -> bool {
    if zero_vecs.is_empty() || !matches!(insn.mnemonic.as_str(), "str" | "stur" | "stp") { return false; }
    let Some((before, _)) = insn.operands.split_once('[') else { return false; };
    let mut toks = before.split(|c: char| c.is_whitespace() || c == ',').filter(|t| !t.is_empty());
    let is_z = |t: &str| aarch64_vec_idx(t).is_some_and(|idx| zero_vecs.contains(&idx));
    toks.next().is_some_and(|f| is_z(f) && toks.all(is_z))
}

fn is_x86_strong_buffer_wipe(insn: &Insn) -> bool {
    let (m, low) = (insn.mnemonic.as_str(), strip_objdump_comment(&insn.operands).to_ascii_lowercase());
    let byte_gpr = split_two_operands(&low).is_some_and(|(a, b)| {
        a.contains('[') && matches!(b, "al" | "bl" | "cl" | "dl" | "sil" | "dil" | "bpl" | "spl"
            | "r8b" | "r9b" | "r10b" | "r11b" | "r12b" | "r13b" | "r14b" | "r15b")
    });
    is_x86_stos(m) || m == "movb" || low.contains("byte ptr") || byte_gpr
        || matches!(m, "movaps" | "movups" | "movdqa" | "movdqu" | "movntdq")
        || m.starts_with("vmovdqu") || m.starts_with("vmovdqa") || m.starts_with("vmovaps") || m.starts_with("vmovups") || m.starts_with("vmovntdq")
        || (matches!(m, "movq" | "vmovq") && low.contains("xmm"))
}

fn is_aarch64_strong_buffer_wipe(insn: &Insn, arm_zero_vecs: &[u8]) -> bool {
    matches!(insn.mnemonic.as_str(), "strb" | "sturb")
        || (insn.mnemonic == "dc" && insn.operands.to_ascii_lowercase().contains("zva"))
        || aarch64_vec_store_uses_zero(insn, arm_zero_vecs)
}
