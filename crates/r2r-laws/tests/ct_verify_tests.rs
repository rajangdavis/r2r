use r2r_laws::ct_verify::{
    annotate_got_relocs, emit_binsec_target_a_ini, emit_binsec_target_b_ini,
    emit_valgrind_client_request_rs, parse_disasm_symbol_addrs, parse_dynamic_relocs,
    parse_relative_relocs, env_flag_enabled,
    extract_symbol_block, mutate_inject_ct_early_return, mutate_strip_zeroize_wipe,
    verify_anti_dse_zeroize, verify_branchless_ct, Arch, CtBranchPolicy,
};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(label: &str) -> TempDir {
    let n = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_ct_verify_{label}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

fn loop_policy() -> CtBranchPolicy {
    CtBranchPolicy {
        max_forward_cond_branches: 0,
        max_backward_cond_branches: 1,
        forbid_cond_branch_inside_loop: true,
    }
}

#[test]
fn x86_64_intel_and_att_branchless_ct_and_early_return_rejection() {
    let intel_ok = concat!(
        "0000000000001000 <ct_eq_32>:\n",
        "    1000: 31 c0                 xor eax, eax\n",
        "    1002: 31 c9                 xor ecx, ecx\n",
        "    1004: 0f b6 14 0f           movzx edx, byte ptr [rdi+rcx]\n",
        "    1008: 32 14 0e              xor dl, byte ptr [rsi+rcx]\n",
        "    100b: 09 d0                 or eax, edx\n",
        "    100d: 48 ff c1              inc rcx\n",
        "    1010: 48 83 f9 20           cmp rcx, 32\n",
        "    1014: 75 ee                 jne 1004 <ct_eq_32+0x4>\n",
        "    1016: 85 c0                 test eax, eax\n",
        "    1018: 0f 94 c0              sete al\n",
        "    101b: c3                    ret\n",
    );
    assert_eq!(Arch::detect_from_disasm(intel_ok), Some(Arch::X86_64));
    let r = verify_branchless_ct(intel_ok, "ct_eq_32", Arch::X86_64, loop_policy()).unwrap();
    assert_eq!(r.instruction_count, 11);
    assert_eq!(r.backward_cond_branches, 1);
    assert_eq!(r.forward_cond_branches, 0);
    assert_eq!(r.in_loop_cond_branches, 0);
    assert_eq!(r.var_time_div_insns, 0);

    let att_ok = concat!(
        "0000000000002000 <_ct_eq_32>:\n",
        "    2000: 31 c0                 xorl %eax, %eax\n",
        "    2002: 31 c9                 xorl %ecx, %ecx\n",
        "    2004: 0f b6 14 0f           movzbl (%rdi,%rcx), %edx\n",
        "    2008: 32 14 0e              xorb (%rsi,%rcx), %dl\n",
        "    200b: 09 d0                 orl %edx, %eax\n",
        "    200d: 48 ff c1              incq %rcx\n",
        "    2010: 48 83 f9 20           cmpq $32, %rcx\n",
        "    2014: 75 ee                 jne 2004 <_ct_eq_32+0x4>\n",
        "    2016: c3                    retq\n",
    );
    assert_eq!(Arch::detect_from_disasm(att_ok), Some(Arch::X86_64));
    let r_att = verify_branchless_ct(att_ok, "ct_eq_32", Arch::X86_64, loop_policy()).unwrap();
    assert_eq!(r_att.backward_cond_branches, 1);
    assert_eq!(r_att.in_loop_cond_branches, 0);

    let in_loop_leak = concat!(
        "0000000000001000 <ct_eq_32>:\n",
        "    1000: 31 c9                 xor ecx, ecx\n",
        "    1004: 8a 14 0f              mov dl, byte ptr [rdi+rcx]\n",
        "    1007: 3a 14 0e              cmp dl, byte ptr [rsi+rcx]\n",
        "    100a: 75 0c                 jne 1018 <ct_eq_32+0x18>\n",
        "    100c: 48 ff c1              inc rcx\n",
        "    100f: 48 83 f9 20           cmp rcx, 32\n",
        "    1013: 75 ef                 jne 1004 <ct_eq_32+0x4>\n",
        "    1015: b0 01                 mov al, 1\n",
        "    1017: c3                    ret\n",
        "    1018: 31 c0                 xor eax, eax\n",
        "    101a: c3                    ret\n",
    );
    let err = verify_branchless_ct(in_loop_leak, "ct_eq_32", Arch::X86_64, loop_policy()).unwrap_err();
    assert!(err.contains("inside loop"), "{err}");

    let unrolled_leak = concat!(
        "0000000000003000 <ct_eq_32>:\n",
        "    3000: 8a 07                 mov al, byte ptr [rdi]\n",
        "    3002: 3a 06                 cmp al, byte ptr [rsi]\n",
        "    3004: 75 04                 jne 300a <ct_eq_32+0xa>\n",
        "    3006: b0 01                 mov al, 1\n",
        "    3008: c3                    ret\n",
        "    300a: 31 c0                 xor eax, eax\n",
        "    300c: c3                    ret\n",
    );
    let err_unrolled = verify_branchless_ct(unrolled_leak, "ct_eq_32", Arch::X86_64, loop_policy()).unwrap_err();
    assert!(err_unrolled.contains("forward conditional branch"), "{err_unrolled}");

    assert!(verify_branchless_ct(intel_ok, "missing_sym", Arch::X86_64, loop_policy()).is_err());
    assert!(extract_symbol_block("0000 <empty_fn>:\n", "empty_fn").is_err());
}

#[test]
fn aarch64_branchless_ct_and_dse_verification() {
    let arm_ok = concat!(
        "0000000000001000 <ct_eq_32>:\n",
        "    1000: 52800008      mov w8, #0x0\n",
        "    1004: d2800009      mov x9, #0x0\n",
        "    1008: 3869680a      ldrb w10, [x0, x9]\n",
        "    100c: 3869682b      ldrb w11, [x1, x9]\n",
        "    1010: 4a0b014a      eor w10, w10, w11\n",
        "    1014: 2a0a0108      orr w8, w8, w10\n",
        "    1018: 91000529      add x9, x9, #0x1\n",
        "    101c: f100813f      subs xzr, x9, #0x20\n",
        "    1020: 54ffff41      b.ne 0x1008 <ct_eq_32+0x8>\n",
        "    1024: 7100011f      cmp w8, #0x0\n",
        "    1028: 1a9f17e0      cset w0, eq\n",
        "    102c: d65f03c0      ret\n",
    );
    assert_eq!(Arch::detect_from_disasm(arm_ok), Some(Arch::AArch64));
    let r = verify_branchless_ct(arm_ok, "ct_eq_32", Arch::AArch64, loop_policy()).unwrap();
    assert_eq!(r.backward_cond_branches, 1);
    assert_eq!(r.in_loop_cond_branches, 0);
    assert_eq!(r.var_time_div_insns, 0);

    let arm_cbnz_leak = concat!(
        "0000000000001000 <ct_eq_32>:\n",
        "    1000: d2800009      mov x9, #0x0\n",
        "    1004: 3869680a      ldrb w10, [x0, x9]\n",
        "    1008: 3869682b      ldrb w11, [x1, x9]\n",
        "    100c: 4a0b014a      eor w10, w10, w11\n",
        "    1010: 350000aa      cbnz w10, 0x1024 <ct_eq_32+0x24>\n",
        "    1014: 91000529      add x9, x9, #0x1\n",
        "    1018: f100813f      subs xzr, x9, #0x20\n",
        "    101c: 54ffff41      b.ne 0x1004 <ct_eq_32+0x4>\n",
        "    1020: d65f03c0      ret\n",
        "    1024: 52800000      mov w0, #0x0\n",
        "    1028: d65f03c0      ret\n",
    );
    assert!(verify_branchless_ct(arm_cbnz_leak, "ct_eq_32", Arch::AArch64, loop_policy()).is_err());

    let arm_drop_wzr = concat!(
        "0000000000004000 <secret_drop>:\n",
        "    4000: 3900001f      strb wzr, [x0]\n",
        "    4004: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_drop_wzr, "secret_drop", Arch::AArch64).is_ok());

    let arm_drop_call = concat!(
        "0000000000004100 <secret_drop>:\n",
        "    4100: 94000010      bl 0x4140 <core_zeroize_bytes>\n",
        "    4104: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_drop_call, "secret_drop", Arch::AArch64).is_ok());

    let arm_drop_dse = concat!(
        "0000000000004200 <secret_drop>:\n",
        "    4200: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_drop_dse, "secret_drop", Arch::AArch64).is_err());

    let arm_unrelated_vec_spill = concat!(
        "0000000000004300 <secret_drop>:\n",
        "    4300: 4f000400      movi v0.16b, #0x0\n",
        "    4304: 3d8003e8      str q8, [sp]\n",
        "    4308: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_unrelated_vec_spill, "secret_drop", Arch::AArch64).is_err());

    let arm_zero_vec_store = concat!(
        "0000000000004340 <secret_drop>:\n",
        "    4340: 4f000400      movi v0.16b, #0x0\n",
        "    4344: 3d800000      str q0, [x0]\n",
        "    4348: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_zero_vec_store, "secret_drop", Arch::AArch64).is_ok());

    let arm_tbz_no_hash = concat!(
        "0000000000001000 <ct_eq_32>:\n",
        "    1000: 36380040      tbz w0, 7, 1008 <ct_eq_32+0x8>\n",
        "    1004: d65f03c0      ret\n",
        "    1008: d65f03c0      ret\n",
    );
    assert!(verify_branchless_ct(arm_tbz_no_hash, "ct_eq_32", Arch::AArch64, loop_policy()).is_err());
}

#[test]
fn x86_64_anti_dse_zeroize_evidence_and_wiped_rejection() {
    let stos = concat!(
        "0000000000005000 <secret_drop>:\n",
        "    5000: 31 c0                 xor eax, eax\n",
        "    5002: b9 20 00 00 00        mov ecx, 0x20\n",
        "    5007: f3 aa                 rep stosb\n",
        "    5009: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(stos, "secret_drop", Arch::X86_64).is_ok());

    let imm_intel = concat!(
        "0000000000005100 <secret_drop>:\n",
        "    5100: c6 07 00              mov byte ptr [rdi], 0\n",
        "    5103: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(imm_intel, "secret_drop", Arch::X86_64).is_ok());

    let imm_att = concat!(
        "0000000000005180 <secret_drop>:\n",
        "    5180: c6 07 00              movb $0, (%rdi)\n",
        "    5183: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(imm_att, "secret_drop", Arch::X86_64).is_ok());

    let simd = concat!(
        "0000000000005200 <secret_drop>:\n",
        "    5200: 0f 57 c0              xorps xmm0, xmm0\n",
        "    5203: 0f 11 07              movups xmmword ptr [rdi], xmm0\n",
        "    5206: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(simd, "secret_drop", Arch::X86_64).is_ok());

    let call = concat!(
        "0000000000005300 <secret_drop>:\n",
        "    5300: e8 10 00 00 00        callq 5315 <zeroize::volatile_set>\n",
        "    5305: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(call, "secret_drop", Arch::X86_64).is_ok());

    let gpr_zero_store = concat!(
        "0000000000005380 <secret_drop>:\n",
        "    5380: 31 c0                 xor eax, eax\n",
        "    5382: 48 89 07              mov qword ptr [rdi], rax\n",
        "    5385: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(gpr_zero_store, "secret_drop", Arch::X86_64).is_ok());

    let dse_wiped = concat!(
        "0000000000005400 <secret_drop>:\n",
        "    5400: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(dse_wiped, "secret_drop", Arch::X86_64).is_err());

    let x86_unrelated_spill = concat!(
        "0000000000005500 <secret_drop>:\n",
        "    5500: 31 c0                 xor eax, eax\n",
        "    5502: 48 89 5c 24 08        mov qword ptr [rsp+8], rbx\n",
        "    5507: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(x86_unrelated_spill, "secret_drop", Arch::X86_64).is_err());

    let x86_clobbered_reg = concat!(
        "0000000000005600 <secret_drop>:\n",
        "    5600: 31 c0                 xor eax, eax\n",
        "    5602: b8 01 00 00 00        mov eax, 1\n",
        "    5607: 48 89 07              mov qword ptr [rdi], rax\n",
        "    560a: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(x86_clobbered_reg, "secret_drop", Arch::X86_64).is_err());
}

#[test]
fn valgrind_client_request_compiles_cleanly_under_rustc_d_warnings() {
    let dir = temp_dir("vg_oracle");
    let rs = dir.0.join("vg_req.rs");
    let rlib = dir.0.join("libvg_req.rlib");
    let src = emit_valgrind_client_request_rs();
    assert!(src.contains("0x4d43_0001usize"));
    assert!(src.contains("0x4d43_0002usize"));
    assert!(src.contains("make_mem_undefined"));
    assert!(src.contains("make_mem_defined"));
    std::fs::write(&rs, src).expect("write vg_req.rs");
    let out = Command::new("rustc")
        .args(["--crate-type", "lib", "--edition", "2021", "-D", "warnings", "-o"])
        .arg(&rlib)
        .arg(&rs)
        .output()
        .expect("run rustc");
    assert!(
        out.status.success(),
        "vg_req.rs failed rustc -D warnings:\n{}\n{src}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn binsec_ini_and_planted_fault_mutators_and_env_flag() {
    let ini = emit_binsec_target_a_ini("ct_target_a_eq_32", 32);
    assert!(ini.contains("starting from <ct_target_a_eq_32>"));
    assert!(ini.contains("rdi<64> := 0x0010_0000"));
    assert!(ini.contains("rsi<64> := 0x0010_1000"));
    assert!(ini.contains("secret global @[0x0010_0000, 32], @[0x0010_1000, 32]"));
    assert!(ini.contains("halt at 0xdead_beef"));
    assert!(!ini.contains("secret rdi"));

    let src = "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let acc = 0u8; zeroize(a); acc == 0 }";
    let m1 = mutate_inject_ct_early_return(src, "let acc = 0u8;", "if a[0] != b[0] { return false; }").unwrap();
    assert_ne!(m1, src);
    assert!(mutate_inject_ct_early_return(src, "not_present", "x").is_err());
    assert!(mutate_inject_ct_early_return(src, "", "x").is_err());
    assert!(mutate_inject_ct_early_return(src, "let acc = 0u8;", "let acc = 0u8;").is_err());

    let m2 = mutate_strip_zeroize_wipe(src, "zeroize(a);", "").unwrap();
    assert_ne!(m2, src);
    assert!(mutate_strip_zeroize_wipe(src, "missing_wipe", "").is_err());

    assert!(!env_flag_enabled("R2R_CT_VERIFY_NONEXISTENT_FLAG_XYZ"));
}

#[test]
fn var_time_div_rejected_on_x86_64_and_aarch64() {
    for (name, insn) in [("div", "div ecx"), ("idiv", "idiv ecx"), ("divq", "divq %rcx")] {
        let asm = format!(
            "0000000000001000 <ct_fn>:\n    1000: 48 f7 f1    {insn}\n    1003: c3          ret\n"
        );
        let err = verify_branchless_ct(&asm, "ct_fn", Arch::X86_64, loop_policy()).unwrap_err();
        assert!(err.contains("variable-latency division"), "{name}: {err}");
    }
    for (name, insn) in [("udiv", "udiv w0, w1, w2"), ("sdiv", "sdiv x0, x1, x2")] {
        let asm = format!(
            "0000000000001000 <ct_fn>:\n    1000: 1ac20820    {insn}\n    1004: d65f03c0    ret\n"
        );
        let err = verify_branchless_ct(&asm, "ct_fn", Arch::AArch64, loop_policy()).unwrap_err();
        assert!(err.contains("variable-latency division"), "{name}: {err}");
    }
}

#[test]
fn anti_dse_rejects_ctor_only_zero_init_bare_fence_unverified_memset_and_aarch64_vec_clobber() {
    let ctor_init_only_x86 = concat!(
        "0000000000006000 <sha256_drop_wiped>:\n",
        "    6000: 0f 57 c0              xorps xmm0, xmm0\n",
        "    6003: 0f 11 07              movups xmmword ptr [rdi], xmm0\n",
        "    6006: 48 c7 47 10 01 00 00 00 mov qword ptr [rdi+0x10], 1\n",
        "    600e: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(ctor_init_only_x86, "sha256_drop_wiped", Arch::X86_64).is_err());

    let trailing_volatile_x86 = concat!(
        "0000000000006040 <sha256_drop_real>:\n",
        "    6040: 0f 57 c0              xorps xmm0, xmm0\n",
        "    6043: 0f 11 07              movups xmmword ptr [rdi], xmm0\n",
        "    6046: 48 c7 47 10 01 00 00 00 mov qword ptr [rdi+0x10], 1\n",
        "    604e: c6 07 00              mov byte ptr [rdi], 0\n",
        "    6051: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(trailing_volatile_x86, "sha256_drop_real", Arch::X86_64).is_ok());

    let bare_fence = concat!(
        "0000000000006100 <bare_fence>:\n",
        "    6100: e8 10 00 00 00        callq 6115 <core::sync::atomic::compiler_fence>\n",
        "    6105: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(bare_fence, "bare_fence", Arch::X86_64).is_err());

    let memset_nonzero_fill = concat!(
        "0000000000006140 <memset_a5>:\n",
        "    6140: be a5 00 00 00        mov esi, 0xa5\n",
        "    6145: e8 10 00 00 00        callq 615a <memset@plt>\n",
        "    614a: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(memset_nonzero_fill, "memset_a5", Arch::X86_64).is_err());

    let memset_zero_fill = concat!(
        "0000000000006180 <memset_zero>:\n",
        "    6180: 31 f6                 xor esi, esi\n",
        "    6182: e8 10 00 00 00        callq 6197 <memset@plt>\n",
        "    6187: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(memset_zero_fill, "memset_zero", Arch::X86_64).is_ok());

    let arm_clobbered_vec = concat!(
        "0000000000006200 <arm_clobber>:\n",
        "    6200: 4f000400      movi v0.16b, #0x0\n",
        "    6204: 3dc00020      ldr q0, [x1]\n",
        "    6208: 3d800000      str q0, [x0]\n",
        "    620c: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_clobbered_vec, "arm_clobber", Arch::AArch64).is_err());
}

#[test]
fn branchless_ct_rejects_unchecked_calls_indirect_jumps_loop_fdiv_and_handles_backward_jmp_loops() {
    let unchecked_call = concat!(
        "0000000000007000 <ct_fn>:\n",
        "    7000: e8 10 00 00 00        callq 7015 <libc_memcmp>\n",
        "    7005: c3                    ret\n",
    );
    assert!(verify_branchless_ct(unchecked_call, "ct_fn", Arch::X86_64, loop_policy()).is_err());

    let indirect_jmp = concat!(
        "0000000000007100 <ct_fn>:\n",
        "    7100: ff e0                 jmp rax\n",
    );
    assert!(verify_branchless_ct(indirect_jmp, "ct_fn", Arch::X86_64, loop_policy()).is_err());

    let arm_indirect_br = concat!(
        "0000000000007140 <ct_fn>:\n",
        "    7140: d61f0120      br x9\n",
    );
    assert!(verify_branchless_ct(arm_indirect_br, "ct_fn", Arch::AArch64, loop_policy()).is_err());

    let loop_insn = concat!(
        "0000000000007200 <ct_fn>:\n",
        "    7200: 90                    nop\n",
        "    7201: e2 fd                 loop 7200 <ct_fn>\n",
        "    7203: c3                    ret\n",
    );
    assert!(verify_branchless_ct(loop_insn, "ct_fn", Arch::X86_64, loop_policy()).is_err());

    let fp_div = concat!(
        "0000000000007240 <ct_fn>:\n",
        "    7240: f2 0f 5e c1           divsd xmm0, xmm1\n",
        "    7244: c3                    ret\n",
    );
    assert!(verify_branchless_ct(fp_div, "ct_fn", Arch::X86_64, loop_policy()).is_err());

    let table_load_outside_loop = concat!(
        "0000000000007280 <ct_fn>:\n",
        "    7280: 8b 04 8b              mov eax, dword ptr [rbx+rcx*4]\n",
        "    7283: c3                    ret\n",
    );
    assert!(verify_branchless_ct(table_load_outside_loop, "ct_fn", Arch::X86_64, loop_policy()).is_err());

    let clean_jmp_loop = concat!(
        "0000000000007300 <ct_fn>:\n",
        "    7300: 31 c9                 xor ecx, ecx\n",
        "    7302: 48 83 f9 20           cmp rcx, 32\n",
        "    7306: 74 0d                 je 7315 <ct_fn+0x15>\n",
        "    7308: 0f b6 14 0f           movzx edx, byte ptr [rdi+rcx]\n",
        "    730c: 32 14 0e              xor dl, byte ptr [rsi+rcx]\n",
        "    730f: 09 d0                 or eax, edx\n",
        "    7311: 48 ff c1              inc rcx\n",
        "    7314: eb ec                 jmp 7302 <ct_fn+0x2>\n",
        "    7315: c3                    ret\n",
    );
    let r = verify_branchless_ct(clean_jmp_loop, "ct_fn", Arch::X86_64, loop_policy()).unwrap();
    assert_eq!(r.backward_cond_branches, 1);
    assert_eq!(r.forward_cond_branches, 0);
    assert_eq!(r.in_loop_cond_branches, 0);

    let leak_inside_jmp_loop = concat!(
        "0000000000007400 <ct_fn>:\n",
        "    7400: 31 c9                 xor ecx, ecx\n",
        "    7402: 48 83 f9 20           cmp rcx, 32\n",
        "    7406: 74 11                 je 7419 <ct_fn+0x19>\n",
        "    7408: 8a 14 0f              mov dl, byte ptr [rdi+rcx]\n",
        "    740b: 3a 14 0e              cmp dl, byte ptr [rsi+rcx]\n",
        "    740e: 75 09                 jne 7419 <ct_fn+0x19>\n",
        "    7410: 48 ff c1              inc rcx\n",
        "    7413: eb ed                 jmp 7402 <ct_fn+0x2>\n",
        "    7419: c3                    ret\n",
    );
    assert!(verify_branchless_ct(leak_inside_jmp_loop, "ct_fn", Arch::X86_64, loop_policy()).is_err());
}

#[test]
fn binsec_target_a_and_target_b_ini_taint_only_secret_buffers() {
    let hex_ini = emit_binsec_target_a_ini("ct_target_a_format_hex32", 32);
    assert!(hex_ini.contains("secret global @[0x0010_0000, 32]"));
    assert!(!hex_ini.contains("@[0x0010_1000"));

    let slice_ini = emit_binsec_target_a_ini("ct_target_a_eq_slice", 32);
    assert!(slice_ini.contains("rdx<64> := 32"));
    assert!(slice_ini.contains("secret global @[0x0010_0000, 32], @[0x0010_1000, 32]"));

    let b_auth = emit_binsec_target_b_ini("ct_target_b_auth_ct_eq", 32);
    assert!(b_auth.contains("starting from <ct_target_b_auth_ct_eq>"));
    assert!(b_auth.contains("secret global @[0x0010_0000, 32], @[0x0010_1000, 32]"));

    let b_csrf = emit_binsec_target_b_ini("ct_target_b_csrf_ct_eq", 32);
    assert!(b_csrf.contains("rsi<64> := 32"));
    assert!(b_csrf.contains("rdx<64> := 0x0010_1000"));
    assert!(b_csrf.contains("rcx<64> := 32"));

    let b_hex = emit_binsec_target_b_ini("ct_target_b_hex_decode_32", 64);
    assert!(b_hex.contains("secret global @[0x0010_0000, 64]"));
    assert!(!b_hex.contains("@[0x0010_1000"));
}

#[test]
fn branchless_ct_rejects_non_rip_indirect_call_and_allows_rip_got_barrier() {
    let non_rip_call = concat!(
        "0000000000007500 <ct_fn>:\n",
        "    7500: ff d0                 call *%rax\n",
        "    7502: c3                    ret\n",
    );
    assert!(verify_branchless_ct(non_rip_call, "ct_fn", Arch::X86_64, loop_policy()).is_err());

    let rip_got_subtle_barrier = concat!(
        "0000000000007540 <ct_fn>:\n",
        "    7540: 4c 8b 25 7b 85 00 00  mov 0x857b(%rip),%r12 # 7b520 <_DYNAMIC+0x528>\n",
        "    7547: 41 ff d4              call *%r12\n",
        "    754a: c3                    ret\n",
    );
    assert!(verify_branchless_ct(rip_got_subtle_barrier, "ct_fn", Arch::X86_64, loop_policy()).is_ok());

    let rip_got_non_barrier = concat!(
        "0000000000007580 <ct_fn>:\n",
        "    7580: 48 8b 05 10 10 00 00  mov 0x1010(%rip),%rax # 8597 <libc_memcmp@GOTPCREL>\n",
        "    7587: ff d0                 call *%rax\n",
        "    7589: c3                    ret\n",
    );
    assert!(verify_branchless_ct(rip_got_non_barrier, "ct_fn", Arch::X86_64, loop_policy()).is_err());
}

#[test]
fn x86_64_anti_dse_handles_cold_panic_tail_nonstore_reads_comments_and_reg_copy_propagation() {
    // (a) x86_64 scrub_bytes with post-retq cold panic_bounds_check tail (no ud2)
    let scrub_with_cold_panic = concat!(
        "0000000000008000 <scrub_bytes>:\n",
        "    8000: 48 85 f6              testq %rsi, %rsi\n",
        "    8003: 74 0c                 je 8011 <scrub_bytes+0x11>\n",
        "    8005: 31 c9                 xorl %ecx, %ecx\n",
        "    8007: c6 04 0f 00           movb $0x0, (%rdi,%rcx) # volatile zero\n",
        "    800b: 48 ff c1              incq %rcx\n",
        "    800e: 48 39 f1              cmpq %rsi, %rcx\n",
        "    8011: c3                    retq\n",
        "    8012: 48 8d 3d 00 00 00 00  leaq 0x0(%rip), %rdi\n",
        "    8019: e8 00 00 00 00        callq 801e <core::panicking::panic_bounds_check>\n",
    );
    assert!(verify_anti_dse_zeroize(scrub_with_cold_panic, "scrub_bytes", Arch::X86_64).is_ok());

    // Stripped zeroize mutant with cold panic tail must STILL be rejected and include instruction preview
    let scrub_mutant = concat!(
        "0000000000008040 <scrub_bytes>:\n",
        "    8040: 48 85 f6              testq %rsi, %rsi\n",
        "    8043: c3                    retq\n",
        "    8044: e8 00 00 00 00        callq 8049 <core::panicking::panic_bounds_check>\n",
    );
    let err = verify_anti_dse_zeroize(scrub_mutant, "scrub_bytes", Arch::X86_64).unwrap_err();
    assert!(err.contains("testq %rsi, %rsi") && err.contains("retq"), "err={err}");

    // Post-retq block that jumps back into the pre-ret body is NOT a cold trap tail
    let tail_jumps_back = concat!(
        "0000000000008080 <scrub_bytes>:\n",
        "    8080: c6 07 00              movb $0, (%rdi)\n",
        "    8083: c3                    retq\n",
        "    8084: e8 00 00 00 00        callq 8089 <core::panicking::panic_bounds_check>\n",
        "    8089: eb f5                 jmp 8080 <scrub_bytes>\n",
    );
    assert!(verify_anti_dse_zeroize(tail_jumps_back, "scrub_bytes", Arch::X86_64).is_err());

    // (b) cmp / test / movzx memory reads after zero store must not clobber zeroize evidence
    let read_after_zero_store = concat!(
        "0000000000008100 <scrub_bytes>:\n",
        "    8100: c6 07 00              movb $0x0, (%rdi) # inline comment\n",
        "    8103: 80 3f 00              cmpb $0, (%rdi)\n",
        "    8106: f6 07 01              testb $1, (%rdi)\n",
        "    8109: 0f b6 07              movzbl (%rdi), %eax\n",
        "    810c: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(read_after_zero_store, "scrub_bytes", Arch::X86_64).is_ok());

    // (c) zero-reg copy propagation (xorl %eax, %eax -> movl %eax, %ecx -> movb %cl, (%rdi))
    let reg_copy_prop = concat!(
        "0000000000008200 <scrub_bytes>:\n",
        "    8200: 31 c0                 xorl %eax, %eax\n",
        "    8202: 89 c1                 movl %eax, %ecx\n",
        "    8204: 88 0f                 movb %cl, (%rdi)\n",
        "    8206: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(reg_copy_prop, "scrub_bytes", Arch::X86_64).is_ok());

    // Nonzero copy over zeroed reg clobbers it, so subsequent store is rejected
    let reg_copy_clobbered = concat!(
        "0000000000008240 <scrub_bytes>:\n",
        "    8240: 31 c0                 xorl %eax, %eax\n",
        "    8242: 89 d0                 movl %edx, %eax\n",
        "    8244: 88 07                 movb %al, (%rdi)\n",
        "    8246: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(reg_copy_clobbered, "scrub_bytes", Arch::X86_64).is_err());
}

#[test]
fn elf_got_reloc_annotation_resolves_memset_for_anti_dse_and_rejects_bad_fill_or_sym() {
    let reloc_output = concat!(
        "DYNAMIC RELOCATION RECORDS\n",
        "OFFSET           TYPE                     VALUE\n",
        "000000000004af90 R_X86_64_RELATIVE        *ABS*+0x12340\n",
        "000000000004aff0 R_X86_64_GLOB_DAT        memset@GLIBC_2.2.5\n",
        "000000000004b000 R_X86_64_JUMP_SLOT       *explicit_bzero@@GLIBC_2.25\n",
    );
    let relocs = parse_dynamic_relocs(reloc_output);
    assert_eq!(relocs.get(&0x4aff0).map(String::as_str), Some("memset"));
    assert_eq!(relocs.get(&0x4b000).map(String::as_str), Some("explicit_bzero"));
    assert!(!relocs.contains_key(&0x4af90));

    let raw_scrub = concat!(
        "00000000000105a0 <scrub_bytes>:\n",
        "   105a0: 53                    pushq   %rbx\n",
        "   105a1: 48 89 f2              movq    %rsi, %rdx\n",
        "   105a4: 48 89 fb              movq    %rdi, %rbx\n",
        "   105a7: 31 f6                 xorl    %esi, %esi\n",
        "   105a9: ff 15 51 aa 02 00     callq   *0x2aa51(%rip) # 0x4aff0 <write+0x4aff0>\n",
        "   105af: 5b                    popq    %rbx\n",
        "   105b0: c3                    retq\n",
        "   105b1: cc                    int3\n",
    );
    assert!(verify_anti_dse_zeroize(raw_scrub, "scrub_bytes", Arch::X86_64).is_err());

    let annotated = annotate_got_relocs(raw_scrub, &relocs);
    assert!(annotated.contains("# 0x4aff0 <memset>"), "annotated={annotated}");
    assert!(verify_anti_dse_zeroize(&annotated, "scrub_bytes", Arch::X86_64).is_ok());

    let nonzero_fill = annotated.replace("31 f6                 xorl    %esi, %esi", "be 42 00 00 00        movl    $0x42, %esi");
    assert!(verify_anti_dse_zeroize(&nonzero_fill, "scrub_bytes", Arch::X86_64).is_err());

    let write_relocs = parse_dynamic_relocs("000000000004aff0 R_X86_64_GLOB_DAT write@GLIBC_2.2.5\n");
    let annotated_write = annotate_got_relocs(raw_scrub, &write_relocs);
    assert!(annotated_write.contains("# 0x4aff0 <write>"));
    assert!(verify_anti_dse_zeroize(&annotated_write, "scrub_bytes", Arch::X86_64).is_err());
}

#[test]
fn elf_relative_got_relocs_resolve_internal_ct_callees_and_reject_non_allowlisted() {
    let reloc_ok = concat!(
        "DYNAMIC RELOCATION RECORDS\n",
        "OFFSET           TYPE                     VALUE\n",
        "000000000007b520 R_X86_64_RELATIVE        *ABS*+0x12340\n",
    );
    let raw_disasm = concat!(
        "0000000000012340 <subtle::black_box>:\n",
        "   12340: c3                    retq\n",
        "0000000000012380 <libc_memcmp>:\n",
        "   12380: c3                    retq\n",
        "00000000000311d0 <ct3_target_b::auth_crypto::ct_eq>:\n",
        "   311d0: 4c 8b 25 49 a3 04 00  movq    0x4a349(%rip), %r12 # 0x7b520 <write+0x7b520>\n",
        "   311e3: 41 ff d4              callq   *%r12\n",
        "   311e6: c3                    retq\n",
    );

    let err_raw = verify_branchless_ct(
        raw_disasm,
        "ct3_target_b::auth_crypto::ct_eq",
        Arch::X86_64,
        loop_policy(),
    )
    .unwrap_err();
    assert!(
        err_raw.contains("indirect control flow") && err_raw.contains("callq *%r12"),
        "err_raw={err_raw}"
    );

    let rel_ok = parse_relative_relocs(reloc_ok);
    assert_eq!(rel_ok.get(&0x7b520).copied(), Some(0x12340));
    let sym_addrs = parse_disasm_symbol_addrs(raw_disasm);
    assert_eq!(sym_addrs.get(&0x12340).map(String::as_str), Some("subtle::black_box"));
    assert_eq!(sym_addrs.get(&0x12380).map(String::as_str), Some("libc_memcmp"));

    let mut resolved_ok = parse_dynamic_relocs(reloc_ok);
    for (got_addr, target_addr) in &rel_ok {
        if let Some(sym) = sym_addrs.get(target_addr) {
            resolved_ok.insert(*got_addr, sym.clone());
        }
    }
    let annotated_ok = annotate_got_relocs(raw_disasm, &resolved_ok);
    assert!(annotated_ok.contains("# 0x7b520 <subtle::black_box>"), "annotated_ok={annotated_ok}");
    assert!(verify_branchless_ct(
        &annotated_ok,
        "ct3_target_b::auth_crypto::ct_eq",
        Arch::X86_64,
        loop_policy(),
    )
    .is_ok());

    let reloc_bad = "000000000007b520 R_X86_64_RELATIVE *ABS*+0x12380\n";
    let rel_bad = parse_relative_relocs(reloc_bad);
    let mut resolved_bad = parse_dynamic_relocs(reloc_bad);
    for (got_addr, target_addr) in &rel_bad {
        if let Some(sym) = sym_addrs.get(target_addr) {
            resolved_bad.insert(*got_addr, sym.clone());
        }
    }
    let annotated_bad = annotate_got_relocs(raw_disasm, &resolved_bad);
    assert!(annotated_bad.contains("# 0x7b520 <libc_memcmp>"), "annotated_bad={annotated_bad}");
    assert!(verify_branchless_ct(
        &annotated_bad,
        "ct3_target_b::auth_crypto::ct_eq",
        Arch::X86_64,
        loop_policy(),
    )
    .is_err());
}

#[test]
fn x86_64_release_lto_rbp_gpr_tail_call_drop_glue_and_cold_unwrap_failed_passes() {
    let cred_drop = concat!(
        "0000000000074e30 <ct_target_b_credentials_drop>:\n",
        "   74e30: 55                    pushq   %rbp\n",
        "   74e31: 48 89 fd              movq    %rdi, %rbp\n",
        "   74e34: c6 45 00 00           movb    $0x0, (%rbp)\n",
        "   74e38: c6 45 01 00           movb    $0x0, 0x1(%rbp)\n",
        "   74e3c: c6 45 02 00           movb    $0x0, 0x2(%rbp)\n",
        "   74e40: c6 45 03 00           movb    $0x0, 0x3(%rbp)\n",
        "   74e44: c6 45 04 00           movb    $0x0, 0x4(%rbp)\n",
        "   74e48: c6 45 05 00           movb    $0x0, 0x5(%rbp)\n",
        "   74e4c: c6 45 06 00           movb    $0x0, 0x6(%rbp)\n",
        "   74e50: c6 45 07 00           movb    $0x0, 0x7(%rbp)\n",
        "   74e54: 48 83 c5 08           addq    $0x8, %rbp\n",
        "   74e58: 5d                    popq    %rbp\n",
        "   74e59: e9 c2 bb ff ff        jmp     70a20 <core::ptr::drop_glue>\n",
        "   74e5e: 48 8d 3d de 77 00 00  leaq    0x77de(%rip), %rdi\n",
        "   74e65: ff 15 f0 7d 00 00     callq   *0x7df0(%rip) # <core::option::unwrap_failed>\n",
        "   74e6b: 0f 0b                 ud2\n",
        "   74e6d: 0f 0b                 ud2\n",
        "   74e6f: cc                    int3\n",
    );
    let rep = verify_anti_dse_zeroize(cred_drop, "ct_target_b_credentials_drop", Arch::X86_64).unwrap();
    assert!(rep.zero_store_evidence >= 8, "rep={rep:?}");
}

#[test]
fn x86_64_frame_pointer_rbp_stack_spill_still_rejected() {
    let fp_stack_ret = concat!(
        "0000000000009000 <fp_spill>:\n",
        "    9000: 55                    pushq   %rbp\n",
        "    9001: 48 89 e5              movq    %rsp, %rbp\n",
        "    9004: 48 c7 45 f8 00 00 00 00 movq  $0x0, -0x8(%rbp)\n",
        "    900c: 48 c7 45 f0 01 00 00 00 movq  $0x1, -0x10(%rbp)\n",
        "    9014: 5d                    popq    %rbp\n",
        "    9015: c3                    retq\n",
    );
    let err = verify_anti_dse_zeroize(fp_stack_ret, "fp_spill", Arch::X86_64).unwrap_err();
    assert!(err.contains("anti-DSE violation"), "err={err}");

    let fp_stack_tail_drop = concat!(
        "0000000000009040 <fp_spill_drop>:\n",
        "    9040: 55                    pushq   %rbp\n",
        "    9041: 48 89 e5              movq    %rsp, %rbp\n",
        "    9044: 48 c7 45 f8 00 00 00 00 movq  $0x0, -0x8(%rbp)\n",
        "    904c: 48 c7 45 f0 01 00 00 00 movq  $0x1, -0x10(%rbp)\n",
        "    9054: 5d                    popq    %rbp\n",
        "    9055: e9 c6 79 06 00        jmp     70a20 <core::ptr::drop_glue>\n",
    );
    assert!(verify_anti_dse_zeroize(fp_stack_tail_drop, "fp_spill_drop", Arch::X86_64).is_err());

    let fp_intel = concat!(
        "0000000000009080 <fp_spill_intel>:\n",
        "    9080: 55                    push    rbp\n",
        "    9081: 48 89 e5              mov     rbp, rsp\n",
        "    9084: 48 c7 45 f8 00 00 00 00 mov   qword ptr [rbp - 8], 0\n",
        "    908c: 48 c7 45 f0 01 00 00 00 mov   qword ptr [rbp - 16], 1\n",
        "    9094: 5d                    pop     rbp\n",
        "    9095: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(fp_intel, "fp_spill_intel", Arch::X86_64).is_err());

    let fp_lea = concat!(
        "00000000000090c0 <fp_spill_lea>:\n",
        "    90c0: 55                    pushq   %rbp\n",
        "    90c1: 48 8d 6c 24 20        leaq    0x20(%rsp), %rbp\n",
        "    90c6: 48 c7 45 f8 00 00 00 00 movq  $0x0, -0x8(%rbp)\n",
        "    90ce: 48 c7 45 f0 01 00 00 00 movq  $0x1, -0x10(%rbp)\n",
        "    90d6: 5d                    popq    %rbp\n",
        "    90d7: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(fp_lea, "fp_spill_lea", Arch::X86_64).is_err());

    let fp_enter = concat!(
        "00000000000090e0 <fp_spill_enter>:\n",
        "    90e0: c8 10 00 00           enter   $0x10, $0x0\n",
        "    90e4: 48 c7 45 f8 00 00 00 00 movq  $0x0, -0x8(%rbp)\n",
        "    90ec: 48 c7 45 f0 01 00 00 00 movq  $0x1, -0x10(%rbp)\n",
        "    90f4: c9                    leave\n",
        "    90f5: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(fp_enter, "fp_spill_enter", Arch::X86_64).is_err());
}

#[test]
fn x86_64_reachable_call_after_rbp_wipe_before_retq_still_rejected() {
    let reachable_other = concat!(
        "0000000000009100 <wiped_before_call>:\n",
        "    9100: 55                    pushq   %rbp\n",
        "    9101: 48 89 fd              movq    %rdi, %rbp\n",
        "    9104: c6 45 00 00           movb    $0x0, (%rbp)\n",
        "    9108: e8 10 00 00 00        callq   911d <other_fn>\n",
        "    910d: 5d                    popq    %rbp\n",
        "    910e: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(reachable_other, "wiped_before_call", Arch::X86_64).is_err());

    let reachable_unwrap = concat!(
        "0000000000009140 <wiped_before_unwrap>:\n",
        "    9140: 55                    pushq   %rbp\n",
        "    9141: 48 89 fd              movq    %rdi, %rbp\n",
        "    9144: c6 45 00 00           movb    $0x0, (%rbp)\n",
        "    9148: ff 15 f0 7d 00 00     callq   *0x7df0(%rip) # <core::option::unwrap_failed>\n",
        "    914e: 5d                    popq    %rbp\n",
        "    914f: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(reachable_unwrap, "wiped_before_unwrap", Arch::X86_64).is_err());
}

#[test]
fn x86_64_stripped_wipe_mutant_with_tail_call_drop_glue_and_cold_unwrap_failed_rejected() {
    let stripped = concat!(
        "0000000000074e30 <ct_target_b_credentials_drop>:\n",
        "   74e30: 55                    pushq   %rbp\n",
        "   74e31: 48 89 fd              movq    %rdi, %rbp\n",
        "   74e54: 48 83 c5 08           addq    $0x8, %rbp\n",
        "   74e58: 5d                    popq    %rbp\n",
        "   74e59: e9 c2 bb ff ff        jmp     70a20 <core::ptr::drop_glue>\n",
        "   74e5e: 48 8d 3d de 77 00 00  leaq    0x77de(%rip), %rdi\n",
        "   74e65: ff 15 f0 7d 00 00     callq   *0x7df0(%rip) # <core::option::unwrap_failed>\n",
        "   74e6b: 0f 0b                 ud2\n",
        "   74e6d: 0f 0b                 ud2\n",
        "   74e6f: cc                    int3\n",
    );
    let err = verify_anti_dse_zeroize(stripped, "ct_target_b_credentials_drop", Arch::X86_64).unwrap_err();
    assert!(err.contains("anti-DSE violation"), "err={err}");
}

#[test]
fn early_exit_plus_live_tail_call_and_trailing_cold_trap_fails_closed_on_x86_64_and_aarch64() {
    // Early retq + live callq <other_fn> + jmp <drop_glue> + cold unwrap_failed/ud2 MUST fail closed.
    let early_ret_live_tail = concat!(
        "0000000000009200 <early_ret_bypass>:\n",
        "    9200: 55                    pushq   %rbp\n",
        "    9201: 48 89 fd              movq    %rdi, %rbp\n",
        "    9204: c6 45 00 00           movb    $0x0, (%rbp)\n",
        "    9208: 85 f6                 testl   %esi, %esi\n",
        "    920a: 75 04                 jne     9210 <early_ret_bypass+0x10>\n",
        "    920c: 5d                    popq    %rbp\n",
        "    920d: c3                    retq\n",
        "    9210: e8 50 00 00 00        callq   9265 <other_fn>\n",
        "    9215: 5d                    popq    %rbp\n",
        "    9216: e9 05 78 06 00        jmp     70a20 <core::ptr::drop_glue>\n",
        "    921b: ff 15 f0 7d 00 00     callq   *0x7df0(%rip) # <core::option::unwrap_failed>\n",
        "    9221: 0f 0b                 ud2\n",
    );
    assert!(verify_anti_dse_zeroize(early_ret_live_tail, "early_ret_bypass", Arch::X86_64).is_err());

    // Early external tail-call jmp <drop_in_place> + live callq <other_fn> + jmp <drop_glue> + ud2 MUST fail closed.
    let early_jmp_live_tail = concat!(
        "0000000000009280 <early_jmp_bypass>:\n",
        "    9280: c6 07 00              movb    $0x0, (%rdi)\n",
        "    9283: 85 f6                 testl   %esi, %esi\n",
        "    9285: 75 05                 jne     928c <early_jmp_bypass+0xc>\n",
        "    9287: e9 94 77 06 00        jmp     70a20 <core::ptr::drop_in_place>\n",
        "    928c: e8 50 00 00 00        callq   92e1 <other_fn>\n",
        "    9291: e9 8a 77 06 00        jmp     70a20 <core::ptr::drop_glue>\n",
        "    9296: ff 15 f0 7d 00 00     callq   *0x7df0(%rip) # <core::option::unwrap_failed>\n",
        "    929c: 0f 0b                 ud2\n",
    );
    assert!(verify_anti_dse_zeroize(early_jmp_live_tail, "early_jmp_bypass", Arch::X86_64).is_err());

    // Early retq + live noreturn non-panic callq <leak_and_exit> + ud2 MUST fail closed.
    let early_ret_noreturn_other = concat!(
        "0000000000009300 <noreturn_other_bypass>:\n",
        "    9300: c6 07 00              movb    $0x0, (%rdi)\n",
        "    9303: 75 01                 jne     9306 <noreturn_other_bypass+0x6>\n",
        "    9305: c3                    retq\n",
        "    9306: e8 40 00 00 00        callq   934b <leak_and_exit>\n",
        "    930b: 0f 0b                 ud2\n",
    );
    assert!(verify_anti_dse_zeroize(early_ret_noreturn_other, "noreturn_other_bypass", Arch::X86_64).is_err());

    // Post-retq block jumping back into body with trailing int3 padding MUST fail closed.
    let jump_back_with_int3 = concat!(
        "0000000000009340 <jump_back_int3>:\n",
        "    9340: c6 07 00              movb    $0x0, (%rdi)\n",
        "    9343: c3                    retq\n",
        "    9344: c6 07 01              movb    $0x1, (%rdi)\n",
        "    9347: eb fa                 jmp     9343 <jump_back_int3+0x3>\n",
        "    9349: cc                    int3\n",
    );
    assert!(verify_anti_dse_zeroize(jump_back_with_int3, "jump_back_int3", Arch::X86_64).is_err());

    // AArch64 valid tail-call b <drop_glue> + cold unwrap_failed/brk passes, while early ret + live bl <other_fn> + b <drop_glue> fails closed.
    let arm_valid_tail = concat!(
        "000000000000a000 <arm_cred_drop>:\n",
        "    a000: aa0003fd      mov     x29, x0\n",
        "    a004: 390003bf      strb    wzr, [x29]\n",
        "    a008: 14001000      b       e008 <core::ptr::drop_glue>\n",
        "    a00c: 94002000      bl      1200c <core::option::unwrap_failed>\n",
        "    a010: d4200020      brk     #0x1\n",
    );
    assert!(verify_anti_dse_zeroize(arm_valid_tail, "arm_cred_drop", Arch::AArch64).is_ok());

    let arm_fp_spill = concat!(
        "000000000000a020 <arm_fp_spill>:\n",
        "    a020: 910003fd      mov     fp, sp\n",
        "    a024: f81f83bf      stur    xzr, [fp, #-8]\n",
        "    a028: f81f03a1      stur    x1, [fp, #-16]\n",
        "    a02c: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_fp_spill, "arm_fp_spill", Arch::AArch64).is_err());

    let arm_bypass = concat!(
        "000000000000a040 <arm_bypass>:\n",
        "    a040: f900001f      str     xzr, [x0]\n",
        "    a044: b4000041      cbz     x1, a04c <arm_bypass+0xc>\n",
        "    a048: d65f03c0      ret\n",
        "    a04c: 94000100      bl      a44c <other_fn>\n",
        "    a050: 14001000      b       e050 <core::ptr::drop_glue>\n",
        "    a054: 94002000      bl      12054 <core::option::unwrap_failed>\n",
        "    a058: d4200020      brk     #0x1\n",
    );
    assert!(verify_anti_dse_zeroize(arm_bypass, "arm_bypass", Arch::AArch64).is_err());

    // Post-ret cold unwrap_failed + DWARF EH cleanup pad (drop_glue + panic_cannot_unwind + ud2) passes.
    let eh_cleanup_pad = concat!(
        "0000000000075400 <drop_with_eh_pad>:\n",
        "   75400: c6 07 00              movb    $0x0, (%rdi)\n",
        "   75403: c3                    retq\n",
        "   75404: ff 15 05 7f 00 00     callq   *0x7f05(%rip) # <core::option::unwrap_failed>\n",
        "   7540a: 0f 0b                 ud2\n",
        "   7540c: 48 8b 7c 24 28        movq    0x28(%rsp), %rdi\n",
        "   75411: e8 82 b5 ff ff        callq   70998 <core::ptr::drop_glue>\n",
        "   75416: ff 15 24 7f 00 00     callq   *0x7f24(%rip) # <core::panicking::panic_cannot_unwind>\n",
        "   7541c: 0f 0b                 ud2\n",
    );
    assert!(verify_anti_dse_zeroize(eh_cleanup_pad, "drop_with_eh_pad", Arch::X86_64).is_ok());
}

#[test]
fn x86_64_btreemap_root_null_before_free_rejected() {
    // Exact CI Mutant 2: BTreeMap::drop clears self.root = None (movq $0x0, (%rdi)) before free, no buffer wipe.
    let mutant2 = concat!(
        "0000000000074e30 <ct_target_b_credentials_drop>:\n",
        "   74e30: 48 c7 07 00 00 00 00  movq    $0x0, (%rdi)\n",
        "   74e37: 4c 8b 35 b0 7d 00 00  movq    0x7db0(%rip), %r14 # 7cbf0 <free>\n",
        "   74e3e: 41 ff d6              callq   *%r14\n",
        "   74e41: ff 25 58 7c 00 00     jmpq    *0x7c58(%rip) # 7caa0 <free>\n",
        "   74e47: c3                    retq\n",
    );
    let err = verify_anti_dse_zeroize(mutant2, "ct_target_b_credentials_drop", Arch::X86_64).unwrap_err();
    assert!(err.contains("anti-DSE violation"), "err={err}");

    // Two scalar header clears (ptr = null, len = 0) before free MUST also fail closed.
    let ptr_and_len_null = concat!(
        "0000000000074e60 <ct_target_b_credentials_drop>:\n",
        "   74e60: 48 c7 07 00 00 00 00  movq    $0x0, (%rdi)\n",
        "   74e67: 48 c7 47 10 00 00 00 00 movq  $0x0, 0x10(%rdi)\n",
        "   74e6f: e8 10 00 00 00        callq   74e84 <free@plt>\n",
        "   74e74: c3                    retq\n",
    );
    let err2 = verify_anti_dse_zeroize(ptr_and_len_null, "ct_target_b_credentials_drop", Arch::X86_64).unwrap_err();
    assert!(err2.contains("anti-DSE violation"), "err2={err2}");
}

#[test]
fn aarch64_single_word_null_before_free_rejected() {
    let arm_ptr_null = concat!(
        "000000000000a100 <arm_cred_drop>:\n",
        "    a100: f900001f      str     xzr, [x0]\n",
        "    a104: 94000020      bl      a184 <free>\n",
        "    a108: d65f03c0      ret\n",
    );
    let err = verify_anti_dse_zeroize(arm_ptr_null, "arm_cred_drop", Arch::AArch64).unwrap_err();
    assert!(err.contains("anti-DSE violation"), "err={err}");
}

#[test]
fn real_byte_wipe_and_multiword_key_wipe_before_free_or_drop_glue_pass() {
    let byte_wipe_free = concat!(
        "0000000000074f00 <cred_drop_byte_free>:\n",
        "   74f00: 55                    pushq   %rbp\n",
        "   74f01: 48 89 fd              movq    %rdi, %rbp\n",
        "   74f04: c6 45 00 00           movb    $0x0, (%rbp)\n",
        "   74f08: e8 10 00 00 00        callq   74f1d <free@plt>\n",
        "   74f0d: 5d                    popq    %rbp\n",
        "   74f0e: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(byte_wipe_free, "cred_drop_byte_free", Arch::X86_64).is_ok());

    let byte_wipe_drop_glue = concat!(
        "0000000000074f40 <cred_drop_byte_glue>:\n",
        "   74f40: 55                    pushq   %rbp\n",
        "   74f41: 48 89 fd              movq    %rdi, %rbp\n",
        "   74f44: c6 45 00 00           movb    $0x0, (%rbp)\n",
        "   74f48: 5d                    popq    %rbp\n",
        "   74f49: e9 10 00 00 00        jmp     74f5e <core::ptr::drop_glue>\n",
    );
    assert!(verify_anti_dse_zeroize(byte_wipe_drop_glue, "cred_drop_byte_glue", Arch::X86_64).is_ok());

    // 32-byte key wipe using 4x movq $0x0 before free MUST pass.
    let multiword_wipe_free = concat!(
        "0000000000074f80 <cred_drop_32b_qwords>:\n",
        "   74f80: 48 c7 07 00 00 00 00  movq    $0x0, (%rdi)\n",
        "   74f87: 48 c7 47 08 00 00 00 00 movq  $0x0, 0x8(%rdi)\n",
        "   74f8f: 48 c7 47 10 00 00 00 00 movq  $0x0, 0x10(%rdi)\n",
        "   74f97: 48 c7 47 18 00 00 00 00 movq  $0x0, 0x18(%rdi)\n",
        "   74f9f: e8 10 00 00 00        callq   74fb4 <free@plt>\n",
        "   74fa4: c3                    retq\n",
    );
    assert!(verify_anti_dse_zeroize(multiword_wipe_free, "cred_drop_32b_qwords", Arch::X86_64).is_ok());

    // Intel byte wipe & SIMD wipe before free MUST pass.
    let intel_byte_wipe_free = concat!(
        "0000000000074fc0 <cred_drop_intel_byte>:\n",
        "   74fc0: c6 07 00              mov     byte ptr [rdi], 0\n",
        "   74fc3: e8 10 00 00 00        call    74fd8 <free@plt>\n",
        "   74fc8: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(intel_byte_wipe_free, "cred_drop_intel_byte", Arch::X86_64).is_ok());

    let simd_wipe_free = concat!(
        "0000000000075000 <cred_drop_simd_free>:\n",
        "   75000: 0f 57 c0              xorps   xmm0, xmm0\n",
        "   75003: 0f 11 07              movups  xmmword ptr [rdi], xmm0\n",
        "   75006: e8 10 00 00 00        call    7501b <free@plt>\n",
        "   7500b: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(simd_wipe_free, "cred_drop_simd_free", Arch::X86_64).is_ok());
}

#[test]
fn aarch64_stp_scalar_header_null_rejected_and_neon_vec_pair_wipe_passes() {
    // ARM64 BTreeMap::drop merges self.root = None + self.length = 0 into one scalar stp xzr, xzr, [x0] before free: MUST fail closed.
    let arm_stp_xzr_free = concat!(
        "000000000000a200 <arm_btreemap_drop>:\n",
        "    a200: a9007c1f      stp     xzr, xzr, [x0]\n",
        "    a204: 94000020      bl      a284 <free>\n",
        "    a208: d65f03c0      ret\n",
    );
    let err = verify_anti_dse_zeroize(arm_stp_xzr_free, "arm_btreemap_drop", Arch::AArch64).unwrap_err();
    assert!(err.contains("anti-DSE violation"), "err={err}");

    // Zeroed GPR pair stp x8, x8, [x0] before free MUST also fail closed.
    let arm_stp_gpr_free = concat!(
        "000000000000a240 <arm_btreemap_gpr_drop>:\n",
        "    a240: d2800008      mov     x8, #0x0\n",
        "    a244: a9002008      stp     x8, x8, [x0]\n",
        "    a248: 94000020      bl      a2c8 <free>\n",
        "    a24c: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_stp_gpr_free, "arm_btreemap_gpr_drop", Arch::AArch64).is_err());

    // Mixed nonzero pair stores (stp xzr, x1 or stp q0, q1) MUST fail closed.
    let arm_mixed_stp = concat!(
        "000000000000a280 <arm_mixed_stp>:\n",
        "    a280: a900041f      stp     xzr, x1, [x0]\n",
        "    a284: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_mixed_stp, "arm_mixed_stp", Arch::AArch64).is_err());

    let arm_mixed_vec_stp = concat!(
        "000000000000a2a0 <arm_mixed_vec_stp>:\n",
        "    a2a0: 4f000400      movi    v0.16b, #0x0\n",
        "    a2a4: ad000400      stp     q0, q1, [x0]\n",
        "    a2a8: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_mixed_vec_stp, "arm_mixed_vec_stp", Arch::AArch64).is_err());

    // 32-byte NEON vector-pair wipe (movi v0.16b, #0x0; stp q0, q0, [x0]) before free MUST pass.
    let arm_vec_stp_free = concat!(
        "000000000000a300 <arm_key32_vec_drop>:\n",
        "    a300: 4f000400      movi    v0.16b, #0x0\n",
        "    a304: ad000000      stp     q0, q0, [x0]\n",
        "    a308: 94000020      bl      a388 <free>\n",
        "    a30c: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_vec_stp_free, "arm_key32_vec_drop", Arch::AArch64).is_ok());

    // 32-byte 4-word scalar wipe (2x stp xzr, xzr) before free MUST pass.
    let arm_key32_scalar_stp = concat!(
        "000000000000a340 <arm_key32_scalar_drop>:\n",
        "    a340: a9007c1f      stp     xzr, xzr, [x0]\n",
        "    a344: a9017c1f      stp     xzr, xzr, [x0, #16]\n",
        "    a348: 94000020      bl      a3c8 <free>\n",
        "    a34c: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_key32_scalar_stp, "arm_key32_scalar_drop", Arch::AArch64).is_ok());
}

#[test]
fn stack_slot_zero_spills_plus_header_null_before_free_rejected_on_x86_64_and_aarch64() {
    // 1 heap pointer-null + 2 unrelated stack-slot zero stores (trailing_zero_stores == 3, nonstack == 1) + free MUST fail closed.
    let x86_ptr_null_plus_stack_spills = concat!(
        "0000000000075100 <cred_drop_stack_spill_bypass>:\n",
        "   75100: 48 c7 07 00 00 00 00  movq    $0x0, (%rdi)\n",
        "   75107: 48 c7 44 24 08 00 00 00 00 movq $0x0, 0x8(%rsp)\n",
        "   75110: 48 c7 44 24 10 00 00 00 00 movq $0x0, 0x10(%rsp)\n",
        "   75119: e8 10 00 00 00        callq   7512e <free@plt>\n",
        "   7511e: c3                    retq\n",
    );
    let err = verify_anti_dse_zeroize(x86_ptr_null_plus_stack_spills, "cred_drop_stack_spill_bypass", Arch::X86_64).unwrap_err();
    assert!(err.contains("anti-DSE violation"), "err={err}");

    // Intel-syntax 2x qword header clear (root + len) + stack SIMD spill before free MUST fail closed.
    let intel_qword_header_plus_stack_simd = concat!(
        "0000000000075140 <cred_drop_intel_qword_bypass>:\n",
        "   75140: 48 c7 07 00 00 00 00  mov     qword ptr [rdi], 0\n",
        "   75147: 48 c7 47 10 00 00 00 00 mov   qword ptr [rdi + 0x10], 0\n",
        "   7514f: 0f 57 c0              xorps   xmm0, xmm0\n",
        "   75152: 0f 11 04 24           movups  xmmword ptr [rsp], xmm0\n",
        "   75156: e8 10 00 00 00        call    7516b <free@plt>\n",
        "   7515b: c3                    ret\n",
    );
    assert!(verify_anti_dse_zeroize(intel_qword_header_plus_stack_simd, "cred_drop_intel_qword_bypass", Arch::X86_64).is_err());

    // AArch64 1x str xzr, [x0] + stack stp xzr, xzr, [sp] before free MUST fail closed.
    let arm_ptr_null_plus_stack_stp = concat!(
        "000000000000a380 <arm_stack_spill_bypass>:\n",
        "    a380: f900001f      str     xzr, [x0]\n",
        "    a384: a9007fff      stp     xzr, xzr, [sp]\n",
        "    a388: 94000020      bl      a408 <free>\n",
        "    a38c: d65f03c0      ret\n",
    );
    assert!(verify_anti_dse_zeroize(arm_ptr_null_plus_stack_stp, "arm_stack_spill_bypass", Arch::AArch64).is_err());
}
