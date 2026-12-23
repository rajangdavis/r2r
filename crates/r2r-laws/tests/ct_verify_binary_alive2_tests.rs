use r2r_laws::alive2::{parse_alive2_output, verify_ir_pair_with_alive2, R2R_ZERO_ALIVE2_HEARTS};
use r2r_laws::ct_verify::{
    discover_ct_symbols, env_flag_enabled, find_objdump, verify_branchless_ct,
    verify_consumer_binary, verify_consumer_binary_disasm, Arch, ConsumerBinaryCtOptions,
    CtBranchPolicy, DiscoveredSymbolKind,
};
use r2r_laws::sha256_hex;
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
    let dir = std::env::temp_dir().join(format!("r2r_ct_bin_alive2_{label}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    TempDir(dir)
}

#[test]
fn demangled_generic_symbol_discovery_and_stdlib_filtering() {
    let disasm = concat!(
        "Disassembly of section .text:\n",
        "0000000000010000 <core::ptr::drop_in_place<my_app::Secret>::h0123456789abcdef>:\n",
        "    10000: c3                    ret\n",
        "0000000000010100 <std::rt::lang_start_internal::hfedcba9876543210>:\n",
        "    10100: c3                    ret\n",
        "0000000000010200 <alloc::vec::Vec<u8>::push::h1111222233334444>:\n",
        "    10200: c3                    ret\n",
        "0000000000010300 <subtle::ConstantTimeEq::ct_eq::haaaabbbbccccdddd>:\n",
        "    10300: c3                    ret\n",
        "0000000000010400 <zeroize::Zeroize::zeroize::h1234123412341234>:\n",
        "    10400: c3                    ret\n",
        "0000000000010500 <__rust_alloc>:\n",
        "    10500: c3                    ret\n",
        "0000000000010600 <memcpy@plt>:\n",
        "    10600: ff 25 00 00 00 00     jmp qword ptr [rip+0]\n",
        "0000000000012340 <my_app::rails_crypto::hex_decode_fixed_bytes<32>::h0123456789abcdef>:\n",
        "    12340: 31 c0                 xor eax, eax\n",
        "    12342: eb 02                 jmp 12346 <my_app::rails_crypto::hex_decode_fixed_bytes<32>::h0123456789abcdef+0x6>\n",
        "    12344: 31 d2                 xor edx, edx\n",
        "    12346: c3                    ret\n",
        "0000000000012400 <my_app::auth_crypto::ct_eq::habcdef0123456789>:\n",
        "    12400: 31 c0                 xor eax, eax\n",
        "    12402: c3                    ret\n",
        "0000000000012500 <my_app::auth_crypto::scrub_bytes::h9999888877776666>:\n",
        "    12500: 31 c0                 xor eax, eax\n",
        "    12502: f3 aa                 rep stosb\n",
        "    12504: c3                    ret\n",
    );

    let found = discover_ct_symbols(disasm, &[]).expect("auto-discover CT symbols");
    assert_eq!(found.len(), 3);
    assert_eq!(found[0].short_name, "ct_eq");
    assert_eq!(found[0].kind, DiscoveredSymbolKind::SliceCt);
    assert_eq!(found[1].short_name, "scrub_bytes");
    assert_eq!(found[1].kind, DiscoveredSymbolKind::AntiDseZeroize);
    assert_eq!(
        found[2].full_name,
        "my_app::rails_crypto::hex_decode_fixed_bytes<32>::h0123456789abcdef"
    );
    assert_eq!(found[2].short_name, "hex_decode_fixed_bytes");
    assert_eq!(found[2].kind, DiscoveredSymbolKind::HexCt);

    let report = verify_branchless_ct(
        disasm,
        &found[2].full_name,
        Arch::X86_64,
        CtBranchPolicy {
            max_forward_cond_branches: 1,
            max_backward_cond_branches: 2,
            forbid_cond_branch_inside_loop: true,
        },
    )
    .expect("generic symbol intra-function jump should verify cleanly");
    assert_eq!(report.instruction_count, 4);
}

#[test]
fn rust_v0_turbofish_demangled_symbols_verify_cleanly() {
    let disasm = concat!(
        "elf64-x86-64\n",
        "0000000000020000 <my_app::rails_crypto::hex_decode_fixed_bytes::<32>>:\n",
        "    20000: 31 c0                 xor eax, eax\n",
        "    20002: eb 02                 jmp 20006 <my_app::rails_crypto::hex_decode_fixed_bytes::<32>+0x6>\n",
        "    20004: 31 d2                 xor edx, edx\n",
        "    20006: c3                    ret\n",
        "0000000000020100 <my_app[1a2b3c4d]::rails_crypto::hex_decode_fixed_bytes::<32>>:\n",
        "    20100: 31 c0                 xor eax, eax\n",
        "    20102: c3                    ret\n",
        "0000000000020200 <my_app[1a2b3c4d]::auth_crypto::ct_eq::<u8>>:\n",
        "    20200: 31 c0                 xor eax, eax\n",
        "    20202: c3                    ret\n",
    );

    let found = discover_ct_symbols(disasm, &[]).expect("auto-discover v0 turbofish symbols");
    assert_eq!(found.len(), 3);
    assert!(found.iter().any(|s| {
        s.full_name == "my_app::rails_crypto::hex_decode_fixed_bytes::<32>"
            && s.short_name == "hex_decode_fixed_bytes"
            && s.kind == DiscoveredSymbolKind::HexCt
    }));
    assert!(found.iter().any(|s| {
        s.full_name == "my_app[1a2b3c4d]::rails_crypto::hex_decode_fixed_bytes::<32>"
            && s.short_name == "hex_decode_fixed_bytes"
            && s.kind == DiscoveredSymbolKind::HexCt
    }));
    assert!(found.iter().any(|s| {
        s.full_name == "my_app[1a2b3c4d]::auth_crypto::ct_eq::<u8>"
            && s.short_name == "ct_eq"
            && s.kind == DiscoveredSymbolKind::SliceCt
    }));

    let explicit = discover_ct_symbols(
        disasm,
        &["my_app::rails_crypto::hex_decode_fixed_bytes".to_string()],
    )
    .expect("explicit suffix should match v0 turbofish symbol");
    assert_eq!(explicit.len(), 1);
    assert_eq!(
        explicit[0].full_name,
        "my_app::rails_crypto::hex_decode_fixed_bytes::<32>"
    );

    let receipt = verify_consumer_binary_disasm(
        "target/release/v0_turbofish",
        b"synthetic-v0-elf",
        disasm,
        &ConsumerBinaryCtOptions::default(),
    )
    .expect("v0 turbofish disassembly should verify cleanly");
    receipt.verify_self_digest().expect("valid v0 receipt self-digest");
    assert!(receipt.all_ct_passed);
    assert_eq!(receipt.ct_reports.len(), 3);
}

#[test]
fn stripped_and_missing_explicit_symbols_fail_closed() {
    let stripped = concat!(
        "Disassembly of section .text:\n",
        "0000000000001000 <main>:\n",
        "    1000: 31 c0                 xor eax, eax\n",
        "    1002: c3                    ret\n",
    );
    let err = discover_ct_symbols(stripped, &[]).unwrap_err();
    assert!(
        err.contains("strip = false") && err.contains("--symbol"),
        "unexpected stripped error: {err}"
    );

    let explicit_err = discover_ct_symbols(stripped, &["nonexistent_ct_fn".to_string()]).unwrap_err();
    assert!(
        explicit_err.contains("nonexistent_ct_fn"),
        "unexpected explicit missing error: {explicit_err}"
    );
}

#[test]
fn synthetic_x86_64_and_aarch64_pass_and_branchy_mutant_fails_closed() {
    let x86_disasm = concat!(
        "elf64-x86-64\n",
        "0000000000001000 <my_app::ct_eq_32::h0123456789abcdef>:\n",
        "    1000: 31 c0                 xor eax, eax\n",
        "    1002: 31 c9                 xor ecx, ecx\n",
        "    1004: 0f b6 14 0f           movzx edx, byte ptr [rdi+rcx]\n",
        "    1008: 32 14 0e              xor dl, byte ptr [rsi+rcx]\n",
        "    100b: 09 d0                 or eax, edx\n",
        "    100d: 48 ff c1              inc rcx\n",
        "    1010: 48 83 f9 20           cmp rcx, 32\n",
        "    1014: 75 ee                 jne 1004 <my_app::ct_eq_32::h0123456789abcdef+0x4>\n",
        "    1016: c3                    ret\n",
        "0000000000001100 <my_app::scrub_bytes::hfedcba9876543210>:\n",
        "    1100: 31 c0                 xor eax, eax\n",
        "    1102: b9 20 00 00 00        mov ecx, 0x20\n",
        "    1107: f3 aa                 rep stosb\n",
        "    1109: c3                    ret\n",
    );
    let bin_bytes = b"synthetic-x86-elf-image";
    let receipt = verify_consumer_binary_disasm(
        "target/release/demo_x86",
        bin_bytes,
        x86_disasm,
        &ConsumerBinaryCtOptions {
            require_dse: true,
            ..Default::default()
        },
    )
    .expect("synthetic x86_64 consumer binary should verify");
    receipt.verify_self_digest().expect("valid receipt self-digest");
    assert_eq!(receipt.arch, "x86_64");
    assert_eq!(receipt.binary_sha256, sha256_hex(bin_bytes));
    assert!(receipt.all_ct_passed);
    assert!(receipt.all_dse_passed);
    assert_eq!(receipt.ct_reports.len(), 1);
    assert_eq!(receipt.dse_reports.len(), 1);

    let arm_disasm = concat!(
        "elf64-littleaarch64\n",
        "0000000000002000 <my_app::ct_eq_32::h0000111122223333>:\n",
        "    2000: 52800003      mov w3, #0x0\n",
        "    2004: 38626804      ldrb w4, [x0, x2]\n",
        "    2008: 38626825      ldrb w5, [x1, x2]\n",
        "    200c: 4a050084      eor w4, w4, w5\n",
        "    2010: 2a040063      orr w3, w3, w4\n",
        "    2014: 91000442      add x2, x2, #0x1\n",
        "    2018: f100805f      cmp x2, #0x20\n",
        "    201c: 54ffff41      b.ne 2004 <my_app::ct_eq_32::h0000111122223333+0x4>\n",
        "    2020: d65f03c0      ret\n",
        "0000000000002100 <my_app::scrub_bytes::h4444555566667777>:\n",
        "    2100: 3900001f      strb wzr, [x0]\n",
        "    2104: d65f03c0      ret\n",
    );
    let arm_receipt = verify_consumer_binary_disasm(
        "target/release/demo_arm64",
        b"synthetic-arm64-elf",
        arm_disasm,
        &ConsumerBinaryCtOptions {
            require_dse: true,
            target_triple: Some("aarch64-unknown-linux-gnu".to_string()),
            ..Default::default()
        },
    )
    .expect("synthetic aarch64 consumer binary should verify");
    arm_receipt.verify_self_digest().expect("valid arm64 receipt");
    assert_eq!(arm_receipt.arch, "aarch64");
    assert_eq!(arm_receipt.target_triple, "aarch64-unknown-linux-gnu");

    // require_dse fails closed when no anti-DSE symbol is present
    let ct_only_disasm = concat!(
        "elf64-x86-64\n",
        "0000000000001000 <my_app::ct_eq_32::h0123456789abcdef>:\n",
        "    1000: 31 c0                 xor eax, eax\n",
        "    1002: c3                    ret\n",
    );
    let dse_err = verify_consumer_binary_disasm(
        "ct_only",
        b"ct-only-bytes",
        ct_only_disasm,
        &ConsumerBinaryCtOptions {
            require_dse: true,
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(dse_err.contains("require_dse=true"));

    // Planted-fault branchy mutant (jne inside loop) fails closed
    let mutant_disasm = concat!(
        "elf64-x86-64\n",
        "0000000000001000 <my_app::ct_eq_32::h0123456789abcdef>:\n",
        "    1000: 31 c9                 xor ecx, ecx\n",
        "    1002: 8a 04 0f              mov al, byte ptr [rdi+rcx]\n",
        "    1005: 3a 04 0e              cmp al, byte ptr [rsi+rcx]\n",
        "    1008: 75 0a                 jne 1014 <my_app::ct_eq_32::h0123456789abcdef+0x14>\n",
        "    100a: 48 ff c1              inc rcx\n",
        "    100d: 48 83 f9 20           cmp rcx, 32\n",
        "    1011: 75 ef                 jne 1002 <my_app::ct_eq_32::h0123456789abcdef+0x2>\n",
        "    1013: c3                    ret\n",
        "    1014: 31 c0                 xor eax, eax\n",
        "    1016: c3                    ret\n",
    );
    let err = verify_consumer_binary_disasm(
        "mutant",
        b"mutant-bytes",
        mutant_disasm,
        &ConsumerBinaryCtOptions::default(),
    )
    .unwrap_err();
    assert!(err.contains("CT violation") || err.contains("failed"), "unexpected err: {err}");
}

#[test]
fn real_compiled_binary_oracle_passes_ct_and_rejects_branchy_mutant() {
    if find_objdump().is_none() {
        assert!(
            !env_flag_enabled("R2R_REQUIRE_OBJDUMP"),
            "R2R_REQUIRE_OBJDUMP=1 set but no objdump binary found"
        );
        return;
    }

    let dir = temp_dir("real_bin");
    let good_rs = dir.0.join("good.rs");
    let good_bin = dir.0.join("good_bin");
    let good_src = concat!(
        "#![forbid(unsafe_code)]\n",
        "use std::hint::black_box;\n",
        "use std::sync::atomic::{compiler_fence, Ordering};\n\n",
        "#[inline(never)]\n",
        "pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {\n",
        "    let mut diff: u8 = 0;\n",
        "    let mut i = 0;\n",
        "    while i < 32 {\n",
        "        diff |= a[i] ^ b[i];\n",
        "        i += 1;\n",
        "    }\n",
        "    black_box(diff) == 0\n",
        "}\n\n",
        "#[inline(never)]\n",
        "pub fn scrub_bytes(buf: &mut [u8]) {\n",
        "    for b in buf.iter_mut() {\n",
        "        *b = 0;\n",
        "    }\n",
        "    compiler_fence(Ordering::SeqCst);\n",
        "}\n\n",
        "fn main() {\n",
        "    let mut a = black_box([0x11u8; 32]);\n",
        "    let b = black_box([0x11u8; 32]);\n",
        "    black_box(ct_eq_32(&a, &b));\n",
        "    scrub_bytes(&mut a);\n",
        "    black_box(a);\n",
        "}\n",
    );
    std::fs::write(&good_rs, good_src).expect("write good.rs");
    let status = Command::new("rustc")
        .args(["--edition=2021", "-C", "opt-level=2", "--crate-name", "ct_good_oracle"])
        .arg(&good_rs)
        .arg("-o")
        .arg(&good_bin)
        .status()
        .expect("run rustc on good.rs");
    assert!(status.success(), "rustc good.rs failed");

    let receipt = verify_consumer_binary(
        &good_bin,
        &ConsumerBinaryCtOptions {
            require_dse: true,
            ..Default::default()
        },
    )
    .expect("real compiled CT+DSE binary should pass verification");
    receipt.verify_self_digest().expect("real binary receipt self-digest");
    assert!(receipt.all_ct_passed);
    assert!(receipt.all_dse_passed);
    let bin_bytes = std::fs::read(&good_bin).expect("read good_bin");
    assert_eq!(receipt.binary_sha256, sha256_hex(&bin_bytes));

    // Branchy mutant binary must fail closed!
    let bad_rs = dir.0.join("bad.rs");
    let bad_bin = dir.0.join("bad_bin");
    let bad_src = concat!(
        "#![forbid(unsafe_code)]\n",
        "use std::hint::black_box;\n\n",
        "#[inline(never)]\n",
        "pub fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {\n",
        "    let mut i = 0;\n",
        "    while i < 32 {\n",
        "        if black_box(a[i] != b[i]) {\n",
        "            return false;\n",
        "        }\n",
        "        i += 1;\n",
        "    }\n",
        "    true\n",
        "}\n\n",
        "fn main() {\n",
        "    let a = black_box([0x11u8; 32]);\n",
        "    let b = black_box([0x22u8; 32]);\n",
        "    black_box(ct_eq_32(&a, &b));\n",
        "}\n",
    );
    std::fs::write(&bad_rs, bad_src).expect("write bad.rs");
    let bad_status = Command::new("rustc")
        .args(["--edition=2021", "-C", "opt-level=2", "--crate-name", "ct_bad_oracle"])
        .arg(&bad_rs)
        .arg("-o")
        .arg(&bad_bin)
        .status()
        .expect("run rustc on bad.rs");
    assert!(bad_status.success(), "rustc bad.rs failed");

    let err = verify_consumer_binary(&bad_bin, &ConsumerBinaryCtOptions::default())
        .expect_err("branchy mutant binary must fail closed");
    assert!(
        err.contains("CT violation") || err.contains("failed"),
        "expected CT failure on branchy mutant, got: {err}"
    );
}

#[test]
fn alive2_output_parser_and_ir_pair_fail_closed_contracts() {
    assert_eq!(
        R2R_ZERO_ALIVE2_HEARTS,
        &["otp_wire", "wire", "effects", "proto", "sha256", "sha384"]
    );

    let ok_out = concat!(
        "Summary:\n",
        "  12 correct transformations\n",
        "  0 incorrect transformations\n",
        "  0 failed-to-prove transformations\n",
        "  0 Alive2 errors\n",
    );
    let summary = parse_alive2_output(ok_out, "").expect("valid Alive2 output should pass");
    assert_eq!(summary.correct, 12);
    assert_eq!(summary.incorrect, 0);
    assert_eq!(summary.failed_to_prove, 0);
    assert_eq!(summary.errors, 0);

    let vacuous = concat!(
        "Summary:\n",
        "  0 correct transformations\n",
        "  0 incorrect transformations\n",
        "  0 failed-to-prove transformations\n",
        "  0 Alive2 errors\n",
    );
    assert!(parse_alive2_output(vacuous, "").unwrap_err().contains("0 correct"));

    let incorrect = concat!(
        "Transformation seems to be incorrect!\n",
        "Summary:\n",
        "  11 correct transformations\n",
        "  1 incorrect transformations\n",
        "  0 failed-to-prove transformations\n",
        "  0 Alive2 errors\n",
    );
    assert!(parse_alive2_output(incorrect, "").unwrap_err().contains("incorrect"));

    let ftp = concat!(
        "Summary:\n",
        "  11 correct transformations\n",
        "  0 incorrect transformations\n",
        "  1 failed-to-prove transformations\n",
        "  0 Alive2 errors\n",
    );
    assert!(parse_alive2_output(ftp, "").unwrap_err().contains("failed-to-prove"));

    let errs = concat!(
        "Summary:\n",
        "  11 correct transformations\n",
        "  0 incorrect transformations\n",
        "  0 failed-to-prove transformations\n",
        "  1 Alive2 errors\n",
    );
    assert!(parse_alive2_output(errs, "").unwrap_err().contains("error"));

    assert!(parse_alive2_output("random output", "").unwrap_err().contains("missing"));

    let dir = temp_dir("alive2_missing");
    let pre = dir.0.join("pre.ll");
    let post = dir.0.join("post.ll");
    std::fs::write(&pre, "define i32 @f(i32 %x) { ret i32 %x }\n").unwrap();
    std::fs::write(&post, "define i32 @f(i32 %x) { ret i32 %x }\n").unwrap();
    if r2r_laws::alive2::find_alive_tv().is_none() {
        let missing_err =
            verify_ir_pair_with_alive2("r2r-zero", "default<O3>", &pre, &post).unwrap_err();
        assert!(missing_err.contains("alive-tv"));
    }
}
