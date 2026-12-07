use r2r_core::{BodyCompiler, BodyConfig, LoweredBody, NoopExtension, Type};

fn compile_ok(src: &str, params: Vec<(&str, Type)>) -> LoweredBody {
    let ext = NoopExtension;
    let params = params.into_iter().map(|(n, t)| (n.to_string(), t)).collect();
    BodyCompiler::compile_source(BodyConfig::new("t.rb", src, &ext).with_params(params))
        .unwrap_or_else(|e| panic!("expected compile success for {src:?}, got:\n{}", e.render(Some(src))))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>) -> String {
    let ext = NoopExtension;
    let params = params.into_iter().map(|(n, t)| (n.to_string(), t)).collect();
    BodyCompiler::compile_source(BodyConfig::new("t.rb", src, &ext).with_params(params))
        .expect_err(&format!("expected compile error for {src:?}"))
        .render(Some(src))
}

#[test]
fn float_math_and_trig_lowering() {
    let pi = compile_ok("Math::PI", vec![]);
    assert_eq!(pi.ty, Type::f64());
    assert_eq!(pi.code, "std::f64::consts::PI");
    assert!(!pi.fallible);

    let tau = compile_ok("Math::TAU", vec![]);
    assert_eq!(tau.ty, Type::f64());
    assert_eq!(tau.code, "std::f64::consts::TAU");

    let recv_sin = compile_ok("x.sin + x.cos + x.sqrt", vec![("x", Type::f64())]);
    assert_eq!(recv_sin.ty, Type::f64());
    assert!(recv_sin.code.contains("x.sin()"));
    assert!(recv_sin.code.contains("x.cos()"));
    assert!(recv_sin.code.contains("x.sqrt()"));
    assert!(!recv_sin.fallible);
    assert!(recv_sin.checked_ops.is_empty());

    let recv_atan2 = compile_ok("y.atan2(x)", vec![("y", Type::f64()), ("x", Type::f64())]);
    assert_eq!(recv_atan2.ty, Type::f64());
    assert_eq!(recv_atan2.code, "y.atan2(x)");

    let recv_atan2_lit = compile_ok("y.atan2(1)", vec![("y", Type::f64())]);
    assert_eq!(recv_atan2_lit.ty, Type::f64());
    assert!(recv_atan2_lit.code.contains("y.atan2(1_i64 as f64)"));

    let mod_calls = compile_ok(
        "Math.sin(a) + Math.cos(b) + Math.sqrt(2.0) + Math.atan2(a, b)",
        vec![("a", Type::f64()), ("b", Type::f64())],
    );
    assert_eq!(mod_calls.ty, Type::f64());
    assert!(mod_calls.code.contains("a.sin()"));
    assert!(mod_calls.code.contains("b.cos()"));
    assert!(mod_calls.code.contains("2.0_f64.sqrt()"));
    assert!(mod_calls.code.contains("a.atan2(b)"));
}

#[test]
fn float_math_and_trig_refusals() {
    for src in ["n.sin", "n.cos", "n.sqrt", "n.atan2(1.0)"] {
        let err = compile_err(src, vec![("n", Type::i64())]);
        assert!(err.contains(".to_f"), "expected .to_f hint for {src}, got:\n{err}");
    }
    for src in ["1.sin", "2.cos", "4.sqrt", "1.atan2(1.0)"] {
        let err = compile_err(src, vec![]);
        assert!(err.contains(".to_f"), "expected .to_f hint for {src}, got:\n{err}");
    }
    let err_i32 = compile_err("n.sqrt", vec![("n", Type::i32())]);
    assert!(err_i32.contains(".to_f"), "got:\n{err_i32}");

    let err_atan_arg = compile_err("y.atan2(n)", vec![("y", Type::f64()), ("n", Type::i64())]);
    assert!(err_atan_arg.contains(".to_f"), "got:\n{err_atan_arg}");

    for src in ["Math.sin(n)", "Math.cos(n)", "Math.sqrt(n)", "Math.atan2(n, 1.0)", "Math.atan2(1.0, n)"] {
        let err = compile_err(src, vec![("n", Type::i64())]);
        assert!(err.contains(".to_f"), "expected .to_f hint for {src}, got:\n{err}");
    }

    let err_const = compile_err("Math::E", vec![]);
    assert!(err_const.contains("unknown constant"), "got:\n{err_const}");
    let err_method = compile_err("Math.tan(1.0)", vec![]);
    assert!(err_method.contains("unknown method"), "got:\n{err_method}");
}

#[test]
fn integer_bitwise_ops_lowering_and_refusals() {
    let b64 = compile_ok("((a & b) | (a ^ b))", vec![("a", Type::i64()), ("b", Type::i64())]);
    assert_eq!(b64.ty, Type::i64());
    assert!(!b64.fallible);
    assert!(b64.checked_ops.is_empty());

    let b32 = compile_ok("(a & b) | ~a", vec![("a", Type::i32()), ("b", Type::i32())]);
    assert_eq!(b32.ty, Type::i32());
    assert!(b32.code.contains("(!a)"));

    let blit = compile_ok("1 | 2", vec![]);
    assert_eq!(blit.ty, Type::i64());
    assert_eq!(blit.code, "(1_i64 | 2)");

    let bnot_lit = compile_ok("~0", vec![]);
    assert_eq!(bnot_lit.ty, Type::i64());
    assert_eq!(bnot_lit.code, "(!0_i64)");

    let shift = compile_ok("(1 << n) >> 1", vec![("n", Type::i64())]);
    assert_eq!(shift.ty, Type::i64());
    assert!(shift.fallible);
    assert!(shift.checked_ops.is_empty(), "shifts must be inline self-contained without new checked_ops keys");
    assert!(shift.code.contains("checked_shl"));
    assert!(shift.code.contains("checked_shr"));

    let shift_cross = compile_ok("x << s", vec![("x", Type::i32()), ("s", Type::i64())]);
    assert_eq!(shift_cross.ty, Type::i32());
    assert!(shift_cross.fallible);

    let compound = compile_ok(
        "m = 1\nm <<= 3\nm |= 1\nm &= 9\nm ^= 1\nm >>= 1\nm",
        vec![],
    );
    assert_eq!(compound.ty, Type::i64());
    assert!(compound.fallible);

    let pop = compile_ok("(a & b).count_ones", vec![("a", Type::i64()), ("b", Type::i64())]);
    assert_eq!(pop.ty, Type::i64());
    assert!(pop.code.contains(".count_ones() as i64"));

    let pop32 = compile_ok("a.count_ones", vec![("a", Type::i32())]);
    assert_eq!(pop32.ty, Type::i64());

    let pop_lit = compile_ok("7.count_ones", vec![]);
    assert_eq!(pop_lit.ty, Type::i64());
    assert_eq!(pop_lit.code, "(7_i64.count_ones() as i64)");

    // Refusals on f64 / non-int / mismatched widths
    for src in ["f & 1", "1 | f", "f ^ f", "f << 1", "1 << f", "f >> 1", "1 >> f", "~f", "f.count_ones"] {
        let err = compile_err(src, vec![("f", Type::f64())]);
        assert!(err.contains(".to_i"), "expected .to_i hint for {src}, got:\n{err}");
    }
    let err_bool = compile_err("~flag", vec![("flag", Type::bool())]);
    assert!(err_bool.contains("integer"), "got:\n{err_bool}");
    let err_mix = compile_err("a & b", vec![("a", Type::i32()), ("b", Type::i64())]);
    assert!(err_mix.contains("integer"), "got:\n{err_mix}");
}

#[test]
fn fold_alias_on_ranges_and_lists() {
    let r_fold = compile_ok("(0...12).fold(0.0) { |acc, i| acc + i.to_f }", vec![]);
    assert_eq!(r_fold.ty, Type::f64());
    assert!(!r_fold.fallible);
    assert!(r_fold.code.contains(".fold(0.0"));

    let l_fold = compile_ok(
        "xs.fold(0) { |acc, x| acc | (1 << x) }",
        vec![("xs", Type::list(Type::i64()))],
    );
    assert_eq!(l_fold.ty, Type::i64());
    assert!(l_fold.fallible);
    assert!(l_fold.code.contains("for __item in"));

    let err_fold = compile_err("(0...4).fold(0)", vec![]);
    assert!(err_fold.contains("`fold`"), "expected error to mention fold, got:\n{err_fold}");
}

#[test]
fn live_rustc_smoke_trig_dft_bitmask_and_fold() {
    // 1. Pure trig helper using receiver methods, Math module calls, and constants
    let b_trig = compile_ok(
        "s = Math.sin(theta) + theta.cos\nmag = (s * s + 1.0).sqrt\nang = Math.atan2(theta.sin, theta.cos)\nmag + ang + Math::TAU / Math::PI",
        vec![("theta", Type::f64())],
    );
    assert!(!b_trig.fallible);

    // 2. 12-point DFT single-bin real & imag components via (0...12).fold(0.0)
    let b_dft_re = compile_ok(
        "(0...12).fold(0.0) { |acc, n|\n  w = xs[n].unwrap_or(0.0)\n  angle = Math::TAU * k.to_f * n.to_f / 12.0\n  acc + w * angle.cos\n}",
        vec![("xs", Type::list(Type::f64())), ("k", Type::i64())],
    );
    assert!(!b_dft_re.fallible);

    let b_dft_im = compile_ok(
        "(0...12).fold(0.0) { |acc, n|\n  w = xs[n].unwrap_or(0.0)\n  angle = Math::TAU * k.to_f * n.to_f / 12.0\n  acc - w * Math.sin(angle)\n}",
        vec![("xs", Type::list(Type::f64())), ("k", Type::i64())],
    );
    assert!(!b_dft_im.fallible);

    let b_dft_mag_phase = compile_ok(
        "mag = (re * re + im * im).sqrt\nphase = im.atan2(re)\n[mag, phase]",
        vec![("re", Type::f64()), ("im", Type::f64())],
    );
    assert!(!b_dft_mag_phase.fallible);

    // 3. 12-bit pitch-class set bitmask builder + overlap/union/xor/invert + count_ones
    let b_pc_mask = compile_ok(
        "pcs.fold(0) { |mask, pc| mask | (1 << pc) }",
        vec![("pcs", Type::list(Type::i64()))],
    );
    assert!(b_pc_mask.fallible);

    let b_pc_overlap = compile_ok(
        "common = (a & b).count_ones\nunion_n = (a | b).count_ones\nsym_diff = (a ^ b).count_ones\ncomp_n = (~a & 4095).count_ones\n[common, union_n, sym_diff, comp_n]",
        vec![("a", Type::i64()), ("b", Type::i64())],
    );
    assert!(!b_pc_overlap.fallible);

    // 4. Checked shift helper (left and right + compound bitwise)
    let b_shift = compile_ok(
        "v = base << shl\nv >>= shr\nv",
        vec![("base", Type::i64()), ("shl", Type::i64()), ("shr", Type::i64())],
    );
    assert!(b_shift.fallible);

    let mut src = String::new();
    src.push_str(&format!(
        "#[allow(unused_parens)]\nfn trig_eval(theta: f64) -> f64 {{\n    {}\n}}\n\n",
        b_trig.code
    ));
    src.push_str(&format!(
        "#[allow(unused_parens)]\nfn dft_re(xs: Vec<f64>, k: i64) -> f64 {{\n    {}\n}}\n\n",
        b_dft_re.code
    ));
    src.push_str(&format!(
        "#[allow(unused_parens)]\nfn dft_im(xs: Vec<f64>, k: i64) -> f64 {{\n    {}\n}}\n\n",
        b_dft_im.code
    ));
    src.push_str(&format!(
        "#[allow(unused_parens)]\nfn dft_mag_phase(re: f64, im: f64) -> Vec<f64> {{\n    {}\n}}\n\n",
        b_dft_mag_phase.code
    ));
    src.push_str(&format!(
        "#[allow(unused_parens)]\nfn pc_mask(pcs: Vec<i64>) -> Result<i64, String> {{\n    Ok({})\n}}\n\n",
        b_pc_mask.code
    ));
    src.push_str(&format!(
        "#[allow(unused_parens)]\nfn pc_overlap(a: i64, b: i64) -> Vec<i64> {{\n    {}\n}}\n\n",
        b_pc_overlap.code
    ));
    src.push_str(&format!(
        "#[allow(unused_parens)]\nfn shift_eval(base: i64, shl: i64, shr: i64) -> Result<i64, String> {{\n    Ok({})\n}}\n\n",
        b_shift.code
    ));

    src.push_str(r#"
#[test]
fn runtime_trig_and_dft() {
    let t = trig_eval(0.0);
    // sin(0)+cos(0)=1, sqrt(2), atan2(0,1)=0, TAU/PI=2
    assert!((t - (2.0_f64.sqrt() + 2.0)).abs() < 1e-12, "got {t}");

    // Pure cosine wave at bin k=1: x[n] = cos(2*pi*n/12) => DFT bin 1 has Re=6.0, Im=0.0
    let sig: Vec<f64> = (0..12)
        .map(|n| (std::f64::consts::TAU * (n as f64) / 12.0).cos())
        .collect();
    let re1 = dft_re(sig.clone(), 1);
    let im1 = dft_im(sig.clone(), 1);
    assert!((re1 - 6.0).abs() < 1e-10, "re1={re1}");
    assert!(im1.abs() < 1e-10, "im1={im1}");
    let mp = dft_mag_phase(re1, im1);
    assert!((mp[0] - 6.0).abs() < 1e-10, "mag={}", mp[0]);
    assert!(mp[1].abs() < 1e-10, "phase={}", mp[1]);

    // Bin k=3 should be ~0 for a k=1 cosine
    let re3 = dft_re(sig.clone(), 3);
    let im3 = dft_im(sig, 3);
    assert!(re3.abs() < 1e-10 && im3.abs() < 1e-10);
}

#[test]
fn runtime_pitch_class_bitmask_and_checked_shifts() {
    // C major = {0, 4, 7}, A minor = {0, 4, 9}
    let c_maj = pc_mask(vec![0, 4, 7]).unwrap();
    let a_min = pc_mask(vec![0, 4, 9]).unwrap();
    assert_eq!(c_maj, (1 << 0) | (1 << 4) | (1 << 7));
    assert_eq!(a_min, (1 << 0) | (1 << 4) | (1 << 9));
    // overlap={0,4}->2, union={0,4,7,9}->4, sym_diff={7,9}->2, complement in 12-bit->9
    assert_eq!(pc_overlap(c_maj, a_min), vec![2, 4, 2, 9]);

    // Checked shifts: valid and out-of-range
    assert_eq!(shift_eval(3, 4, 1).unwrap(), 24);
    assert!(shift_eval(1, -1, 0).is_err());
    assert!(shift_eval(1, 64, 0).is_err());
    assert!(shift_eval(1, 0, 64).is_err());
}
"#);

    let pid = std::process::id();
    let dir = std::env::temp_dir();
    let rs_path = dir.join(format!("r2r_math_bitwise_live_{pid}.rs"));
    let bin_path = dir.join(format!("r2r_math_bitwise_live_{pid}_bin"));
    std::fs::write(&rs_path, &src).expect("write temp rs file");

    let compile = std::process::Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke rustc");
    let _ = std::fs::remove_file(&rs_path);
    let compile_stderr = String::from_utf8_lossy(&compile.stderr);
    assert!(
        compile.status.success() && compile_stderr.is_empty(),
        "rustc --test -D warnings failed (status={}):\n{compile_stderr}\n--- generated source ---\n{src}",
        compile.status
    );

    let run = std::process::Command::new(&bin_path)
        .output()
        .expect("execute compiled math_bitwise test binary");
    let _ = std::fs::remove_file(&bin_path);
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success() && stdout.contains("2 passed; 0 failed"),
        "live binary execution failed (status={}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        run.status
    );
}
