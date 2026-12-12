use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use r2r_ir::{
    canonical_encode, canonical_r2r1_frame, emit_rust_module, ir_digest, optimize_module,
    validate_module, ArithMode, BinOp, CapabilityDecl, CapabilityId, EffectMask, EmitOptions,
    IrConst, IrEnum, IrExpr, IrField, IrFn, IrLaw, IrLit, IrModule, IrNewtype, IrParam,
    IrPattern, IrState, IrStmt, IrStruct, IrType, IrVariant, MatchArm, UnaryOp, VariantPayload,
    ERR_CAP_DUP, ERR_CAP_SHAPE, ERR_CAP_UNKNOWN, ERR_EFFECT_ESCAPE, ERR_NONEXHAUSTIVE,
    ERR_UNBOUNDED_LOOP,
};
use r2r_zero::decode_r2r1_frame;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), id));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn sample_rich_module() -> IrModule {
    let mut m = IrModule::new("ledger_core", "zero_core");
    m.consts.push(IrConst {
        name: "BASE_FEE".to_string(),
        ty: IrType::I64,
        value: IrLit::I64(5),
    });
    m.consts.push(IrConst {
        name: "LEDGER_TAG".to_string(),
        ty: IrType::Str,
        value: IrLit::Str("v1".to_string()),
    });
    m.newtypes.push(IrNewtype {
        name: "AmountCents".to_string(),
        inner: IrType::I64,
        min: Some(0),
        max: Some(1_000_000),
    });
    m.structs.push(IrStruct {
        name: "TransferHeader".to_string(),
        repr_c: true,
        fields: vec![
            IrField { name: "from_id".to_string(), ty: IrType::U64 },
            IrField { name: "to_id".to_string(), ty: IrType::U64 },
            IrField { name: "amount".to_string(), ty: IrType::I64 },
        ],
    });
    m.enums.push(IrEnum {
        name: "TxAction".to_string(),
        variants: vec![
            IrVariant { name: "Deposit".to_string(), payload: VariantPayload::Tuple(vec![IrType::I64]) },
            IrVariant { name: "Withdraw".to_string(), payload: VariantPayload::Tuple(vec![IrType::I64]) },
            IrVariant { name: "Hold".to_string(), payload: VariantPayload::Unit },
        ],
    });
    m.states.push(IrState::new(
        "LedgerState",
        vec![IrField { name: "balance".to_string(), ty: IrType::I64 }],
    ));
    m.capabilities.push(CapabilityDecl {
        id: CapabilityId::from("clock::now_utc"),
        provider: "clock".to_string(),
        op: "now_utc".to_string(),
        takes: vec![],
        gives: IrType::I64,
        effects: EffectMask::CLOCK,
        doc: Some("Returns current UTC epoch seconds.".to_string()),
    });
    m.capabilities.push(CapabilityDecl {
        id: CapabilityId::from("ledger::record_audit"),
        provider: "ledger".to_string(),
        op: "record_audit".to_string(),
        takes: vec![IrType::I64, IrType::I64],
        gives: IrType::Bool,
        effects: EffectMask::DB_WRITE,
        doc: Some("Records an audit entry for (timestamp, delta).".to_string()),
    });

    // Pure function exercising Checked, Saturating, Wrapping arithmetic + bounded loop
    m.functions.push(IrFn {
        name: "compute_series".to_string(),
        public: true,
        params: vec![IrParam::new("seed".to_string(), IrType::I64)],
        ret: IrType::I64,
        effects: EffectMask::EMPTY,
        doc: Some("Computes a deterministic bounded series sum.".to_string()),
        mut_self_state: None,
        body: vec![
            IrStmt::Let {
                name: "acc".to_string(),
                mutable: true,
                ty: Some(IrType::I64),
                value: IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Saturating),
                    lhs: Box::new(IrExpr::Var("seed".to_string())),
                    rhs: Box::new(IrExpr::Lit(IrLit::I64(1))),
                },
            },
            IrStmt::ForBounded {
                var: "i".to_string(),
                start: 0,
                end_exclusive: 4,
                max_iters: 16,
                body: vec![IrStmt::Assign {
                    target: "acc".to_string(),
                    value: IrExpr::Binary {
                        op: BinOp::Add(ArithMode::Checked),
                        lhs: Box::new(IrExpr::Var("acc".to_string())),
                        rhs: Box::new(IrExpr::Var("i".to_string())),
                    },
                }],
            },
            IrStmt::Let {
                name: "wrapped".to_string(),
                mutable: false,
                ty: Some(IrType::I64),
                value: IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Wrapping),
                    lhs: Box::new(IrExpr::Var("acc".to_string())),
                    rhs: Box::new(IrExpr::Lit(IrLit::I64(0))),
                },
            },
            IrStmt::Return(Some(IrExpr::Var("wrapped".to_string()))),
        ],
    });

    // Pure function with exhaustive enum match
    m.functions.push(IrFn {
        name: "apply_action".to_string(),
        public: true,
        params: vec![
            IrParam::new("balance".to_string(), IrType::I64),
            IrParam::new("action".to_string(), IrType::Named("TxAction".to_string())),
        ],
        ret: IrType::I64,
        effects: EffectMask::EMPTY,
        doc: None,
        mut_self_state: None,
        body: vec![
            IrStmt::Match {
                scrutinee: IrExpr::Var("action".to_string()),
                arms: vec![
                    MatchArm {
                        pattern: IrPattern::EnumVariant {
                            enum_name: "TxAction".to_string(),
                            variant: "Deposit".to_string(),
                            bindings: vec!["amt".to_string()],
                        },
                        body: vec![IrStmt::Return(Some(IrExpr::Binary {
                            op: BinOp::Add(ArithMode::Checked),
                            lhs: Box::new(IrExpr::Var("balance".to_string())),
                            rhs: Box::new(IrExpr::Var("amt".to_string())),
                        }))],
                    },
                    MatchArm {
                        pattern: IrPattern::EnumVariant {
                            enum_name: "TxAction".to_string(),
                            variant: "Withdraw".to_string(),
                            bindings: vec!["amt".to_string()],
                        },
                        body: vec![IrStmt::Return(Some(IrExpr::Binary {
                            op: BinOp::Sub(ArithMode::Saturating),
                            lhs: Box::new(IrExpr::Var("balance".to_string())),
                            rhs: Box::new(IrExpr::Var("amt".to_string())),
                        }))],
                    },
                    MatchArm {
                        pattern: IrPattern::EnumVariant {
                            enum_name: "TxAction".to_string(),
                            variant: "Hold".to_string(),
                            bindings: vec![],
                        },
                        body: vec![IrStmt::Return(Some(IrExpr::Var("balance".to_string())))],
                    },
                ],
            },
        ],
    });

    // Effectful function calling both capabilities
    m.functions.push(IrFn {
        name: "audit_delta".to_string(),
        public: true,
        params: vec![IrParam::new("delta".to_string(), IrType::I64)],
        ret: IrType::Bool,
        effects: EffectMask::CLOCK.union(EffectMask::DB_WRITE),
        doc: Some("Timestamps and records a balance delta.".to_string()),
        mut_self_state: None,
        body: vec![
            IrStmt::Let {
                name: "ts".to_string(),
                mutable: false,
                ty: Some(IrType::I64),
                value: IrExpr::CapCall {
                    cap: CapabilityId::from("clock::now_utc"),
                    args: vec![],
                },
            },
            IrStmt::Return(Some(IrExpr::CapCall {
                cap: CapabilityId::from("ledger::record_audit"),
                args: vec![IrExpr::Var("ts".to_string()), IrExpr::Var("delta".to_string())],
            })),
        ],
    });

    // Behavioral law verified by emitted #[test]
    m.laws.push(IrLaw {
        name: "series_and_action_consistency".to_string(),
        params: vec![],
        cases: 1,
        doc: Some("Verifies compute_series and apply_action deterministically.".to_string()),
        body: vec![
            IrStmt::Let {
                name: "s".to_string(),
                mutable: false,
                ty: Some(IrType::I64),
                value: IrExpr::Call {
                    func: "compute_series".to_string(),
                    args: vec![IrExpr::Lit(IrLit::I64(10))],
                },
            },
            IrStmt::Let {
                name: "b".to_string(),
                mutable: false,
                ty: Some(IrType::I64),
                value: IrExpr::Call {
                    func: "apply_action".to_string(),
                    args: vec![
                        IrExpr::Var("s".to_string()),
                        IrExpr::EnumLit {
                            enum_name: "TxAction".to_string(),
                            variant: "Deposit".to_string(),
                            args: vec![IrExpr::Lit(IrLit::I64(3))],
                        },
                    ],
                },
            },
            IrStmt::Return(Some(IrExpr::Binary {
                op: BinOp::Eq,
                lhs: Box::new(IrExpr::Var("b".to_string())),
                rhs: Box::new(IrExpr::Lit(IrLit::I64(20))),
            })),
        ],
    });

    m
}

#[test]
fn validate_rich_module_succeeds() {
    let m = sample_rich_module();
    assert_eq!(validate_module(&m), Ok(()));
}

#[test]
fn validate_rejects_duplicate_unknown_and_bad_shape_capabilities() {
    let mut m = sample_rich_module();
    // Duplicate capability
    let dup = m.capabilities[0].clone();
    m.capabilities.push(dup);
    // Unknown capability call + wrong arity call
    m.functions.push(IrFn {
        name: "bad_caps".to_string(),
        public: true,
        params: vec![],
        ret: IrType::Unit,
        effects: EffectMask::ALL_VALID,
        doc: None,
        mut_self_state: None,
        body: vec![
            IrStmt::Expr(IrExpr::CapCall {
                cap: CapabilityId::from("missing::op"),
                args: vec![],
            }),
            IrStmt::Expr(IrExpr::CapCall {
                cap: CapabilityId::from("ledger::record_audit"),
                args: vec![IrExpr::Lit(IrLit::I64(1))],
            }),
        ],
    });

    let errs = validate_module(&m).expect_err("must reject bad capabilities");
    let codes: Vec<&str> = errs.iter().map(|e| e.code).collect();
    assert!(codes.contains(&ERR_CAP_DUP), "expected {ERR_CAP_DUP} in {codes:?}");
    assert!(codes.contains(&ERR_CAP_UNKNOWN), "expected {ERR_CAP_UNKNOWN} in {codes:?}");
    assert!(codes.contains(&ERR_CAP_SHAPE), "expected {ERR_CAP_SHAPE} in {codes:?}");
}

#[test]
fn validate_rejects_direct_and_transitive_effect_escapes() {
    let mut m = sample_rich_module();
    // Direct escape: claims pure but calls clock::now_utc (CLOCK)
    m.functions.push(IrFn {
        name: "direct_escape".to_string(),
        public: true,
        params: vec![],
        ret: IrType::I64,
        effects: EffectMask::EMPTY,
        doc: None,
        mut_self_state: None,
        body: vec![IrStmt::Return(Some(IrExpr::CapCall {
            cap: CapabilityId::from("clock::now_utc"),
            args: vec![],
        }))],
    });
    // Transitive escape: pure_outer -> mid_helper (CLOCK) -> audit_delta (CLOCK | DB_WRITE)
    m.functions.push(IrFn {
        name: "mid_helper".to_string(),
        public: false,
        params: vec![],
        ret: IrType::Bool,
        effects: EffectMask::CLOCK,
        doc: None,
        mut_self_state: None,
        body: vec![IrStmt::Return(Some(IrExpr::Call {
            func: "audit_delta".to_string(),
            args: vec![IrExpr::Lit(IrLit::I64(1))],
        }))],
    });
    m.functions.push(IrFn {
        name: "pure_outer".to_string(),
        public: true,
        params: vec![],
        ret: IrType::Bool,
        effects: EffectMask::EMPTY,
        doc: None,
        mut_self_state: None,
        body: vec![IrStmt::Return(Some(IrExpr::Call {
            func: "mid_helper".to_string(),
            args: vec![],
        }))],
    });

    let errs = validate_module(&m).expect_err("must reject direct & transitive escapes");
    let escaped_locs: Vec<&str> = errs
        .iter()
        .filter(|e| e.code == ERR_EFFECT_ESCAPE)
        .map(|e| e.location.as_str())
        .collect();
    assert!(escaped_locs.contains(&"fn `direct_escape`"), "got {escaped_locs:?}");
    assert!(escaped_locs.contains(&"fn `mid_helper`"), "got {escaped_locs:?}");
    assert!(escaped_locs.contains(&"fn `pure_outer`"), "got {escaped_locs:?}");
}

#[test]
fn validate_rejects_nonexhaustive_enum_match_and_unbounded_loop() {
    let mut m = sample_rich_module();
    m.functions.push(IrFn {
        name: "broken_control".to_string(),
        public: true,
        params: vec![IrParam::new("a".to_string(), IrType::Named("TxAction".to_string()))],
        ret: IrType::Unit,
        effects: EffectMask::EMPTY,
        doc: None,
        mut_self_state: None,
        body: vec![
            IrStmt::Match {
                scrutinee: IrExpr::Var("a".to_string()),
                arms: vec![MatchArm {
                    pattern: IrPattern::EnumVariant {
                        enum_name: "TxAction".to_string(),
                        variant: "Hold".to_string(),
                        bindings: vec![],
                    },
                    body: vec![],
                }],
            },
            IrStmt::ForBounded {
                var: "k".to_string(),
                start: 0,
                end_exclusive: 100,
                max_iters: 10,
                body: vec![],
            },
            IrStmt::ForBounded {
                var: "z".to_string(),
                start: 5,
                end_exclusive: 2,
                max_iters: 10,
                body: vec![],
            },
        ],
    });

    let errs = validate_module(&m).expect_err("must reject nonexhaustive & unbounded loop");
    assert!(errs.iter().any(|e| e.code == ERR_NONEXHAUSTIVE), "errs: {errs:?}");
    let loop_errs = errs.iter().filter(|e| e.code == ERR_UNBOUNDED_LOOP).count();
    assert_eq!(loop_errs, 2, "expected 2 loop errors, got {errs:?}");
}

#[test]
fn optimize_module_folds_exact_arith_modes_and_prunes_dead_code() {
    let mut m = IrModule::new("opt_mod", "zero_core");
    m.functions.push(IrFn {
        name: "dead_private".to_string(),
        public: false,
        params: vec![],
        ret: IrType::I64,
        effects: EffectMask::EMPTY,
        doc: None,
        mut_self_state: None,
        body: vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::I64(99))))],
    });
    m.functions.push(IrFn {
        name: "live_private".to_string(),
        public: false,
        params: vec![],
        ret: IrType::I64,
        effects: EffectMask::EMPTY,
        doc: None,
        mut_self_state: None,
        body: vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::I64(7))))],
    });
    m.functions.push(IrFn {
        name: "entry".to_string(),
        public: true,
        params: vec![],
        ret: IrType::I64,
        effects: EffectMask::EMPTY,
        doc: None,
        mut_self_state: None,
        body: vec![
            // Normal Checked fold: 2 + 3 => 5
            IrStmt::Let {
                name: "ok_checked".to_string(),
                mutable: false,
                ty: None,
                value: IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Checked),
                    lhs: Box::new(IrExpr::Lit(IrLit::I64(2))),
                    rhs: Box::new(IrExpr::Lit(IrLit::I64(3))),
                },
            },
            // Overflowing Checked MUST NOT fold: i64::MAX + 1 stays Binary
            IrStmt::Let {
                name: "overflow_checked".to_string(),
                mutable: false,
                ty: None,
                value: IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Checked),
                    lhs: Box::new(IrExpr::Lit(IrLit::I64(i64::MAX))),
                    rhs: Box::new(IrExpr::Lit(IrLit::I64(1))),
                },
            },
            // Saturating overflow folds to i64::MAX
            IrStmt::Let {
                name: "overflow_sat".to_string(),
                mutable: false,
                ty: None,
                value: IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Saturating),
                    lhs: Box::new(IrExpr::Lit(IrLit::I64(i64::MAX))),
                    rhs: Box::new(IrExpr::Lit(IrLit::I64(1))),
                },
            },
            // Wrapping overflow folds to i64::MIN
            IrStmt::Let {
                name: "overflow_wrap".to_string(),
                mutable: false,
                ty: None,
                value: IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Wrapping),
                    lhs: Box::new(IrExpr::Lit(IrLit::I64(i64::MAX))),
                    rhs: Box::new(IrExpr::Lit(IrLit::I64(1))),
                },
            },
            // Constant branch simplified
            IrStmt::If {
                cond: IrExpr::Unary {
                    op: UnaryOp::Not,
                    expr: Box::new(IrExpr::Lit(IrLit::Bool(false))),
                },
                then_body: vec![IrStmt::Return(Some(IrExpr::Call {
                    func: "live_private".to_string(),
                    args: vec![],
                }))],
                else_body: vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::I64(0))))],
            },
            // Dead statement after unconditional return in simplified then_body
            IrStmt::Expr(IrExpr::Lit(IrLit::I64(42))),
        ],
    });

    let stats = optimize_module(&mut m);
    assert!(stats.constants_folded >= 5, "stats: {stats:?}");
    assert!(stats.dead_stmts_removed >= 2, "stats: {stats:?}");
    assert_eq!(stats.dead_fns_removed, 1, "stats: {stats:?}");
    assert_eq!(m.functions.len(), 2);
    assert!(m.functions.iter().all(|f| f.name != "dead_private"));

    let entry = m.functions.iter().find(|f| f.name == "entry").unwrap();
    assert!(matches!(&entry.body[0], IrStmt::Let { value: IrExpr::Lit(IrLit::I64(5)), .. }));
    assert!(matches!(&entry.body[1], IrStmt::Let { value: IrExpr::Binary { op: BinOp::Add(ArithMode::Checked), .. }, .. }));
    assert!(matches!(&entry.body[2], IrStmt::Let { value: IrExpr::Lit(IrLit::I64(v)), .. } if *v == i64::MAX));
    assert!(matches!(&entry.body[3], IrStmt::Let { value: IrExpr::Lit(IrLit::I64(v)), .. } if *v == i64::MIN));
    assert_eq!(entry.body.len(), 5, "post-return dead stmt must be pruned");
}

#[test]
fn digest_is_deterministic_order_invariant_and_r2r1_roundtrips() {
    let m1 = sample_rich_module();
    let mut m2 = sample_rich_module();
    m2.consts.reverse();
    m2.capabilities.reverse();
    m2.functions.reverse();

    let d1 = ir_digest(&m1);
    let d2 = ir_digest(&m2);
    assert_eq!(d1, d2, "digest must be invariant to top-level decl order");
    assert_eq!(d1.sha256.len(), 64);
    assert_eq!(d1.sha384.len(), 96);
    assert!(d1.canonical_bytes > 0);

    let mut m3 = sample_rich_module();
    m3.consts[0].value = IrLit::I64(999);
    let d3 = ir_digest(&m3);
    assert_ne!(d1.sha256, d3.sha256, "semantic edit must change digest");
    assert_ne!(d1.sha384, d3.sha384);

    let raw = canonical_encode(&m1);
    let framed = canonical_r2r1_frame(&m1).expect("r2r1 frame");
    let (flags, decoded, consumed) = decode_r2r1_frame(&framed).expect("decode r2r1");
    assert_eq!(flags, 0);
    assert_eq!(consumed, framed.len());
    assert_eq!(decoded, raw.as_slice());
}

#[test]
fn emit_rust_compiles_with_d_warnings_and_passes_emitted_law_tests() {
    let m = sample_rich_module();
    assert_eq!(validate_module(&m), Ok(()));
    let src = emit_rust_module(
        &m,
        &EmitOptions {
            compose_mode: false,
            module_doc: Some("Generated smoke-test module for r2r-ir.".to_string()),
        },
    );

    assert!(src.contains("#![forbid(unsafe_code)]"));
    assert!(src.contains("#[repr(C)]"));
    assert!(src.contains("pub trait CapHost"));
    assert!(src.contains("pub fn try_new"));
    assert!(src.contains("checked_add"));
    assert!(src.contains("saturating_add"));
    assert!(src.contains("wrapping_add"));
    assert!(src.contains("#[cfg(test)]"));

    // Compose mode suppresses crate-level inner attributes
    let composed = emit_rust_module(&m, &EmitOptions { compose_mode: true, module_doc: None });
    assert!(!composed.contains("#![forbid(unsafe_code)]"));

    let tmp = TempDirGuard::new("r2r_ir_rustc_smoke");
    let rs_path = tmp.0.join("emitted_ir.rs");
    let rlib_path = tmp.0.join("libemitted_ir.rlib");
    let test_bin = tmp.0.join("emitted_ir_tests");
    std::fs::write(&rs_path, &src).expect("write emitted rust");

    // 1. Compile as library with -D warnings
    let lib_out = Command::new("rustc")
        .args(["--edition", "2021", "--crate-type", "lib", "-D", "warnings"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&rlib_path)
        .output()
        .expect("run rustc --crate-type lib");
    assert!(
        lib_out.status.success(),
        "rustc lib failed:\nstdout: {}\nstderr: {}\nsource:\n{src}",
        String::from_utf8_lossy(&lib_out.stdout),
        String::from_utf8_lossy(&lib_out.stderr)
    );

    // 2. Compile as test harness with -D warnings and execute it
    let test_compile = Command::new("rustc")
        .args(["--edition", "2021", "--test", "-D", "warnings"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&test_bin)
        .output()
        .expect("run rustc --test");
    assert!(
        test_compile.status.success(),
        "rustc --test failed:\nstdout: {}\nstderr: {}\nsource:\n{src}",
        String::from_utf8_lossy(&test_compile.stdout),
        String::from_utf8_lossy(&test_compile.stderr)
    );

    let run_out = Command::new(&test_bin)
        .output()
        .expect("execute emitted test binary");
    assert!(
        run_out.status.success(),
        "emitted test binary failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&run_out.stdout),
        String::from_utf8_lossy(&run_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_out.stdout);
    assert!(
        stdout.contains("laws::law_series_and_action_consistency ... ok"),
        "expected law test to run and pass, got:\n{stdout}"
    );
}
