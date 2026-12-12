use r2r_ir::{
    emit_rust_module, eval_fn, eval_module_laws, eval_state_invariants, eval_state_new,
    eval_state_step, ir_digest, optimize_module, validate_module, ArithMode, BinOp, EffectMask,
    EmitOptions, EvalConfig, EvalError, IrConst, IrExpr, IrField, IrFn, IrLaw, IrLit, IrModule,
    IrNewtype, IrParam, IrState, IrStmt, IrType, IrValue, SplitMix64, UnaryOp, DEFAULT_LAW_SEED,
    ERR_NEWTYPE_BOUNDS,
};

fn simple_fn(name: &str, params: Vec<IrParam>, ret: IrType, body: Vec<IrStmt>) -> IrFn {
    IrFn {
        name: name.to_string(),
        public: true,
        params,
        ret,
        effects: EffectMask::EMPTY,
        body,
        doc: None,
        mut_self_state: None,
    }
}

#[test]
fn checked_overflow_div_zero_and_shift_overflow_match_rust() {
    let mut m = IrModule::new("arith_exact", "zero_core");
    m.functions.push(simple_fn(
        "div_i64",
        vec![IrParam::new("a", IrType::I64), IrParam::new("b", IrType::I64)],
        IrType::I64,
        vec![IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::Div(ArithMode::Checked),
            lhs: Box::new(IrExpr::Var("a".into())),
            rhs: Box::new(IrExpr::Var("b".into())),
        }))],
    ));
    m.functions.push(simple_fn(
        "add_u64",
        vec![IrParam::new("a", IrType::U64), IrParam::new("b", IrType::U64)],
        IrType::U64,
        vec![IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::Add(ArithMode::Checked),
            lhs: Box::new(IrExpr::Var("a".into())),
            rhs: Box::new(IrExpr::Var("b".into())),
        }))],
    ));
    m.functions.push(simple_fn(
        "shl_u32",
        vec![IrParam::new("a", IrType::U32), IrParam::new("s", IrType::U32)],
        IrType::U32,
        vec![IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::Shl(ArithMode::Checked),
            lhs: Box::new(IrExpr::Var("a".into())),
            rhs: Box::new(IrExpr::Var("s".into())),
        }))],
    ));
    m.functions.push(simple_fn(
        "neg_i32",
        vec![IrParam::new("x", IrType::I32)],
        IrType::I32,
        vec![IrStmt::Return(Some(IrExpr::Unary {
            op: UnaryOp::Neg(ArithMode::Checked),
            expr: Box::new(IrExpr::Var("x".into())),
        }))],
    ));

    let cfg = EvalConfig::default();
    assert_eq!(
        eval_fn(&m, "div_i64", vec![IrValue::I64(i64::MIN), IrValue::I64(-1)], &cfg),
        Err(EvalError::ArithmeticOverflow { op: "div" })
    );
    assert_eq!(
        eval_fn(&m, "div_i64", vec![IrValue::I64(10), IrValue::I64(0)], &cfg),
        Err(EvalError::DivisionByZero)
    );
    assert_eq!(
        eval_fn(&m, "add_u64", vec![IrValue::U64(u64::MAX), IrValue::U64(1)], &cfg),
        Err(EvalError::ArithmeticOverflow { op: "add" })
    );
    assert_eq!(
        eval_fn(&m, "shl_u32", vec![IrValue::U32(1), IrValue::U32(32)], &cfg),
        Err(EvalError::ShiftOverflow)
    );
    assert_eq!(
        eval_fn(&m, "neg_i32", vec![IrValue::I32(i32::MIN)], &cfg),
        Err(EvalError::ArithmeticOverflow { op: "neg" })
    );
    assert_eq!(
        eval_fn(&m, "div_i64", vec![IrValue::I64(42), IrValue::I64(6)], &cfg),
        Ok(IrValue::I64(7))
    );
}

#[test]
fn saturating_wrapping_casts_methods_and_short_circuit() {
    let mut m = IrModule::new("scalars", "zero_core");
    m.functions.push(simple_fn(
        "sat_wrap_u8",
        vec![IrParam::new("x", IrType::U8)],
        IrType::U8,
        vec![
            IrStmt::Let {
                name: "s".into(),
                mutable: false,
                ty: Some(IrType::U8),
                value: IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Saturating),
                    lhs: Box::new(IrExpr::Var("x".into())),
                    rhs: Box::new(IrExpr::Lit(IrLit::U8(10))),
                },
            },
            IrStmt::Return(Some(IrExpr::Binary {
                op: BinOp::Add(ArithMode::Wrapping),
                lhs: Box::new(IrExpr::Var("s".into())),
                rhs: Box::new(IrExpr::Lit(IrLit::U8(2))),
            })),
        ],
    ));
    m.functions.push(simple_fn(
        "cast_u64_to_u8",
        vec![IrParam::new("x", IrType::U64)],
        IrType::U8,
        vec![IrStmt::Return(Some(IrExpr::Cast {
            expr: Box::new(IrExpr::Var("x".into())),
            ty: IrType::U8,
        }))],
    ));
    m.functions.push(simple_fn(
        "cast_i64_to_f64",
        vec![IrParam::new("x", IrType::I64)],
        IrType::F64,
        vec![IrStmt::Return(Some(IrExpr::Cast {
            expr: Box::new(IrExpr::Var("x".into())),
            ty: IrType::F64,
        }))],
    ));
    m.functions.push(simple_fn(
        "checked_unwrap_or",
        vec![IrParam::new("a", IrType::U64), IrParam::new("b", IrType::U64)],
        IrType::U64,
        vec![IrStmt::Return(Some(IrExpr::MethodCall {
            receiver: Box::new(IrExpr::MethodCall {
                receiver: Box::new(IrExpr::Var("a".into())),
                method: "checked_add".into(),
                args: vec![IrExpr::Var("b".into())],
            }),
            method: "unwrap_or".into(),
            args: vec![IrExpr::Lit(IrLit::U64(999))],
        }))],
    ));
    m.functions.push(simple_fn(
        "short_circuit_div",
        vec![IrParam::new("a", IrType::I64), IrParam::new("b", IrType::I64)],
        IrType::Bool,
        vec![IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::Or,
            lhs: Box::new(IrExpr::Binary {
                op: BinOp::Eq,
                lhs: Box::new(IrExpr::Var("b".into())),
                rhs: Box::new(IrExpr::Lit(IrLit::I64(0))),
            }),
            rhs: Box::new(IrExpr::Binary {
                op: BinOp::Ge,
                lhs: Box::new(IrExpr::Binary {
                    op: BinOp::Div(ArithMode::Checked),
                    lhs: Box::new(IrExpr::Var("a".into())),
                    rhs: Box::new(IrExpr::Var("b".into())),
                }),
                rhs: Box::new(IrExpr::Lit(IrLit::I64(0))),
            }),
        }))],
    ));

    let cfg = EvalConfig::default();
    assert_eq!(eval_fn(&m, "sat_wrap_u8", vec![IrValue::U8(250)], &cfg), Ok(IrValue::U8(1)));
    assert_eq!(eval_fn(&m, "cast_u64_to_u8", vec![IrValue::U64(300)], &cfg), Ok(IrValue::U8(44)));
    assert_eq!(eval_fn(&m, "cast_i64_to_f64", vec![IrValue::I64(-7)], &cfg), Ok(IrValue::F64(-7.0)));
    assert_eq!(
        eval_fn(&m, "checked_unwrap_or", vec![IrValue::U64(u64::MAX), IrValue::U64(1)], &cfg),
        Ok(IrValue::U64(999))
    );
    assert_eq!(
        eval_fn(&m, "short_circuit_div", vec![IrValue::I64(10), IrValue::I64(0)], &cfg),
        Ok(IrValue::Bool(true))
    );
}

#[test]
fn fixed_array_index_assign_and_bounded_fold() {
    let mut m = IrModule::new("arrays_and_fold", "zero_core");
    m.functions.push(simple_fn(
        "write_and_sum",
        vec![IrParam::new("val", IrType::U8)],
        IrType::U64,
        vec![
            IrStmt::Let {
                name: "buf".into(),
                mutable: true,
                ty: Some(IrType::FixedArray(Box::new(IrType::U8), 4)),
                value: IrExpr::ArrayRepeat {
                    value: Box::new(IrExpr::Lit(IrLit::U8(1))),
                    len: 4,
                },
            },
            IrStmt::AssignIndex {
                target: "buf".into(),
                index: IrExpr::Lit(IrLit::Usize(2)),
                value: IrExpr::Var("val".into()),
            },
            IrStmt::Return(Some(IrExpr::Fold {
                start: Box::new(IrExpr::Lit(IrLit::Usize(0))),
                end: Box::new(IrExpr::MethodCall {
                    receiver: Box::new(IrExpr::Var("buf".into())),
                    method: "len".into(),
                    args: vec![],
                }),
                inclusive: false,
                max_iters: 16,
                init: Box::new(IrExpr::Lit(IrLit::U64(0))),
                acc_var: "acc".into(),
                item_var: "i".into(),
                body: vec![IrStmt::Expr(IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Checked),
                    lhs: Box::new(IrExpr::Var("acc".into())),
                    rhs: Box::new(IrExpr::Cast {
                        expr: Box::new(IrExpr::Index {
                            base: Box::new(IrExpr::Var("buf".into())),
                            index: Box::new(IrExpr::Var("i".into())),
                        }),
                        ty: IrType::U64,
                    }),
                })],
            })),
        ],
    ));

    let cfg = EvalConfig::default();
    assert_eq!(eval_fn(&m, "write_and_sum", vec![IrValue::U8(10)], &cfg), Ok(IrValue::U64(13)));
}

fn account_state_module() -> IrModule {
    let mut m = IrModule::new("account_mod", "zero_core");
    m.consts.push(IrConst {
        name: "MAX_BAL".into(),
        ty: IrType::U64,
        value: IrLit::U64(10_000),
    });
    m.states.push(IrState {
        name: "Account".into(),
        fields: vec![IrField { name: "balance".into(), ty: IrType::U64 }],
        field_defaults: vec![("balance".into(), IrExpr::Lit(IrLit::U64(100)))],
        invariant_fn: Some("Account__check_invariants".into()),
    });
    m.functions.push(IrFn {
        name: "Account__check_invariants".into(),
        public: true,
        params: vec![IrParam::new("self", IrType::Named("Account".into()))],
        ret: IrType::Bool,
        effects: EffectMask::EMPTY,
        doc: None,
        mut_self_state: None,
        body: vec![IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::Le,
            lhs: Box::new(IrExpr::Field {
                base: Box::new(IrExpr::Var("self".into())),
                field: "balance".into(),
            }),
            rhs: Box::new(IrExpr::Var("MAX_BAL".into())),
        }))],
    });
    m.functions.push(IrFn {
        name: "Account__credit".into(),
        public: true,
        params: vec![
            IrParam::new("self", IrType::Named("Account".into())),
            IrParam::new("amount", IrType::U64),
        ],
        ret: IrType::U64,
        effects: EffectMask::EMPTY,
        doc: None,
        mut_self_state: Some("Account".into()),
        body: vec![
            IrStmt::Let {
                name: "next".into(),
                mutable: false,
                ty: Some(IrType::U64),
                value: IrExpr::MethodCall {
                    receiver: Box::new(IrExpr::Binary {
                        op: BinOp::Add(ArithMode::Saturating),
                        lhs: Box::new(IrExpr::Field {
                            base: Box::new(IrExpr::Var("self".into())),
                            field: "balance".into(),
                        }),
                        rhs: Box::new(IrExpr::Var("amount".into())),
                    }),
                    method: "min".into(),
                    args: vec![IrExpr::Var("MAX_BAL".into())],
                },
            },
            IrStmt::AssignField {
                target: "self".into(),
                field: "balance".into(),
                value: IrExpr::Var("next".into()),
            },
            IrStmt::Return(Some(IrExpr::Var("next".into()))),
        ],
    });
    m.laws.push(IrLaw {
        name: "credit_monotonic_and_invariant".into(),
        params: vec![IrParam::bounded("amount", IrType::U64, Some(0), Some(20_000))],
        cases: 32,
        doc: None,
        body: vec![
            IrStmt::Let {
                name: "acc".into(),
                mutable: true,
                ty: None,
                value: IrExpr::MethodCall {
                    receiver: Box::new(IrExpr::Var("Account".into())),
                    method: "new".into(),
                    args: vec![],
                },
            },
            IrStmt::Let {
                name: "before".into(),
                mutable: false,
                ty: None,
                value: IrExpr::Field {
                    base: Box::new(IrExpr::Var("acc".into())),
                    field: "balance".into(),
                },
            },
            IrStmt::Let {
                name: "after".into(),
                mutable: false,
                ty: None,
                value: IrExpr::MethodCall {
                    receiver: Box::new(IrExpr::Var("acc".into())),
                    method: "credit".into(),
                    args: vec![IrExpr::Var("amount".into())],
                },
            },
            IrStmt::Return(Some(IrExpr::Binary {
                op: BinOp::And,
                lhs: Box::new(IrExpr::Binary {
                    op: BinOp::And,
                    lhs: Box::new(IrExpr::Binary {
                        op: BinOp::Eq,
                        lhs: Box::new(IrExpr::Field {
                            base: Box::new(IrExpr::Var("acc".into())),
                            field: "balance".into(),
                        }),
                        rhs: Box::new(IrExpr::Var("after".into())),
                    }),
                    rhs: Box::new(IrExpr::Binary {
                        op: BinOp::Ge,
                        lhs: Box::new(IrExpr::Var("after".into())),
                        rhs: Box::new(IrExpr::Var("before".into())),
                    }),
                }),
                rhs: Box::new(IrExpr::MethodCall {
                    receiver: Box::new(IrExpr::Var("acc".into())),
                    method: "check_invariants".into(),
                    args: vec![],
                }),
            })),
        ],
    });
    m
}

#[test]
fn state_mutation_invariants_and_module_law_runner() {
    let m = account_state_module();
    assert_eq!(validate_module(&m), Ok(()));
    let cfg = EvalConfig::default();

    let mut st = eval_state_new(&m, "Account", &cfg).expect("Account::new");
    assert_eq!(eval_state_invariants(&m, "Account", &st, &cfg), Ok(true));
    let next = eval_state_step(&m, &mut st, "credit", vec![IrValue::U64(250)], &cfg).expect("step");
    assert_eq!(next, IrValue::U64(350));
    assert_eq!(eval_state_invariants(&m, "Account", &st, &cfg), Ok(true));

    let report = eval_module_laws(&m, DEFAULT_LAW_SEED, None, &cfg);
    assert!(report.passed, "report: {report:?}");
    assert_eq!(report.states_checked.len(), 1);
    assert!(report.states_checked[0].passed);
    assert_eq!(report.total_cases, 32);

    let emitted = emit_rust_module(&m, &EmitOptions::default());
    assert!(emitted.contains("impl Account"));
    assert_eq!(ir_digest(&m), ir_digest(&m));
}

#[test]
fn fuel_exhaustion_call_depth_and_vacuous_truth_guard() {
    let mut m = IrModule::new("limits", "zero_core");
    m.functions.push(simple_fn(
        "big_loop",
        vec![],
        IrType::I64,
        vec![
            IrStmt::Let { name: "acc".into(), mutable: true, ty: None, value: IrExpr::Lit(IrLit::I64(0)) },
            IrStmt::ForBounded {
                var: "i".into(),
                start: 0,
                end_exclusive: 500,
                max_iters: 1000,
                body: vec![IrStmt::Assign {
                    target: "acc".into(),
                    value: IrExpr::Binary {
                        op: BinOp::Add(ArithMode::Checked),
                        lhs: Box::new(IrExpr::Var("acc".into())),
                        rhs: Box::new(IrExpr::Var("i".into())),
                    },
                }],
            },
            IrStmt::Return(Some(IrExpr::Var("acc".into()))),
        ],
    ));
    m.functions.push(simple_fn(
        "recurse",
        vec![IrParam::new("n", IrType::I64)],
        IrType::I64,
        vec![IrStmt::Return(Some(IrExpr::Call {
            func: "recurse".into(),
            args: vec![IrExpr::Var("n".into())],
        }))],
    ));
    m.laws.push(IrLaw {
        name: "zero_cases_vacuous".into(),
        params: vec![],
        cases: 0,
        doc: None,
        body: vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::Bool(true))))],
    });

    let low_fuel = EvalConfig { fuel: 25, max_call_depth: 64 };
    assert_eq!(
        eval_fn(&m, "big_loop", vec![], &low_fuel),
        Err(EvalError::FuelExhausted { limit: 25 })
    );

    let low_depth = EvalConfig { fuel: 10_000, max_call_depth: 6 };
    assert_eq!(
        eval_fn(&m, "recurse", vec![IrValue::I64(1)], &low_depth),
        Err(EvalError::CallDepthExceeded { limit: 6 })
    );

    let report = eval_module_laws(&m, DEFAULT_LAW_SEED, None, &EvalConfig::default());
    assert!(!report.passed, "cases==0 must fail vacuous-truth guard");
    assert_eq!(report.laws[0].cases_tested, 0);
    assert!(report.laws[0].failure.as_ref().unwrap().error.as_deref().unwrap().contains("vacuous"));
}

#[test]
fn splitmix64_parity_and_deterministic_counterexample_shrinking() {
    let mut rng = SplitMix64::new(DEFAULT_LAW_SEED);
    let mut state = DEFAULT_LAW_SEED;
    for _ in 0..8 {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let expected = z ^ (z >> 31);
        assert_eq!(rng.next_u64(), expected);
    }

    let mut m = IrModule::new("shrink_mod", "zero_core");
    m.laws.push(IrLaw {
        name: "amount_below_500".into(),
        params: vec![IrParam::bounded("amount", IrType::U64, Some(0), Some(1_000_000))],
        cases: 64,
        doc: None,
        body: vec![IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::Lt,
            lhs: Box::new(IrExpr::Var("amount".into())),
            rhs: Box::new(IrExpr::Lit(IrLit::U64(500))),
        }))],
    });

    let cfg = EvalConfig::default();
    let r1 = eval_module_laws(&m, DEFAULT_LAW_SEED, None, &cfg);
    let r2 = eval_module_laws(&m, DEFAULT_LAW_SEED, None, &cfg);
    assert!(!r1.passed);
    let fail = r1.laws[0].failure.as_ref().expect("expected failure");
    assert!(fail.shrink_steps > 0, "expected shrinking steps");
    assert_eq!(fail.shrunk_args, vec![("amount".to_string(), "500u64".to_string())]);
    assert_eq!(r1.laws[0].failure, r2.laws[0].failure, "shrinking must be 100% deterministic");
}

#[test]
fn validate_newtype_bounds_and_opt_lexical_scoping() {
    let mut m = IrModule::new("bounds_check", "zero_core");
    m.newtypes.push(IrNewtype { name: "OkU8".into(), inner: IrType::U8, min: Some(0), max: Some(255) });
    m.newtypes.push(IrNewtype { name: "InvRange".into(), inner: IrType::I64, min: Some(10), max: Some(5) });
    m.newtypes.push(IrNewtype { name: "NegUnsigned".into(), inner: IrType::U64, min: Some(-1), max: Some(10) });
    m.newtypes.push(IrNewtype { name: "OverflowU8".into(), inner: IrType::U8, min: Some(0), max: Some(300) });
    m.newtypes.push(IrNewtype { name: "FloatBounds".into(), inner: IrType::F64, min: Some(0), max: Some(1) });

    let errs = validate_module(&m).expect_err("must reject invalid newtype bounds");
    let bound_errs: Vec<&str> = errs
        .iter()
        .filter(|e| e.code == ERR_NEWTYPE_BOUNDS)
        .map(|e| e.location.as_str())
        .collect();
    assert!(!bound_errs.contains(&"newtype `OkU8`"));
    assert!(bound_errs.contains(&"newtype `InvRange`"));
    assert!(bound_errs.contains(&"newtype `NegUnsigned`"));
    assert!(bound_errs.contains(&"newtype `OverflowU8`"));
    assert!(bound_errs.contains(&"newtype `FloatBounds`"));

    let mut opt_m = IrModule::new("scope_opt", "zero_core");
    opt_m.functions.push(simple_fn(
        "shadow_test",
        vec![],
        IrType::I64,
        vec![
            IrStmt::Let { name: "x".into(), mutable: false, ty: None, value: IrExpr::Lit(IrLit::I64(10)) },
            IrStmt::If {
                cond: IrExpr::Lit(IrLit::Bool(true)),
                then_body: vec![IrStmt::Let { name: "x".into(), mutable: false, ty: None, value: IrExpr::Lit(IrLit::I64(99)) }],
                else_body: vec![],
            },
            IrStmt::Return(Some(IrExpr::Var("x".into()))),
        ],
    ));
    let before = eval_fn(&opt_m, "shadow_test", vec![], &EvalConfig::default());
    optimize_module(&mut opt_m);
    let after = eval_fn(&opt_m, "shadow_test", vec![], &EvalConfig::default());
    assert_eq!(before, Ok(IrValue::I64(10)));
    assert_eq!(after, Ok(IrValue::I64(10)), "constant-if folding must not leak inner let shadow");
}
