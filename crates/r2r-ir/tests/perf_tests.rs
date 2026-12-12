use r2r_ir::{
    analyze_ir_perf, optimize_and_analyze, ArithMode, BinOp, CapabilityDecl, CapabilityId,
    EffectMask, IrExpr, IrFn, IrLit, IrModule, IrNoticeSeverity, IrParam, IrStmt, IrType,
    CAP_HTML_CONCAT, NOTICE_CONST_FOLD, NOTICE_DEAD_CODE, NOTICE_LARGE_FN,
    NOTICE_REDUNDANT_ALLOC, NOTICE_UNBOUNDED_LOOP, NOTICE_UNUSED_CAP,
};

fn base_fn(name: &str, body: Vec<IrStmt>) -> IrFn {
    IrFn {
        name: name.to_string(),
        public: true,
        params: Vec::new(),
        ret: IrType::I64,
        effects: EffectMask::EMPTY,
        body,
        doc: None,
        mut_self_state: None,
    }
}

#[test]
fn clean_bounded_module_emits_zero_notices() {
    let mut m = IrModule::new("clean", "zero_core");
    m.capabilities.push(CapabilityDecl {
        id: CapabilityId::from("clock::now"),
        provider: "clock".to_string(),
        op: "now".to_string(),
        takes: Vec::new(),
        gives: IrType::I64,
        effects: EffectMask::CLOCK,
        doc: None,
    });
    m.functions.push(IrFn {
        name: "sum_ticks".to_string(),
        public: true,
        params: vec![IrParam::new("base", IrType::I64)],
        ret: IrType::I64,
        effects: EffectMask::CLOCK,
        body: vec![
            IrStmt::Let {
                name: "acc".to_string(),
                mutable: true,
                ty: Some(IrType::I64),
                value: IrExpr::CapCall {
                    cap: CapabilityId::from("clock::now"),
                    args: Vec::new(),
                },
            },
            IrStmt::ForBounded {
                var: "i".to_string(),
                start: 0,
                end_exclusive: 8,
                max_iters: 8,
                body: vec![IrStmt::Assign {
                    target: "acc".to_string(),
                    value: IrExpr::Binary {
                        op: BinOp::Add(ArithMode::Wrapping),
                        lhs: Box::new(IrExpr::Var("acc".to_string())),
                        rhs: Box::new(IrExpr::Var("i".to_string())),
                    },
                }],
            },
            IrStmt::Return(Some(IrExpr::Var("acc".to_string()))),
        ],
        doc: None,
        mut_self_state: None,
    });

    let (stats, notices) = optimize_and_analyze(&mut m);
    assert_eq!(stats.constants_folded, 0);
    assert_eq!(stats.dead_fns_removed, 0);
    assert_eq!(stats.dead_stmts_removed, 0);
    assert!(notices.is_empty(), "expected zero notices, got: {notices:?}");
}

#[test]
fn optimize_and_analyze_reports_dead_code_const_fold_and_unused_cap() {
    let mut m = IrModule::new("opt_notices", "zero_core");
    m.capabilities.push(CapabilityDecl {
        id: CapabilityId::from("net::fetch"),
        provider: "net".to_string(),
        op: "fetch".to_string(),
        takes: Vec::new(),
        gives: IrType::Str,
        effects: EffectMask::NET,
        doc: None,
    });
    m.functions.push(base_fn(
        "entry",
        vec![
            IrStmt::Return(Some(IrExpr::Binary {
                op: BinOp::Add(ArithMode::Checked),
                lhs: Box::new(IrExpr::Lit(IrLit::I64(20))),
                rhs: Box::new(IrExpr::Lit(IrLit::I64(22))),
            })),
            IrStmt::Return(Some(IrExpr::Lit(IrLit::I64(0)))),
        ],
    ));
    let mut unused_helper = base_fn("dead_private", vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::I64(1))))]);
    unused_helper.public = false;
    m.functions.push(unused_helper);

    let (stats, notices) = optimize_and_analyze(&mut m);
    assert!(stats.constants_folded > 0);
    assert!(stats.dead_fns_removed > 0);
    assert!(stats.dead_stmts_removed > 0);

    let codes: Vec<&str> = notices.iter().map(|n| n.code.as_str()).collect();
    assert!(codes.contains(&NOTICE_DEAD_CODE), "missing dead code: {notices:?}");
    assert!(codes.contains(&NOTICE_CONST_FOLD), "missing const fold: {notices:?}");
    assert!(codes.contains(&NOTICE_UNUSED_CAP), "missing unused cap: {notices:?}");

    let unused = notices.iter().find(|n| n.code == NOTICE_UNUSED_CAP).unwrap();
    assert_eq!(unused.severity, IrNoticeSeverity::Warning);
    assert!(unused.message.contains("net::fetch"));
}

#[test]
fn detects_nested_and_unbounded_loops_large_fn_and_loop_allocs() {
    let mut m = IrModule::new("perf_smells", "web");

    m.functions.push(IrFn {
        name: "nested_concat".to_string(),
        public: true,
        params: vec![IrParam::new("acc", IrType::Str)],
        ret: IrType::Str,
        effects: EffectMask::EMPTY,
        body: vec![
            IrStmt::ForBounded {
                var: "i".to_string(),
                start: 0,
                end_exclusive: 4,
                max_iters: 4,
                body: vec![IrStmt::ForBounded {
                    var: "j".to_string(),
                    start: 0,
                    end_exclusive: 4,
                    max_iters: 4,
                    body: vec![IrStmt::Assign {
                        target: "acc".to_string(),
                        value: IrExpr::CapCall {
                            cap: CapabilityId::from(CAP_HTML_CONCAT),
                            args: vec![
                                IrExpr::Var("acc".to_string()),
                                IrExpr::Lit(IrLit::Str("<li>x</li>".to_string())),
                            ],
                        },
                    }],
                }],
            },
            IrStmt::Return(Some(IrExpr::Var("acc".to_string()))),
        ],
        doc: None,
        mut_self_state: None,
    });

    m.functions.push(base_fn(
        "unbounded_push",
        vec![
            IrStmt::ForBounded {
                var: "k".to_string(),
                start: 0,
                end_exclusive: 10,
                max_iters: 0,
                body: vec![IrStmt::Expr(IrExpr::MethodCall {
                    receiver: Box::new(IrExpr::Var("buf".to_string())),
                    method: "push_str".to_string(),
                    args: vec![IrExpr::Lit(IrLit::Str("a".to_string()))],
                })],
            },
            IrStmt::Return(Some(IrExpr::Lit(IrLit::I64(0)))),
        ],
    ));

    let mut big_body = Vec::new();
    for idx in 0..70 {
        big_body.push(IrStmt::Let {
            name: format!("v_{idx}"),
            mutable: false,
            ty: Some(IrType::I64),
            value: IrExpr::Lit(IrLit::I64(idx)),
        });
    }
    big_body.push(IrStmt::Return(Some(IrExpr::Var("v_0".to_string()))));
    m.functions.push(base_fn("huge_fn", big_body));

    let notices = analyze_ir_perf(&m, None);
    let notices_2 = analyze_ir_perf(&m, None);
    assert_eq!(notices, notices_2, "analyze_ir_perf must be deterministic");

    assert!(notices.iter().any(|n| n.code == NOTICE_UNBOUNDED_LOOP && n.function.as_deref() == Some("nested_concat")));
    assert!(notices.iter().any(|n| n.code == NOTICE_REDUNDANT_ALLOC && n.function.as_deref() == Some("nested_concat")));
    assert!(notices.iter().any(|n| n.code == NOTICE_UNBOUNDED_LOOP && n.function.as_deref() == Some("unbounded_push")));
    assert!(notices.iter().any(|n| n.code == NOTICE_REDUNDANT_ALLOC && n.function.as_deref() == Some("unbounded_push")));
    let large = notices.iter().find(|n| n.code == NOTICE_LARGE_FN).expect("expected P-IR-LARGE-FN");
    assert_eq!(large.function.as_deref(), Some("huge_fn"));
    assert_eq!(large.severity, IrNoticeSeverity::Info);
}
