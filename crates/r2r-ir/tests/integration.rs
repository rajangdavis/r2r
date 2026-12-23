#[path = "eval_tests.rs"] mod eval_tests;
#[path = "ir_tests.rs"] mod ir_tests;
#[path = "perf_tests.rs"] mod perf_tests;
#[path = "sim_tests.rs"] mod sim_tests;

mod law_digest_and_parallel_tests {
    use r2r_ir::{
        eval_module_laws, eval_single_law, law_digest, ArithMode, BinOp, EffectMask, EvalConfig,
        IrExpr, IrField, IrFn, IrLaw, IrLit, IrModule, IrParam, IrState, IrStmt, IrType,
        DEFAULT_LAW_SEED,
    };

    fn make_fn(name: &str, body: Vec<IrStmt>, mut_self_state: Option<&str>) -> IrFn {
        IrFn {
            name: name.to_string(),
            public: false,
            params: vec![IrParam::new("x", IrType::I64)],
            ret: IrType::I64,
            effects: EffectMask::EMPTY,
            body,
            doc: None,
            mut_self_state: mut_self_state.map(str::to_string),
        }
    }

    fn return_add_const(k: i64) -> Vec<IrStmt> {
        vec![IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::Add(ArithMode::Checked),
            lhs: Box::new(IrExpr::Var("x".into())),
            rhs: Box::new(IrExpr::Lit(IrLit::I64(k))),
        }))]
    }

    fn sample_multi_law_module() -> IrModule {
        let mut m = IrModule::new("digest_mod", "zero_core");
        m.functions.push(make_fn("leaf_fn", return_add_const(1), None));
        m.functions.push(make_fn(
            "mid_fn",
            vec![IrStmt::Return(Some(IrExpr::Call {
                func: "leaf_fn".into(),
                args: vec![IrExpr::Var("x".into())],
            }))],
            None,
        ));
        m.functions.push(make_fn("unrelated_fn", return_add_const(99), None));
        m.states.push(IrState::new(
            "Counter",
            vec![IrField { name: "n".into(), ty: IrType::I64 }],
        ));
        m.functions.push(IrFn {
            name: "Counter::bump".into(),
            public: false,
            params: vec![IrParam::new("self", IrType::Named("Counter".into()))],
            ret: IrType::I64,
            effects: EffectMask::EMPTY,
            body: vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::I64(7))))],
            doc: None,
            mut_self_state: Some("Counter".into()),
        });
        m.laws.push(IrLaw {
            name: "law_with_calls".into(),
            params: vec![IrParam::bounded("n", IrType::I64, Some(-50), Some(50))],
            cases: 16,
            doc: None,
            body: vec![IrStmt::Return(Some(IrExpr::Binary {
                op: BinOp::Eq,
                lhs: Box::new(IrExpr::Call {
                    func: "mid_fn".into(),
                    args: vec![IrExpr::Var("n".into())],
                }),
                rhs: Box::new(IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Checked),
                    lhs: Box::new(IrExpr::Var("n".into())),
                    rhs: Box::new(IrExpr::Lit(IrLit::I64(1))),
                }),
            }))],
        });
        m.laws.push(IrLaw {
            name: "law_unrelated".into(),
            params: vec![IrParam::bounded("k", IrType::I64, Some(0), Some(100))],
            cases: 16,
            doc: None,
            body: vec![IrStmt::Return(Some(IrExpr::Binary {
                op: BinOp::Ge,
                lhs: Box::new(IrExpr::Var("k".into())),
                rhs: Box::new(IrExpr::Lit(IrLit::I64(0))),
            }))],
        });
        m
    }

    #[test]
    fn law_digest_is_deterministic_and_scoped_to_transitive_callees() {
        let base = sample_multi_law_module();
        let d0 = law_digest(&base, &base.laws[0], DEFAULT_LAW_SEED, 16, 1_000_000);
        assert_eq!(d0.len(), 64);
        assert!(d0.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f')));
        assert_eq!(d0, law_digest(&base, &base.laws[0], DEFAULT_LAW_SEED, 16, 1_000_000));

        // Unrelated function and unrelated law edits do NOT change law[0] digest.
        let mut m_unrel = base.clone();
        m_unrel.functions[2].body = return_add_const(12345);
        m_unrel.laws[1].cases = 99;
        m_unrel.laws.push(IrLaw {
            name: "extra_law".into(), params: vec![], cases: 4, doc: None,
            body: vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::Bool(true))))],
        });
        assert_eq!(d0, law_digest(&m_unrel, &m_unrel.laws[0], DEFAULT_LAW_SEED, 16, 1_000_000));

        // Transitive callee edit, law body edit, seed, cases, and fuel DO change law[0] digest.
        let mut m_leaf = base.clone();
        m_leaf.functions[0].body = return_add_const(2);
        assert_ne!(d0, law_digest(&m_leaf, &m_leaf.laws[0], DEFAULT_LAW_SEED, 16, 1_000_000));
        let mut m_law = base.clone();
        m_law.laws[0].body = vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::Bool(true))))];
        assert_ne!(d0, law_digest(&m_law, &m_law.laws[0], DEFAULT_LAW_SEED, 16, 1_000_000));
        assert_ne!(d0, law_digest(&base, &base.laws[0], DEFAULT_LAW_SEED + 1, 16, 1_000_000));
        assert_ne!(d0, law_digest(&base, &base.laws[0], DEFAULT_LAW_SEED, 32, 1_000_000));
        assert_ne!(d0, law_digest(&base, &base.laws[0], DEFAULT_LAW_SEED, 16, 500));

        // MethodCall matching a state step function includes that step in the digest.
        let mut m_method = base.clone();
        m_method.laws.push(IrLaw {
            name: "law_method".into(),
            params: vec![IrParam::new("c", IrType::Named("Counter".into()))],
            cases: 4,
            doc: None,
            body: vec![IrStmt::Return(Some(IrExpr::Binary {
                op: BinOp::Eq,
                lhs: Box::new(IrExpr::MethodCall {
                    receiver: Box::new(IrExpr::Var("c".into())),
                    method: "bump".into(),
                    args: vec![],
                }),
                rhs: Box::new(IrExpr::Lit(IrLit::I64(7))),
            }))],
        });
        let dm0 = law_digest(&m_method, &m_method.laws[2], DEFAULT_LAW_SEED, 4, 1_000_000);
        m_method.functions[3].body = vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::I64(8))))];
        let dm1 = law_digest(&m_method, &m_method.laws[2], DEFAULT_LAW_SEED, 4, 1_000_000);
        assert_ne!(dm0, dm1);
    }

    #[test]
    fn parallel_eval_module_laws_matches_serial_eval_single_law() {
        let mut m = sample_multi_law_module();
        m.laws.push(IrLaw {
            name: "law_failing_shrink".into(),
            params: vec![IrParam::bounded("n", IrType::U64, Some(0), Some(10_000))],
            cases: 64,
            doc: None,
            body: vec![IrStmt::Return(Some(IrExpr::Binary {
                op: BinOp::Lt,
                lhs: Box::new(IrExpr::Var("n".into())),
                rhs: Box::new(IrExpr::Lit(IrLit::U64(250))),
            }))],
        });
        m.laws.push(IrLaw {
            name: "law_vacuous_zero".into(),
            params: vec![IrParam::new("b", IrType::Bool)],
            cases: 0,
            doc: None,
            body: vec![IrStmt::Return(Some(IrExpr::Var("b".into())))],
        });
        let cfg = EvalConfig::default();
        let report = eval_module_laws(&m, DEFAULT_LAW_SEED, None, &cfg);
        assert!(!report.passed);
        assert_eq!(report.laws.len(), m.laws.len());
        let mut expected_cases = 0u64;
        for (idx, (law, actual)) in m.laws.iter().zip(report.laws.iter()).enumerate() {
            let serial = eval_single_law(&m, law, DEFAULT_LAW_SEED.wrapping_add(idx as u64), None, &cfg);
            assert_eq!(actual.name, serial.name);
            assert_eq!(actual.seed, serial.seed);
            assert_eq!(actual.cases_tested, serial.cases_tested);
            assert_eq!(actual.passed, serial.passed);
            assert_eq!(actual.failure, serial.failure);
            expected_cases += u64::from(serial.cases_tested);
        }
        assert_eq!(report.total_cases, expected_cases);
    }
}
