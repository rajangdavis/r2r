use r2r_ir::{
    eval_fn, eval_fn_with_host, html_escape, run_mcp_tool, run_module_sim, run_web_request,
    ArithMode, BinOp, CapabilityDecl, CapabilityId, EffectMask, EvalConfig, EvalError, FaultKind,
    FaultProfile, IrExpr, IrField, IrFn, IrLit, IrModule, IrParam, IrState, IrStmt, IrType,
    IrValue, SimClock, SimConfig, SimHost, SimHtmlDoc, SimMcpResult, SimPrincipal, SimRequest,
    SimResponse, SimStore, SimWebContext, CAP_HTML_ASSET_PATH, CAP_HTML_CSRF_TOKEN,
    CAP_HTML_ESCAPE, CAP_HTML_RENDER, CAP_HTML_TRANSLATE, CAP_HTTP_AUTH_AUTHENTICATED,
    CAP_HTTP_AUTH_HAS_ROLE, CAP_HTTP_AUTH_HAS_SCOPE_BIT, CAP_HTTP_AUTH_IN_PACK, CAP_HTTP_BODY,
    CAP_HTTP_FILE_TEXT, CAP_HTTP_HEADER, CAP_HTTP_METHOD, CAP_HTTP_PARAM, CAP_HTTP_PATH,
    CAP_HTTP_QUERY, CAP_HTTP_REDIRECT, CAP_HTTP_RESPOND, CAP_MCP_ERROR, CAP_MCP_RESPOND,
};

fn cap_decl(id: &str, provider: &str, op: &str, takes: Vec<IrType>, gives: IrType, effects: EffectMask) -> CapabilityDecl {
    CapabilityDecl { id: CapabilityId::new(id), provider: provider.to_string(), op: op.to_string(), takes, gives, effects, doc: None }
}

fn make_fn(name: &str, params: Vec<IrParam>, ret: IrType, effects: EffectMask, body: Vec<IrStmt>) -> IrFn {
    IrFn { name: name.to_string(), public: true, params, ret, effects, body, doc: None, mut_self_state: None }
}

#[test]
fn sim_clock_monotonicity_saturation_and_jump() {
    let mut clock = SimClock::new(100);
    assert_eq!(clock.now_ns(), 100);
    assert_eq!(clock.advance_ns(50), 150);
    assert_eq!(clock.now_ns(), 150);
    clock.jump_to(i64::MAX - 10);
    assert_eq!(clock.advance_ns(100), i64::MAX);
    clock.jump_to(42);
    assert_eq!(clock.now_ns(), 42);
}

#[test]
fn sim_store_commit_and_rollback_isolation() {
    let mut store = SimStore::new();
    assert!(store.is_empty());
    store.put("a".to_string(), IrValue::I64(1));
    assert_eq!(store.len(), 1);
    assert!(!store.commit());
    assert!(!store.rollback());

    store.begin();
    store.put("a".to_string(), IrValue::I64(2));
    store.put("b".to_string(), IrValue::I64(3));
    assert_eq!(store.get("a"), Some(&IrValue::I64(2)));
    assert!(store.rollback());
    assert_eq!(store.get("a"), Some(&IrValue::I64(1)));
    assert_eq!(store.get("b"), None);

    store.begin();
    store.put("a".to_string(), IrValue::I64(10));
    store.begin();
    store.delete("a");
    assert_eq!(store.get("a"), None);
    assert!(store.rollback());
    assert_eq!(store.get("a"), Some(&IrValue::I64(10)));
    assert!(store.commit());
    assert_eq!(store.get("a"), Some(&IrValue::I64(10)));
}

#[test]
fn fault_profile_parse_csv_and_rejection() {
    assert_eq!(FaultProfile::parse_csv("").unwrap(), FaultProfile::none());
    assert_eq!(FaultProfile::parse_csv("   ").unwrap(), FaultProfile::none());
    let p = FaultProfile::parse_csv("reorder, drop, storage_error, clock_jump, drop").unwrap();
    assert_eq!(p.rate_per_mille, 200);
    assert_eq!(p.enabled, vec![FaultKind::Drop, FaultKind::Reorder, FaultKind::StorageError, FaultKind::ClockJump]);
    assert!(p.has(FaultKind::StorageError));
    assert!(!p.has(FaultKind::Delay));
    assert!(FaultProfile::parse_csv("bogus").is_err());
    assert!(FaultProfile::parse_csv("drop,,delay").is_err());
}

#[test]
fn cap_call_builtin_clock_rand_store_net_crypto() {
    let mut m = IrModule::new("cap_demo", "sim");
    m.capabilities = vec![
        cap_decl("clock::now_ns", "clock", "now_ns", vec![], IrType::I64, EffectMask::CLOCK),
        cap_decl("clock::advance_ns", "clock", "advance_ns", vec![IrType::I64], IrType::I64, EffectMask::CLOCK),
        cap_decl("rand::range_i64", "rand", "range_i64", vec![IrType::I64, IrType::I64], IrType::I64, EffectMask::IO),
        cap_decl("store::put", "store", "put", vec![IrType::Str, IrType::I64], IrType::Unit, EffectMask::DB_WRITE),
        cap_decl("store::get", "store", "get", vec![IrType::Str], IrType::Option(Box::new(IrType::I64)), EffectMask::DB_READ),
        cap_decl("store::delete", "store", "delete", vec![IrType::Str], IrType::Bool, EffectMask::DB_WRITE),
        cap_decl("store::begin", "store", "begin", vec![], IrType::Bool, EffectMask::DB_WRITE),
        cap_decl("store::rollback", "store", "rollback", vec![], IrType::Bool, EffectMask::DB_WRITE),
        cap_decl("net::send", "net", "send", vec![IrType::Str, IrType::I64], IrType::Bool, EffectMask::NET),
        cap_decl("net::recv", "net", "recv", vec![], IrType::Option(Box::new(IrType::I64)), EffectMask::NET),
        cap_decl("crypto::sha256", "crypto", "sha256", vec![IrType::Str], IrType::Str, EffectMask::CRYPTO),
    ];

    m.functions.push(make_fn("tick_and_read", vec![], IrType::I64, EffectMask::CLOCK, vec![
        IrStmt::Expr(IrExpr::CapCall { cap: CapabilityId::new("clock::advance_ns"), args: vec![IrExpr::Lit(IrLit::I64(250))] }),
        IrStmt::Return(Some(IrExpr::CapCall { cap: CapabilityId::new("clock::now_ns"), args: vec![] })),
    ]));
    m.functions.push(make_fn("roll", vec![], IrType::I64, EffectMask::IO, vec![
        IrStmt::Return(Some(IrExpr::CapCall {
            cap: CapabilityId::new("rand::range_i64"),
            args: vec![IrExpr::Lit(IrLit::I64(10)), IrExpr::Lit(IrLit::I64(20))],
        })),
    ]));
    m.functions.push(make_fn("store_roundtrip", vec![], IrType::Option(Box::new(IrType::I64)), EffectMask::DB_READ.union(EffectMask::DB_WRITE), vec![
        IrStmt::Expr(IrExpr::CapCall { cap: CapabilityId::new("store::put"), args: vec![IrExpr::Lit(IrLit::Str("k".to_string())), IrExpr::Lit(IrLit::I64(99))] }),
        IrStmt::Expr(IrExpr::CapCall { cap: CapabilityId::new("store::begin"), args: vec![] }),
        IrStmt::Expr(IrExpr::CapCall { cap: CapabilityId::new("store::delete"), args: vec![IrExpr::Lit(IrLit::Str("k".to_string()))] }),
        IrStmt::Expr(IrExpr::CapCall { cap: CapabilityId::new("store::rollback"), args: vec![] }),
        IrStmt::Return(Some(IrExpr::CapCall { cap: CapabilityId::new("store::get"), args: vec![IrExpr::Lit(IrLit::Str("k".to_string()))] })),
    ]));
    m.functions.push(make_fn("send_two_recv_first", vec![], IrType::Option(Box::new(IrType::I64)), EffectMask::NET, vec![
        IrStmt::Expr(IrExpr::CapCall { cap: CapabilityId::new("net::send"), args: vec![IrExpr::Lit(IrLit::Str("t".to_string())), IrExpr::Lit(IrLit::I64(1))] }),
        IrStmt::Expr(IrExpr::CapCall { cap: CapabilityId::new("net::send"), args: vec![IrExpr::Lit(IrLit::Str("t".to_string())), IrExpr::Lit(IrLit::I64(2))] }),
        IrStmt::Return(Some(IrExpr::CapCall { cap: CapabilityId::new("net::recv"), args: vec![] })),
    ]));
    m.functions.push(make_fn("hash_str", vec![IrParam::new("s", IrType::Str)], IrType::Str, EffectMask::CRYPTO, vec![
        IrStmt::Return(Some(IrExpr::CapCall { cap: CapabilityId::new("crypto::sha256"), args: vec![IrExpr::Var("s".to_string())] })),
    ]));
    m.functions.push(make_fn("illegal_clock_in_pure", vec![], IrType::I64, EffectMask::EMPTY, vec![
        IrStmt::Return(Some(IrExpr::CapCall { cap: CapabilityId::new("clock::now_ns"), args: vec![] })),
    ]));

    let cfg = EvalConfig::default();
    assert!(matches!(eval_fn(&m, "tick_and_read", vec![], &cfg), Err(EvalError::CapabilityUnsupported(_))));

    let mut host = SimHost::new("sim", "cap_demo", 7, FaultProfile::none());
    assert_eq!(eval_fn_with_host(&m, "tick_and_read", vec![], &cfg, &mut host).unwrap(), IrValue::I64(250));
    match eval_fn_with_host(&m, "roll", vec![], &cfg, &mut host).unwrap() {
        IrValue::I64(v) => assert!((10..=20).contains(&v)),
        other => panic!("expected i64, got {other}"),
    }
    assert_eq!(eval_fn_with_host(&m, "store_roundtrip", vec![], &cfg, &mut host).unwrap(), IrValue::Option(Some(Box::new(IrValue::I64(99)))));
    assert_eq!(eval_fn_with_host(&m, "send_two_recv_first", vec![], &cfg, &mut host).unwrap(), IrValue::Option(Some(Box::new(IrValue::I64(1)))));
    assert_eq!(
        eval_fn_with_host(&m, "hash_str", vec![IrValue::Str("abc".to_string())], &cfg, &mut host).unwrap(),
        IrValue::Str("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_string())
    );
    assert!(matches!(eval_fn_with_host(&m, "illegal_clock_in_pure", vec![], &cfg, &mut host), Err(EvalError::InvalidOperation(_))));

    let mut reorder_host = SimHost::new("sim", "cap_demo", 7, FaultProfile::with_faults(vec![FaultKind::Reorder], 1000));
    assert_eq!(eval_fn_with_host(&m, "send_two_recv_first", vec![], &cfg, &mut reorder_host).unwrap(), IrValue::Option(Some(Box::new(IrValue::I64(2)))));
    assert_eq!(reorder_host.faults_injected, 2);

    let mut drop_host = SimHost::new("sim", "cap_demo", 7, FaultProfile::with_faults(vec![FaultKind::Drop], 1000));
    assert_eq!(eval_fn_with_host(&m, "send_two_recv_first", vec![], &cfg, &mut drop_host).unwrap(), IrValue::Option(None));
    assert_eq!(drop_host.faults_injected, 2);

    let mut store_fault_host = SimHost::new("sim", "cap_demo", 7, FaultProfile::with_faults(vec![FaultKind::StorageError], 1000));
    assert!(matches!(eval_fn_with_host(&m, "store_roundtrip", vec![], &cfg, &mut store_fault_host), Err(EvalError::InvalidOperation(_))));
    assert_eq!(store_fault_host.faults_injected, 1);
}

#[test]
fn direct_mounted_module_and_effect_ceiling_enforcement() {
    let mut provider = IrModule::new("math_svc", "svc");
    provider.capabilities.push(cap_decl("clock::now_ns", "clock", "now_ns", vec![], IrType::I64, EffectMask::CLOCK));
    provider.functions.push(make_fn("add_one", vec![IrParam::new("x", IrType::I64)], IrType::I64, EffectMask::EMPTY, vec![
        IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::Add(ArithMode::Checked),
            lhs: Box::new(IrExpr::Var("x".to_string())),
            rhs: Box::new(IrExpr::Lit(IrLit::I64(1))),
        })),
    ]));
    provider.functions.push(make_fn("leaky_clock", vec![], IrType::I64, EffectMask::CLOCK, vec![
        IrStmt::Return(Some(IrExpr::CapCall { cap: CapabilityId::new("clock::now_ns"), args: vec![] })),
    ]));

    let mut caller = IrModule::new("caller", "app");
    caller.capabilities = vec![
        cap_decl("math_svc::add_one", "math_svc", "add_one", vec![IrType::I64], IrType::I64, EffectMask::EMPTY),
        cap_decl("math_svc::leaky_clock", "math_svc", "leaky_clock", vec![], IrType::I64, EffectMask::EMPTY),
    ];
    caller.functions.push(make_fn("call_ok", vec![IrParam::new("x", IrType::I64)], IrType::I64, EffectMask::EMPTY, vec![
        IrStmt::Return(Some(IrExpr::CapCall { cap: CapabilityId::new("math_svc::add_one"), args: vec![IrExpr::Var("x".to_string())] })),
    ]));
    caller.functions.push(make_fn("call_ceiling_violation", vec![], IrType::I64, EffectMask::EMPTY, vec![
        IrStmt::Return(Some(IrExpr::CapCall { cap: CapabilityId::new("math_svc::leaky_clock"), args: vec![] })),
    ]));

    let mut host = SimHost::new("app", "caller", 11, FaultProfile::none());
    assert!(!host.has_direct_module("math_svc"));
    host.mount_direct_module("math_svc", provider);
    assert!(host.has_direct_module("math_svc"));

    let cfg = EvalConfig::default();
    assert_eq!(eval_fn_with_host(&caller, "call_ok", vec![IrValue::I64(41)], &cfg, &mut host).unwrap(), IrValue::I64(42));
    assert_eq!(host.trace.events.last().unwrap().kind, "direct_cap");

    let err = eval_fn_with_host(&caller, "call_ceiling_violation", vec![], &cfg, &mut host).unwrap_err();
    assert!(matches!(err, EvalError::InvalidOperation(msg) if msg.contains("effect ceiling exceeded")));
}

fn counter_state_module(break_invariant_at: Option<i64>) -> IrModule {
    let mut m = IrModule::new("counter", "sim");
    m.capabilities = vec![
        cap_decl("clock::now_ns", "clock", "now_ns", vec![], IrType::I64, EffectMask::CLOCK),
        cap_decl("net::send", "net", "send", vec![IrType::Str, IrType::I64], IrType::Bool, EffectMask::NET),
    ];
    let mut st = IrState::new("Counter", vec![IrField { name: "value".to_string(), ty: IrType::I64 }]);
    st.field_defaults.push(("value".to_string(), IrExpr::Lit(IrLit::I64(0))));
    st.invariant_fn = Some("Counter__inv".to_string());
    m.states.push(st);

    let inv_limit = break_invariant_at.unwrap_or(i64::MAX);
    m.functions.push(make_fn("Counter__inv", vec![IrParam::new("self", IrType::Named("Counter".to_string()))], IrType::Bool, EffectMask::EMPTY, vec![
        IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::And,
            lhs: Box::new(IrExpr::Binary {
                op: BinOp::Ge,
                lhs: Box::new(IrExpr::Field { base: Box::new(IrExpr::Var("self".to_string())), field: "value".to_string() }),
                rhs: Box::new(IrExpr::Lit(IrLit::I64(0))),
            }),
            rhs: Box::new(IrExpr::Binary {
                op: BinOp::Le,
                lhs: Box::new(IrExpr::Field { base: Box::new(IrExpr::Var("self".to_string())), field: "value".to_string() }),
                rhs: Box::new(IrExpr::Lit(IrLit::I64(inv_limit))),
            }),
        })),
    ]));

    let mut step = make_fn(
        "Counter__inc",
        vec![IrParam::new("self", IrType::Named("Counter".to_string())), IrParam::bounded("delta", IrType::I64, Some(1), Some(5))],
        IrType::I64,
        EffectMask::CLOCK.union(EffectMask::NET),
        vec![
            IrStmt::Expr(IrExpr::CapCall { cap: CapabilityId::new("clock::now_ns"), args: vec![] }),
            IrStmt::Expr(IrExpr::CapCall { cap: CapabilityId::new("net::send"), args: vec![IrExpr::Lit(IrLit::Str("inc".to_string())), IrExpr::Var("delta".to_string())] }),
            IrStmt::AssignField {
                target: "self".to_string(),
                field: "value".to_string(),
                value: IrExpr::Binary {
                    op: BinOp::Add(ArithMode::Saturating),
                    lhs: Box::new(IrExpr::Field { base: Box::new(IrExpr::Var("self".to_string())), field: "value".to_string() }),
                    rhs: Box::new(IrExpr::Var("delta".to_string())),
                },
            },
            IrStmt::Return(Some(IrExpr::Field { base: Box::new(IrExpr::Var("self".to_string())), field: "value".to_string() })),
        ],
    );
    step.mut_self_state = Some("Counter".to_string());
    m.functions.push(step);
    m
}

#[test]
fn run_module_sim_deterministic_replay_and_seed_divergence() {
    let m = counter_state_module(None);
    let faults = FaultProfile::with_faults(vec![FaultKind::Drop, FaultKind::ClockJump], 300);

    let cfg_a = SimConfig { seed: 4242, steps: 24, eval: EvalConfig::default(), faults: faults.clone() };
    let mut host_a = SimHost::new("sim", "counter", 4242, faults.clone());
    let rep_a = run_module_sim(&m, &mut host_a, &cfg_a);

    let mut host_b = SimHost::new("sim", "counter", 4242, faults.clone());
    let rep_b = run_module_sim(&m, &mut host_b, &cfg_a);

    assert!(rep_a.passed, "expected pass: {:?}", rep_a.failures);
    assert_eq!(rep_a.steps_executed, 24);
    assert_eq!(rep_a.invariants_checked, 25);
    assert!(rep_a.faults_injected > 0);
    assert_eq!(rep_a.trace_sha256, rep_b.trace_sha256);
    assert_eq!(rep_a.trace.events, rep_b.trace.events);

    let cfg_c = SimConfig { seed: 9999, steps: 24, eval: EvalConfig::default(), faults: faults.clone() };
    let mut host_c = SimHost::new("sim", "counter", 9999, faults);
    let rep_c = run_module_sim(&m, &mut host_c, &cfg_c);
    assert!(rep_c.passed);
    assert_ne!(rep_a.trace_sha256, rep_c.trace_sha256);
}

#[test]
fn run_module_sim_detects_invariant_failure_and_stops_early() {
    let m = counter_state_module(Some(4));
    let cfg = SimConfig { seed: 1234, steps: 50, eval: EvalConfig::default(), faults: FaultProfile::none() };
    let mut host = SimHost::new("sim", "counter", 1234, FaultProfile::none());
    let rep = run_module_sim(&m, &mut host, &cfg);

    assert!(!rep.passed);
    assert!(rep.steps_executed < 50);
    assert_eq!(rep.failures.len(), 1);
    assert!(rep.failures[0].reason.contains("invariant violated"));
}

#[test]
fn sim_html_doc_and_escape_helpers() {
    assert_eq!(html_escape(r#"a & <b class="x"> 'y'"#), "a &amp; &lt;b class=&quot;x&quot;&gt; &#x27;y&#x27;");
    assert_eq!(SimWebContext::html_escape("<script>"), "&lt;script&gt;");

    let doc = SimHtmlDoc::new(
        r#"<!doctype html><html><head><TITLE>Hello &amp; Welcome</TITLE></head><body><main id="app" data-mode='live'><a href="/docs?a=1&amp;b=2">Read <b>Docs</b></a></main></body></html>"#,
    );
    assert_eq!(doc.title().as_deref(), Some("Hello & Welcome"));
    assert!(doc.has_tag("main"));
    assert!(doc.has_tag("A"));
    assert!(!doc.has_tag("article"));
    assert!(doc.has_attr("id", "app"));
    assert!(doc.has_attr("DATA-MODE", "live"));
    assert!(doc.has_attr("href", "/docs?a=1&b=2"));
    assert!(!doc.has_attr("id", "other"));
    assert!(doc.contains_text("Read Docs"));
    assert!(doc.contains_text("Hello & Welcome"));
    assert!(!doc.contains_text("missing"));
}

#[test]
fn sim_web_http_caps_and_auth_checks() {
    let mut m = IrModule::new("web", "app");
    let net = EffectMask::NET;
    m.capabilities.extend([
        cap_decl(CAP_HTTP_PARAM, "http", "param", vec![IrType::Str], IrType::Str, net),
        cap_decl(CAP_HTTP_QUERY, "http", "query", vec![IrType::Str], IrType::Str, net),
        cap_decl(CAP_HTTP_HEADER, "http", "header", vec![IrType::Str], IrType::Str, net),
        cap_decl(CAP_HTTP_METHOD, "http", "method", vec![], IrType::Str, net),
        cap_decl(CAP_HTTP_PATH, "http", "path", vec![], IrType::Str, net),
        cap_decl(CAP_HTTP_BODY, "http", "body", vec![], IrType::Str, net),
        cap_decl(CAP_HTTP_AUTH_AUTHENTICATED, "http", "auth_authenticated", vec![], IrType::Bool, net),
        cap_decl(CAP_HTTP_AUTH_HAS_ROLE, "http", "auth_has_role", vec![IrType::Str], IrType::Bool, net),
        cap_decl(CAP_HTTP_AUTH_HAS_SCOPE_BIT, "http", "auth_has_scope_bit", vec![IrType::U64], IrType::Bool, net),
        cap_decl(CAP_HTTP_AUTH_IN_PACK, "http", "auth_in_pack", vec![IrType::Str], IrType::Bool, net),
        cap_decl(CAP_HTTP_FILE_TEXT, "http", "file_text", vec![IrType::Str], IrType::Str, net),
        cap_decl(CAP_HTTP_RESPOND, "http", "respond", vec![IrType::U64, IrType::Str, IrType::Str], IrType::Str, net),
        cap_decl(CAP_HTTP_REDIRECT, "http", "redirect", vec![IrType::U64, IrType::Str], IrType::Str, net),
    ]);

    let cap_call = |id: &str, args: Vec<IrExpr>| IrExpr::CapCall { cap: CapabilityId::new(id), args };
    m.functions.push(make_fn("inspect_req", vec![], IrType::Vec(Box::new(IrType::Str)), net, vec![
        IrStmt::Return(Some(IrExpr::ArrayLit(vec![
            cap_call(CAP_HTTP_METHOD, vec![]),
            cap_call(CAP_HTTP_PATH, vec![]),
            cap_call(CAP_HTTP_PARAM, vec![IrExpr::Lit(IrLit::Str("id".into()))]),
            cap_call(CAP_HTTP_PARAM, vec![IrExpr::Lit(IrLit::Str("tab".into()))]),
            cap_call(CAP_HTTP_QUERY, vec![IrExpr::Lit(IrLit::Str("tab".into()))]),
            cap_call(CAP_HTTP_HEADER, vec![IrExpr::Lit(IrLit::Str("x-tenant".into()))]),
            cap_call(CAP_HTTP_BODY, vec![]),
            cap_call(CAP_HTTP_FILE_TEXT, vec![IrExpr::Lit(IrLit::Str("robots.txt".into()))]),
            cap_call(CAP_HTTP_FILE_TEXT, vec![IrExpr::Lit(IrLit::Str("missing.txt".into()))]),
        ]))),
    ]));

    m.functions.push(make_fn("respond_created", vec![], IrType::Str, net, vec![
        IrStmt::Let { name: "id".into(), mutable: false, ty: Some(IrType::Str), value: cap_call(CAP_HTTP_PARAM, vec![IrExpr::Lit(IrLit::Str("id".into()))]) },
        IrStmt::Return(Some(cap_call(CAP_HTTP_RESPOND, vec![
            IrExpr::Lit(IrLit::U64(201)),
            IrExpr::Lit(IrLit::Str("text/plain".into())),
            IrExpr::Var("id".into()),
        ]))),
    ]));

    m.functions.push(make_fn("auth_gate", vec![], IrType::Bool, net, vec![
        IrStmt::Let { name: "a".into(), mutable: false, ty: Some(IrType::Bool), value: cap_call(CAP_HTTP_AUTH_AUTHENTICATED, vec![]) },
        IrStmt::Let { name: "r".into(), mutable: false, ty: Some(IrType::Bool), value: cap_call(CAP_HTTP_AUTH_HAS_ROLE, vec![IrExpr::Lit(IrLit::Str("admin".into()))]) },
        IrStmt::Let { name: "s".into(), mutable: false, ty: Some(IrType::Bool), value: cap_call(CAP_HTTP_AUTH_HAS_SCOPE_BIT, vec![IrExpr::Lit(IrLit::U64(3))]) },
        IrStmt::Let { name: "pk".into(), mutable: false, ty: Some(IrType::Bool), value: cap_call(CAP_HTTP_AUTH_IN_PACK, vec![IrExpr::Lit(IrLit::Str("ops".into()))]) },
        IrStmt::Return(Some(IrExpr::Binary {
            op: BinOp::And,
            lhs: Box::new(IrExpr::Binary { op: BinOp::And, lhs: Box::new(IrExpr::Var("a".into())), rhs: Box::new(IrExpr::Var("r".into())) }),
            rhs: Box::new(IrExpr::Binary { op: BinOp::And, lhs: Box::new(IrExpr::Var("s".into())), rhs: Box::new(IrExpr::Var("pk".into())) }),
        })),
    ]));

    m.functions.push(make_fn("oob_scope_bit", vec![], IrType::Bool, net, vec![
        IrStmt::Return(Some(cap_call(CAP_HTTP_AUTH_HAS_SCOPE_BIT, vec![IrExpr::Lit(IrLit::U64(64))]))),
    ]));

    m.functions.push(make_fn("go_login", vec![], IrType::Str, net, vec![
        IrStmt::Return(Some(cap_call(CAP_HTTP_REDIRECT, vec![
            IrExpr::Lit(IrLit::U64(302)),
            IrExpr::Lit(IrLit::Str("/login".into())),
        ]))),
    ]));

    let mut host = SimHost::new("web", "app", 7, FaultProfile::none());
    host.register_file("robots.txt", "User-agent: *");
    let req = SimRequest::post("/items/42", "payload")
        .with_param("id", "42")
        .with_query("tab", "info")
        .with_header("X-Tenant", "acme");

    host.set_request(req.clone());
    let inspected = eval_fn_with_host(&m, "inspect_req", vec![], &EvalConfig::default(), &mut host).expect("inspect");
    assert_eq!(inspected, IrValue::Array(vec![
        IrValue::Str("POST".into()),
        IrValue::Str("/items/42".into()),
        IrValue::Str("42".into()),
        IrValue::Str("info".into()),
        IrValue::Str("info".into()),
        IrValue::Str("acme".into()),
        IrValue::Str("payload".into()),
        IrValue::Str("User-agent: *".into()),
        IrValue::Str("".into()),
    ]));

    let resp = run_web_request(&m, &mut host, "respond_created", req, &EvalConfig::default()).expect("web req");
    assert_eq!(resp.status, 201);
    assert_eq!(resp.content_type, "text/plain");
    assert_eq!(resp.body, "42");

    let admin = SimPrincipal::new("u1", "admin", 1u64 << 3, Some("ops".to_string()));
    host.set_request(SimRequest::get("/admin").with_principal(admin));
    assert_eq!(eval_fn_with_host(&m, "auth_gate", vec![], &EvalConfig::default(), &mut host).unwrap(), IrValue::Bool(true));
    assert_eq!(eval_fn_with_host(&m, "oob_scope_bit", vec![], &EvalConfig::default(), &mut host).unwrap(), IrValue::Bool(false));

    host.set_request(SimRequest::get("/admin"));
    assert_eq!(eval_fn_with_host(&m, "auth_gate", vec![], &EvalConfig::default(), &mut host).unwrap(), IrValue::Bool(false));

    let redir = run_web_request(&m, &mut host, "go_login", SimRequest::get("/secret"), &EvalConfig::default()).expect("redir");
    assert_eq!(redir.status, 302);
    assert_eq!(redir.headers.get("location").map(String::as_str), Some("/login"));
}

#[test]
fn sim_web_html_render_assets_locales_csrf_and_mcp() {
    let net = EffectMask::NET;
    let pure = EffectMask::from_bits_truncate(0);
    let cap_call = |id: &str, args: Vec<IrExpr>| IrExpr::CapCall { cap: CapabilityId::new(id), args };

    let mut views = IrModule::new("html", "views");
    views.capabilities.extend([
        cap_decl(CAP_HTML_ESCAPE, "html", "escape", vec![IrType::Str], IrType::Str, pure),
        cap_decl(CAP_HTML_ASSET_PATH, "html", "asset_path", vec![IrType::Str], IrType::Str, pure),
        cap_decl(CAP_HTML_TRANSLATE, "html", "translate", vec![IrType::Str, IrType::Str], IrType::Str, pure),
        cap_decl(CAP_HTML_CSRF_TOKEN, "html", "csrf_token", vec![], IrType::Str, pure),
    ]);
    views.functions.push(make_fn(
        "render_escaped",
        vec![IrParam { name: "user".into(), ty: IrType::Str, min: None, max: None }],
        IrType::Str,
        pure,
        vec![IrStmt::Return(Some(cap_call(CAP_HTML_ESCAPE, vec![IrExpr::Var("user".into())])))],
    ));
    views.functions.push(make_fn(
        "render_home",
        vec![],
        IrType::Str,
        pure,
        vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::Str(
            "<title>Home</title><main id=\"root\"><p>Bonjour &amp; Welcome</p></main>".into(),
        ))))],
    ));
    views.functions.push(make_fn(
        "inspect_helpers",
        vec![],
        IrType::Vec(Box::new(IrType::Str)),
        pure,
        vec![IrStmt::Return(Some(IrExpr::ArrayLit(vec![
            cap_call(CAP_HTML_ESCAPE, vec![IrExpr::Lit(IrLit::Str("<Alice>".into()))]),
            cap_call(CAP_HTML_ASSET_PATH, vec![IrExpr::Lit(IrLit::Str("app.css".into()))]),
            cap_call(CAP_HTML_ASSET_PATH, vec![IrExpr::Lit(IrLit::Str("missing.js".into()))]),
            cap_call(CAP_HTML_TRANSLATE, vec![IrExpr::Lit(IrLit::Str("fr".into())), IrExpr::Lit(IrLit::Str("greeting".into()))]),
            cap_call(CAP_HTML_TRANSLATE, vec![IrExpr::Lit(IrLit::Str("de".into())), IrExpr::Lit(IrLit::Str("greeting".into()))]),
            cap_call(CAP_HTML_TRANSLATE, vec![IrExpr::Lit(IrLit::Str("de".into())), IrExpr::Lit(IrLit::Str("unknown".into()))]),
            cap_call(CAP_HTML_CSRF_TOKEN, vec![]),
        ])))],
    ));

    let mut fallback_views = IrModule::new("html", "direct_views");
    fallback_views.functions.push(make_fn(
        "render_badge",
        vec![],
        IrType::Str,
        pure,
        vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::Str("<span>ok</span>".into()))))],
    ));

    let mut app = IrModule::new("web", "site");
    app.capabilities.extend([
        cap_decl(CAP_HTML_RENDER, "html", "render", vec![IrType::Str], IrType::Str, net),
        cap_decl(CAP_HTTP_AUTH_HAS_ROLE, "http", "auth_has_role", vec![IrType::Str], IrType::Bool, net),
        cap_decl(CAP_MCP_RESPOND, "mcp", "respond", vec![IrType::Str], IrType::Str, net),
        cap_decl(CAP_MCP_ERROR, "mcp", "error", vec![IrType::Str, IrType::Str], IrType::Str, net),
    ]);
    app.functions.push(make_fn("home_route", vec![], IrType::Str, net, vec![
        IrStmt::Return(Some(cap_call(CAP_HTML_RENDER, vec![IrExpr::Lit(IrLit::Str("home".into()))]))),
    ]));
    app.functions.push(make_fn("escaped_route", vec![], IrType::Str, net, vec![
        IrStmt::Return(Some(cap_call(CAP_HTML_RENDER, vec![
            IrExpr::Lit(IrLit::Str("escaped".into())),
            IrExpr::Lit(IrLit::Str("<Alice>".into())),
        ]))),
    ]));
    app.functions.push(make_fn("badge_route", vec![], IrType::Str, net, vec![
        IrStmt::Return(Some(cap_call(CAP_HTML_RENDER, vec![IrExpr::Lit(IrLit::Str("badge".into()))]))),
    ]));
    app.functions.push(make_fn(
        "delete_item",
        vec![IrParam { name: "item".into(), ty: IrType::Str, min: None, max: None }],
        IrType::Str,
        net,
        vec![IrStmt::If {
            cond: cap_call(CAP_HTTP_AUTH_HAS_ROLE, vec![IrExpr::Lit(IrLit::Str("admin".into()))]),
            then_body: vec![IrStmt::Return(Some(cap_call(CAP_MCP_RESPOND, vec![IrExpr::Var("item".into())])))],
            else_body: vec![IrStmt::Return(Some(cap_call(CAP_MCP_ERROR, vec![
                IrExpr::Lit(IrLit::Str("forbidden".into())),
                IrExpr::Lit(IrLit::Str("admin role required".into())),
            ])))],
        }],
    ));

    let mut host = SimHost::new("web", "site", 11, FaultProfile::none());
    host.mount_html_module("views", views.clone());
    host.mount_direct_module("direct_views", fallback_views);
    host.web.register_asset("app.css", "/static/app.abc123.css");
    host.web.register_locale("en", "greeting", "Hello");
    host.web.register_locale("fr", "greeting", "Bonjour");
    host.web.csrf_token = "tok-99".to_string();

    let helpers = eval_fn_with_host(&views, "inspect_helpers", vec![], &EvalConfig::default(), &mut host).expect("helpers");
    assert_eq!(helpers, IrValue::Array(vec![
        IrValue::Str("&lt;Alice&gt;".into()),
        IrValue::Str("/static/app.abc123.css".into()),
        IrValue::Str("/assets/missing.js".into()),
        IrValue::Str("Bonjour".into()),
        IrValue::Str("Hello".into()),
        IrValue::Str("unknown".into()),
        IrValue::Str("tok-99".into()),
    ]));

    let resp = run_web_request(&app, &mut host, "home_route", SimRequest::get("/"), &EvalConfig::default()).expect("render home");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_type, "text/html; charset=utf-8");
    let doc = resp.html_doc();
    assert_eq!(doc.title().as_deref(), Some("Home"));
    assert!(doc.has_tag("main"));
    assert!(doc.has_attr("id", "root"));
    assert!(doc.contains_text("Bonjour & Welcome"));
    assert!(host.trace.events.iter().any(|e| e.kind == "html_render" && e.target == "render_home"));

    let esc = run_web_request(&app, &mut host, "escaped_route", SimRequest::get("/esc"), &EvalConfig::default()).expect("render escaped");
    assert_eq!(esc.body, "&lt;Alice&gt;");

    let badge = run_web_request(&app, &mut host, "badge_route", SimRequest::get("/badge"), &EvalConfig::default()).expect("direct fallback");
    assert_eq!(badge.body, "<span>ok</span>");

    let denied = run_mcp_tool(
        &app, &mut host, "delete_item", vec![IrValue::Str("post-1".into())],
        Some(SimPrincipal::new("guest", "viewer", 0, None)), &EvalConfig::default(),
    ).expect("mcp denied");
    assert_eq!(denied, SimMcpResult::err("forbidden", "admin role required"));

    let allowed = run_mcp_tool(
        &app, &mut host, "delete_item", vec![IrValue::Str("post-1".into())],
        Some(SimPrincipal::new("root", "admin", 1, None)), &EvalConfig::default(),
    ).expect("mcp allowed");
    assert_eq!(allowed, SimMcpResult::ok("post-1"));

    assert_eq!(SimResponse::ok_json("{}").content_type, "application/json");
    assert_eq!(SimResponse::not_found("nope").status, 404);
}

