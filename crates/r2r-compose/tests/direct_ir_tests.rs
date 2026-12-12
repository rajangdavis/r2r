use r2r_compose::{compile, lower_contract_type, lower_direct_capabilities, ContractType};
use r2r_ir::{
    eval_fn_with_host, ir_digest, run_module_sim, validate_module, ArithMode, BinOp, CapabilityId,
    EffectMask, EvalConfig, EvalError, FaultProfile, IrExpr, IrField, IrFn, IrModule, IrParam,
    IrStmt, IrStruct, IrType, IrValue, SimConfig, SimHost,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "r2r_compose_direct_ir_{}_{}_{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self { path: dir }
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.path.join(rel);
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).expect("create parent dir");
        }
        fs::write(&full, content).expect("write fixture");
        full
    }

    fn path_str(&self, rel: &str) -> String {
        self.path.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

const CLI_BASIC: &str = r#"
cli "demo_cli", version: "0.1.0" do
  command :status do
  end
end
"#;

fn build_calc_provider(effects: EffectMask) -> IrModule {
    let mut provider = IrModule::new("calc", "zero_core");
    provider.functions.push(IrFn {
        name: "add".to_string(),
        public: true,
        params: vec![IrParam::new("a", IrType::I64), IrParam::new("b", IrType::I64)],
        ret: IrType::I64,
        effects,
        body: vec![IrStmt::Expr(IrExpr::Binary {
            op: BinOp::Add(ArithMode::Wrapping),
            lhs: Box::new(IrExpr::Var("a".to_string())),
            rhs: Box::new(IrExpr::Var("b".to_string())),
        })],
        doc: Some("Pure wrapping i64 addition".to_string()),
        mut_self_state: None,
    });
    validate_module(&provider).expect("provider module valid");
    provider
}

fn compile_calc_direct_module(tag: &str) -> IrModule {
    let dir = TempDir::new(tag);
    dir.write("cli.rbst", CLI_BASIC);

    let compose_src = r#"
compose :calc_direct do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end

  part :cli, dsl: :cli
  part :calc, external: true do
    operation :add, takes: :pair, gives: :i64, effects: [:pure]
  end

  output :binary do
    entry :cli
    connect :cli, to: :calc, over: :direct do
      operation :add, takes: :pair, gives: :i64, effects: [:pure]
    end
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");
    let (ir, analyzed) = compile(&compose_path, compose_src).expect("compile compose");
    lower_direct_capabilities(&ir, &analyzed).expect("lower direct capabilities")
}

#[test]
fn lower_contract_type_maps_all_variants() {
    assert_eq!(lower_contract_type(ContractType::String), IrType::Str);
    assert_eq!(lower_contract_type(ContractType::I32), IrType::I32);
    assert_eq!(lower_contract_type(ContractType::I64), IrType::I64);
    assert_eq!(lower_contract_type(ContractType::F64), IrType::F64);
    assert_eq!(lower_contract_type(ContractType::Bool), IrType::Bool);
    assert_eq!(
        lower_contract_type(ContractType::StringList),
        IrType::Vec(Box::new(IrType::Str))
    );
    assert_eq!(
        lower_contract_type(ContractType::I64List),
        IrType::Vec(Box::new(IrType::I64))
    );
    assert_eq!(
        lower_contract_type(ContractType::F64List),
        IrType::Vec(Box::new(IrType::F64))
    );
}

#[test]
fn lower_direct_capabilities_shapes_caps_effects_and_deterministic_digest() {
    let dir = TempDir::new("shapes_caps_digest");
    dir.write("cli.rbst", CLI_BASIC);

    let compose_src = r#"
compose :ledger_direct do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end

  shape :audit_entry do
    field :id, :string
    field :note, :string, optional: true
    field :tags, :string_list
  end

  part :cli, dsl: :cli
  part :calc, external: true do
    operation :add, takes: :pair, gives: :i64, effects: [:pure]
    operation :record_audit, takes: :audit_entry, gives: :audit_entry, effects: [:io, :clock]
  end
  part :remote_mcp, external: true do
    operation :ping, gives: :string, effects: [:net]
  end

  output :binary do
    entry :cli
    connect :cli, to: :calc, over: :direct do
      operation :add, takes: :pair, gives: :i64, effects: [:pure]
      operation :record_audit, takes: :audit_entry, gives: :audit_entry, effects: [:io, :clock]
    end
    connect :cli, to: :remote_mcp, over: :mcp
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");
    let (ir, analyzed) = compile(&compose_path, compose_src).expect("compile compose");

    let mod1 = lower_direct_capabilities(&ir, &analyzed).expect("lower 1");
    let mod2 = lower_direct_capabilities(&ir, &analyzed).expect("lower 2");

    assert_eq!(mod1.name, "ledger_direct");
    assert_eq!(mod1.domain, "compose");
    assert!(!mod1.no_std);
    validate_module(&mod1).expect("validate_module passes");

    // Shapes lowered in deterministic BTreeMap order with optional -> IrType::Option
    assert_eq!(mod1.structs.len(), 2);
    assert_eq!(
        mod1.structs[0],
        IrStruct {
            name: "AuditEntry".to_string(),
            repr_c: false,
            fields: vec![
                IrField { name: "id".to_string(), ty: IrType::Str },
                IrField {
                    name: "note".to_string(),
                    ty: IrType::Option(Box::new(IrType::Str)),
                },
                IrField {
                    name: "tags".to_string(),
                    ty: IrType::Vec(Box::new(IrType::Str)),
                },
            ],
        }
    );
    assert_eq!(mod1.structs[1].name, "Pair");

    // Only over: :direct links become capabilities (remote_mcp over: :mcp excluded)
    assert_eq!(mod1.capabilities.len(), 2);
    let add_cap = mod1
        .capabilities
        .iter()
        .find(|c| c.id == CapabilityId::new("calc::add"))
        .expect("calc::add capability");
    assert_eq!(add_cap.provider, "calc");
    assert_eq!(add_cap.op, "add");
    assert_eq!(add_cap.takes, vec![IrType::I64, IrType::I64]);
    assert_eq!(add_cap.gives, IrType::I64);
    assert_eq!(add_cap.effects, EffectMask::EMPTY);

    let audit_cap = mod1
        .capabilities
        .iter()
        .find(|c| c.id == CapabilityId::new("calc::record_audit"))
        .expect("calc::record_audit capability");
    assert_eq!(audit_cap.gives, IrType::Named("AuditEntry".to_string()));
    assert_eq!(audit_cap.effects, EffectMask::IO.union(EffectMask::CLOCK));
    assert_eq!(
        audit_cap.takes,
        vec![
            IrType::Str,
            IrType::Option(Box::new(IrType::Str)),
            IrType::Vec(Box::new(IrType::Str)),
        ]
    );

    // Public proxy functions emitted for each direct operation
    let add_fn = mod1
        .functions
        .iter()
        .find(|f| f.name == "cli__add")
        .expect("cli__add proxy");
    assert!(add_fn.public);
    assert_eq!(add_fn.ret, IrType::I64);
    assert_eq!(add_fn.effects, EffectMask::EMPTY);
    assert_eq!(
        add_fn.body,
        vec![IrStmt::Expr(IrExpr::CapCall {
            cap: CapabilityId::new("calc::add"),
            args: vec![IrExpr::Var("a".to_string()), IrExpr::Var("b".to_string())],
        })]
    );

    // Canonical IR digest is strictly deterministic
    assert_eq!(ir_digest(&mod1), ir_digest(&mod2));
}

#[test]
fn sim_host_executes_lowered_direct_proxy_and_records_replay_trace() {
    let compose_mod = compile_calc_direct_module("sim_exec");
    let provider_mod = build_calc_provider(EffectMask::EMPTY);

    let mut host = SimHost::new("compose", &compose_mod.name, 42, FaultProfile::none());
    host.mount_direct_module("calc", provider_mod);

    let result = eval_fn_with_host(
        &compose_mod,
        "cli__add",
        vec![IrValue::I64(19), IrValue::I64(23)],
        &EvalConfig::default(),
        &mut host,
    )
    .expect("cli__add executes through SimHost");

    assert_eq!(result, IrValue::I64(42));
    assert_eq!(host.trace.events.len(), 1);
    let ev = &host.trace.events[0];
    assert_eq!(ev.kind, "direct_cap");
    assert_eq!(ev.target, "calc::add");
    assert_eq!(ev.args, vec!["19i64".to_string(), "23i64".to_string()]);
    assert_eq!(ev.outcome, "ok:42i64");
    assert_eq!(ev.fault, None);
}

#[test]
fn sim_host_refuses_provider_exceeding_declared_effect_ceiling() {
    let compose_mod = compile_calc_direct_module("sim_ceiling");
    // Provider requires IO, while compose CapabilityDecl ceiling is EMPTY (pure)
    let io_provider_mod = build_calc_provider(EffectMask::IO);

    let mut host = SimHost::new("compose", &compose_mod.name, 99, FaultProfile::none());
    host.mount_direct_module("calc", io_provider_mod);

    let err = eval_fn_with_host(
        &compose_mod,
        "cli__add",
        vec![IrValue::I64(10), IrValue::I64(20)],
        &EvalConfig::default(),
        &mut host,
    )
    .expect_err("effect-ceiling violation must fail closed");

    match err {
        EvalError::InvalidOperation(msg) => {
            assert!(
                msg.contains("effect ceiling"),
                "expected effect ceiling diagnostic, got: {msg}"
            );
        }
        other => panic!("expected EvalError::InvalidOperation, got: {other:?}"),
    }

    assert_eq!(host.trace.events.len(), 1);
    assert_eq!(host.trace.events[0].kind, "direct_cap");
    assert_eq!(host.trace.events[0].target, "calc::add");
    assert!(host.trace.events[0].outcome.starts_with("err:"));
}

#[test]
fn run_module_sim_over_lowered_compose_module_is_deterministic() {
    let compose_mod = compile_calc_direct_module("sim_det");
    let provider_mod = build_calc_provider(EffectMask::EMPTY);

    let cfg = SimConfig {
        seed: 0x00C0_FFEE,
        steps: 32,
        eval: EvalConfig::default(),
        faults: FaultProfile::none(),
    };

    let mut host1 = SimHost::new("compose", &compose_mod.name, cfg.seed, cfg.faults.clone());
    host1.mount_direct_module("calc", provider_mod.clone());
    let report1 = run_module_sim(&compose_mod, &mut host1, &cfg);

    let mut host2 = SimHost::new("compose", &compose_mod.name, cfg.seed, cfg.faults.clone());
    host2.mount_direct_module("calc", provider_mod);
    let report2 = run_module_sim(&compose_mod, &mut host2, &cfg);

    assert!(report1.passed, "sim1 failed: {:?}", report1.failures);
    assert!(report2.passed, "sim2 failed: {:?}", report2.failures);
    assert_eq!(report1.steps_executed, 32);
    assert_eq!(report2.steps_executed, 32);
    assert_eq!(report1.trace_sha256, report2.trace_sha256);
    assert_eq!(report1.trace, report2.trace);
    // Each step records both the direct_cap invocation and the fn_call proxy event
    assert_eq!(report1.trace.events.len(), 64);
}

#[test]
fn multi_consumer_deduplicates_capability_and_unions_effects() {
    let dir = TempDir::new("multi_consumer");
    dir.write("cli_a.rbst", CLI_BASIC);
    dir.write("cli_b.rbst", CLI_BASIC);

    let compose_src = r#"
compose :multi_direct do
  shape :pair do
    field :a, :i64
    field :b, :i64
  end

  part :cli_a, dsl: :cli
  part :cli_b, dsl: :cli
  part :calc, external: true do
    operation :add, takes: :pair, gives: :i64, effects: [:pure]
  end

  output :binary do
    entry :cli_a
    connect :cli_a, to: :calc, over: :direct do
      operation :add, takes: :pair, gives: :i64, effects: [:pure]
    end
    connect :cli_b, to: :calc, over: :direct do
      operation :add, takes: :pair, gives: :i64, effects: [:pure]
    end
  end
end
"#;
    let compose_path = dir.path_str("compose.rbst");
    let (ir, mut analyzed) = compile(&compose_path, compose_src).expect("compile compose");

    // Baseline multi-consumer lowering deduplicates calc::add into one CapabilityDecl
    let base_mod = lower_direct_capabilities(&ir, &analyzed).expect("lower base");
    validate_module(&base_mod).expect("base validates without ERR_CAP_DUP");
    assert_eq!(base_mod.capabilities.len(), 1);
    assert_eq!(base_mod.capabilities[0].id, CapabilityId::new("calc::add"));
    assert_eq!(base_mod.capabilities[0].effects, EffectMask::EMPTY);
    assert_eq!(base_mod.functions.len(), 2);
    assert!(base_mod.functions.iter().any(|f| f.name == "cli_a__add"));
    assert!(base_mod.functions.iter().any(|f| f.name == "cli_b__add"));

    // Wider effect mask on a duplicate consumer link unions onto the shared capability
    // and keeps all proxy functions effect-consistent under validate_module
    analyzed.links[1].operations[0].effect_mask = EffectMask::IO;
    let unioned = lower_direct_capabilities(&ir, &analyzed).expect("lower unioned");
    validate_module(&unioned).expect("unioned validates cleanly");
    assert_eq!(unioned.capabilities.len(), 1);
    assert_eq!(unioned.capabilities[0].effects, EffectMask::IO);
    assert!(unioned.functions.iter().all(|f| f.effects == EffectMask::IO));
}
