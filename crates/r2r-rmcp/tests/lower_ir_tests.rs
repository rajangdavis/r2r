use std::path::Path;

use r2r_ir::{
    run_mcp_tool, validate_module, EvalConfig, FaultProfile, IrValue, SimHost, SimMcpResult,
    SimPrincipal,
};
use r2r_rmcp::lower_ir::lower_to_ir;
use r2r_rmcp::McpLoweredIr;

const GREETER: &str = r##"mcp "greeter" do
  params :EchoParams do
    field :text, :string
  end

  params :GreetParams do
    field :name, :string
  end

  tool :echo, params: :EchoParams, description: "Echo", read_only: true do
    body do |text|
      "echo: #{text}"
    end
  end

  tool :greet, params: :GreetParams, description: "Greet" do
    body do |name|
      if name == "world"
        "hello world"
      else
        "hello #{name}"
      end
    end
  end

  transport :stdio
end"##;

const SECURE: &str = r##"mcp "secure" do
  auth do
    scope :read, bit: 0
    role :admin, scopes: [:read]
  end

  params :TextParams do
    field :text, :string
  end

  tool :secure_read, params: :TextParams, description: "Authenticated", require_auth: true do
    body do |text|
      "#{text}"
    end
  end

  tool :scoped_read, params: :TextParams, description: "Scoped", require_scope: :read do
    body do |text|
      "#{text}"
    end
  end

  tool :admin_only, params: :TextParams, description: "Admin", require_role: :admin do
    body do |text|
      "#{text}"
    end
  end

  tool :packed_read, params: :TextParams, description: "Packed", pack: :ops do
    body do |text|
      "#{text}"
    end
  end

  transport :stdio
end"##;

fn execute(
    lowered: &McpLoweredIr,
    module: &str,
    fn_name: &str,
    args: Vec<IrValue>,
    principal: Option<SimPrincipal>,
) -> SimMcpResult {
    let mut host = SimHost::new("mcp", module, 7, FaultProfile::none());
    run_mcp_tool(
        &lowered.module,
        &mut host,
        fn_name,
        args,
        principal,
        &EvalConfig::default(),
    )
    .expect("tool execution succeeds")
}

#[test]
fn lowers_and_executes_echo_and_greet_with_interpolation() {
    let lowered = lower_to_ir(Path::new("greeter.rbst"), GREETER).expect("greeter lowers");
    assert_eq!(lowered.tools.len(), 2);

    let echo = lowered.tools.iter().find(|t| t.name == "echo").expect("echo meta");
    assert_eq!(echo.fn_name, "tool_echo");
    assert_eq!(echo.params, vec!["text".to_string()]);
    assert!(!echo.has_auth_guard);

    let greet = lowered.tools.iter().find(|t| t.name == "greet").expect("greet meta");
    assert_eq!(greet.fn_name, "tool_greet");
    assert_eq!(greet.params, vec!["name".to_string()]);

    assert_eq!(
        execute(&lowered, "greeter", "tool_echo", vec![IrValue::Str("hi".into())], None),
        SimMcpResult::ok("echo: hi")
    );
    assert_eq!(
        execute(&lowered, "greeter", "tool_greet", vec![IrValue::Str("world".into())], None),
        SimMcpResult::ok("hello world")
    );
    assert_eq!(
        execute(&lowered, "greeter", "tool_greet", vec![IrValue::Str("Alice".into())], None),
        SimMcpResult::ok("hello Alice")
    );
}

#[test]
fn lowering_is_deterministic_and_validates() {
    let first = lower_to_ir(Path::new("greeter.rbst"), GREETER).expect("first lowering");
    let second = lower_to_ir(Path::new("greeter.rbst"), GREETER).expect("second lowering");
    assert_eq!(first.module, second.module);
    assert_eq!(first.tools, second.tools);
    assert!(validate_module(&first.module).is_ok());
}

#[test]
fn auth_guards_deny_and_allow_as_specified() {
    let lowered = lower_to_ir(Path::new("secure.rbst"), SECURE).expect("secure lowers");
    assert_eq!(lowered.tools.len(), 4);
    assert!(lowered.tools.iter().all(|t| t.has_auth_guard));

    assert_eq!(
        execute(&lowered, "secure", "tool_secure_read", vec![IrValue::Str("payload".into())], None),
        SimMcpResult::err("unauthorized", "authentication required")
    );

    let guest = SimPrincipal::new("guest", "viewer", 0, None);
    assert_eq!(
        execute(&lowered, "secure", "tool_scoped_read", vec![IrValue::Str("payload".into())], Some(guest)),
        SimMcpResult::err("insufficient_scope", "missing required scope")
    );

    let reader = SimPrincipal::new("reader", "viewer", 1, None);
    assert_eq!(
        execute(&lowered, "secure", "tool_admin_only", vec![IrValue::Str("payload".into())], Some(reader)),
        SimMcpResult::err("forbidden", "missing required role")
    );

    let wrong_pack = SimPrincipal::new("u1", "viewer", 0, Some("other".to_string()));
    assert_eq!(
        execute(&lowered, "secure", "tool_packed_read", vec![IrValue::Str("payload".into())], Some(wrong_pack)),
        SimMcpResult::err("forbidden", "pack mismatch")
    );

    let admin = SimPrincipal::new("root", "admin", 1, Some("ops".to_string()));
    for tool in ["tool_secure_read", "tool_scoped_read", "tool_admin_only", "tool_packed_read"] {
        assert_eq!(
            execute(&lowered, "secure", tool, vec![IrValue::Str("payload".into())], Some(admin.clone())),
            SimMcpResult::ok("payload")
        );
    }
}

#[test]
fn execution_and_replay_digest_are_deterministic() {
    let lowered = lower_to_ir(Path::new("greeter.rbst"), GREETER).expect("greeter lowers");
    let run_once = || {
        let mut host = SimHost::new("mcp", "greeter", 11, FaultProfile::none());
        let cfg = EvalConfig::default();
        let mut results = Vec::new();
        for name in ["world", "Alice"] {
            results.push(
                run_mcp_tool(
                    &lowered.module,
                    &mut host,
                    "tool_greet",
                    vec![IrValue::Str(name.into())],
                    None,
                    &cfg,
                )
                .expect("greet runs"),
            );
        }
        (results, host.trace.canonical_digest().sha256)
    };
    assert_eq!(run_once(), run_once());
}
