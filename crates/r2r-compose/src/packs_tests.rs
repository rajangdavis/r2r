use crate::boundary::{render_boundary_lock, verify_against_lock};
use crate::{compile, emit_crate, NoopPartProvider};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(tag: &str) -> Self {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "r2r_compose_packs_{}_{}_{}",
            std::process::id(),
            tag,
            id
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(
            dir.join("api.rbst"),
            "cli \"api\" do\n  command :ping do\n    \"pong\"\n  end\nend\n",
        )
        .expect("write api.rbst");
        Self(dir)
    }

    fn compose_path(&self) -> String {
        self.0.join("compose.rbst").to_string_lossy().into_owned()
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn valid_pack_dag_boundary_lock_and_workspace_crates() {
    let dir = ScratchDir::new("happy");
    let src = r#"
compose :acme do
  packs_workspace true

  pack :accounts do
    owns_tables [:accounts]
    exports [:VerifyAccount]
    mount "/accounts"
  end

  pack :billing do
    owns_tables [:invoices]
    depends_on [:accounts]
    exports [:ChargeInvoice]
    mount "/billing"
  end

  part :api, dsl: :cli

  output :binary do
    entry :api
  end
end
"#;
    let (ir, analyzed) = compile(&dir.compose_path(), src).expect("valid pack DAG must compile");
    assert_eq!(analyzed.pack_order, vec!["accounts".to_string(), "billing".to_string()]);
    assert_eq!(analyzed.boundary_lock.packs.len(), 2);
    assert_eq!(analyzed.boundary_lock.packs[0].name, "accounts");
    assert_eq!(analyzed.boundary_lock.packs[1].name, "billing");
    assert_eq!(analyzed.boundary_lock.packs[1].depends_on, vec!["accounts"]);

    let lock_json = render_boundary_lock(&analyzed.boundary_lock);
    verify_against_lock(&analyzed.boundary_lock, &lock_json).expect("unchanged lock must verify");

    let mut drifted = analyzed.boundary_lock.clone();
    drifted.packs[1].owns_tables.push("ledgers".to_string());
    let drift_err = verify_against_lock(&drifted, &lock_json).expect_err("pack change must drift");
    assert!(drift_err.to_string().contains("E-COMPOSE-BOUNDARY-DRIFT"), "got: {drift_err}");

    let files = emit_crate(&ir, &analyzed, &NoopPartProvider).expect("emit_crate must succeed");
    let root_cargo = files.get("Cargo.toml").expect("root Cargo.toml");
    assert!(root_cargo.contains("[workspace]"), "root Cargo.toml missing [workspace]:\n{root_cargo}");
    assert!(root_cargo.contains(r#""packs/accounts""#), "missing packs/accounts member");
    assert!(root_cargo.contains(r#""packs/billing""#), "missing packs/billing member");
    assert!(root_cargo.contains("[profile.release]\nlto = \"thin\"\ncodegen-units = 1"), "root Cargo.toml missing release profile:\n{root_cargo}");
    assert!(!root_cargo.contains("panic = \"abort\""), "root Cargo.toml must not set panic=abort:\n{root_cargo}");

    let acct_cargo = files.get("packs/accounts/Cargo.toml").expect("accounts Cargo.toml");
    assert!(acct_cargo.contains(r#"name = "accounts""#));
    assert!(!acct_cargo.contains("billing"), "accounts must not depend on billing");
    assert!(!acct_cargo.contains("[profile.release]"), "member Cargo.toml must not emit [profile.release]:\n{acct_cargo}");

    let bill_cargo = files.get("packs/billing/Cargo.toml").expect("billing Cargo.toml");
    assert!(bill_cargo.contains(r#"name = "billing""#));
    assert!(bill_cargo.contains(r#"accounts = { path = "../accounts" }"#), "got:\n{bill_cargo}");
    assert!(!bill_cargo.contains("[profile.release]"), "member Cargo.toml must not emit [profile.release]:\n{bill_cargo}");

    let bill_lib = files.get("packs/billing/src/lib.rs").expect("billing lib.rs");
    assert!(bill_lib.contains("#![forbid(unsafe_code)]"));
    assert!(bill_lib.contains(r#"pub const PACK_NAME: &str = "billing";"#));
    assert!(bill_lib.contains(r#"pub const OWNS_TABLES: &[&str] = &["invoices"];"#));
    assert!(bill_lib.contains(r#"pub const EXPORTS: &[&str] = &["ChargeInvoice"];"#));
}

#[test]
fn refuses_pack_cycle_and_table_conflict() {
    let dir = ScratchDir::new("refusals");
    let cycle_src = r#"
compose :cycle_app do
  pack :accounts do
    depends_on [:billing]
  end
  pack :billing do
    depends_on [:accounts]
  end
  part :api, dsl: :cli
  output :binary do
    entry :api
  end
end
"#;
    let err = compile(&dir.compose_path(), cycle_src).expect_err("cycle must fail");
    assert!(err.to_string().contains("PACK_CYCLE"), "got: {err}");

    let conflict_src = r#"
compose :conflict_app do
  pack :accounts do
    owns_tables [:shared_tbl]
  end
  pack :billing do
    owns_tables [:shared_tbl]
  end
  part :api, dsl: :cli
  output :binary do
    entry :api
  end
end
"#;
    let err2 = compile(&dir.compose_path(), conflict_src).expect_err("table conflict must fail");
    assert!(err2.to_string().contains("PACK_TABLE_CONFLICT"), "got: {err2}");
}
