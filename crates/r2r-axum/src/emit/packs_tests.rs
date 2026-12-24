use crate::compile;
use crate::emit::files as emit_files;
use crate::reflect::build_reflection;

#[test]
fn happy_path_multi_pack_dag_services_organizer_and_mount() {
    let src = r#"
application "sokuryu_shop" do
  pack :accounts do
    owns_tables [:accounts]
    exports [:LookupAccount]

    service :LookupAccount do
      input :account_id, :i64
      output :string
      call do
        fail! :invalid_account, "account_id must be positive" if account_id <= 0
        "acct-#{account_id}"
      end
    end
  end

  pack :billing do
    owns_tables [:invoices]
    depends_on [:accounts]
    exports [:CreateInvoice, :CheckoutFlow]

    service :CreateInvoice do
      input :account_id, :i64
      input :amount_cents, :i64
      output :string
      call do
        fail! :invalid_amount, "amount must be positive" if amount_cents <= 0
        acct = call_service :LookupAccount, account_id: account_id
        "inv-#{acct}-#{amount_cents}"
      end
    end

    interactor :ChargeCard do
      input :invoice_id, :string
      input :amount_cents, :i64
      output :string
      call do
        "charged-#{invoice_id}-#{amount_cents}"
      end
    end

    organizer :CheckoutFlow do
      input :account_id, :i64
      input :amount_cents, :i64
      output :string
      transactional true
      step :CreateInvoice
      step :ChargeCard
    end

    get "/health" do
      text "billing ok"
    end

    post "/checkout" do
      res = call_service :CheckoutFlow, account_id: 7, amount_cents: 1500
      json({ status: "ok", receipt: res })
    end
  end

  mount :billing, at: "/billing"

  post "/quick" do
    CreateInvoice.call(account_id: 42, amount_cents: 900)
  end
end
"#;
    let ir = compile("app.rbst", src).expect("multi-pack DAG should compile");
    assert_eq!(ir.packs_cfg.packs.len(), 2);
    assert_eq!(ir.packs_cfg.services.len(), 4);
    assert!(ir.routes.iter().any(|r| r.path == "/billing/health"));
    assert!(ir.routes.iter().any(|r| r.path == "/billing/checkout"));
    assert!(ir.routes.iter().any(|r| r.path == "/quick"));

    let files = emit_files(&ir);
    let services_rs = files.get("src/services.rs").expect("services.rs should be emitted");
    let main_rs = files.get("src/main.rs").expect("main.rs should be emitted");
    let routes_rs = files.get("src/routes.rs").expect("routes.rs should be emitted");

    assert!(main_rs.contains("mod services;"));
    assert!(services_rs.contains("pub struct ServiceError"));
    assert!(services_rs.contains("if input.account_id <= 0i64 {"));
    assert!(!services_rs.contains("if (input.account_id <= 0i64)"));
    assert!(services_rs.contains("pub struct CreateInvoiceInput"));
    assert!(services_rs.contains("pub async fn create_invoice(state: &AppState, input: CreateInvoiceInput) -> Result<String, ServiceError>"));
    assert!(services_rs.contains("pub async fn charge_card(_state: &AppState, input: ChargeCardInput) -> Result<String, ServiceError>"));
    assert!(services_rs.contains("pub async fn checkout_flow(state: &AppState, input: CheckoutFlowInput) -> Result<String, ServiceError>"));
    assert!(services_rs.contains("Transactional organizer boundary"));
    assert!(services_rs.contains("create_invoice(state, CreateInvoiceInput {"));
    assert!(services_rs.contains("charge_card(state, ChargeCardInput {"));
    assert!(routes_rs.contains("crate::services::checkout_flow"));
    assert!(routes_rs.contains("crate::services::create_invoice"));

    let refl = build_reflection(&ir);
    assert!(refl.types.iter().any(|t| t.kind == "pack" && t.name == "billing"));
    assert!(refl.types.iter().any(|t| t.kind == "service_input" && t.name == "CreateInvoiceInput"));
    assert!(refl.helpers.iter().any(|h| h.name == "organizer::billing::CheckoutFlow"));
}

#[test]
fn plain_app_without_services_omits_services_module() {
    let src = r#"
application "plain" do
  get "/ping" do
    text "pong"
  end
end
"#;
    let ir = compile("plain.rbst", src).expect("plain app should compile");
    let files = emit_files(&ir);
    assert!(!files.contains_key("src/services.rs"));
    assert!(!files["src/main.rs"].contains("mod services;"));
}

#[test]
fn mount_attaches_and_propagates_auth_pack_guards() {
    let src = r#"
application "auth_packs" do
  auth do
    scope :billing_read, bit: 0
    scope :billing_write, bit: 1
  end

  pack :billing do
    get "/invoices" do
      text "list"
    end
    post "/invoices", require_scope: :billing_write do
      text "created"
    end
  end

  mount :billing, at: "/billing", require_auth: true, scope: :billing_read
end
"#;
    let ir = compile("auth_packs.rbst", src).expect("mounted auth pack should compile");
    let get_r = ir.routes.iter().find(|r| r.path == "/billing/invoices" && r.method.as_upper() == "GET").unwrap();
    assert!(get_r.auth_guard.require_auth);
    assert_eq!(get_r.auth_guard.pack.as_deref(), Some("billing"));
    assert!(get_r.auth_guard.required_scopes.contains(&"billing_read".to_string()));

    let post_r = ir.routes.iter().find(|r| r.path == "/billing/invoices" && r.method.as_upper() == "POST").unwrap();
    assert_eq!(post_r.auth_guard.pack.as_deref(), Some("billing"));
    assert!(post_r.auth_guard.required_scopes.contains(&"billing_write".to_string()));
}

#[test]
fn refuses_circular_pack_depends_on() {
    let src = r#"
application "cyclic" do
  pack :alpha do
    depends_on [:beta]
  end
  pack :beta do
    depends_on [:alpha]
  end
end
"#;
    let err = compile("cyclic.rbst", src).expect_err("pack cycle must be refused");
    assert!(err.to_string().contains("PACK_CYCLE"), "unexpected error: {err}");
}

#[test]
fn refuses_duplicate_owns_tables() {
    let src = r#"
application "dup_tables" do
  pack :accounts do
    owns_tables [:users]
  end
  pack :billing do
    owns_tables [:users]
  end
end
"#;
    let err = compile("dup_tables.rbst", src).expect_err("duplicate owns_tables must be refused");
    assert!(err.to_string().contains("PACK_TABLE_CONFLICT"), "unexpected error: {err}");
}

#[test]
fn refuses_private_service_from_other_pack_and_root() {
    let cross_pack = r#"
application "priv_svc" do
  pack :accounts do
    service :SecretHelper do
      output :string
      call do
        "secret"
      end
    end
  end
  pack :billing do
    depends_on [:accounts]
    get "/leak" do
      call_service :SecretHelper
    end
  end
end
"#;
    let err = compile("priv_svc.rbst", cross_pack).expect_err("private cross-pack call must fail");
    assert!(err.to_string().contains("PACK_PRIVATE_SYMBOL"), "unexpected error: {err}");

    let from_root = r#"
application "priv_root" do
  pack :accounts do
    service :SecretHelper do
      output :string
      call do
        "secret"
      end
    end
  end
  get "/leak" do
    call_service :SecretHelper
  end
end
"#;
    let err2 = compile("priv_root.rbst", from_root).expect_err("private root call must fail");
    assert!(err2.to_string().contains("PACK_PRIVATE_SYMBOL"), "unexpected error: {err2}");
}

#[test]
fn refuses_exported_service_without_depends_on() {
    let src = r#"
application "missing_dep" do
  pack :accounts do
    exports [:LookupAccount]
    service :LookupAccount do
      output :string
      call do
        "ok"
      end
    end
  end
  pack :billing do
    get "/check" do
      call_service :LookupAccount
    end
  end
end
"#;
    let err = compile("missing_dep.rbst", src).expect_err("missing depends_on must fail");
    assert!(err.to_string().contains("PACK_DEP_MISSING"), "unexpected error: {err}");
}

#[test]
fn refuses_cross_pack_table_writes_via_model_create_and_raw_sql_execute() {
    let model_write = r#"
application "bad_write" do
  database :sqlite, ":memory:"
  table :accounts do
    column :id, :i64, primary_key: true
    column :name, :string
  end

  pack :accounts do
    owns_tables [:accounts]
    exports [:Account]
    model :Account, table: :accounts
  end

  pack :billing do
    depends_on [:accounts]
    post "/mutate" do
      Account.create(name: "hacked")
    end
  end
end
"#;
    let err = compile("bad_write.rbst", model_write).expect_err("Model.create across pack must fail");
    assert!(err.to_string().contains("PACK_TABLE_WRITE_DENIED"), "unexpected error: {err}");

    let sql_write = r#"
application "bad_sql_write" do
  database :sqlite, ":memory:"
  table :accounts do
    column :id, :i64, primary_key: true
    column :name, :string
  end

  pack :accounts do
    owns_tables [:accounts]
    exports [:accounts]
  end

  pack :billing do
    depends_on [:accounts]
    execute :insert_acct, sql: "INSERT INTO accounts (name) VALUES (?)" do
      arg :name, :string
    end
  end
end
"#;
    let err2 = compile("bad_sql_write.rbst", sql_write).expect_err("raw SQL INSERT across pack must fail");
    assert!(err2.to_string().contains("PACK_TABLE_WRITE_DENIED"), "unexpected error: {err2}");
}

#[test]
fn cross_pack_model_find_refused_when_private_and_allowed_when_exported() {
    let private_read = r#"
application "priv_read" do
  database :sqlite, ":memory:"
  table :accounts do
    column :id, :i64, primary_key: true
    column :name, :string
  end

  pack :accounts do
    owns_tables [:accounts]
    model :Account, table: :accounts
  end

  pack :billing do
    depends_on [:accounts]
    get "/acct/:id" do
      acct = Account.find(params[:id])
      json({ ok: true })
    end
  end
end
"#;
    let err = compile("priv_read.rbst", private_read).expect_err("private Model.find must fail");
    assert!(err.to_string().contains("PACK_PRIVATE_SYMBOL"), "unexpected error: {err}");

    let exported_read = r#"
application "pub_read" do
  database :sqlite, ":memory:"
  table :accounts do
    column :id, :i64, primary_key: true
    column :name, :string
  end

  pack :accounts do
    owns_tables [:accounts]
    exports [:Account]
    model :Account, table: :accounts
  end

  pack :billing do
    depends_on [:accounts]
    get "/acct/:id" do
      acct = Account.find(params[:id])
      json({ id: acct.id })
    end
  end
end
"#;
    compile("pub_read.rbst", exported_read).expect("exported Model.find with depends_on should compile");
}

#[test]
fn multifile_use_dsl_packs_inferred_from_path() {
    let dir = std::env::temp_dir().join(format!("r2r_axum_packs_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("packs/accounts/services")).unwrap();
    std::fs::create_dir_all(dir.join("packs/billing/services")).unwrap();

    std::fs::write(
        dir.join("packs/accounts/pack.rbst"),
        "pack :accounts do
  owns_tables [:accounts]
  exports [:PublicAcct]
end
",
    ).unwrap();
    std::fs::write(
        dir.join("packs/accounts/services/acct.rbst"),
        r#"fragment dsl: :web do
  service :PublicAcct do
    output :string
    call do
      "ok"
    end
  end
  service :PrivateAcct do
    output :string
    call do
      "nope"
    end
  end
end
"#,
    ).unwrap();
    std::fs::write(
        dir.join("packs/billing/pack.rbst"),
        "pack :billing do
  depends_on [:accounts]
end
",
    ).unwrap();
    std::fs::write(
        dir.join("packs/billing/services/bill.rbst"),
        "fragment dsl: :web do
  service :RunBill do
    output :string
    call do
      call_service :PrivateAcct
    end
  end
end
",
    ).unwrap();

    let app_path = dir.join("app.rbst");
    let app_src = r#"
application "multi_file_packs" do
  use_dsl "packs/accounts/pack.rbst"
  use_dsl "packs/accounts/services/acct.rbst"
  use_dsl "packs/billing/pack.rbst"
  use_dsl "packs/billing/services/bill.rbst"
end
"#;
    std::fs::write(&app_path, app_src).unwrap();
    let err = compile(&app_path.to_string_lossy(), app_src)
        .expect_err("cross-file private service call must be refused");
    assert!(err.to_string().contains("PACK_PRIVATE_SYMBOL"), "unexpected error: {err}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn service_body_with_owned_db_execute_emits_typed_db_call() {
    let src = r#"
application "svc_db" do
  database :sqlite, ":memory:"
  table :invoices do
    column :id, :i64, primary_key: true
    column :amount_cents, :i64
  end

  pack :billing do
    owns_tables [:invoices]
    exports [:CreateInvoice]

    execute :insert_invoice, args: { amount_cents: :i64 }, sql: "INSERT INTO invoices (amount_cents) VALUES (:amount_cents)"

    service :CreateInvoice do
      input :amount_cents, :i64
      output :i64
      call do
        db.insert_invoice(amount_cents: amount_cents)
      end
    end
  end

  post "/invoices" do
    call_service :CreateInvoice, amount_cents: 2500
  end
end
"#;
    let ir = compile("svc_db.rbst", src).expect("service with owned db execute should compile");
    let files = emit_files(&ir);
    let services_rs = files.get("src/services.rs").expect("services.rs should be emitted");
    assert!(services_rs.contains("pub struct AppState {
    pub db: std::sync::Arc<crate::db::DbHandle>,
}"));
    assert!(services_rs.contains("crate::db::insert_invoice(&state.db, &crate::db::InsertInvoiceParams { amount_cents: input.amount_cents }).await"));
    assert!(files["src/routes.rs"].contains("crate::services::AppState::new(db.clone())"));
}

#[test]
fn strip_outer_parens_handles_single_nested_and_multi_group_safely() {
    use crate::emit::services::strip_outer_parens;
    assert_eq!(strip_outer_parens("(a <= 0)"), "a <= 0");
    assert_eq!(strip_outer_parens("((a <= 0))"), "a <= 0");
    assert_eq!(strip_outer_parens("(a <= 0) || (b > 5)"), "(a <= 0) || (b > 5)");
    assert_eq!(strip_outer_parens("((a <= 0) || (b > 5))"), "(a <= 0) || (b > 5)");
    assert_eq!(strip_outer_parens("(s == \")\")"), "s == \")\"");

    let src = r#"
application "paren_check" do
  pack :ops do
    exports [:CheckPair]
    service :CheckPair do
      input :a, :i64
      input :b, :i64
      output :string
      call do
        fail! :bad_pair, "invalid" if (a <= 0) || (b > 5)
        "ok"
      end
    end
  end
end
"#;
    let ir = compile("paren_check.rbst", src).expect("paren_check should compile");
    let files = emit_files(&ir);
    let services_rs = files.get("src/services.rs").expect("services.rs should be emitted");
    assert!(services_rs.contains("if ((input.a <= 0i64)) || ((input.b > 5i64)) {") || services_rs.contains("if (input.a <= 0i64) || (input.b > 5i64) {"));
    assert!(!services_rs.contains("if ((input.a <= 0i64) || (input.b > 5i64))"));
}
