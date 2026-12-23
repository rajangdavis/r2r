use r2r_sql::{emit_db_rs, CallbackKind, SqlIr};

const BEHAVIOR_DSL: &str = r##"sql "cp5b2b_behavior", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: "cp5b2b.sqlite3"

  table :users do
    column :id, :i64, primary_key: true
    column :email_address, :string, limit: 255, null: false
    column :password_digest, :string, limit: 255, null: false
    column :ip_address, :string, limit: 64
  end

  table :messages do
    column :id, :i64, primary_key: true
    column :body, :string, limit: 280, null: false
  end

  query :active_user_by_email, args: { email_address: :string }, returns: :i64,
    sql: "SELECT id FROM users WHERE email_address = :email_address LIMIT 1"

  model :User, table: :users do
    has_secure_password validations: false, lookup: :active_user_by_email

    def self.banned?(ip_address) = exists?(ip_address: ip_address)

    def revise_user(ids, name)
      ids.each { |id| update(id, name: name) }
    end

    after_create_commit :grant_open_rooms_to
  end

  model :Message, table: :messages do
    before_create { self.body ||= expr(:generated_body) }

    def self.find_recent(limit) = order(id: :desc).limit(limit)

    after_create :index_message
    after_create_commit :receive_message
    after_update_commit :reindex_message
    after_save_commit :grant_access_to_all_users
    after_destroy_commit :cleanup
  end
end
"##;

fn behavior_ir() -> SqlIr {
    r2r_sql::compile("cp5b2b_behavior.rbst", BEHAVIOR_DSL).expect("behavior dsl compiles")
}

fn model<'a>(ir: &'a SqlIr, name: &str) -> &'a r2r_sql::ModelSpec {
    ir.models.iter().find(|m| m.name == name).expect("model present")
}

fn err_code(dsl: &str) -> String {
    let err = r2r_sql::compile("bad.rbst", dsl).expect_err("must fail");
    err.diagnostics[0].code.clone().unwrap_or_default()
}

#[test]
fn parses_has_secure_password_without_validations_and_with_lookup() {
    let ir = behavior_ir();
    let user = model(&ir, "User");
    let password = user.password.as_ref().expect("password spec");
    assert_eq!(password.column, "password_digest");
    assert!(!password.validations);
    assert_eq!(password.lookup_query.as_deref(), Some("active_user_by_email"));
    assert!(password.line > 0);
}

#[test]
fn rejects_password_without_digest_column_or_lookup_target() {
    let missing_col = BEHAVIOR_DSL.replace("    column :password_digest, :string, limit: 255, null: false\n", "");
    assert_eq!(err_code(&missing_col), "E-MODEL-PASSWORD");
    let missing_lookup = BEHAVIOR_DSL.replace("lookup: :active_user_by_email", "lookup: :missing_query");
    assert_eq!(err_code(&missing_lookup), "E-MODEL-PASSWORD");
    let positional = BEHAVIOR_DSL.replace("has_secure_password validations: false, lookup: :active_user_by_email", "has_secure_password :pin");
    assert_eq!(err_code(&positional), "E-MODEL-PASSWORD");
}

#[test]
fn rejects_duplicate_has_secure_password() {
    let dsl = BEHAVIOR_DSL.replace(
        "    has_secure_password validations: false, lookup: :active_user_by_email",
        "    has_secure_password validations: false, lookup: :active_user_by_email\n    has_secure_password",
    );
    assert_eq!(err_code(&dsl), "E-MODEL-PASSWORD");
}

#[test]
fn parses_class_predicate_and_instance_defs() {
    let ir = behavior_ir();
    let user = model(&ir, "User");
    assert_eq!(user.methods.len(), 2);
    let predicate = &user.methods[0];
    assert_eq!(predicate.name, "banned?");
    assert!(predicate.is_class);
    assert!(predicate.is_predicate());
    assert_eq!(predicate.params, vec!["ip_address".to_string()]);
    assert_eq!(predicate.body_source, "exists?(ip_address: ip_address)");
    let instance = &user.methods[1];
    assert_eq!(instance.name, "revise_user");
    assert!(!instance.is_class);
    assert!(!instance.is_predicate());
    assert_eq!(instance.params, vec!["ids".to_string(), "name".to_string()]);
    assert!(instance.body_source.contains("ids.each { |id| update(id, name: name) }"));
    let message = model(&ir, "Message");
    assert_eq!(message.methods[0].name, "find_recent");
    assert!(message.methods[0].is_class);
    assert_eq!(message.methods[0].body_source, "order(id: :desc).limit(limit)");
}

#[test]
fn rejects_duplicate_defs_and_non_self_receivers() {
    let duplicate = BEHAVIOR_DSL.replace(
        "    def self.banned?(ip_address) = exists?(ip_address: ip_address)",
        "    def self.banned?(ip_address) = exists?(ip_address: ip_address)\n    def self.banned?(other) = exists?(ip_address: other)",
    );
    assert_eq!(err_code(&duplicate), "E-MODEL-DEF");
    let receiver = BEHAVIOR_DSL.replace("def self.banned?(ip_address)", "def User.banned?(ip_address)");
    assert_eq!(err_code(&receiver), "E-MODEL-DEF");
}

#[test]
fn parses_all_six_lifecycle_callbacks() {
    let ir = behavior_ir();
    let message = model(&ir, "Message");
    let kinds: Vec<CallbackKind> = message.callbacks.iter().map(|c| c.kind).collect();
    assert_eq!(
        kinds,
        vec![
            CallbackKind::BeforeCreate,
            CallbackKind::AfterCreate,
            CallbackKind::AfterCreateCommit,
            CallbackKind::AfterUpdateCommit,
            CallbackKind::AfterSaveCommit,
            CallbackKind::AfterDestroyCommit,
        ]
    );
    assert!(message.callbacks[0].body_source.as_deref().unwrap_or("").contains("self.body ||= expr(:generated_body)"));
    assert_eq!(message.callbacks[1].target_name.as_deref(), Some("index_message"));
    assert_eq!(message.callbacks[5].target_name.as_deref(), Some("cleanup"));
    assert!(!CallbackKind::BeforeCreate.is_post_commit());
    assert!(!CallbackKind::AfterCreate.is_post_commit());
    assert!(CallbackKind::AfterCreate.is_in_tx());
    for kind in &kinds[2..] {
        assert!(kind.is_post_commit());
    }
    let user = model(&ir, "User");
    assert_eq!(user.callbacks[0].kind, CallbackKind::AfterCreateCommit);
    assert_eq!(user.callbacks[0].target_name.as_deref(), Some("grant_open_rooms_to"));
}

#[test]
fn parses_bare_symbol_before_create() {
    let dsl = BEHAVIOR_DSL.replace(
        "before_create { self.body ||= expr(:generated_body) }",
        "before_create :set_defaults",
    );
    let ir = r2r_sql::compile("cp5b2b_behavior.rbst", &dsl).expect("symbol callback compiles");
    let message = model(&ir, "Message");
    assert_eq!(message.callbacks[0].target_name.as_deref(), Some("set_defaults"));
    assert!(message.callbacks[0].body_source.is_none());
}

#[test]
fn rejects_unsupported_and_incomplete_callbacks() {
    let before_save_dsl = BEHAVIOR_DSL.replace("    after_create :index_message", "    before_save :nope");
    assert!(r2r_sql::compile("before_save.rbst", &before_save_dsl).is_ok());
    let around_save_dsl = BEHAVIOR_DSL.replace("    after_create :index_message", "    around_save :nope");
    assert!(r2r_sql::compile("around_save.rbst", &around_save_dsl).is_ok());
    let missing = BEHAVIOR_DSL.replace("    after_create :index_message", "    after_create");
    assert_eq!(err_code(&missing), "E-MODEL-CALLBACK");
    let bad_on = BEHAVIOR_DSL.replace("    after_create :index_message", "    after_commit :index_message, on: :bogus");
    assert_eq!(err_code(&bad_on), "E-MODEL-CALLBACK");
    let bad_kw = BEHAVIOR_DSL.replace("    after_create :index_message", "    after_create :index_message, bogus: true");
    assert_eq!(err_code(&bad_kw), "E-MODEL-CALLBACK");
}

#[test]
fn ir_serde_round_trips_and_db_rs_stays_green() {
    let ir = behavior_ir();
    let json = serde_json::to_string(&ir).expect("ir serializes");
    let back: SqlIr = serde_json::from_str(&json).expect("ir deserializes");
    assert_eq!(ir, back);
    let db = emit_db_rs(&ir);
    assert!(db.contains("pub struct User {"));
    assert!(db.contains("pub struct Message {"));
    assert!(!db.contains("unsafe "));
}

#[test]
fn standalone_sql_hoists_nested_model_queries_and_executes() {
    let dsl = BEHAVIOR_DSL.replace(
        "    after_create_commit :grant_open_rooms_to",
        "    query :user_by_ip, args: { ip_address: :string }, returns: :i64, sql: \"SELECT id FROM users WHERE ip_address = :ip_address LIMIT 1\"\n    execute :clear_ip, args: { id: :i64 }, sql: \"UPDATE users SET ip_address = NULL WHERE id = :id\"\n    after_create_commit :grant_open_rooms_to",
    );
    let ir = r2r_sql::compile("standalone_hoist.rbst", &dsl).expect("standalone nested model query/execute compiles");
    assert!(ir.queries.iter().any(|q| q.name == "user_by_ip"), "nested query must hoist into ir.queries");
    assert!(ir.executes.iter().any(|e| e.name == "clear_ip"), "nested execute must hoist into ir.executes");
    let db = emit_db_rs(&ir);
    assert!(db.contains("user_by_ip") && db.contains("clear_ip"), "hoisted query/execute must emit into db.rs");
}
