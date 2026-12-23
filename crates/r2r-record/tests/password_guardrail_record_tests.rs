//! Unit and integration tests for Stage 1A compile-time password-hashing guardrails (`r2r-record`).

use r2r_core::prism_util::ParsedFile;
use r2r_record::{
    expand_model_concerns, is_any_password_col_name, is_model_password_digest_col,
    is_password_digest_col_name, is_password_param_name, is_plaintext_password_col_name,
    model_has_redacted_password_col, model_password_digest_columns, parse_concern_call,
    parse_model_call, parse_table_call, validate_models_and_serializers, SchemaSpec, SqlIr,
};

fn parse_ir(src: &str) -> Result<SqlIr, String> {
    let parsed = ParsedFile::parse("test.rbst", src).map_err(|e| format!("{e:?}"))?;
    let calls = parsed.top_level_calls().map_err(|e| format!("{e:?}"))?;
    let mut ir = SqlIr::empty("test_pw_guardrail".into(), "0.1.0".into(), "test.rbst".into());
    for call in &calls {
        match call.name.as_str() {
            "create_table" | "table" => {
                let tbl = parse_table_call("test.rbst", src, call, &parsed.index)
                    .map_err(|e| format!("{e:?}"))?;
                ir.schema
                    .get_or_insert_with(|| SchemaSpec::empty("test.rbst"))
                    .tables
                    .push(tbl);
            }
            "concern" => ir.concerns.push(
                parse_concern_call("test.rbst", src, call, &parsed.index)
                    .map_err(|e| format!("{e:?}"))?,
            ),
            "model" => ir.models.push(
                parse_model_call("test.rbst", src, call, &parsed.index)
                    .map_err(|e| format!("{e:?}"))?,
            ),
            other => return Err(format!("unexpected {other}")),
        }
    }
    expand_model_concerns(&mut ir);
    validate_models_and_serializers("test.rbst", &ir).map_err(|e| format!("{e:?}"))?;
    Ok(ir)
}

#[test]
fn classifier_identifies_plaintext_digest_and_metadata_names() {
    let banned_plaintext = [
        "password",
        "passwd",
        "passphrase",
        "user_password",
        "smtp_password",
        "db_password",
        "raw_password",
        "plaintext_password",
        "encrypted_password",
        "old_password",
        "new_password",
        "current_password",
        "login_password",
        "admin_password",
        "master_password",
        "proxy_password",
        "confirm_password",
        "password_plain",
        "password_raw",
        "password_clear",
        "password_cleartext",
        "password_plaintext",
        "password_unhashed",
        "password_confirmation",
        "password_confirm",
        "password_1",
        "PASSWORD",
    ];
    for name in banned_plaintext {
        assert!(
            is_plaintext_password_col_name(name),
            "expected `{name}` to be classified as plaintext password"
        );
        assert!(!is_password_digest_col_name(name), "did not expect `{name}` to be digest");
        assert!(is_password_param_name(name), "expected `{name}` to be password param");
        assert!(is_any_password_col_name(name), "expected `{name}` to be any password col");
    }

    let digests = [
        "password_digest",
        "password_hash",
        "user_password_digest",
        "admin_password_hash",
        "passphrase_digest",
        "passwd_hash",
        "password_hashed",
        "PASSWORD_DIGEST",
    ];
    for name in digests {
        assert!(
            is_password_digest_col_name(name),
            "expected `{name}` to be classified as password digest"
        );
        assert!(!is_plaintext_password_col_name(name), "did not expect `{name}` to be plaintext");
        assert!(!is_password_param_name(name), "did not expect `{name}` to be password param");
        assert!(is_any_password_col_name(name), "expected `{name}` to be any password col");
    }

    let metadata = [
        "password_reset_token",
        "password_reset_sent_at",
        "password_changed_at",
        "password_updated_at",
        "password_expires_at",
        "password_attempts",
        "failed_password_attempts",
        "password_version",
        "password_algorithm",
        "password_salt",
        "password_hint",
        "require_password_change",
        "must_change_password",
        "has_password",
        "allow_password_login",
        "pwd",
        "email",
        "api_token",
    ];
    for name in metadata {
        assert!(
            !is_plaintext_password_col_name(name),
            "metadata `{name}` must not be classified as plaintext password"
        );
        assert!(
            !is_password_digest_col_name(name),
            "metadata `{name}` must not be classified as password digest"
        );
        assert!(!is_password_param_name(name), "metadata `{name}` must not be password param");
        assert!(!is_any_password_col_name(name), "metadata `{name}` must not be any password col");
    }

    assert!(!is_password_digest_col_name("password_reset_digest"));
    assert!(!is_plaintext_password_col_name("password_reset_digest"));
    assert!(!is_any_password_col_name("password_reset_digest"));
}

#[test]
fn schema_validation_rejects_unencrypted_plaintext_password_columns() {
    let cases = [
        (
            "table :users do column :password, :string end",
            "no model",
        ),
        (
            "table :users do column :password, :string end\nmodel :User, table: :users do end",
            "model without encrypts",
        ),
        (
            "table :users do column :encrypted_password, :string end\nmodel :User, table: :users do end",
            "encrypted_password without encrypts",
        ),
        (
            "table :users do column :password, :blob end\nmodel :User, table: :users do end",
            "blob plaintext",
        ),
        (
            "table :users do column :password, :text end\nmodel :User, table: :users do end",
            "text plaintext",
        ),
        (
            "table :users do column :password, :citext end\nmodel :User, table: :users do end",
            "citext plaintext",
        ),
        (
            "table :users do column :password, :json end\nmodel :User, table: :users do end",
            "json plaintext",
        ),
        (
            "table :users do column :password, :jsonb end\nmodel :User, table: :users do end",
            "jsonb plaintext",
        ),
        (
            "table :users do column :password, :array, array_of: :text end\nmodel :User, table: :users do end",
            "array plaintext",
        ),
        (
            "create_table :mail_configs do |t| t.string :smtp_password end\nmodel :MailConfig, table: :mail_configs do encrypts :smtp_password end\nmodel :ReadonlyMailConfig, table: :mail_configs do end",
            "multi-model partial encrypt bypass",
        ),
    ];

    for (src, label) in cases {
        let err = parse_ir(src).expect_err(label);
        assert!(
            err.contains("E-PASSWORD-PLAINTEXT-COL"),
            "expected E-PASSWORD-PLAINTEXT-COL for `{label}`, got: {err}"
        );
    }
}

#[test]
fn schema_validation_allows_encrypted_outbound_metadata_and_digests() {
    let outbound = r##"
create_table :mail_configs do |t|
  t.string :smtp_password, null: false
end
model :MailConfig, table: :mail_configs do
  encrypts :smtp_password
end
model :AdminMailConfig, table: :mail_configs do
  encrypts :smtp_password
end
"##;
    parse_ir(outbound).expect("outbound credential encrypted on all bound models should pass");

    let concern_encrypted = r##"
create_table :mail_configs do |t|
  t.string :smtp_password, null: false
end
concern :SmtpEncrypted do
  encrypts :smtp_password
end
model :MailConfig, table: :mail_configs do
  include :SmtpEncrypted
end
"##;
    parse_ir(concern_encrypted).expect("concern-inherited encrypts should satisfy guardrail");

    let metadata_and_digest = r##"
create_table :users do |t|
  t.string :email, null: false
  t.string :password_digest, null: false
  t.string :password_reset_token, null: true
  t.string :password_reset_digest, null: true
  t.boolean :require_password_change, null: false
  t.integer :password_attempts, null: false
  t.datetime :password_changed_at, null: true
end
model :User, table: :users do
  has_secure_password validations: false
  digests :password_reset_token, :password_reset_digest
end
"##;
    let ir = parse_ir(metadata_and_digest).expect("metadata, password_digest, and reset token digest should pass");
    let user = &ir.models[0];
    let tbl = ir.schema.as_ref().and_then(|s| s.tables.first());
    assert!(is_model_password_digest_col(user, "password_digest"));
    assert_eq!(model_password_digest_columns(user, tbl), vec!["password_digest"]);
    assert!(model_has_redacted_password_col(user, tbl));

    let hash_col = r##"
create_table :users do |t|
  t.string :password_hash, null: false
end
model :User, table: :users do end
"##;
    let ir2 = parse_ir(hash_col).expect("password_hash column should pass");
    let tbl2 = ir2.schema.as_ref().and_then(|s| s.tables.first());
    assert!(model_has_redacted_password_col(&ir2.models[0], tbl2));
    assert_eq!(model_password_digest_columns(&ir2.models[0], tbl2), vec!["password_hash"]);
}

#[test]
fn digests_rejects_all_password_and_secure_password_columns() {
    let cases = [
        (
            r##"
create_table :users do |t|
  t.string :password, null: false
end
model :User, table: :users do
  encrypts :password
  digests :password
end
"##,
            "digests :password",
        ),
        (
            r##"
create_table :users do |t|
  t.string :password_digest, null: false
end
model :User, table: :users do
  digests :password_digest
end
"##,
            "digests :password_digest",
        ),
        (
            r##"
create_table :users do |t|
  t.string :password_hash, null: false
end
model :User, table: :users do
  digests :password_hash
end
"##,
            "digests :password_hash",
        ),
        (
            r##"
create_table :users do |t|
  t.string :auth_secret_digest, null: false
end
model :User, table: :users do
  has_secure_password validations: false, column: :auth_secret_digest
  digests :auth_secret_digest
end
"##,
            "has_secure_password column + digests",
        ),
    ];

    for (src, label) in cases {
        let err = parse_ir(src).expect_err(label);
        assert!(
            err.contains("E-PASSWORD-WEAK-HASH"),
            "expected E-PASSWORD-WEAK-HASH for `{label}`, got: {err}"
        );
    }

    let custom_ir = parse_ir(r##"
create_table :users do |t|
  t.string :auth_secret_digest, null: false
end
model :User, table: :users do
  has_secure_password validations: false, column: :auth_secret_digest
end
"##).expect("custom has_secure_password column should pass without digests");
    let tbl = custom_ir.schema.as_ref().and_then(|s| s.tables.first());
    assert!(is_model_password_digest_col(&custom_ir.models[0], "auth_secret_digest"));
    assert_eq!(model_password_digest_columns(&custom_ir.models[0], tbl), vec!["auth_secret_digest"]);
    assert!(model_has_redacted_password_col(&custom_ir.models[0], tbl));
}
