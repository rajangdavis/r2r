//! Unit, compile-time diagnostic, concern-inheritance, and executable-oracle tests
//! for Wave R2b (`encrypts` and `generates_token_for`) in `r2r-record`.

use r2r_core::prism_util::ParsedFile;
use r2r_record::{
    emit_model_token_helpers, emit_record_r2b_runtime, emit_standalone_models_rs,
    encrypts_effective_downcase, expand_model_concerns, model_encrypts_for, model_has_encrypts,
    model_table, model_token_generator, parse_concern_call, parse_model_call, parse_table_call,
    sql_has_encrypts, sql_has_token_generators, table_to_record_fields, token_purpose_fn_suffix,
    validate_models_and_serializers, FilterOp, ModelQueryKind, ModelQuerySpec, SchemaSpec,
    SqlIr, WhereFilter,
};
use r2r_core::types::ScalarType;
use std::path::PathBuf;
use std::process::Command;

fn parse_ir(src: &str) -> Result<SqlIr, String> {
    let parsed = ParsedFile::parse("test.rbst", src).map_err(|e| format!("{e:?}"))?;
    let calls = parsed.top_level_calls().map_err(|e| format!("{e:?}"))?;
    let mut ir = SqlIr::empty("test_r2b".into(), "0.1.0".into(), "test.rbst".into());
    for call in &calls {
        match call.name.as_str() {
            "create_table" => {
                let tbl = parse_table_call("test.rbst", src, call, &parsed.index).map_err(|e| format!("{e:?}"))?;
                ir.schema.get_or_insert_with(|| SchemaSpec::empty("test.rbst")).tables.push(tbl);
            }
            "concern" => ir.concerns.push(parse_concern_call("test.rbst", src, call, &parsed.index).map_err(|e| format!("{e:?}"))?),
            "model" => ir.models.push(parse_model_call("test.rbst", src, call, &parsed.index).map_err(|e| format!("{e:?}"))?),
            other => return Err(format!("unexpected {other}")),
        }
    }
    expand_model_concerns(&mut ir);
    validate_models_and_serializers("test.rbst", &ir).map_err(|e| format!("{e:?}"))?;
    Ok(ir)
}

fn base_users_table() -> &'static str {
    r##"
create_table :users do |t|
  t.string :ssn, null: false
  t.string :email, null: false
  t.string :phone, null: true
  t.string :alias_email, null: true
  t.string :legacy_note, null: true
  t.string :password_digest, null: true
  t.integer :age, null: false
  t.boolean :active, null: false
  t.integer :updated_at, null: false
end
"##
}

#[test]
fn encrypts_parsing_and_helpers_succeed() {
    let src = format!(
        "{}\n{}",
        base_users_table(),
        r##"
model :User, table: :users do
  encrypts :ssn
  encrypts :email, :phone, deterministic: true, downcase: true
  encrypts :alias_email, deterministic: true, ignore_case: true
  encrypts :legacy_note, support_unencrypted_data: true
end
"##
    );
    let ir = parse_ir(&src).expect("valid encrypts DSL");
    assert!(sql_has_encrypts(&ir));
    assert!(!sql_has_token_generators(&ir));
    let user = &ir.models[0];
    assert!(model_has_encrypts(user));
    let ssn = model_encrypts_for(user, "ssn").unwrap();
    assert!(!ssn.deterministic && !encrypts_effective_downcase(ssn));
    let email = model_encrypts_for(user, "email").unwrap();
    assert!(email.deterministic && encrypts_effective_downcase(email));
    let alias = model_encrypts_for(user, "alias_email").unwrap();
    assert!(alias.deterministic && alias.ignore_case && encrypts_effective_downcase(alias));
    let legacy = model_encrypts_for(user, "legacy_note").unwrap();
    assert!(legacy.support_unencrypted_data);
}

#[test]
fn encrypts_negative_diagnostics_matrix() {
    let cases = [
        ("model :User, table: :users do encrypts :alias_email, ignore_case: true end", "E-MODEL-ENCRYPTS-OPT"),
        ("model :User, table: :users do encrypts :ssn, bogus: true end", "E-MODEL-ENCRYPTS-OPT"),
        ("model :User, table: :users do encrypts :ssn, deterministic: 123 end", "E-MODEL-ENCRYPTS-OPT"),
        ("model :User, table: :users do encrypts :ssn do 1 end end", "E-MODEL-ENCRYPTS-OPT"),
        ("model :User, table: :users do encrypts end", "E-MODEL-ENCRYPTS-COL"),
        ("model :User, table: :users do encrypts :missing_col end", "E-MODEL-ENCRYPTS-COL"),
        ("model :User, table: :users do encrypts :id end", "E-MODEL-ENCRYPTS-PK"),
        ("model :User, table: :users do encrypts :age end", "E-MODEL-ENCRYPTS-TYPE"),
        ("model :User, table: :users do encrypts :active end", "E-MODEL-ENCRYPTS-TYPE"),
        ("model :User, table: :users do encrypts :ssn, :ssn end", "E-MODEL-ENCRYPTS-DUP"),
        ("model :User, table: :users do encrypts :ssn; encrypts :ssn end", "E-MODEL-ENCRYPTS-DUP"),
    ];
    for (model_src, expected_code) in cases {
        let full = format!("{}\n{model_src}", base_users_table());
        let err = parse_ir(&full).unwrap_err();
        assert!(err.contains(expected_code), "expected {expected_code} for `{model_src}`, got: {err}");
    }
}

#[test]
fn encrypts_query_guardrail_enforces_deterministic_and_equality() {
    let dsl = format!(
        "{}\n{}",
        base_users_table(),
        r##"
model :User, table: :users do
  encrypts :ssn
  encrypts :email, deterministic: true, downcase: true
end
"##
    );
    let base_ir = parse_ir(&dsl).expect("base IR valid");

    let make_query_ir = |col: &str, op: FilterOp, alias: Option<&str>| {
        let mut ir = base_ir.clone();
        ir.model_queries.push(ModelQuerySpec {
            fn_name: "find_user".into(),
            model: "User".into(),
            kind: ModelQueryKind::List {
                filters: vec![WhereFilter {
                    column: col.into(),
                    op,
                    param_name: "v".into(),
                    ty: ScalarType::String,
                    table_alias: alias.map(str::to_string),
                    negated: false,
                }],
                joins: vec![],
                distinct: false,
                order: vec![],
                has_limit: false,
                has_offset: false,
                reverse_rows: false,
                eager_load: None,
            },
            line: 10,
        });
        ir
    };

    let non_det_err = validate_models_and_serializers("test.rbst", &make_query_ir("ssn", FilterOp::Eq, None)).unwrap_err();
    assert!(format!("{non_det_err:?}").contains("E-MODEL-ENCRYPTS-QUERY"));

    let like_err = validate_models_and_serializers("test.rbst", &make_query_ir("email", FilterOp::Like, None)).unwrap_err();
    assert!(format!("{like_err:?}").contains("E-MODEL-ENCRYPTS-QUERY"));

    let gt_err = validate_models_and_serializers("test.rbst", &make_query_ir("email", FilterOp::Gt, None)).unwrap_err();
    assert!(format!("{gt_err:?}").contains("E-MODEL-ENCRYPTS-QUERY"));

    for bad_op in [FilterOp::InIds, FilterOp::LiteralEq] {
        let err = validate_models_and_serializers("test.rbst", &make_query_ir("email", bad_op, None)).unwrap_err();
        assert!(format!("{err:?}").contains("E-MODEL-ENCRYPTS-QUERY"), "expected {bad_op:?} rejected, got {err:?}");
    }
    for ok_op in [FilterOp::Eq, FilterOp::Ne, FilterOp::IsNull, FilterOp::IsNotNull] {
        validate_models_and_serializers("test.rbst", &make_query_ir("email", ok_op, None))
            .unwrap_or_else(|e| panic!("expected {ok_op:?} on deterministic encrypted column to pass, got {e:?}"));
    }
}

#[test]
fn generates_token_for_parsing_durations_blocks_and_negatives() {
    let src = format!(
        "{}\n{}",
        base_users_table(),
        r##"
model :User, table: :users do
  generates_token_for :password_reset, expires_in: 15.minutes do
    password_digest&.last(10)
  end
  generates_token_for(:email_confirmation, expires_in: 2.hours) { |u| [u.email, u.updated_at] }
  generates_token_for :daily_digest, expires_in: 1.day
  generates_token_for :weekly_link, expires_in: 1.week
  generates_token_for :short_pin, expires_in: 30.seconds
  generates_token_for :raw_secs, expires_in: 45
  generates_token_for :forever, expires_in: nil
  generates_token_for :api_key
end
"##
    );
    let ir = parse_ir(&src).expect("valid token generators");
    assert!(!sql_has_encrypts(&ir));
    assert!(sql_has_token_generators(&ir));
    let user = &ir.models[0];
    assert_eq!(model_token_generator(user, "password_reset").unwrap().expires_in_secs, Some(900));
    assert_eq!(model_token_generator(user, "password_reset").unwrap().state_columns, vec!["password_digest"]);
    let ec = model_token_generator(user, "email_confirmation").unwrap();
    assert_eq!(ec.expires_in_secs, Some(7200));
    assert_eq!(ec.state_columns, vec!["email", "updated_at"]);
    assert_eq!(ec.block_param.as_deref(), Some("u"));
    assert_eq!(model_token_generator(user, "daily_digest").unwrap().expires_in_secs, Some(86400));
    assert_eq!(model_token_generator(user, "weekly_link").unwrap().expires_in_secs, Some(604800));
    assert_eq!(model_token_generator(user, "short_pin").unwrap().expires_in_secs, Some(30));
    assert_eq!(model_token_generator(user, "raw_secs").unwrap().expires_in_secs, Some(45));
    assert_eq!(model_token_generator(user, "forever").unwrap().expires_in_secs, None);
    assert_eq!(model_token_generator(user, "api_key").unwrap().expires_in_secs, None);
    assert_eq!(token_purpose_fn_suffix("password-reset"), "password_reset");

    let bad_cases = [
        ("model :User, table: :users do generates_token_for :a; generates_token_for :a end", "E-MODEL-TOKEN-DUP"),
        ("model :User, table: :users do generates_token_for :bad do missing_col end end", "E-MODEL-TOKEN-COL"),
        ("model :User, table: :users do generates_token_for :bad, expires_in: 0 end", "E-MODEL-TOKEN-EXPIRY"),
        ("model :User, table: :users do generates_token_for :bad, expires_in: -5 end", "E-MODEL-TOKEN-EXPIRY"),
        ("model :User, table: :users do generates_token_for :bad, expires_in: 2.years end", "E-MODEL-TOKEN-EXPIRY"),
        ("model :User, table: :users do generates_token_for end", "E-MODEL-TOKEN-PURPOSE"),
        ("model :User, table: :users do generates_token_for :BadName end", "E-MODEL-TOKEN-PURPOSE"),
        ("model :User, table: :users do generates_token_for :a, :b end", "E-MODEL-TOKEN-PURPOSE"),
        ("model :User, table: :users do generates_token_for :a, bogus: 1 end", "E-MODEL-TOKEN-OPT"),
        ("model :User, table: :users do generates_token_for :a do |x, y| x end end", "E-MODEL-TOKEN-BLOCK"),
        ("model :User, table: :users do generates_token_for :a do end end", "E-MODEL-TOKEN-BLOCK"),
    ];
    for (model_src, code) in bad_cases {
        let full = format!("{}\n{model_src}", base_users_table());
        let err = parse_ir(&full).unwrap_err();
        assert!(err.contains(code), "expected {code} for `{model_src}`, got: {err}");
    }
}

#[test]
fn concern_inheritance_expands_encrypts_and_token_generators() {
    let src = format!(
        "{}\n{}",
        base_users_table(),
        r##"
concern :Authenticatable do
  encrypts :email, deterministic: true, downcase: true
  generates_token_for :password_reset, expires_in: 15.minutes do
    password_digest&.last(10)
  end
end
model :User, table: :users do
  include :Authenticatable
end
"##
    );
    let ir = parse_ir(&src).expect("concern expansion valid");
    let user = &ir.models[0];
    assert!(model_encrypts_for(user, "email").is_some());
    assert!(model_token_generator(user, "password_reset").is_some());
}

#[test]
fn codegen_zero_overhead_when_unused_and_runtime_oracle() {
    let plain_dsl = format!("{}\nmodel :User, table: :users do end", base_users_table());
    let plain_ir = parse_ir(&plain_dsl).unwrap();
    let mut plain_out = String::new();
    emit_record_r2b_runtime(&plain_ir, &mut plain_out);
    let plain_fields = table_to_record_fields(model_table(&plain_ir.models[0], plain_ir.schema.as_ref()).unwrap());
    emit_model_token_helpers(&plain_ir.models[0], &plain_fields, &mut plain_out);
    assert!(plain_out.is_empty(), "expected zero codegen when unused, got: {plain_out}");

    let oracle_dsl = format!(
        "{}\n{}",
        base_users_table(),
        r##"
model :User, table: :users do
  encrypts :ssn
  encrypts :email, deterministic: true, downcase: true
  encrypts :legacy_note, support_unencrypted_data: true
  generates_token_for :password_reset, expires_in: 15.minutes do
    password_digest&.last(10)
  end
  generates_token_for :email_confirmation do |u|
    [u.email, u.updated_at]
  end
  generates_token_for :interp_tok do
    "#{email}:#{updated_at}"
  end
  generates_token_for :api_key
end
create_table :uuid_accounts, id: false do |t|
  t.string :id, primary_key: true, null: false
  t.string :email, null: false
end
model :UuidAccount, table: :uuid_accounts do
  generates_token_for :invite, expires_in: 1.hour do email end
end
"##
    );
    let ir = parse_ir(&oracle_dsl).expect("oracle DSL valid");
    let mut generated = emit_standalone_models_rs(&ir);
    emit_record_r2b_runtime(&ir, &mut generated);
    for m in &ir.models {
        let fields = table_to_record_fields(model_table(m, ir.schema.as_ref()).unwrap());
        emit_model_token_helpers(m, &fields, &mut generated);
    }
    assert!(!generated.contains(concat!("r", "rails")) && !generated.contains(concat!("R", "Record")));
    assert!(generated.contains("pub mod record_crypto"));
    assert!(generated.contains("pub fn generate_token_for_password_reset"));
    assert!(generated.contains("subtle::ConstantTimeEq"));
    assert!(generated.contains("zeroize::Zeroizing"));
    assert!(!generated.contains("black_box(diff)"));
    let generated = generated.replacen("static KEYS:", "pub static KEYS:", 1);

    let main_rs = r##"mod models;
use models::{record_crypto, User, UuidAccount};

fn main() {
    assert!(record_crypto::init_encryption_keys(b"too-short", None, &[]).is_err());
    let key_a = b"0123456789abcdef0123456789abcdef";
    let key_b = b"fedcba9876543210fedcba9876543210";
    record_crypto::init_encryption_keys(key_a, None, &[]).unwrap();

    let c1 = record_crypto::encrypt_field("users", "ssn", "123-45-6789", false, false).unwrap();
    let c2 = record_crypto::encrypt_field("users", "ssn", "123-45-6789", false, false).unwrap();
    assert!(c1.starts_with("sokuryuenc1:"));
    assert_ne!(c1, c2);
    assert_eq!(record_crypto::decrypt_field("users", "ssn", &c1, false, false).unwrap(), "123-45-6789");
    assert!(record_crypto::decrypt_field("users", "other_col", &c1, false, false).is_err());

    let d1 = record_crypto::encrypt_field("users", "email", "Alice@Example.COM", true, true).unwrap();
    let d2 = record_crypto::encrypt_field("users", "email", "alice@example.com", true, true).unwrap();
    assert_eq!(d1, d2);
    assert_eq!(record_crypto::decrypt_field("users", "email", &d1, true, false).unwrap(), "alice@example.com");

    assert_eq!(record_crypto::decrypt_field("users", "legacy_note", "plain-legacy", false, true).unwrap(), "plain-legacy");
    assert!(record_crypto::decrypt_field("users", "ssn", "plain-legacy", false, false).is_err());
    assert_eq!(record_crypto::encrypt_field_opt("users", "ssn", None, false, false).unwrap(), None);
    assert_eq!(record_crypto::decrypt_field_opt("users", "ssn", None, false, false).unwrap(), None);

    record_crypto::init_encryption_keys(key_b, None, &[key_a.to_vec()]).unwrap();
    assert_eq!(record_crypto::decrypt_field("users", "ssn", &c1, false, false).unwrap(), "123-45-6789");
    assert_eq!(record_crypto::decrypt_field("users", "email", &d1, true, false).unwrap(), "alice@example.com");

    let mut u = User {
        id: 42,
        ssn: "123".into(),
        email: "alice@example.com".into(),
        phone: None,
        alias_email: None,
        legacy_note: None,
        password_digest: Some("prefix_0123456789".into()),
        age: 30,
        active: true,
        updated_at: 1700000000,
    };
    assert_eq!(u.token_state_password_reset(), "0123456789");
    assert_eq!(u.token_state_email_confirmation(), "alice@example.com\x1f1700000000");
    assert_eq!(u.token_state_interp_tok(), "alice@example.com:1700000000");
    assert_eq!(u.token_state_api_key(), "");

    let secret = b"super-secret-signing-key-material";
    let tok = u.generate_token_for_password_reset(secret).unwrap();
    assert!(tok.starts_with("sokuryutok1."));
    let (vid, st) = User::verify_token_for_password_reset(secret, &tok).unwrap();
    assert_eq!(vid, 42);
    assert!(u.token_state_matches_password_reset(&st));
    assert!(User::verify_token_for_email_confirmation(secret, &tok).is_none());
    assert!(User::verify_token_for_password_reset(b"wrong-secret", &tok).is_none());

    u.password_digest = Some("prefix_CHANGED_XYZ".into());
    assert!(!u.token_state_matches_password_reset(&st));

    let expired = record_crypto::sign_model_token(secret, "User", "password_reset", 42, "s", Some(-10)).unwrap();
    assert!(User::verify_token_for_password_reset(secret, &expired).is_none());
    let missing_exp = record_crypto::sign_model_token(secret, "User", "password_reset", 42, "0123456789", None).unwrap();
    assert!(User::verify_token_for_password_reset(secret, &missing_exp).is_none());

    let acct = UuidAccount { id: "550e8400-e29b-41d4-a716-446655440000".into(), email: "u@example.com".into() };
    let atok = acct.generate_token_for_invite(secret).unwrap();
    let (aid, ast) = UuidAccount::verify_token_for_invite(secret, &atok).unwrap();
    assert_eq!(aid, "550e8400-e29b-41d4-a716-446655440000");
    assert!(acct.token_state_matches_invite(&ast));

    let exp_st = record_crypto::sha256_hex_prefix("state_val");
    assert!(record_crypto::verify_token_state("state_val", &exp_st));
    let mut bad_char = exp_st.clone();
    let replacement = if bad_char.ends_with('0') { '1' } else { '0' };
    bad_char.pop();
    bad_char.push(replacement);
    assert!(!record_crypto::verify_token_state("state_val", &bad_char));
    assert!(!record_crypto::verify_token_state("state_val", "deadbeef"));
    assert!(!record_crypto::verify_token_state("state_val", &format!("{exp_st}00")));
    assert!(!record_crypto::verify_token_state("state_val", ""));

    let guard = record_crypto::KEYS.get().unwrap().read().unwrap();
    let dbg = format!("{:?}", guard.as_ref().unwrap());
    assert!(dbg.contains("RecordEncryptionKeys"));
    assert_eq!(dbg.matches("[REDACTED]").count(), 5);
    assert!(!dbg.contains(", 0,"));
}
"##;

    let dir = std::env::temp_dir().join(format!("r2r_record_r2b_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r2r_record_r2b_oracle"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"
ring = "0.17"
subtle = "2"
zeroize = "1"
base64 = "0.22"
"##;
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(dir.join("src/models.rs"), generated).unwrap();
    std::fs::write(dir.join("src/main.rs"), main_rs).unwrap();

    let lock_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../r2r-axum/vetted/Cargo.lock");
    if lock_path.exists() {
        let lock_src = std::fs::read_to_string(&lock_path).unwrap();
        let adjusted = lock_src.replace("name = \"sokuryu-app\"", "name = \"r2r_record_r2b_oracle\"");
        std::fs::write(dir.join("Cargo.lock"), adjusted).unwrap();
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_record_r2b_oracle_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_record_r2b_oracle_shared"));
    let manifest = dir.join("Cargo.toml");
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.env("RUSTFLAGS", "-Dwarnings").arg("run");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--manifest-path")
            .arg(&manifest)
            .arg("--target-dir")
            .arg(&target_dir)
            .output()
            .unwrap()
    };
    let mut out = run(true);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if ["--offline", "no matching package named", "attempting to make an HTTP request", "failed to select a version", "cannot access the network"]
            .iter()
            .any(|p| stderr.contains(p))
        {
            out = run(false);
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "r2b oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
