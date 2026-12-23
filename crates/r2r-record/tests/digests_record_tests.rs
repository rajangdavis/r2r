//! Unit, compile-time diagnostic, concern-inheritance, and executable-oracle tests
//! for `digests :token` in `r2r-record`.

use r2r_core::prism_util::ParsedFile;
use r2r_core::types::ScalarType;
use r2r_record::{
    emit_record_r2b_runtime, emit_standalone_models_rs, expand_model_concerns, model_digests_for,
    model_has_digests, parse_concern_call, parse_model_call, parse_table_call, sql_has_digests,
    validate_models_and_serializers, FilterOp, ModelQueryKind, ModelQuerySpec, SchemaSpec, SqlIr,
    WhereFilter,
};
use std::path::PathBuf;
use std::process::Command;

fn parse_ir(src: &str) -> Result<SqlIr, String> {
    let parsed = ParsedFile::parse("test.rbst", src).map_err(|e| format!("{e:?}"))?;
    let calls = parsed.top_level_calls().map_err(|e| format!("{e:?}"))?;
    let mut ir = SqlIr::empty("test_digests".into(), "0.1.0".into(), "test.rbst".into());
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

fn base_tokens_table() -> &'static str {
    r##"
create_table :api_tokens do |t|
  t.string :token, null: false
  t.string :api_key, null: true
  t.string :secret_note, null: true
  t.integer :uses_count, null: false
  t.boolean :active, null: false
end
"##
}

#[test]
fn digests_parsing_concern_and_runtime_emission() {
    let src = format!(
        "{}\n{}",
        base_tokens_table(),
        r##"
concern :Tokenized do
  digests :token
end
model :ApiToken, table: :api_tokens do
  include :Tokenized
  digests :api_key, downcase: true
end
"##
    );
    let ir = parse_ir(&src).expect("valid digests DSL");
    assert!(sql_has_digests(&ir));
    let m = &ir.models[0];
    assert!(model_has_digests(m));
    assert!(!model_digests_for(m, "token").unwrap().downcase);
    assert!(model_digests_for(m, "api_key").unwrap().downcase);

    let mut dig_only_out = String::new();
    emit_record_r2b_runtime(&ir, &mut dig_only_out);
    assert!(dig_only_out.contains("pub mod record_crypto"));
    assert!(dig_only_out.contains("pub fn digest_field("));
    assert!(dig_only_out.contains("pub fn digest_field_opt("));
    assert!(!dig_only_out.contains("KeyLen32"));
    assert!(!dig_only_out.contains("ring::hkdf") && !dig_only_out.contains("ring::aead") && !dig_only_out.contains("ring::hmac"));

    let combined_src = format!(
        "{}\n{}",
        base_tokens_table(),
        r##"
model :ApiToken, table: :api_tokens do
  encrypts :secret_note
  digests :token, :api_key, downcase: true
end
"##
    );
    let combined_ir = parse_ir(&combined_src).expect("combined encrypts + digests");
    let mut combined_out = String::new();
    emit_record_r2b_runtime(&combined_ir, &mut combined_out);
    assert!(combined_out.contains("KeyLen32"));
    assert!(combined_out.contains("pub fn encrypt_field("));
    assert!(combined_out.contains("pub fn digest_field("));
}

#[test]
fn digests_negative_diagnostics_matrix() {
    let cases = [
        ("model :ApiToken, table: :api_tokens do digests :token do 1 end end", "E-MODEL-DIGESTS-OPT"),
        ("model :ApiToken, table: :api_tokens do digests :token, ignore_case: true end", "E-MODEL-DIGESTS-OPT"),
        ("model :ApiToken, table: :api_tokens do digests :token, deterministic: true end", "E-MODEL-DIGESTS-OPT"),
        ("model :ApiToken, table: :api_tokens do digests :token, downcase: 123 end", "E-MODEL-DIGESTS-OPT"),
        ("model :ApiToken, table: :api_tokens do digests end", "E-MODEL-DIGESTS-COL"),
        ("model :ApiToken, table: :api_tokens do digests 123 end", "E-MODEL-DIGESTS-COL"),
        ("model :ApiToken, table: :api_tokens do digests :class end", "E-MODEL-DIGESTS-COL"),
        ("model :ApiToken, table: :api_tokens do digests :missing_col end", "E-MODEL-DIGESTS-COL"),
        ("model :ApiToken, table: :api_tokens do digests :id end", "E-MODEL-DIGESTS-PK"),
        ("model :ApiToken, table: :api_tokens do digests :uses_count end", "E-MODEL-DIGESTS-TYPE"),
        ("model :ApiToken, table: :api_tokens do digests :active end", "E-MODEL-DIGESTS-TYPE"),
        ("model :ApiToken, table: :api_tokens do digests :token, :token end", "E-MODEL-DIGESTS-DUP"),
        ("model :ApiToken, table: :api_tokens do digests :token; digests :token end", "E-MODEL-DIGESTS-DUP"),
        ("model :ApiToken, table: :api_tokens do encrypts :token; digests :token end", "E-MODEL-DIGESTS-CONFLICT"),
    ];
    for (model_src, expected_code) in cases {
        let full = format!("{}\n{model_src}", base_tokens_table());
        let err = parse_ir(&full).unwrap_err();
        assert!(err.contains(expected_code), "expected {expected_code} for `{model_src}`, got: {err}");
    }
}

#[test]
fn digests_query_guardrail_enforces_equality_only() {
    let dsl = format!(
        "{}\nmodel :ApiToken, table: :api_tokens do digests :token end",
        base_tokens_table()
    );
    let base_ir = parse_ir(&dsl).expect("base IR valid");
    let make_query_ir = |col: &str, op: FilterOp| {
        let mut ir = base_ir.clone();
        ir.model_queries.push(ModelQuerySpec {
            fn_name: "find_token".into(),
            model: "ApiToken".into(),
            kind: ModelQueryKind::List {
                filters: vec![WhereFilter {
                    column: col.into(),
                    op,
                    param_name: "v".into(),
                    ty: ScalarType::String,
                    table_alias: None,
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

    for bad_op in [FilterOp::Like, FilterOp::Gt, FilterOp::InIds, FilterOp::LiteralEq] {
        let err = validate_models_and_serializers("test.rbst", &make_query_ir("token", bad_op)).unwrap_err();
        assert!(format!("{err:?}").contains("E-MODEL-DIGESTS-QUERY"), "expected {bad_op:?} rejected, got {err:?}");
    }
    for ok_op in [FilterOp::Eq, FilterOp::Ne, FilterOp::IsNull, FilterOp::IsNotNull] {
        validate_models_and_serializers("test.rbst", &make_query_ir("token", ok_op))
            .unwrap_or_else(|e| panic!("expected {ok_op:?} on digested column to pass, got {e:?}"));
    }
}

#[test]
fn digests_runtime_executable_cargo_oracle() {
    let oracle_dsl = format!(
        "{}\n{}",
        base_tokens_table(),
        r##"
model :ApiToken, table: :api_tokens do
  digests :token
  digests :api_key, downcase: true
end
"##
    );
    let ir = parse_ir(&oracle_dsl).expect("oracle DSL valid");
    let mut generated = emit_standalone_models_rs(&ir);
    emit_record_r2b_runtime(&ir, &mut generated);
    assert!(!generated.contains("KeyLen32"));

    let main_rs = r##"mod models;
use models::record_crypto;

fn main() {
    assert_eq!(
        record_crypto::digest_field("", false),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        record_crypto::digest_field("abc", false),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        record_crypto::digest_field("AbC", true),
        record_crypto::digest_field("abc", false)
    );
    assert_ne!(
        record_crypto::digest_field("AbC", false),
        record_crypto::digest_field("abc", false)
    );
    assert_eq!(record_crypto::digest_field_opt(None, false), None);
    assert_eq!(
        record_crypto::digest_field_opt(Some("abc"), false).as_deref(),
        Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
}
"##;

    let dir = std::env::temp_dir().join(format!("r2r_record_digests_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r2r_record_digests_oracle"
version = "0.1.0"
edition = "2021"

[dependencies]
serde = { version = "1", features = ["derive"] }
serde_json = "1"
sha2 = { version = "0.11", default-features = false }
"##;
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(dir.join("src/models.rs"), generated).unwrap();
    std::fs::write(dir.join("src/main.rs"), main_rs).unwrap();

    let lock_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../r2r-axum/vetted/Cargo.lock");
    if lock_path.exists() {
        let lock_src = std::fs::read_to_string(&lock_path).unwrap();
        let adjusted = lock_src.replace("name = \"sokuryu-app\"", "name = \"r2r_record_digests_oracle\"");
        std::fs::write(dir.join("Cargo.lock"), adjusted).unwrap();
    }

    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_record_digests_oracle_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_record_digests_oracle_shared"));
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
        "digests oracle failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
