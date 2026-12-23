//! Unit, compile-time diagnostic, and concern-inheritance tests for Wave R2b-2a
//! multi-DB IR (`DatabaseSpec`, `DbRole`, `ConnectsToSpec`) and `connects_to` parsing.

use r2r_core::prism_util::ParsedFile;
use r2r_record::model_r2b::{model_has_read_replica, sql_has_read_replica, ConnectsToSpec, DbRole};
use r2r_record::{
    expand_model_concerns, parse_concern_call, parse_model_call, parse_table_call,
    validate_models_and_serializers, DatabaseSpec, SchemaSpec, SqlAdapter, SqlIr,
};

fn parse_ir(src: &str) -> Result<SqlIr, String> {
    let parsed = ParsedFile::parse("test.rbst", src).map_err(|e| format!("{e:?}"))?;
    let calls = parsed.top_level_calls().map_err(|e| format!("{e:?}"))?;
    let mut ir = SqlIr::empty("test_multidb".into(), "0.1.0".into(), "test.rbst".into());
    for call in &calls {
        match call.name.as_str() {
            "create_table" => {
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

fn base_table() -> &'static str {
    r##"
create_table :users do |t|
  t.string :email, null: false
end
create_table :audit_logs do |t|
  t.string :action, null: false
end
"##
}

#[test]
fn connects_to_hash_and_shorthand_forms_parse() {
    let src = format!(
        "{}\n{}",
        base_table(),
        r##"
model :User, table: :users do
  connects_to database: { writing: :primary, reading: :replica }
end
model :AuditLog, table: :audit_logs do
  connects_to writing: :audit, reading: :audit_ro
end
"##
    );
    let ir = parse_ir(&src).expect("valid connects_to forms");
    assert!(sql_has_read_replica(&ir));

    let user = &ir.models[0];
    assert!(model_has_read_replica(user));
    assert_eq!(
        user.connects_to,
        Some(ConnectsToSpec {
            writing: "primary".into(),
            reading: Some("replica".into()),
            line: user.connects_to.as_ref().unwrap().line,
        })
    );

    let audit = &ir.models[1];
    assert!(model_has_read_replica(audit));
    let audit_ct = audit.connects_to.as_ref().unwrap();
    assert_eq!(audit_ct.writing, "audit");
    assert_eq!(audit_ct.reading.as_deref(), Some("audit_ro"));
}

#[test]
fn connects_to_writing_only_and_same_role_parse() {
    let src = format!(
        "{}\n{}",
        base_table(),
        r##"
model :User, table: :users do
  connects_to writing: :primary
end
model :AuditLog, table: :audit_logs do
  connects_to database: { writing: :primary, reading: :primary }
end
"##
    );
    let ir = parse_ir(&src).expect("writing-only and same-role connects_to");
    assert!(!model_has_read_replica(&ir.models[0]));
    assert_eq!(ir.models[0].connects_to.as_ref().unwrap().reading, None);
    assert!(model_has_read_replica(&ir.models[1]));
    assert_eq!(ir.models[1].connects_to.as_ref().unwrap().reading.as_deref(), Some("primary"));
}

#[test]
fn connects_to_concern_inheritance_and_model_override() {
    let src = format!(
        "{}\n{}",
        base_table(),
        r##"
concern :ApplicationRecord do
  connects_to database: { writing: :primary, reading: :replica }
end
model :User, table: :users do
  include :ApplicationRecord
end
model :AuditLog, table: :audit_logs do
  include :ApplicationRecord
  connects_to database: { writing: :audit, reading: :audit_replica }
end
"##
    );
    let ir = parse_ir(&src).expect("concern inheritance and override");
    let user_ct = ir.models[0].connects_to.as_ref().expect("inherited connects_to");
    assert_eq!(user_ct.writing, "primary");
    assert_eq!(user_ct.reading.as_deref(), Some("replica"));

    let audit_ct = ir.models[1].connects_to.as_ref().expect("overridden connects_to");
    assert_eq!(audit_ct.writing, "audit");
    assert_eq!(audit_ct.reading.as_deref(), Some("audit_replica"));
}

#[test]
fn connects_to_negative_diagnostics() {
    let cases = [
        (
            "model :User, table: :users do\n  connects_to database: { writing: :primary }\n  connects_to writing: :secondary\nend",
            "E-MODEL-CONNECTS-TO",
        ),
        (
            "concern :ApplicationRecord do\n  connects_to writing: :a\n  connects_to writing: :b\nend",
            "E-MODEL-CONNECTS-TO",
        ),
        (
            "model :User, table: :users do\n  connects_to database: { writing: :primary, bogus: :x }\nend",
            "E-MODEL-CONNECTS-TO",
        ),
        (
            "model :User, table: :users do\n  connects_to writing: :primary, bogus: :x\nend",
            "E-MODEL-CONNECTS-TO",
        ),
        (
            "model :User, table: :users do\n  connects_to database: { writing: :primary }, writing: :other\nend",
            "E-MODEL-CONNECTS-TO",
        ),
        (
            "model :User, table: :users do\n  connects_to database: { reading: :replica }\nend",
            "E-MODEL-CONNECTS-TO",
        ),
        (
            "model :User, table: :users do\n  connects_to reading: :replica\nend",
            "E-MODEL-CONNECTS-TO",
        ),
        (
            "model :User, table: :users do\n  connects_to :primary\nend",
            "E-MODEL-CONNECTS-TO",
        ),
        (
            "model :User, table: :users do\n  connects_to database: { writing: \"\" }\nend",
            "E-MODEL-CONNECTS-TO",
        ),
        (
            "model :User, table: :users do\n  connects_to writing: :BadName\nend",
            "E-MODEL-CONNECTS-TO",
        ),
    ];
    for (snippet, expected_code) in cases {
        let src = format!("{}\n{}", base_table(), snippet);
        let err = parse_ir(&src).expect_err(snippet);
        assert!(
            err.contains(expected_code),
            "expected {expected_code} for `{snippet}`, got: {err}"
        );
    }
}

#[test]
fn db_role_and_database_spec_replica_helpers() {
    assert_eq!(DbRole::from_dsl("writing"), Some(DbRole::Writing));
    assert_eq!(DbRole::from_dsl("reading"), Some(DbRole::Reading));
    assert_eq!(DbRole::from_dsl("other"), None);
    assert_eq!(DbRole::Writing.as_str(), "writing");
    assert_eq!(DbRole::Reading.as_str(), "reading");

    let mut db = DatabaseSpec {
        adapter: SqlAdapter::Sqlite,
        path: Some("primary.db".into()),
        url: None,
        env: None,
        pool: None,
        existing_db: false,
        reading_path: None,
        reading_url: None,
        reading_env: None,
        reading_pool: Some(4),
        line: 1,
    };
    assert!(!db.has_reading_replica());

    let mut ir = SqlIr::empty("app".into(), "0.1.0".into(), "test.rbst".into());
    ir.database = Some(db.clone());
    assert!(!sql_has_read_replica(&ir));

    db.reading_path = Some("replica.db".into());
    assert!(db.has_reading_replica());
    ir.database = Some(db);
    assert!(sql_has_read_replica(&ir));

    let url_db = DatabaseSpec {
        adapter: SqlAdapter::Postgres,
        path: None,
        url: Some("postgres://rw@localhost/app".into()),
        env: None,
        pool: None,
        existing_db: false,
        reading_path: None,
        reading_url: Some("postgres://ro@localhost/app".into()),
        reading_env: None,
        reading_pool: None,
        line: 1,
    };
    assert!(url_db.has_reading_replica());

    let env_db = DatabaseSpec {
        reading_url: None,
        reading_env: Some("READ_DATABASE_URL".into()),
        ..url_db
    };
    assert!(env_db.has_reading_replica());
}

#[test]
fn validate_models_rejects_invalid_connects_to_in_programmatic_ir() {
    let src = format!(
        "{}\n{}",
        base_table(),
        "model :User, table: :users do\n  connects_to writing: :primary\nend"
    );
    let mut ir = parse_ir(&src).expect("valid base");
    ir.models[0].connects_to = Some(ConnectsToSpec {
        writing: "Invalid-Name".into(),
        reading: Some("also bad".into()),
        line: 10,
    });
    let err = format!("{:?}", validate_models_and_serializers("test.rbst", &ir).unwrap_err());
    assert!(err.contains("E-MODEL-CONNECTS-TO"), "got {err}");
}
