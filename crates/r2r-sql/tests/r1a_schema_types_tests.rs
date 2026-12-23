//! Executable-oracle tests for Stage 1A schema types, `create_table` DSL, DDL, and PG casts.

use crate::common;

use common::{check_unmodified_db_with_serde_proc_macro, RUSQLITE_STUB, SQLX_STUB};
use r2r_core::types::ScalarType;
use r2r_sql::{
    compile, emit_db_rs, emit_ddl, parse_schema_file, schema_col_to_scalar, validate_models_and_serializers,
    validate_schema, AggregateFn, ArrayElemType, FilterOp, ModelQueryKind, ModelQuerySpec, SchemaColType,
    SchemaSpec, SqlAdapter, TableColumnSpec, TableSpec, WhereFilter,
};
use std::path::PathBuf;
use std::process::Command;

const ALL_TYPES_SCHEMA: &str = r##"schema version: 1 do
  create_table :customers do |t|
    t.citext :email, null: false
    t.string :name, limit: 120, null: false
    t.timestamps
    t.index :email, unique: true
  end

  create_table :invoices, id: :uuid do |t|
    t.decimal :amount, precision: 12, scale: 2, null: false
    t.decimal :tax, precision: 8
    t.decimal :fee
    t.date :due_on
    t.time :cutoff_at
    t.timestamptz :paid_at
    t.json :legacy_meta
    t.jsonb :metadata, default: "{}"
    t.array :tags, array_of: :text
    t.array :scores, array_of: :int
    t.array :big_ids, array_of: :bigint
    t.array :ref_uuids, array_of: :uuid
    t.array :default_arr
    t.inet :client_ip
    t.tsvector :search_vec
    t.references :customer, foreign_key: true
    t.timestamps
    t.index [:customer_id, :due_on], unique: true
  end

  create_table :audit_events, id: false do |t|
    t.uuid :event_id, primary_key: true
    t.references :actor, foreign_key: { to_table: :customers, on_delete: :cascade }, index: true, null: true
    t.timestamps null: true
  end

  table :legacy_items do |t|
    t.integer :code, null: false
    t.text :note
  end
end
"##;

const INVOICES_MODEL_DSL: &str = r##"sql "invoices_app", version: "0.1.0" do
  database :postgres, url: "postgres://user@127.0.0.1:5432/app"

  create_table :customers do |t|
    t.citext :email, null: false
    t.timestamps
  end

  create_table :invoices, id: :uuid do |t|
    t.decimal :amount, precision: 12, scale: 2, null: false
    t.date :due_on, null: false
    t.time :cutoff_at, null: false
    t.timestamptz :paid_at
    t.jsonb :metadata, null: false
    t.array :tags, array_of: :text, null: false
    t.inet :client_ip
    t.references :customer, foreign_key: true
    t.timestamps
  end

  model :Customer, table: :customers do
  end

  model :Invoice, table: :invoices do
    belongs_to :customer, model: :Customer, foreign_key: :customer_id
  end
end
"##;

#[test]
fn schema_types_helpers_and_create_table_parsing() {
    assert_eq!(ArrayElemType::from_dsl("text"), Some(ArrayElemType::Text));
    assert_eq!(ArrayElemType::from_dsl("string"), Some(ArrayElemType::Text));
    assert_eq!(ArrayElemType::from_dsl("int"), Some(ArrayElemType::Int));
    assert_eq!(ArrayElemType::from_dsl("integer"), Some(ArrayElemType::Int));
    assert_eq!(ArrayElemType::from_dsl("bigint"), Some(ArrayElemType::BigInt));
    assert_eq!(ArrayElemType::from_dsl("uuid"), Some(ArrayElemType::Uuid));
    assert_eq!(ArrayElemType::from_dsl("bogus"), None);

    assert_eq!(SchemaColType::from_dsl("json"), Some(SchemaColType::Json));
    assert_eq!(SchemaColType::from_dsl("jsonb"), Some(SchemaColType::Jsonb));
    assert_eq!(SchemaColType::from_dsl("numeric"), Some(SchemaColType::Decimal));
    assert_eq!(SchemaColType::Decimal.to_scalar_type(), ScalarType::String);
    assert_eq!(schema_col_to_scalar(SchemaColType::Uuid), ScalarType::String);
    assert!(SchemaColType::Decimal.is_numeric());
    assert!(!SchemaColType::String.is_numeric());
    assert!(SchemaColType::Citext.is_text_like());
    assert!(!SchemaColType::Uuid.is_text_like());
    assert_eq!(SchemaColType::Array.pg_bind_cast(Some(ArrayElemType::Uuid)), "::uuid[]");
    assert_eq!(SchemaColType::Array.pg_bind_cast(None), "::text[]");

    let spec = parse_schema_file("schema.rbst", ALL_TYPES_SCHEMA).expect("schema parses");
    assert_eq!(spec.tables.len(), 4);

    let customers = &spec.tables[0];
    assert_eq!(customers.columns[0].name, "id");
    assert_eq!(customers.columns[0].col_type, SchemaColType::BigInt);
    assert!(customers.columns[0].primary_key);

    let invoices = &spec.tables[1];
    assert_eq!(invoices.columns[0].name, "id");
    assert_eq!(invoices.columns[0].col_type, SchemaColType::Uuid);
    assert!(invoices.columns[0].primary_key);
    assert!(!invoices.columns[0].nullable);

    let amount = invoices.columns.iter().find(|c| c.name == "amount").unwrap();
    assert_eq!(amount.col_type, SchemaColType::Decimal);
    assert_eq!(amount.precision, Some(12));
    assert_eq!(amount.scale, Some(2));
    assert!(!amount.nullable);

    let cust_id = invoices.columns.iter().find(|c| c.name == "customer_id").unwrap();
    assert_eq!(cust_id.col_type, SchemaColType::BigInt);
    assert!(!cust_id.nullable);
    assert!(invoices.foreign_keys.iter().any(|fk| fk.column == "customer_id" && fk.references_table == "customers"));
    assert!(invoices.indexes.iter().any(|ix| ix.unique && ix.columns == ["customer_id", "due_on"]));

    let audit = &spec.tables[2];
    assert_eq!(audit.columns[0].name, "event_id");
    assert!(audit.columns.iter().all(|c| c.name != "id"));
    assert_eq!(audit.foreign_keys[0].on_delete.as_deref(), Some("CASCADE"));
    assert!(audit.indexes.iter().any(|ix| ix.columns == ["actor_id"]));
    assert!(audit.columns.iter().find(|c| c.name == "created_at").unwrap().nullable);

    let legacy = &spec.tables[3];
    assert!(legacy.columns.iter().all(|c| c.name != "id"));
    assert_eq!(legacy.columns[0].name, "code");
}

#[test]
fn ddl_emission_for_sqlite_mysql_and_postgres() {
    let spec = parse_schema_file("schema.rbst", ALL_TYPES_SCHEMA).expect("schema parses");

    let sqlite = emit_ddl(&spec, SqlAdapter::Sqlite);
    assert!(sqlite.contains("id TEXT PRIMARY KEY"));
    assert!(sqlite.contains("email TEXT COLLATE NOCASE NOT NULL"));
    assert!(sqlite.contains("amount TEXT NOT NULL"));
    assert!(sqlite.contains("due_on TEXT"));
    assert!(sqlite.contains("cutoff_at TEXT"));
    assert!(sqlite.contains("paid_at TEXT"));
    assert!(sqlite.contains("legacy_meta JSON"));
    assert!(sqlite.contains("metadata JSON DEFAULT '{}'"));
    assert!(sqlite.contains("tags JSON"));
    assert!(sqlite.contains("client_ip TEXT"));
    assert!(sqlite.contains("search_vec TEXT"));

    let mysql = emit_ddl(&spec, SqlAdapter::Mysql);
    assert!(mysql.contains("id CHAR(36) PRIMARY KEY"));
    assert!(mysql.contains("amount DECIMAL(12,2) NOT NULL"));
    assert!(mysql.contains("fee DECIMAL(10,2)"));
    assert!(mysql.contains("due_on DATE"));
    assert!(mysql.contains("cutoff_at TIME"));
    assert!(mysql.contains("paid_at DATETIME(6)"));
    assert!(mysql.contains("client_ip VARCHAR(45)"));
    assert!(mysql.contains("email VARCHAR(255) NOT NULL"));
    assert!(mysql.contains("search_vec TEXT"));
    assert!(!mysql.contains("JSON DEFAULT"), "MySQL must skip DEFAULT on JSON/JSONB/ARRAY");

    let pg = emit_ddl(&spec, SqlAdapter::Postgres);
    assert!(pg.contains("id UUID PRIMARY KEY,\n"), "UUID PK must not get IDENTITY: {pg}");
    assert!(!pg.contains("id UUID PRIMARY KEY GENERATED"));
    assert!(pg.contains("id BIGINT PRIMARY KEY GENERATED BY DEFAULT AS IDENTITY"));
    assert!(pg.contains("amount NUMERIC(12,2) NOT NULL"));
    assert!(pg.contains("tax NUMERIC(8)"));
    assert!(pg.contains("fee NUMERIC,"));
    assert!(pg.contains("due_on DATE"));
    assert!(pg.contains("cutoff_at TIME"));
    assert!(pg.contains("paid_at TIMESTAMPTZ"));
    assert!(pg.contains("legacy_meta JSON,"));
    assert!(pg.contains("metadata JSONB DEFAULT '{}'"));
    assert!(pg.contains("tags TEXT[]"));
    assert!(pg.contains("scores INTEGER[]"));
    assert!(pg.contains("big_ids BIGINT[]"));
    assert!(pg.contains("ref_uuids UUID[]"));
    assert!(pg.contains("default_arr TEXT[]"));
    assert!(pg.contains("client_ip INET"));
    assert!(pg.contains("email CITEXT NOT NULL"));
    assert!(pg.contains("search_vec TSVECTOR"));
}

#[test]
fn decimal_aggregate_and_citext_sti_compile() {
    let dsl = r##"sql "billing", version: "0.1.0" do
  database :postgres, url: "postgres://u@127.0.0.1:5432/app"
  create_table :entries do |t|
    t.citext :type, null: false
    t.decimal :total, precision: 10, scale: 2, null: false
  end
  model :Entry, table: :entries do
  end
  model :CreditEntry, inherits_from: :Entry do
  end
end
"##;
    let mut ir = compile("billing.rbst", dsl).expect("STI with citext + decimal compiles");
    ir.model_queries.push(ModelQuerySpec {
        fn_name: "sum_entry_totals".to_string(),
        model: "Entry".to_string(),
        kind: ModelQueryKind::Aggregate {
            func: AggregateFn::Sum,
            column: "total".to_string(),
            filters: vec![],
            joins: vec![],
        },
        line: 1,
    });
    validate_models_and_serializers("billing.rbst", &ir).expect("decimal SUM aggregate valid");
}

#[test]
fn postgres_writes_emit_bind_casts_and_compile_unmodified_sqlite_and_pg() {
    let mut ir = compile("invoices.rbst", INVOICES_MODEL_DSL).expect("compiles");
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "insert_invoice".to_string(),
            model: "Invoice".to_string(),
            kind: ModelQueryKind::Insert {
                columns: vec![
                    "id".into(), "amount".into(), "due_on".into(), "cutoff_at".into(),
                    "metadata".into(), "tags".into(), "client_ip".into(),
                    "customer_id".into(), "created_at".into(), "updated_at".into(),
                ],
                returning_col: Some("id".into()),
                on_duplicate_skip: false,
            },
            line: 1,
        },
        ModelQuerySpec {
            fn_name: "update_invoice_amounts".to_string(),
            model: "Invoice".to_string(),
            kind: ModelQueryKind::UpdateAll {
                set_columns: vec!["amount".into(), "due_on".into(), "metadata".into(), "tags".into()],
                touch_updated_at: true,
                filters: vec![WhereFilter {
                    column: "customer_id".into(),
                    op: FilterOp::Eq,
                    param_name: "customer_id".into(),
                    ty: ScalarType::I64,
                    table_alias: None,
                    negated: false,
                }],
            },
            line: 2,
        },
        ModelQuerySpec {
            fn_name: "upsert_invoices".to_string(),
            model: "Invoice".to_string(),
            kind: ModelQueryKind::UpsertAll {
                columns: vec![
                    "id".into(), "amount".into(), "due_on".into(), "cutoff_at".into(),
                    "metadata".into(), "tags".into(), "customer_id".into(),
                    "created_at".into(), "updated_at".into(),
                ],
                conflict_cols: vec!["id".into()],
                update_cols: vec!["amount".into(), "metadata".into()],
            },
            line: 3,
        },
    ];
    validate_models_and_serializers("invoices.rbst", &ir).expect("valid queries");

    let pg_db_rs = emit_db_rs(&ir);
    assert!(pg_db_rs.contains("VALUES ($1::uuid, $2::numeric, $3::date, $4::time, $5::jsonb, $6::text[], $7::inet, $8, $9, $10) RETURNING id"), "pg insert missing casts:\n{pg_db_rs}");
    assert!(pg_db_rs.contains("SET amount = $1::numeric, due_on = $2::date, metadata = $3::jsonb, tags = $4::text[], updated_at = CURRENT_TIMESTAMP WHERE customer_id = $5"), "pg update_all missing casts:\n{pg_db_rs}");
    assert!(pg_db_rs.contains("VALUES ($1::uuid, $2::numeric, $3::date, $4::time, $5::jsonb, $6::text[], $7, $8, $9) ON CONFLICT (id)"), "pg upsert_all missing casts:\n{pg_db_rs}");
    assert!(pg_db_rs.contains("fn pg_decode_date("));
    assert!(pg_db_rs.contains("fn pg_decode_time("));
    assert!(pg_db_rs.contains("fn pg_decode_uuid("));
    assert!(pg_db_rs.contains("\"DATE\" => 2u8"));
    assert!(pg_db_rs.contains("\"TIME\" => 3u8"));
    assert!(pg_db_rs.contains("\"UUID\" => 4u8"));

    check_unmodified_db_with_serde_proc_macro("r1a_pg_bin", &pg_db_rs, "sqlx", SQLX_STUB, None);

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Sqlite;
    let sqlite_db_rs = emit_db_rs(&ir);
    check_unmodified_db_with_serde_proc_macro("r1a_sqlite_bin", &sqlite_db_rs, "rusqlite", RUSQLITE_STUB, None);
}

#[test]
fn live_sqlite_ddl_roundtrip_and_citext_nocase() {
    let spec = parse_schema_file("schema.rbst", ALL_TYPES_SCHEMA).expect("schema parses");
    let ddl = emit_ddl(&spec, SqlAdapter::Sqlite);
    let dir = std::env::temp_dir().join(format!("r2r_r1a_live_sqlite_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("src")).unwrap();
    let cargo_toml = r##"[package]
name = "r1a_live_sqlite"
version = "0.1.0"
edition = "2021"
[dependencies]
rusqlite = { version = "0.42", features = ["bundled"] }
"##;
    let main_rs = format!(
        r##"use rusqlite::Connection;
const DDL: &str = {ddl:?};
fn main() {{
    let conn = Connection::open_in_memory().expect("open memory");
    conn.execute_batch("PRAGMA foreign_keys = ON;").unwrap();
    conn.execute_batch(DDL).expect("execute DDL");
    conn.execute(
        "INSERT INTO customers (email, name, created_at, updated_at) VALUES (?1, ?2, ?3, ?4)",
        ["ada@example.com", "Ada Lovelace", "2026-01-01 00:00:00", "2026-01-01 00:00:00"],
    ).unwrap();
    let found: String = conn.query_row(
        "SELECT email FROM customers WHERE email = ?1",
        ["ADA@EXAMPLE.COM"],
        |r| r.get(0),
    ).expect("citext COLLATE NOCASE match");
    assert_eq!(found, "ada@example.com");
    let cust_id: i64 = conn.query_row("SELECT id FROM customers", [], |r| r.get(0)).unwrap();
    let inv_uuid = "550e8400-e29b-41d4-a716-446655440000";
    conn.execute(
        "INSERT INTO invoices (id, amount, tax, fee, due_on, cutoff_at, paid_at, legacy_meta, metadata, tags, client_ip, search_vec, customer_id, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        rusqlite::params![
            inv_uuid, "199.95", "15.00", "2.50", "2026-12-31", "17:30:00",
            "2026-01-02 09:00:00", "{{\"v\":1}}", "{{\"paid\":true}}", "[\"vip\"]",
            "192.0.2.1", "'invoice':1", cust_id, "2026-01-01 00:00:00", "2026-01-01 00:00:00"
        ],
    ).expect("insert invoice");
    let (got_id, got_amt, got_ip): (String, String, String) = conn.query_row(
        "SELECT id, amount, client_ip FROM invoices WHERE id = ?1",
        [inv_uuid],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    ).unwrap();
    assert_eq!(got_id, inv_uuid);
    assert_eq!(got_amt, "199.95");
    assert_eq!(got_ip, "192.0.2.1");
    let fk_err = conn.execute(
        "INSERT INTO invoices (id, amount, customer_id, created_at, updated_at) VALUES ('bad', '1.00', 999999, '2026-01-01', '2026-01-01')",
        [],
    );
    assert!(fk_err.is_err(), "FK constraint must reject missing customer");
}}
"##
    );
    std::fs::write(dir.join("Cargo.toml"), cargo_toml).unwrap();
    std::fs::write(dir.join("src/main.rs"), main_rs).unwrap();
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|p| PathBuf::from(p).join("r2r_sql_emitted_shared"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_sql_emitted_shared"));
    let mut out = Command::new("cargo")
        .args(["run", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .output()
        .unwrap();
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("--offline") || err.contains("no matching package named") || err.contains("cannot access the network") {
            out = Command::new("cargo")
                .args(["run", "--manifest-path"])
                .arg(dir.join("Cargo.toml"))
                .arg("--target-dir")
                .arg(&target_dir)
                .output()
                .unwrap();
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(out.status.success(), "live sqlite DDL oracle failed:\n{}\n{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
}

#[test]
fn negative_schema_validation_rejects_bad_precision_scale_array_of() {
    let cases = [
        ("precision > 38", "schema version: 1 do\n  create_table :x do |t|\n    t.decimal :a, precision: 40\n  end\nend\n"),
        ("precision == 0", "schema version: 1 do\n  create_table :x do |t|\n    t.decimal :a, precision: 0\n  end\nend\n"),
        ("scale > precision", "schema version: 1 do\n  create_table :x do |t|\n    t.decimal :a, precision: 3, scale: 5\n  end\nend\n"),
        ("scale without precision", "schema version: 1 do\n  create_table :x do |t|\n    t.decimal :a, scale: 2\n  end\nend\n"),
        ("precision on string", "schema version: 1 do\n  create_table :x do |t|\n    t.string :a, precision: 10\n  end\nend\n"),
        ("array_of on text", "schema version: 1 do\n  create_table :x do |t|\n    t.text :a, array_of: :text\n  end\nend\n"),
        ("array_of bogus", "schema version: 1 do\n  create_table :x do |t|\n    t.array :a, array_of: :bogus\n  end\nend\n"),
        ("create_table bad id", "schema version: 1 do\n  create_table :x, id: :bogus do |t|\n    t.string :a\n  end\nend\n"),
        ("bad on_delete", "schema version: 1 do\n  create_table :x do |t|\n    t.references :y, foreign_key: { on_delete: :drop }\n  end\nend\n"),
    ];
    for (label, src) in cases {
        let err = parse_schema_file("bad.rbst", src).expect_err(label).to_string();
        assert!(err.contains("E-SQL-SCHEMA") || err.contains("E-SCHEMA-FK"), "{label}: {err}");
    }

    let mut bad_spec = SchemaSpec::empty("bad.rbst");
    bad_spec.tables.push(TableSpec {
        name: "bad".into(),
        columns: vec![TableColumnSpec {
            name: "a".into(),
            col_type: SchemaColType::String,
            primary_key: false,
            nullable: true,
            limit: None,
            precision: Some(10),
            scale: Some(2),
            array_of: Some(ArrayElemType::Text),
            default: None,
            line: 1,
        }],
        indexes: vec![],
        foreign_keys: vec![],
        line: 1,
    });
    let err = validate_schema("bad.rbst", &bad_spec).unwrap_err().to_string();
    assert!(err.contains("E-SQL-SCHEMA"), "defense-in-depth failed: {err}");
}
