//! Unit and DDL-emission tests for `timestamps` inside `table` and `create_table` blocks.

use r2r_record::{emit_ddl, parse_schema_file, validate_schema, SchemaColType, SqlAdapter};

#[test]
fn table_timestamps_defaults_and_options_parse_and_emit_ddl() {
    let src = r#"
schema version: 1 do
  table :events do
    column :id, :bigint, primary_key: true
    column :name, :string, null: false
    timestamps
  end

  table :sessions do
    column :id, :bigint, primary_key: true
    timestamps type: :string, null: true
  end

  table :audits do
    column :id, :bigint, primary_key: true
    timestamps type: :string
  end

  table :tz_logs do
    column :id, :bigint, primary_key: true
    timestamps type: :timestamptz, default: "1970-01-01T00:00:00Z"
  end

  create_table :items do |t|
    t.string :title, null: false
    t.timestamps type: :string, null: true
  end
end
"#;
    let spec = parse_schema_file("schema.rbst", src).expect("schema with timestamps parses");
    validate_schema("schema.rbst", &spec).expect("schema validates");
    assert_eq!(spec.tables.len(), 5);

    let events = &spec.tables[0];
    let e_created = events.columns.iter().find(|c| c.name == "created_at").unwrap();
    let e_updated = events.columns.iter().find(|c| c.name == "updated_at").unwrap();
    assert_eq!(e_created.col_type, SchemaColType::Timestamp);
    assert_eq!(e_updated.col_type, SchemaColType::Timestamp);
    assert!(!e_created.nullable && !e_updated.nullable);
    assert!(e_created.default.is_none() && e_updated.default.is_none());

    let sessions = &spec.tables[1];
    let s_created = sessions.columns.iter().find(|c| c.name == "created_at").unwrap();
    let s_updated = sessions.columns.iter().find(|c| c.name == "updated_at").unwrap();
    assert_eq!(s_created.col_type, SchemaColType::String);
    assert_eq!(s_updated.col_type, SchemaColType::String);
    assert!(s_created.nullable && s_updated.nullable);

    let audits = &spec.tables[2];
    let a_created = audits.columns.iter().find(|c| c.name == "created_at").unwrap();
    let a_updated = audits.columns.iter().find(|c| c.name == "updated_at").unwrap();
    assert_eq!(a_created.col_type, SchemaColType::String);
    assert_eq!(a_updated.col_type, SchemaColType::String);
    assert!(!a_created.nullable && !a_updated.nullable);

    let tz_logs = &spec.tables[3];
    let t_created = tz_logs.columns.iter().find(|c| c.name == "created_at").unwrap();
    assert_eq!(t_created.col_type, SchemaColType::Timestamptz);
    assert!(!t_created.nullable);
    assert_eq!(t_created.default.as_deref(), Some("'1970-01-01T00:00:00Z'"));

    let items = &spec.tables[4];
    let i_created = items.columns.iter().find(|c| c.name == "created_at").unwrap();
    let i_updated = items.columns.iter().find(|c| c.name == "updated_at").unwrap();
    assert_eq!(i_created.col_type, SchemaColType::String);
    assert_eq!(i_updated.col_type, SchemaColType::String);
    assert!(i_created.nullable && i_updated.nullable);

    let sqlite_ddl = emit_ddl(&spec, SqlAdapter::Sqlite);
    assert!(sqlite_ddl.contains("created_at TEXT NOT NULL"), "sqlite ddl:\n{sqlite_ddl}");
    assert!(sqlite_ddl.contains("updated_at TEXT NOT NULL"), "sqlite ddl:\n{sqlite_ddl}");
    assert!(sqlite_ddl.contains("  created_at TEXT,\n  updated_at TEXT\n"), "sqlite nullable ddl:\n{sqlite_ddl}");

    let mysql_ddl = emit_ddl(&spec, SqlAdapter::Mysql);
    assert!(mysql_ddl.contains("created_at DATETIME(6) NOT NULL"), "mysql ddl:\n{mysql_ddl}");
    assert!(mysql_ddl.contains("created_at VARCHAR(255) NOT NULL"), "mysql string ddl:\n{mysql_ddl}");
    assert!(mysql_ddl.contains("  created_at VARCHAR(255),\n  updated_at VARCHAR(255)\n"), "mysql nullable ddl:\n{mysql_ddl}");

    let pg_ddl = emit_ddl(&spec, SqlAdapter::Postgres);
    assert!(pg_ddl.contains("created_at TIMESTAMPTZ NOT NULL"), "pg ddl:\n{pg_ddl}");
    assert!(pg_ddl.contains("created_at VARCHAR(255) NOT NULL"), "pg string ddl:\n{pg_ddl}");
    assert!(pg_ddl.contains("  created_at VARCHAR(255),\n  updated_at VARCHAR(255)\n"), "pg nullable ddl:\n{pg_ddl}");
    assert!(pg_ddl.contains("created_at TIMESTAMPTZ NOT NULL DEFAULT '1970-01-01T00:00:00Z'"), "pg default ddl:\n{pg_ddl}");
}

#[test]
fn table_timestamps_rejects_invalid_args_and_duplicates() {
    let cases = [
        ("schema version: 1 do\n  table :a do\n    timestamps :created_at\n  end\nend", "E-SYNTAX"),
        ("schema version: 1 do\n  table :a do\n    timestamps bogus: true\n  end\nend", "E-SYNTAX"),
        ("schema version: 1 do\n  table :a do\n    timestamps null: \"yes\"\n  end\nend", "E-SYNTAX"),
        ("schema version: 1 do\n  table :a do\n    timestamps type: 123\n  end\nend", "E-SYNTAX"),
        ("schema version: 1 do\n  table :a do\n    timestamps type: :bogus\n  end\nend", "E-SQL-SCHEMA"),
        ("schema version: 1 do\n  table :a do\n    timestamps do\n      column :x, :string\n    end\n  end\nend", "E-SYNTAX"),
        ("schema version: 1 do\n  table :a do\n    column :created_at, :string\n    timestamps\n  end\nend", "E-SQL-SCHEMA"),
        ("schema version: 1 do\n  table :a do\n    timestamps\n    column :updated_at, :string\n  end\nend", "E-SQL-SCHEMA"),
    ];
    for (src, code) in cases {
        let err = parse_schema_file("bad.rbst", src).unwrap_err();
        let msg = format!("{err:?}");
        assert!(msg.contains(code), "expected {code} for:\n{src}\ngot: {msg}");
    }
}
