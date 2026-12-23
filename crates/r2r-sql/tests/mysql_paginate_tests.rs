use crate::common;
use r2r_core::types::ScalarType;
use r2r_sql::{compile, emit_db_rs, FilterOp, ModelQueryKind, ModelQuerySpec, OrderClause, SqlAdapter, WhereFilter};

const BLOG_DSL: &str = r##"sql "blog_paginate", version: "0.1.0" do
  database :mysql, url: "mysql://root@127.0.0.1/blog", env: "DATABASE_URL", pool: 4

  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 255, null: false
  end

  table :chirps do
    column :id, :i64, primary_key: true
    column :body, :text, null: false
    column :author_id, :i64, null: false
    foreign_key :author_id, references: :authors
  end

  model :Author do
    has_many :chirps, model: :Chirp, foreign_key: :author_id
  end

  model :Chirp do
    belongs_to :author, model: :Author, foreign_key: :author_id
  end
end"##;

fn fn_section<'a>(src: &'a str, sig: &str) -> &'a str {
    src.split(sig).nth(1).expect(sig).split("\npub ").next().unwrap_or("")
}

#[test]
fn mysql_paginate_emits_shallow_straight_join_prepares_both_and_dispatches_on_offset() {
    let mut ir = compile("blog_paginate.rbst", BLOG_DSL).expect("compile");
    let f_author = vec![WhereFilter {
        column: "author_id".into(),
        op: FilterOp::Eq,
        param_name: "author_id".into(),
        ty: ScalarType::I64,
        table_alias: None,
        negated: false,
    }];
    let ord = vec![OrderClause { column: "id".into(), desc: true }];
    ir.model_queries = vec![ModelQuerySpec {
        fn_name: "paginate_chirps".into(),
        model: "Chirp".into(),
        kind: ModelQueryKind::Paginate {
            filters: f_author,
            order: ord,
            eager_load: Some("author".into()),
        },
        line: 1,
    }];

    let mysql_db = emit_db_rs(&ir);
    let deep_line = mysql_db.lines().find(|l| l.contains("const SQL_PAGINATE_CHIRPS_MYSQL:")).expect("deep const");
    let shallow_line = mysql_db.lines().find(|l| l.contains("const SQL_PAGINATE_CHIRPS_SHALLOW_MYSQL:")).expect("shallow const");
    assert!(deep_line.contains("_r2r_page"), "{deep_line}");
    assert!(deep_line.contains("WHERE author_id = ? ORDER BY id DESC LIMIT ? OFFSET ?"), "{deep_line}");
    assert!(shallow_line.contains("FROM chirps STRAIGHT_JOIN authors AS author ON author.id = chirps.author_id"), "{shallow_line}");
    assert!(shallow_line.contains("WHERE chirps.author_id = ? ORDER BY chirps.id DESC LIMIT ? OFFSET ?"), "{shallow_line}");
    assert!(!shallow_line.contains("_r2r_page"), "{shallow_line}");

    let prepare_fn = fn_section(&mysql_db, "pub async fn prepare_all_queries(");
    assert!(prepare_fn.contains("SqlStr::from_static(SQL_PAGINATE_CHIRPS_MYSQL)"));
    assert!(prepare_fn.contains("SqlStr::from_static(SQL_PAGINATE_CHIRPS_SHALLOW_MYSQL)"));
    assert_eq!(prepare_fn.matches("missing column `author__username`").count(), 2);

    let dispatch = "if offset > 500 { SQL_PAGINATE_CHIRPS_MYSQL } else { SQL_PAGINATE_CHIRPS_SHALLOW_MYSQL }";
    let on_tx_fn = fn_section(&mysql_db, "pub async fn paginate_chirps_on_tx(");
    assert!(on_tx_fn.contains(dispatch), "{on_tx_fn}");
    assert!(on_tx_fn.contains("q.fetch_one(&mut *conn)"));
    assert!(!on_tx_fn.contains("try_join!"));
    let paginate_fn = fn_section(&mysql_db, "pub async fn paginate_chirps(");
    assert!(paginate_fn.contains(dispatch), "{paginate_fn}");
    assert!(paginate_fn.contains("::tokio::try_join!("), "{paginate_fn}");
    assert!(!paginate_fn.contains(".acquire().await"), "{paginate_fn}");
    assert!(!paginate_fn.contains("paginate_chirps_on_tx("), "{paginate_fn}");
    let for_each_fn = fn_section(&mysql_db, "pub async fn for_each_paginate_chirps_ref<");
    assert!(for_each_fn.contains(dispatch), "{for_each_fn}");
    assert!(for_each_fn.contains("::tokio::try_join!("), "{for_each_fn}");
    assert!(!for_each_fn.contains(".acquire().await"), "{for_each_fn}");

    common::check_unmodified_db_with_serde_proc_macro("mysql_paginate_shallow", &mysql_db, "sqlx", common::SQLX_STUB, None);
}

#[test]
fn mysql_paginate_guards_nullable_fk_and_missing_eager_load() {
    let mut ir = compile("blog_guards.rbst", BLOG_DSL).expect("compile");
    let ord = vec![OrderClause { column: "id".into(), desc: true }];
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "paginate_plain".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::Paginate { filters: vec![], order: ord.clone(), eager_load: None },
            line: 1,
        },
    ];
    let no_eager_db = emit_db_rs(&ir);
    assert!(!no_eager_db.contains("_r2r_page"));
    assert!(!no_eager_db.contains("_SHALLOW_MYSQL"));
    assert!(!no_eager_db.contains("STRAIGHT_JOIN"));

    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "paginate_nullable".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::Paginate { filters: vec![], order: ord, eager_load: Some("author".into()) },
            line: 2,
        },
    ];
    ir.schema.as_mut().unwrap().tables.iter_mut().find(|t| t.name == "chirps").unwrap()
        .columns.iter_mut().find(|c| c.name == "author_id").unwrap().nullable = true;
    let nullable_db = emit_db_rs(&ir);
    assert!(!nullable_db.contains("_r2r_page"));
    assert!(!nullable_db.contains("_SHALLOW_MYSQL"));
    assert!(!nullable_db.contains("STRAIGHT_JOIN"));
}

#[test]
fn mysql_list_uses_straight_join_without_offset_and_deferred_with_offset() {
    let mut ir = compile("blog_list.rbst", BLOG_DSL).expect("compile");
    let ord = vec![OrderClause { column: "id".into(), desc: true }];
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "list_limit_only".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::List {
                filters: vec![],
                order: ord.clone(),
                joins: vec![],
                distinct: false,
                has_limit: true,
                has_offset: false,
                reverse_rows: false,
                eager_load: Some("author".into()),
            },
            line: 1,
        },
        ModelQuerySpec {
            fn_name: "list_paged".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::List {
                filters: vec![],
                order: ord,
                joins: vec![],
                distinct: false,
                has_limit: true,
                has_offset: true,
                reverse_rows: false,
                eager_load: Some("author".into()),
            },
            line: 2,
        },
    ];

    let mysql_db = emit_db_rs(&ir);
    let limit_only = mysql_db.lines().find(|l| l.contains("const SQL_LIST_LIMIT_ONLY_MYSQL:")).expect("limit only");
    let paged = mysql_db.lines().find(|l| l.contains("const SQL_LIST_PAGED_MYSQL:")).expect("paged");
    assert!(limit_only.contains("FROM chirps STRAIGHT_JOIN authors AS author ON author.id = chirps.author_id ORDER BY chirps.id DESC LIMIT ?"), "{limit_only}");
    assert!(!limit_only.contains("_r2r_page"), "{limit_only}");
    assert!(paged.contains("_r2r_page"), "{paged}");
    assert!(!paged.contains("STRAIGHT_JOIN"), "{paged}");
    assert!(!mysql_db.contains("_SHALLOW_MYSQL"));
}

#[test]
fn sqlite_and_postgres_never_emit_straight_join_or_shallow_mysql() {
    let mut ir = compile("blog_dialects.rbst", BLOG_DSL).expect("compile");
    let ord = vec![OrderClause { column: "id".into(), desc: true }];
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "paginate_chirps".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::Paginate { filters: vec![], order: ord.clone(), eager_load: Some("author".into()) },
            line: 1,
        },
        ModelQuerySpec {
            fn_name: "list_limit_only".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::List {
                filters: vec![],
                order: ord,
                joins: vec![],
                distinct: false,
                has_limit: true,
                has_offset: false,
                reverse_rows: false,
                eager_load: Some("author".into()),
            },
            line: 2,
        },
    ];

    for adapter in [SqlAdapter::Sqlite, SqlAdapter::Postgres] {
        ir.database.as_mut().unwrap().adapter = adapter;
        let db = emit_db_rs(&ir);
        assert!(!db.contains("STRAIGHT_JOIN"), "{:?}", adapter);
        assert!(!db.contains("_SHALLOW_MYSQL"), "{:?}", adapter);
        assert!(db.contains("_r2r_page"), "{:?}", adapter);
    }
}

#[test]
fn mysql_parameterized_string_paginate_compiles_with_try_join() {
    let mut ir = compile("blog_str_param.rbst", BLOG_DSL).expect("compile");
    ir.model_queries = vec![ModelQuerySpec {
        fn_name: "paginate_chirps".into(),
        model: "Chirp".into(),
        kind: ModelQueryKind::Paginate {
            filters: vec![WhereFilter {
                column: "body".into(),
                op: FilterOp::Eq,
                param_name: "body".into(),
                ty: ScalarType::String,
                table_alias: None,
                negated: false,
            }],
            order: vec![OrderClause { column: "id".into(), desc: true }],
            eager_load: Some("author".into()),
        },
        line: 1,
    }];
    let mysql_db = emit_db_rs(&ir);
    let paginate_fn = fn_section(&mysql_db, "pub async fn paginate_chirps(");
    assert!(paginate_fn.contains("::tokio::try_join!("), "{paginate_fn}");
    let for_each_fn = fn_section(&mysql_db, "pub async fn for_each_paginate_chirps_ref<");
    assert!(for_each_fn.contains("::tokio::try_join!("), "{for_each_fn}");
    common::check_unmodified_db_with_serde_proc_macro("mysql_paginate_str_param", &mysql_db, "sqlx", common::SQLX_STUB, None);
}

#[test]
fn s3_sql_pool_options_compile_unmodified() {
    let mut ir = compile("blog_s3_pool.rbst", BLOG_DSL).expect("compile");
    let mysql_db = emit_db_rs(&ir);
    let mysql_open = fn_section(&mysql_db, "pub async fn open_db(");
    assert!(mysql_open.contains("MySqlPoolOptions::new()"), "{mysql_open}");
    assert_eq!(mysql_open.matches("disable_statement_logging()").count(), 2, "{mysql_open}");
    assert_eq!(mysql_open.matches(".connect_with(").count(), 2, "{mysql_open}");
    assert!(!mysql_open.contains(".connect("), "{mysql_open}");
    common::check_unmodified_db_with_serde_proc_macro("s3_mysql_pool_opts", &mysql_db, "sqlx", common::SQLX_STUB, None);

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Postgres;
    let pg_db = emit_db_rs(&ir);
    let pg_open = fn_section(&pg_db, "pub async fn open_db(");
    assert!(pg_open.contains("PgPoolOptions::new()"), "{pg_open}");
    assert_eq!(pg_open.matches("disable_statement_logging()").count(), 2, "{pg_open}");
    assert_eq!(pg_open.matches(".test_before_acquire(false)").count(), 2, "{pg_open}");
    assert_eq!(pg_open.matches(".idle_timeout(Some(std::time::Duration::from_secs(300)))").count(), 2, "{pg_open}");
    assert_eq!(pg_open.matches(".max_lifetime(Some(std::time::Duration::from_secs(1800)))").count(), 2, "{pg_open}");
    assert_eq!(pg_open.matches(".connect_with(").count(), 2, "{pg_open}");
    assert!(!pg_open.contains(".connect("), "{pg_open}");
    common::check_unmodified_db_with_serde_proc_macro("s3_pg_pool_opts", &pg_db, "sqlx", common::SQLX_STUB, None);

    ir.database.as_mut().unwrap().adapter = SqlAdapter::Sqlite;
    let sqlite_db = emit_db_rs(&ir);
    assert!(!sqlite_db.contains("mmap_size"), "sqlite must keep mmap_size disabled");
}

#[test]
fn s3_sql_stream_json_swar_and_lut_executable_oracle() {
    let mut ir = compile("blog_s3_stream.rbst", BLOG_DSL).expect("compile");
    ir.database.as_mut().unwrap().adapter = SqlAdapter::Sqlite;
    let sqlite_db = emit_db_rs(&ir);
    let oracle_body = r##"
    fn ref_json_str(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() + 2);
        out.push(b'"');
        for &b in s.as_bytes() {
            match b {
                b'"' => out.extend_from_slice(b"\\\""),
                b'\\' => out.extend_from_slice(b"\\\\"),
                b'\n' => out.extend_from_slice(b"\\n"),
                b'\r' => out.extend_from_slice(b"\\r"),
                b'\t' => out.extend_from_slice(b"\\t"),
                0x08 => out.extend_from_slice(b"\\b"),
                0x0c => out.extend_from_slice(b"\\f"),
                0x00..=0x1f => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    out.extend_from_slice(&[b'\\', b'u', b'0', b'0', HEX[(b >> 4) as usize], HEX[(b & 0x0f) as usize]]);
                }
                _ => out.push(b),
            }
        }
        out.push(b'"');
        out
    }
    fn check_str(s: &str) {
        let mut got = Vec::new();
        db::write_json_str(&mut got, s);
        let exp = ref_json_str(s);
        assert_eq!(got, exp, "mismatch for {:?}", s);
    }
    for len in 0..=64 {
        let plain: String = (0..len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        check_str(&plain);
    }
    let specials = ['"', '\\', '\n', '\r', '\t', '\x08', '\x0c', '\x00', '\x1f', ' ', '\x7f'];
    for &ch in &specials {
        check_str(&ch.to_string());
        for word_off in 0..16 {
            let mut s = "x".repeat(word_off);
            s.push(ch);
            s.push_str("tail0123456789");
            check_str(&s);
            let mut dual = "y".repeat(word_off);
            dual.push(ch);
            dual.push(ch);
            check_str(&dual);
        }
    }
    check_str("速流 🚀🦀 Привет \"quoted\"\n\\end\x00\x1f\x7f");
    check_str("01234567速流89abcdef\"\\\t01234567");
    let nums = [
        i64::MIN, i64::MIN + 1, -10000, -9999, -1000, -100, -99, -10, -9, -1,
        0, 1, 9, 10, 99, 100, 999, 1000, 9999, 10000, i64::MAX - 1, i64::MAX,
    ];
    for &v in &nums {
        let mut got = Vec::new();
        db::write_json_i64(&mut got, v);
        assert_eq!(std::str::from_utf8(&got).unwrap(), v.to_string(), "v={v}");
    }
"##;
    common::check_unmodified_db_with_serde_proc_macro("s3_stream_json_oracle", &sqlite_db, "rusqlite", common::RUSQLITE_STUB, Some(oracle_body));
}

#[test]
fn s4_mysql_type_first_borrowed_str_and_static_ordinals() {
    let mut ir = compile("blog_s4_mysql.rbst", BLOG_DSL).expect("compile");
    let ord = vec![OrderClause { column: "id".into(), desc: true }];
    ir.model_queries = vec![
        ModelQuerySpec {
            fn_name: "find_chirp".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::Find { eager_load: Some("author".into()) },
            line: 1,
        },
        ModelQuerySpec {
            fn_name: "list_chirps".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::List {
                filters: vec![],
                order: ord.clone(),
                joins: vec![],
                distinct: false,
                has_limit: true,
                has_offset: false,
                reverse_rows: false,
                eager_load: Some("author".into()),
            },
            line: 2,
        },
        ModelQuerySpec {
            fn_name: "paginate_chirps".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::Paginate { filters: vec![], order: ord, eager_load: Some("author".into()) },
            line: 3,
        },
        ModelQuerySpec {
            fn_name: "chirp_counts".into(),
            model: "Chirp".into(),
            kind: ModelQueryKind::GroupHaving {
                filters: vec![],
                group_by: vec!["author_id".into()],
                having_op: FilterOp::Gte,
                having_param: "min_count".into(),
                order: vec![],
                has_limit: false,
            },
            line: 4,
        },
    ];
    let mysql_db = emit_db_rs(&ir);
    for fname in ["fn db_get_borrowed_str<", "fn db_get_opt_borrowed_str<"] {
        let body = mysql_db.split(fname).nth(1).expect(fname).split("\n#[allow(dead_code)]").next().unwrap_or("");
        let raw_pos = body.find("::sqlx::Row::try_get_raw(row, idx)").expect("try_get_raw");
        let dt_pos = body.find("\"DATETIME\" | \"TIMESTAMP\" => 2").expect("datetime arm");
        let str_pos = body.find("\"VARCHAR\" | \"CHAR\" | \"TEXT\"").expect("text arm");
        let fallback_pos = body.find("::sqlx::Row::try_get::<").expect("fallback try_get");
        assert!(raw_pos < dt_pos && dt_pos < fallback_pos, "{body}");
        assert!(raw_pos < str_pos && str_pos < fallback_pos, "{body}");
    }
    let idx_sec = mysql_db.split("struct ModelIdxChirp ").nth(1).unwrap().split("fn emit_").next().unwrap_or("");
    let model_idx_block = idx_sec.split("pub const SQL_").next().unwrap_or(idx_sec);
    assert!(!model_idx_block.contains("db_col_ordinal("), "synthesized model decoders must use static ordinals:\n{model_idx_block}");
    assert!(model_idx_block.contains("from_offset(3usize)"), "{model_idx_block}");
    for sig in ["pub async fn with_find_chirp_ref<", "pub async fn for_each_list_chirps_ref<", "pub async fn for_each_paginate_chirps_ref<", "pub async fn chirp_counts_on_tx<"] {
        let fsec = fn_section(&mysql_db, sig);
        assert!(!fsec.contains("db_col_ordinal("), "{sig} must not scan column names:\n{fsec}");
    }
    let find_ref = fn_section(&mysql_db, "pub async fn with_find_chirp_ref<");
    assert!(find_ref.contains("let idx_v_id = 0usize;"), "{find_ref}");
    assert!(find_ref.contains("let idx_a_username = 4usize;"), "{find_ref}");
    common::check_unmodified_db_with_serde_proc_macro("s4_mysql_static_ordinals", &mysql_db, "sqlx", common::SQLX_STUB, None);
}