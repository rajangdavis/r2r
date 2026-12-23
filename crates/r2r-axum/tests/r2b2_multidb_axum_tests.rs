//! Executable-oracle E2E, live `rusqlite` `schema_diff` migration-execution oracle,
//! and compile-time negative/nesting tests for Wave R2b-2a Multi-DB in `r2r-axum`.

use crate::common;

use r2r_axum::{compile, emit};
use r2r_sql::{
    diff_schemas, emit_ddl, emit_migration_ddl, extract_schema_from_rbst, format_migration_sql,
    SqlAdapter,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_r2b2_axum_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_live_oracle(tag: &str, dsl_src: &str, rust_tests: &str) {
    let ir = compile(&format!("{tag}.rbst"), dsl_src).expect("R2b-2a app must compile");
    let mut files = emit::files(&ir);
    files.get_mut("src/main.rs").unwrap().push_str(rust_tests);
    let dir = make_temp_dir(tag);
    for (rel, content) in &files {
        let full = dir.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(
        &["test", "--locked"],
        &dir.join("Cargo.toml"),
        Some(&target_dir),
        true,
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "{tag} emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

const MULTIDB_APP: &str = r##"
application "r2b2_multidb_oracle", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: "primary.db", reading_env: "READ_REPLICA_DB"
  table :articles do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
  end

  model :Article, table: :articles do
    connects_to database: { writing: :primary, reading: :replica }
  end

  execute :raw_insert_article, args: { title: :string }, sql: "INSERT INTO articles (title) VALUES (:title)"

  params :CreateArticleParams do
    field :title, :string, in: :json
  end

  get "/articles" do
    items = Article.all
    render json: items
  end

  get "/articles/primary" do
    connected_to(role: :writing) do
      items = Article.all
      render json: items
    end
  end

  get "/articles/replica" do
    items = connected_to(role: :reading) do
      Article.all
    end
    render json: items
  end

  post "/articles", params: :CreateArticleParams do
    id = Article.insert!(title: params[:title], returning: :id)
    render json: { id: id, title: params[:title] }, status: 201
  end

  post "/articles/read_write_override", params: :CreateArticleParams do
    connected_to(role: :reading, prevent_writes: false) do
      rep = Article.all
      id = Article.insert!(title: params[:title], returning: :id)
      render json: { items: rep, id: id }, status: 201
    end
  end
end
"##;

const OLD_SCHEMA_RBST: &str = r##"
application "diff_old", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :articles do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
  end
end
"##;

const NEW_SCHEMA_RBST: &str = r##"
application "diff_new", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :articles do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
    column :summary, :string
    index [:title], name: :idx_articles_title
  end
  table :comments do
    column :id, :bigint, primary_key: true
    column :article_id, :bigint, null: false
    column :body, :string, null: false
  end
end
"##;

fn build_live_oracle_tests(article_ddl: &str, old_ddl: &str, mig_sql: &str) -> String {
    let article_ddl_lit = format!("{article_ddl:?}");
    let old_ddl_lit = format!("{old_ddl:?}");
    let mig_sql_lit = format!("{mig_sql:?}");
    format!(
        r##"
#[cfg(test)]
mod r2b2_multidb_oracle {{
    use super::*;
    use axum::http::{{header, Method, Request, StatusCode}};
    use std::sync::Arc;
    use tower::ServiceExt as _;

    const ARTICLE_DDL: &str = {article_ddl_lit};
    const OLD_DDL: &str = {old_ddl_lit};
    const MIG_SQL: &str = {mig_sql_lit};

    async fn text_req(
        app: &axum::Router,
        method: Method,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, String) {{
        let mut b = Request::builder().method(method).uri(uri);
        let req = if let Some(val) = body {{
            b = b.header(header::CONTENT_TYPE, "application/json");
            b.body(axum::body::Body::from(val.to_string())).unwrap()
        }} else {{
            b.body(axum::body::Body::empty()).unwrap()
        }};
        let res = app.clone().oneshot(req).await.unwrap();
        let st = res.status();
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        (st, String::from_utf8_lossy(&bytes).into_owned())
    }}

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_file_sqlite_primary_replica_http_and_write_guard_e2e() {{
        let tmp = std::env::temp_dir().join(format!("r2b2_live_2file_{{}}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let primary_path = tmp.join("primary.sqlite").to_string_lossy().into_owned();
        let replica_path = tmp.join("replica.sqlite").to_string_lossy().into_owned();

        {{
            let pconn = ::rusqlite::Connection::open(&primary_path).unwrap();
            pconn.execute_batch(ARTICLE_DDL).unwrap();
            pconn.execute("INSERT INTO articles (title) VALUES (?1)", ("from-primary",)).unwrap();
        }}
        {{
            let rconn = ::rusqlite::Connection::open(&replica_path).unwrap();
            rconn.execute_batch(ARTICLE_DDL).unwrap();
            rconn.execute("INSERT INTO articles (title) VALUES (?1)", ("from-replica",)).unwrap();
        }}

        let mut handle = crate::db::open_db_with_replica(&primary_path, Some(&replica_path), 2).unwrap();
        crate::db::prepare_all_queries(&mut handle).await.unwrap();
        let db = Arc::new(handle);
        let app = routes::router(db.clone());

        let (st, body) = text_req(&app, Method::GET, "/articles", None).await;
        assert_eq!(st, StatusCode::OK, "GET /articles failed: {{body}}");
        assert!(body.contains("from-replica"), "default read must hit replica: {{body}}");
        assert!(!body.contains("from-primary"), "default read must not hit primary: {{body}}");

        let (st, body) = text_req(&app, Method::GET, "/articles/primary", None).await;
        assert_eq!(st, StatusCode::OK, "GET /articles/primary failed: {{body}}");
        assert!(body.contains("from-primary"), "writing role must hit primary: {{body}}");
        assert!(!body.contains("from-replica"), "writing role must not hit replica: {{body}}");

        let (st, body) = text_req(&app, Method::GET, "/articles/replica", None).await;
        assert_eq!(st, StatusCode::OK, "GET /articles/replica failed: {{body}}");
        assert!(body.contains("from-replica"), "reading role value block must hit replica: {{body}}");
        assert!(!body.contains("from-primary"), "reading role value block must not hit primary: {{body}}");

        let (st, body) = text_req(
            &app,
            Method::POST,
            "/articles",
            Some(serde_json::json!({{ "title": "newly-written" }})),
        ).await;
        assert!(
            st == StatusCode::OK || st == StatusCode::CREATED,
            "POST /articles failed ({{st}}): {{body}}"
        );

        let (st, body) = text_req(&app, Method::GET, "/articles/primary", None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("from-primary") && body.contains("newly-written"), "primary missing write: {{body}}");

        let (st, body) = text_req(&app, Method::GET, "/articles", None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(body.contains("from-replica") && !body.contains("newly-written"), "replica should stay isolated: {{body}}");

        let db_guard = db.clone();
        crate::db::with_db_role(crate::db::DbRole::Reading, async move {{
            let e1 = crate::db::raw_insert_article(
                &db_guard,
                &crate::db::RawInsertArticleParams {{ title: "blocked".to_string() }},
            ).await.expect_err("raw_insert_article must fail under Reading role");
            assert!(e1.contains("ReadOnlyError"), "unexpected error: {{e1}}");

            let mut tracked = crate::db::Article {{ id: 1, title: "from-primary".to_string() }}.track();
            tracked.set_title("mutated".to_string());
            let e2 = crate::db::update_dirty_article(&db_guard, &tracked)
                .await
                .expect_err("update_dirty_article must fail under Reading role");
            assert!(e2.contains("ReadOnlyError"), "unexpected error: {{e2}}");

            let e3 = db_guard
                .with_tx(|_conn| Ok::<(), String>(()))
                .expect_err("with_tx must fail under Reading role");
            assert!(e3.contains("ReadOnlyError"), "unexpected error: {{e3}}");
        }}).await;

        let (st, body) = text_req(
            &app,
            Method::POST,
            "/articles/read_write_override",
            Some(serde_json::json!({{ "title": "override-written" }})),
        ).await;
        assert_eq!(st, StatusCode::CREATED, "POST /articles/read_write_override failed: {{body}}");
        assert!(body.contains("from-replica") && !body.contains("from-primary"), "override must still read replica: {{body}}");
        let (st, pbody) = text_req(&app, Method::GET, "/articles/primary", None).await;
        assert_eq!(st, StatusCode::OK);
        assert!(pbody.contains("override-written"), "override write must land on primary: {{pbody}}");

        let db_pw = db.clone();
        crate::db::with_db_role_opts(crate::db::DbRole::Writing, true, async move {{
            let e4 = crate::db::raw_insert_article(
                &db_pw,
                &crate::db::RawInsertArticleParams {{ title: "blocked-writing".to_string() }},
            ).await.expect_err("prevent_writes: true on Writing role must block writes");
            assert!(e4.contains("ReadOnlyError"), "unexpected error: {{e4}}");
        }}).await;

        drop(app);
        drop(db);
        let _ = std::fs::remove_dir_all(&tmp);
    }}

    #[test]
    fn live_sqlite_schema_diff_migration_execution_oracle() {{
        let conn = ::rusqlite::Connection::open_in_memory().unwrap();
        conn.execute_batch(OLD_DDL).unwrap();
        conn.execute("INSERT INTO articles (title) VALUES (?1)", ("before-mig",)).unwrap();

        conn.execute_batch(MIG_SQL).unwrap();

        conn.execute(
            "INSERT INTO articles (title, summary) VALUES (?1, ?2)",
            ("after-mig", "added column works"),
        ).unwrap();
        let summary: String = conn
            .query_row(
                "SELECT summary FROM articles WHERE title = 'after-mig'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(summary, "added column works");

        conn.execute(
            "INSERT INTO comments (article_id, body) VALUES (?1, ?2)",
            (1_i64, "first comment"),
        ).unwrap();
        let body: String = conn
            .query_row("SELECT body FROM comments WHERE article_id = 1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(body, "first comment");

        let idx_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_articles_title'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(idx_count, 1, "migration must create idx_articles_title");
    }}
}}
"##
    )
}

#[test]
fn multidb_two_file_sqlite_and_schema_diff_live_oracle() {
    let old_schema = extract_schema_from_rbst("old.rbst", OLD_SCHEMA_RBST).expect("old schema");
    let new_schema = extract_schema_from_rbst("new.rbst", NEW_SCHEMA_RBST).expect("new schema");
    let old_ddl = emit_ddl(&old_schema, SqlAdapter::Sqlite);
    let diff = diff_schemas(&old_schema, &new_schema);
    let plan = emit_migration_ddl(&diff, SqlAdapter::Sqlite);
    let mig_sql = format_migration_sql(&plan);
    assert!(mig_sql.contains("CREATE TABLE"), "expected CREATE TABLE in: {mig_sql}");
    assert!(mig_sql.contains("ALTER TABLE"), "expected ALTER TABLE in: {mig_sql}");
    assert!(mig_sql.contains("CREATE INDEX"), "expected CREATE INDEX in: {mig_sql}");

    let rust_tests = build_live_oracle_tests(&old_ddl, &old_ddl, &mig_sql);
    run_live_oracle("multidb_e2e", MULTIDB_APP, &rust_tests);
}

fn route_app_with_body(body: &str) -> String {
    format!(
        r##"application "role_check", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :articles do
    column :id, :bigint, primary_key: true
    column :title, :string, null: false
  end
  model :Article, table: :articles do
    connects_to database: {{ writing: :primary, reading: :replica }}
  end
  execute :raw_insert, args: {{ title: :string }}, sql: "INSERT INTO articles (title) VALUES (:title)"
  get "/test" do
{body}
  end
end"##
    )
}

fn assert_compile_error_code(tag: &str, body: &str, expected_code: &str) {
    let src = route_app_with_body(body);
    let err = compile(&format!("{tag}.rbst"), &src)
        .expect_err(&format!("{tag}: expected compile error `{expected_code}`"));
    let rendered = err.to_string();
    let has_code = err.diagnostics.iter().any(|d| d.code.as_deref() == Some(expected_code))
        || rendered.contains(expected_code);
    assert!(has_code, "{tag}: expected `{expected_code}`, got:\n{rendered}");
}

#[test]
fn compile_time_readonly_write_rejections() {
    let cases = [
        ("create_bang", "    connected_to(role: :reading) do\n      Article.create!(title: \"x\")\n      render json: { ok: true }\n    end"),
        ("insert_bang", "    connected_to(role: :reading) do\n      Article.insert!(title: \"x\")\n      render json: { ok: true }\n    end"),
        ("instance_save_bang", "    connected_to(role: :reading) do\n      a = Article.new(id: 0, title: \"x\").track\n      a.save!\n      render json: { ok: true }\n    end"),
        ("update_all", "    connected_to(role: :reading) do\n      Article.where(id: 1).update_all(title: \"x\")\n      render json: { ok: true }\n    end"),
        ("delete_all", "    connected_to(role: :reading) do\n      Article.delete_all\n      render json: { ok: true }\n    end"),
        ("transaction", "    connected_to(role: :reading) do\n      transaction do\n        Article.insert!(title: \"x\")\n      end\n      render json: { ok: true }\n    end"),
        ("db_raw_insert", "    connected_to(role: :reading) do\n      db.raw_insert(title: \"x\")\n      render json: { ok: true }\n    end"),
    ];
    for (tag, body) in cases {
        assert_compile_error_code(tag, body, "E-DB-READONLY-WRITE");
    }
}

#[test]
fn compile_time_invalid_connected_to_role_diagnostics() {
    assert_compile_error_code(
        "invalid_role",
        "    connected_to(role: :invalid) do\n      render json: Article.all\n    end",
        "E-DB-ROLE",
    );
    assert_compile_error_code(
        "missing_block",
        "    connected_to(role: :reading)\n    render json: { ok: true }",
        "E-DB-ROLE",
    );
    assert_compile_error_code(
        "non_bool_prevent_writes",
        "    connected_to(role: :reading, prevent_writes: \"yes\") do\n      render json: Article.all\n    end",
        "E-DB-ROLE",
    );
    assert_compile_error_code(
        "connected_to_inside_transaction",
        "    transaction do\n      connected_to(role: :reading) do\n        Article.all\n      end\n    end\n    render json: { ok: true }",
        "E-DB-ROLE",
    );
}

#[test]
fn nested_writing_inside_reading_and_const_receivers_compile_cleanly() {
    let nested = route_app_with_body(
        "    connected_to(role: :reading) do\n      connected_to(role: :writing) do\n        Article.insert!(title: \"ok\")\n      end\n      render json: { ok: true }\n    end",
    );
    let ir = compile("nested_ok.rbst", &nested).expect("nested writing inside reading must compile");
    let files = emit::files(&ir);
    let routes_rs = files.get("src/routes.rs").expect("routes.rs emitted");
    assert!(routes_rs.contains("crate::db::with_db_role(crate::db::DbRole::Reading"));
    assert!(routes_rs.contains("crate::db::with_db_role(crate::db::DbRole::Writing"));

    let const_recv = route_app_with_body(
        "    Article.connected_to(role: :reading) do\n      rows = ApplicationRecord.connected_to(role: :writing) do\n        Article.all\n      end\n      render json: rows\n    end",
    );
    let ir2 = compile("const_recv.rbst", &const_recv).expect("constant receiver connected_to must compile");
    assert!(!ir2.sql.model_queries.is_empty(), "model queries inside connected_to must be collected");
}
