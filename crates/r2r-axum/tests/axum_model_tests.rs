use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(prefix: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_model_{prefix}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_emitted_crate_checks(dir: &std::path::Path, label: &str, files: &std::collections::BTreeMap<String, String>) {
    for (rel, content) in files {
        let full = dir.join(rel);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    let meta = Command::new("cargo")
        .args(["metadata", "--format-version", "1", "--locked", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .output()
        .expect("cargo metadata should run");
    assert!(
        meta.status.success(),
        "{label} Cargo.lock failed cargo metadata --locked --offline:\n{}",
        String::from_utf8_lossy(&meta.stderr)
    );
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("axum_model_emitted_check"))
        .unwrap_or_else(|| std::env::temp_dir().join("r2r_axum_model_emitted_check"));
    let out = Command::new("cargo")
        .args(["check", "--locked", "--offline", "--manifest-path"])
        .arg(dir.join("Cargo.toml"))
        .arg("--target-dir")
        .arg(&target_dir)
        .env("RUSTFLAGS", "-Dwarnings")
        .output()
        .expect("cargo check should run");
    assert!(
        out.status.success(),
        "{label} emitted binary crate failed RUSTFLAGS=-Dwarnings cargo check --locked --offline:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn full_trax_app_source(db_line: &str) -> String {
    format!(r##"
application "chirper_trax", version: "0.2.0" do
  set :rust, :none
  set :port, 8080
  use_layer :front, cache_mb: 0

  {db_line}

  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, limit: 255, null: false
    column :bio, :text
    column :created_at, :timestamp, null: false
    column :updated_at, :timestamp, null: false
  end

  table :chirps do
    column :id, :i64, primary_key: true
    column :text, :text, null: false
    column :author_id, :i64, null: false
    column :created_at, :timestamp, null: false
    column :updated_at, :timestamp, null: false
    foreign_key :author_id, references: :authors
  end

  model :Author, table: :authors do
    has_many :chirps, model: :Chirp, foreign_key: :author_id
    validates :username, presence: true, min_length: 1, max_length: 64
  end

  model :Chirp, table: :chirps do
    belongs_to :author, model: :Author, foreign_key: :author_id
    validates :text, presence: true, min_length: 1, max_length: 280
  end

  serializer :AuthorSerializer, model: :Author do
    attributes :id, :username, :bio, :created_at, :updated_at
    has_many :chirps, serializer: :ChirpSerializer
  end

  serializer :ChirpSerializer, model: :Chirp do
    attributes :id, :text, :author_id, :created_at, :updated_at
    belongs_to :author, serializer: :AuthorSerializer
  end

  record :ChirpRow do
    field :id, :i64
    field :text, :string
  end

  query :list_recent_chirps, args: {{ limit: :i64 }}, returns: list(:ChirpRow), sql: <<~SQL
    SELECT id, text FROM chirps ORDER BY id DESC LIMIT :limit
  SQL

  view :timeline, locals: [:title, :chirps], template: <<~HTML
    <!doctype html><html><head><title>{{{{ title }}}}</title></head><body>
    <h1>{{{{ title }}}}</h1>
    <ul>{{% for chirp in chirps %}}<li data-id="{{{{ chirp.id }}}}"><b>{{{{ chirp.author.username }}}}</b>: {{{{ chirp.text }}}}</li>{{% endfor %}}</ul>
    </body></html>
  HTML

  view :feed, locals: [:title, :chirps], template: <<~'HTML'
    <section><h2>{{{{ title }}}}</h2>{{% for item in chirps %}}<p>#{{{{ item.id }}}} {{{{ item.text }}}}</p>{{% endfor %}}</section>
  HTML

  view :stats, locals: [:total], template: "<p>Total: {{{{ total }}}}</p>"

  params :PageParams do
    field :page, :i64, in: :query, optional: true
  end

  params :IdParam do
    field :id, :i64, in: :path
  end

  params :AuthorIdParam do
    field :author_id, :i64, in: :path
  end

  params :BulkChirpParam do
    field :id, :i64, in: :json
    field :author_id, :i64, in: :json
    field :text, :string, in: :json
  end

  get "/api/v1/chirps", params: :PageParams do
    page = params[:page] || 1
    page_rel = Chirp.eager_load(:author).order(id: :desc).paginate(page: page, per_page: 50)
    render json: ChirpSerializer.render_page(page_rel, base_path: "/api/v1/chirps")
  end

  get "/api/v1/chirps/:id", params: :IdParam do
    render json: ChirpSerializer.render_one(
      Chirp.eager_load(:author).find(params[:id]),
      not_found: {{ error: "not found" }}
    )
  end

  get "/api/v1/chirps/:id/branch", params: :IdParam do
    c = Chirp.eager_load(:author).find(params[:id])
    if c.nil?
      render json: {{ error: "missing" }}, status: :not_found
    else
      render json: ChirpSerializer.render_one(c)
    end
  end

  get "/api/v1/authors" do
    render json: AuthorSerializer.render_many(Author.includes(:chirps).order(id: :asc).limit(20), root: :data)
  end

  get "/api/v1/authors/:author_id/chirps", params: :AuthorIdParam do
    rows = Chirp.where(author_id: params[:author_id]).where("id >= :min_id", min_id: 1).order(id: :desc).limit(50).offset(0)
    render json: ChirpSerializer.render_many(rows)
  end

  get "/api/v1/stats/top_authors" do
    total = Chirp.count
    groups = Chirp.group(:author_id).having("COUNT(*) >= :min", min: 2).order(author_id: :asc).limit(20)
    render json: {{ total: total, top_count: groups.length, groups: groups }}
  end

  post "/api/v1/chirps/bulk", params: :BulkChirpParam do
    n = Chirp.upsert_all([
      {{ id: params[:id], text: params[:text], author_id: params[:author_id], created_at: "2026-01-01", updated_at: "2026-01-01" }}
    ], conflict: [:id], update: [:text, :updated_at])
    render json: {{ upserted: n }}
  end

  get "/timeline" do
    rows = Chirp.eager_load(:author).order(id: :desc).limit(50)
    render html: :timeline, locals: {{ title: "Recent Chirps", chirps: rows }}
  end

  get "/feed" do
    rows = db.list_recent_chirps(limit: 50)
    render html: :feed, locals: {{ title: "Recent Feed", chirps: rows }}
  end

  get "/stats" do
    total = Chirp.count
    render html: :stats, locals: {{ total: total }}
  end
end
"##)
}

fn assert_routes_streaming_invariants(routes_rs: &str) {
    assert!(routes_rs.contains("impl crate::db::ByteSink for bytes::BytesMut"));
    assert!(routes_rs.contains("impl crate::views::HtmlByteSink for bytes::BytesMut"));
    assert!(routes_rs.contains("fn fmt_i64_stack("));

    // Paginated endpoint streams via BytesMut + for_each_*_ref + write_*_ref without serde_json::json! in hot path
    let page_start = routes_rs.find("pub async fn handle_get_api_v1_chirps_0(").expect("page handler");
    let page_end = routes_rs[page_start..].find("\npub async fn ").map(|o| page_start + o).unwrap_or(routes_rs.len());
    let page_fn = &routes_rs[page_start..page_end];
    assert!(page_fn.contains("bytes::BytesMut::with_capacity("));
    assert!(page_fn.contains("crate::db::for_each_"));
    assert!(page_fn.contains("crate::db::write_chirp_serializer_with_author_ref(&mut buf, row);"));
    assert!(page_fn.contains("crate::db::write_json_i64(&mut buf, meta.total_count);"));
    assert!(page_fn.contains(r#"\"next_page_url\""#));
    assert!(page_fn.contains(r#"\"prev_page_url\""#));
    assert!(!page_fn.contains("Ok(meta) => {\n                serde_json::json!"));

    // Both inline render_one and if-nil-else render_one fuse to zero-copy with_*_ref
    let one_start = routes_rs.find("pub async fn handle_get_api_v1_chirps_id_1(").expect("one handler");
    let one_end = routes_rs[one_start..].find("\npub async fn ").map(|o| one_start + o).unwrap_or(routes_rs.len());
    let one_fn = &routes_rs[one_start..one_end];
    assert!(one_fn.contains("crate::db::with_"));
    assert!(one_fn.contains("_ref(&db, &crate::db::"));
    assert!(one_fn.contains("crate::db::write_chirp_serializer_with_author_ref(&mut buf, row);"));
    assert!(one_fn.contains("StatusCode::NOT_FOUND"));

    let br_start = routes_rs.find("pub async fn handle_get_api_v1_chirps_id_branch_2(").expect("branch handler");
    let br_end = routes_rs[br_start..].find("\npub async fn ").map(|o| br_start + o).unwrap_or(routes_rs.len());
    let br_fn = &routes_rs[br_start..br_end];
    assert!(br_fn.contains("crate::db::with_"));
    assert!(br_fn.contains("crate::db::write_chirp_serializer_with_author_ref(&mut buf, row);"));

    // Author includes(:chirps) streams via write_author_serializer_with_chirps
    assert!(routes_rs.contains("crate::db::write_author_serializer_with_chirps(&mut buf, row);"));

    // Model-based fused DB->HTML streaming (/timeline)
    let tl_start = routes_rs.find("pub async fn handle_get_timeline_7(").expect("timeline handler");
    let tl_end = routes_rs[tl_start..].find("\npub async fn ").map(|o| tl_start + o).unwrap_or(routes_rs.len());
    let tl_fn = &routes_rs[tl_start..tl_end];
    assert!(tl_fn.contains("crate::views::STREAM_TIMELINE_STATIC_EST"));
    assert!(tl_fn.contains("crate::views::write_timeline_prefix(&mut buf"));
    assert!(tl_fn.contains("crate::db::for_each_"));
    assert!(tl_fn.contains("crate::views::write_timeline_item_chirps(&mut buf"));
    assert!(tl_fn.contains("fmt_i64_stack(row.id"));
    assert!(tl_fn.contains("row.author.username"));
    assert!(tl_fn.contains("crate::views::write_timeline_suffix(&mut buf"));
    assert!(tl_fn.contains("StatusCode::INTERNAL_SERVER_ERROR"));

    // Manual query fused DB->HTML streaming (/feed)
    let feed_start = routes_rs.find("pub async fn handle_get_feed_8(").expect("feed handler");
    let feed_end = routes_rs[feed_start..].find("\npub async fn ").map(|o| feed_start + o).unwrap_or(routes_rs.len());
    let feed_fn = &routes_rs[feed_start..feed_end];
    assert!(feed_fn.contains("crate::views::write_feed_prefix(&mut buf"));
    assert!(feed_fn.contains("crate::db::for_each_list_recent_chirps_ref(&db"));
    assert!(feed_fn.contains("crate::views::write_feed_item_chirps(&mut buf"));
    assert!(feed_fn.contains("crate::views::write_feed_suffix(&mut buf"));
}

#[test]
fn trax_models_serializers_and_html_streaming_sqlite_full_check() {
    let src = full_trax_app_source(
        r#"database :sqlite, path: "chirps.sqlite3", env: "DATABASE_PATH", pool: 4"#,
    );
    let ir = compile("chirper_sqlite.rbst", &src).expect("SQLite Trax app must compile");
    assert!(ir.has_sql());
    assert_eq!(ir.sql.models.len(), 2);
    assert_eq!(ir.sql.serializers.len(), 2);
    assert!(ir.sql.model_queries.len() >= 7);

    let files = emit_files(&ir);
    assert!(files["Cargo.toml"].contains("bytes = \"1\""));
    assert!(files["Cargo.toml"].contains("rusqlite"));
    assert!(!files["Cargo.toml"].contains("sqlx"));
    assert_routes_streaming_invariants(&files["src/routes.rs"]);

    let dir = make_temp_dir("sqlite");
    assert_emitted_crate_checks(&dir, "SQLite Trax", &files);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trax_models_serializers_and_html_streaming_mysql_full_check() {
    let src = full_trax_app_source(
        r#"database :mysql, url: "mysql://root:pass@127.0.0.1:3306/chirps", env: "DATABASE_URL", pool: 32"#,
    );
    let ir = compile("chirper_mysql.rbst", &src).expect("MySQL Trax app must compile");
    let files = emit_files(&ir);
    assert!(files["Cargo.toml"].contains("bytes = \"1\""));
    assert!(files["Cargo.toml"].contains("sqlx"));
    assert!(!files["Cargo.toml"].contains("rusqlite"));
    assert_routes_streaming_invariants(&files["src/routes.rs"]);

    let dir = make_temp_dir("mysql");
    assert_emitted_crate_checks(&dir, "MySQL Trax", &files);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn refusal_invalid_model_chain_columns_and_associations() {
    let base = r##"
application "bad_trax", version: "0.1.0" do
  database :sqlite, path: "bad.sqlite3"
  table :authors do
    column :id, :i64, primary_key: true
    column :username, :string, null: false
  end
  table :chirps do
    column :id, :i64, primary_key: true
    column :author_id, :i64, null: false
    foreign_key :author_id, references: :authors
  end
  model :Author, table: :authors do
    has_many :chirps, model: :Chirp, foreign_key: :author_id
  end
  model :Chirp, table: :chirps do
    belongs_to :author, model: :Author, foreign_key: :author_id
  end
"##;

    for (label, route_body) in [
        ("unknown_col", "render json: Chirp.where(bogus: 1).count"),
        ("eager_has_many", "render json: Author.eager_load(:chirps).limit(10)"),
        ("unknown_includes", "render json: Author.includes(:nope).limit(10)"),
        ("unknown_method", "render json: Chirp.drop_table"),
    ] {
        let src = format!("{base}  get \"/t\" do\n    {route_body}\n  end\nend\n");
        let err = compile("bad.rbst", &src).expect_err(&format!("{label} must fail"));
        assert_eq!(
            err.diagnostics[0].code.as_deref(),
            Some("E-MODEL-QUERY"),
            "{label}: unexpected diagnostic {:?}",
            err.diagnostics[0]
        );
    }
}

#[test]
fn non_sql_app_omits_bytes_dep_and_sink_impls() {
    let src = r##"
application "plain_web", version: "0.1.0" do
  set :rust, :none
  get "/up" do
    render plain: "ok", status: :ok
  end
end
"##;
    let ir = compile("plain.rbst", src).unwrap();
    assert!(!ir.has_sql());
    let files = emit_files(&ir);
    assert!(!files["Cargo.toml"].contains("bytes ="));
    assert!(!files["src/routes.rs"].contains("ByteSink"));
    assert!(!files["src/routes.rs"].contains("HtmlByteSink"));
}

#[test]
fn use_dsl_fragment_supports_model_and_serializer_declarations() {
    let dir = make_temp_dir("frag");
    std::fs::create_dir_all(dir.join("config")).unwrap();
    std::fs::create_dir_all(dir.join("app/models")).unwrap();
    std::fs::write(
        dir.join("app/models/chirp.rbst"),
        r##"fragment dsl: :web do
  model :Chirp, table: :chirps do
    validates :text, presence: true
  end
  serializer :ChirpSerializer, model: :Chirp do
    attributes :id, :text
  end
end
"##,
    ).unwrap();
    let app_path = dir.join("config/application.rbst");
    let app_src = r##"application "frag_app", version: "0.1.0" do
  database :sqlite, path: "frag.sqlite3"
  table :chirps do
    column :id, :i64, primary_key: true
    column :text, :text, null: false
  end
  use_dsl "app/models/chirp.rbst"
  get "/chirps" do
    render json: ChirpSerializer.render_many(Chirp.order(id: :desc).limit(10))
  end
end
"##;
    std::fs::write(&app_path, app_src).unwrap();
    let ir = compile(app_path.to_str().unwrap(), app_src).expect("fragment models must compile");
    assert_eq!(ir.sql.models.len(), 1);
    assert_eq!(ir.sql.serializers.len(), 1);
    assert_eq!(ir.sql.model_queries.len(), 1);
    let files = emit_files(&ir);
    assert!(files["src/routes.rs"].contains("write_chirp_serializer_ref(&mut buf, row);"));
    let _ = std::fs::remove_dir_all(&dir);
}
