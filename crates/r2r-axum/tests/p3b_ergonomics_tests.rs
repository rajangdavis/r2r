use crate::common;
use r2r_axum::{compile, emit_files};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

fn make_temp_dir(prefix: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_axum_p3b_{prefix}_{}_{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

const P3B_ORACLE_APP: &str = r##"
application "p3b_ergo_oracle", version: "0.1.0" do
  set :rust, :none
  use_layer :method_override
  database :sqlite, path: ":memory:"

  auth do
    kernel :auth_core, over: :direct
    principal :user, id: :i64, claims: [:email]
    scope :read, bit: 0
    key_epoch current: 1, accept_previous: false, secret_env: "P3B_AUTH_SECRET"
    token_ttl 1.hour
  end

  static "/assets", dir: "public", max_age: 30.days
  serve_file "/robots.txt", from: "public/robots.txt", max_age: 12.hours

  create_table :rooms do |t|
    t.string :name, null: false
    t.boolean :active, null: false
  end

  create_table :messages do |t|
    t.integer :room_id, null: false
    t.string :body, null: false
  end

  concern :Countable do
    def self.active_room_count
      Room.where(active: true).count
    end
  end

  model :Room, table: :rooms do
    include :Countable
    def self.purge_inactive
      Room.where(active: false).delete_all
    end
    def self.find_named(name)
      Room.find_by(name: name)
    end
    def count_unless_skip(skip_flag)
      n = 0
      unless skip_flag == "yes"
        n = Room.where(active: true).count
      end
      n
    end
  end

  model :Message, table: :messages

  params :TokenPath do
    field :id, :string, in: :path
  end
  params :NamedRoomQuery do
    field :name, :string, in: :query
  end
  params :UaQuery do
    field :ua, :string, in: :query
  end
  params :GateQuery do
    field :gate, :string, in: :query
    field :ok, :string, in: :query
  end
  params :SkipQuery do
    field :skip, :string, in: :query
  end

  post "/seed" do
    r1 = Room.insert!(name: "General", active: true, returning: :id)
    Room.insert!(name: "Archive", active: false, returning: :id)
    m1 = Message.insert!(room_id: r1, body: "hello", returning: :id)
    render json: { room_id: r1, msg_id: m1 }
  end

  get "/rooms/:id" do
    r = Room.find(params[:id])
    if r.nil?
      render json: { found: false }, status: 404
    else
      render json: { found: true, id: r.id, name: r.name }
    end
  end

  get "/rooms/:room_id/messages/:message_id" do
    m = Message.where(room_id: params[:room_id], id: params[:message_id]).first
    if m.nil?
      render json: { found: false }, status: 404
    else
      render json: { found: true, room_id: m.room_id, body: m.body }
    end
  end

  get "/tokens/:id", params: :TokenPath do
    r = Room.first
    render json: { token: params[:id], any_room: !r.nil? }
  end

  get "/slugs/:id", constraints: { id: /[a-z-]+/ } do
    r = Room.first
    render json: { slug: params[:id], any_room: !r.nil? }
  end

  get "/model_stats" do
    render json: { active: Room.active_room_count }
  end

  post "/model_purge" do
    deleted = Room.purge_inactive
    render json: { deleted: deleted }
  end

  get "/model_named", params: :NamedRoomQuery do
    r = Room.find_named(params[:name])
    if r.nil?
      render json: { found: false }, status: 404
    else
      render json: { found: true, id: r.id }
    end
  end

  get "/ua" do
    render json: {
      name: browser_name,
      os: browser_os,
      modern: browser_modern?,
      ios: browser_ios?,
      android: browser_android?,
    }
  end

  get "/ua_arg", params: :UaQuery do
    render json: {
      name: browser_name(params[:ua]),
      modern: browser_modern?(params[:ua]),
    }
  end

  get "/model_unless", params: :SkipQuery do
    c = count_unless_skip(params[:skip])
    render json: { count: c }
  end

  controller "Gated" do
    before_action :check_gate
    before_action :require_ok

    def check_gate
      return unless params[:gate].present?
      return if params[:gate] == "skip"
      return head :forbidden
    end

    def require_ok
      return head :forbidden unless params[:ok] == "1"
    end

    def index
      render json: { gated: true, rooms: Room.count }
    end
  end
  get "/gated", to: "gated#index", params: :GateQuery

  controller "Protected" do
    def index
      render json: { rooms: Room.count }
    end
  end
  get "/protected", to: "protected#index", require_auth: true, require_scope: :read
end
"##;

const EMITTED_LIVE_TESTS: &str = r##"
#[cfg(test)]
mod p3b_live_tests {
    use super::*;
    use axum::http::{header, Request, StatusCode};
    use tower::ServiceExt as _;

    async fn body_json(res: axum::response::Response) -> serde_json::Value {
        let bytes = axum::body::to_bytes(res.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[test]
    fn user_agent_parser_and_modern_thresholds() {
        let chrome_ok = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36";
        let ua = web_runtime::r2r_parse_user_agent(chrome_ok);
        assert_eq!(ua.browser, "Chrome");
        assert_eq!(ua.os, "macOS");
        assert_eq!(ua.major, 120);
        assert!(web_runtime::r2r_browser_modern(chrome_ok));
        assert!(!web_runtime::r2r_browser_modern("Mozilla/5.0 (X11; Linux x86_64) Chrome/119.0.0.0 Safari/537.36"));

        let safari_ok = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Safari/605.1.15";
        assert_eq!(web_runtime::r2r_parse_user_agent(safari_ok).browser, "Safari");
        assert!(web_runtime::r2r_browser_modern(safari_ok));
        assert!(!web_runtime::r2r_browser_modern("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15"));

        let ios_safari = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1";
        let ios_info = web_runtime::r2r_parse_user_agent(ios_safari);
        assert_eq!(ios_info.browser, "Mobile Safari");
        assert_eq!(ios_info.os, "iOS");
        assert!(ios_info.is_ios);
        assert!(ios_info.is_mobile);
        assert!(web_runtime::r2r_browser_modern(ios_safari));

        let android_ua = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36";
        let and_info = web_runtime::r2r_parse_user_agent(android_ua);
        assert_eq!(and_info.browser, "Chrome");
        assert_eq!(and_info.os, "Android");
        assert!(and_info.is_android);
        assert!(web_runtime::r2r_browser_modern(android_ua));

        let ff_ok = "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0";
        assert_eq!(web_runtime::r2r_parse_user_agent(ff_ok).browser, "Firefox");
        assert!(web_runtime::r2r_browser_modern(ff_ok));
        assert!(!web_runtime::r2r_browser_modern("Mozilla/5.0 (X11; Linux x86_64; rv:120.0) Gecko/20100101 Firefox/120.0"));

        let edge_ok = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Edg/120.0.0.0";
        assert_eq!(web_runtime::r2r_parse_user_agent(edge_ok).browser, "Edge");
        assert!(web_runtime::r2r_browser_modern(edge_ok));

        let opera_ok = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 OPR/106.0.0.0";
        assert_eq!(web_runtime::r2r_parse_user_agent(opera_ok).browser, "Opera");
        assert!(web_runtime::r2r_browser_modern(opera_ok));

        let ie_old = "Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0)";
        assert_eq!(web_runtime::r2r_parse_user_agent(ie_old).browser, "Unknown");
        assert!(!web_runtime::r2r_browser_modern(ie_old));
        assert!(!web_runtime::r2r_browser_modern("Mozilla/5.0 (Windows NT 10.0; WOW64; Trident/7.0; rv:11.0) like Gecko"));

        let apple_msgs = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleMessages/1.0";
        assert_eq!(web_runtime::r2r_parse_user_agent(apple_msgs).browser, "AppleMessages");
        assert!(web_runtime::r2r_browser_modern(apple_msgs));
        assert!(web_runtime::r2r_browser_modern(""));
        assert!(web_runtime::r2r_browser_modern("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"));
    }

    #[tokio::test]
    async fn ergonomics_and_auth_regression_http_e2e() {
        assert!(auth::ct_eq(b"ok", b"ok"));
        let mut handle = db::open_db().await.unwrap();
        db::run_migrations(&mut handle).await.unwrap();
        let db = std::sync::Arc::new(handle);
        let app = routes::router(db);

        let seed_res = app.clone().oneshot(Request::builder().method("POST").uri("/seed").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(seed_res.status(), StatusCode::OK);
        let seeded = body_json(seed_res).await;
        let r1_id = seeded["room_id"].as_i64().unwrap();
        let m1_id = seeded["msg_id"].as_i64().unwrap();

        let res = app.clone().oneshot(Request::builder().uri(&format!("/rooms/{r1_id}")).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let v = body_json(res).await;
        assert_eq!(v["id"], r1_id);
        assert_eq!(v["name"], "General");

        let res_msg = app.clone().oneshot(Request::builder().uri(&format!("/rooms/{r1_id}/messages/{m1_id}")).body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res_msg.status(), StatusCode::OK);
        let vm = body_json(res_msg).await;
        assert_eq!(vm["body"], "hello");

        let res_tok = app.clone().oneshot(Request::builder().uri("/tokens/tok_abc").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res_tok.status(), StatusCode::OK);
        assert_eq!(body_json(res_tok).await["token"], "tok_abc");

        let res_slug = app.clone().oneshot(Request::builder().uri("/slugs/hello-world").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(res_slug.status(), StatusCode::OK);
        assert_eq!(body_json(res_slug).await["slug"], "hello-world");

        let res_stats = app.clone().oneshot(Request::builder().uri("/model_stats").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(body_json(res_stats).await["active"], 1);

        let res_named = app.clone().oneshot(Request::builder().uri("/model_named?name=General").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(body_json(res_named).await["id"], r1_id);

        let res_purge = app.clone().oneshot(Request::builder().method("POST").uri("/model_purge").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(body_json(res_purge).await["deleted"], 1);

        let ua_res = app.clone().oneshot(
            Request::builder().uri("/ua")
                .header(header::USER_AGENT, "Mozilla/5.0 (iPhone; CPU iPhone OS 17_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.2 Mobile/15E148 Safari/604.1")
                .body(axum::body::Body::empty()).unwrap()
        ).await.unwrap();
        let uav = body_json(ua_res).await;
        assert_eq!(uav["name"], "Mobile Safari");
        assert_eq!(uav["os"], "iOS");
        assert_eq!(uav["modern"], true);
        assert_eq!(uav["ios"], true);
        assert_eq!(uav["android"], false);

        let ua_arg = app.clone().oneshot(Request::builder().uri("/ua_arg?ua=Mozilla/5.0%20MSIE%2010.0").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        let uaav = body_json(ua_arg).await;
        assert_eq!(uaav["name"], "Unknown");
        assert_eq!(uaav["modern"], false);

        let unauth = app.clone().oneshot(Request::builder().uri("/protected").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let mu_no = app.clone().oneshot(Request::builder().uri("/model_unless?skip=no").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(mu_no.status(), StatusCode::OK);
        assert_eq!(body_json(mu_no).await["count"], 1);

        let mu_yes = app.clone().oneshot(Request::builder().uri("/model_unless?skip=yes").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(mu_yes.status(), StatusCode::OK);
        assert_eq!(body_json(mu_yes).await["count"], 0);

        let g_pass_empty = app.clone().oneshot(Request::builder().uri("/gated?gate=&ok=1").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(g_pass_empty.status(), StatusCode::OK);
        assert_eq!(body_json(g_pass_empty).await["gated"], true);

        let g_pass_skip = app.clone().oneshot(Request::builder().uri("/gated?gate=skip&ok=1").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(g_pass_skip.status(), StatusCode::OK);

        let g_deny_gate = app.clone().oneshot(Request::builder().uri("/gated?gate=deny&ok=1").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(g_deny_gate.status(), StatusCode::FORBIDDEN);

        let g_deny_ok = app.clone().oneshot(Request::builder().uri("/gated?gate=skip&ok=0").body(axum::body::Body::empty()).unwrap()).await.unwrap();
        assert_eq!(g_deny_ok.status(), StatusCode::FORBIDDEN);
    }
}
"##;

#[test]
fn p3b_lifts_and_auth_runtime_regression_live_oracle() {
    let dir = make_temp_dir("oracle");
    std::fs::create_dir_all(dir.join("public")).unwrap();
    std::fs::write(dir.join("public/robots.txt"), "User-agent: *\nDisallow:\n").unwrap();
    std::fs::write(dir.join("public/app.js"), "console.log(1);").unwrap();
    let app_path = dir.join("application.rbst");
    std::fs::write(&app_path, P3B_ORACLE_APP).unwrap();

    let ir = compile(app_path.to_str().unwrap(), P3B_ORACLE_APP)
        .expect("p3b ergonomics oracle app must compile");
    assert_eq!(ir.auth.as_ref().unwrap().token_ttl_secs, 3600);
    assert_eq!(ir.statics[0].max_age, Some(2_592_000));
    assert_eq!(ir.serve_files[0].max_age, Some(43_200));

    let mut files = emit_files(&ir);
    let routes_rs = &files["src/routes.rs"];
    assert!(routes_rs.contains("max-age=43200, public"), "serve_file max_age missing: {routes_rs}");
    assert!(routes_rs.contains("auth::authorize_http_request(&__req_headers"), "auth guard missing: {routes_rs}");
    assert!(files["src/web_runtime.rs"].contains("pub fn r2r_parse_user_agent"));
    assert!(files["src/model_methods.rs"].contains("pub async fn room_active_room_count"));

    files.get_mut("src/main.rs").unwrap().push_str(EMITTED_LIVE_TESTS);
    let out_dir = dir.join("out");
    for (rel, content) in &files {
        let full = out_dir.join(rel);
        if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
        std::fs::write(full, content).unwrap();
    }
    let target_dir = common::shared_emitted_target_dir();
    let test_out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    assert!(
        test_out.status.success(),
        "P3B emitted crate failed RUSTFLAGS=-Dwarnings cargo test --locked:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr),
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rejects_invalid_or_negative_duration_config_literals() {
    let bad_ttl = r##"application "bad_ttl" do
  auth do
    token_ttl -5.seconds
  end
end"##;
    assert!(compile("bad_ttl.rbst", bad_ttl).unwrap_err().to_string().contains("E-AUTH-TOKEN-TTL"));

    let bad_subsec = r##"application "bad_subsec" do
  auth do
    token_ttl 500.milliseconds
  end
end"##;
    assert!(compile("bad_subsec.rbst", bad_subsec).unwrap_err().to_string().contains("E-AUTH-TOKEN-TTL"));

    let bad_max_age = r##"application "bad_ma" do
  serve_file "/x.txt", from: "x.txt", max_age: -1.hour
end"##;
    assert!(compile("bad_ma.rbst", bad_max_age).unwrap_err().to_string().contains("E-AXUM-STATIC"));
}
