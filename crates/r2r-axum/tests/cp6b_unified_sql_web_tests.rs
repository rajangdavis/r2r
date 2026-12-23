//! CP6b unified SQL+Web route lowering tests & live `-Dwarnings --locked` Campfire-parity oracle.

use crate::common;

use r2r_axum::{compile, emit};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r_cp6b_{tag}_{}_{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(root: &Path, rel: &str, body: &str) {
    let full = root.join(rel);
    if let Some(p) = full.parent() { std::fs::create_dir_all(p).unwrap(); }
    std::fs::write(full, body).unwrap();
}

#[test]
fn campfire_zero_fallback_route_stubs() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"));
    let Some(spec) = ["../../../campfire_sokuryu/config/application.rbst", "../../../campfire_trax/config/application.rbst"]
        .iter()
        .map(|rel| base.join(rel))
        .find(|p| p.is_file())
    else { return; };
    let source = std::fs::read_to_string(&spec).unwrap();
    let ir = compile(&spec.to_string_lossy(), &source).expect("compile campfire_sokuryu");
    let files = emit::files(&ir);
    let routes_rs = files.get("src/routes.rs").expect("routes.rs");
    let mut stubs = Vec::new();
    for r in &ir.routes {
        let label = format!("{} {}", r.method.as_upper(), r.path);
        if routes_rs.contains(&format!("into_response(\"{label}\")")) { stubs.push(label); }
    }
    assert!(stubs.is_empty(), "campfire_sokuryu routes fell back to stubs: {stubs:?}");
}

#[test]
fn cp6b_unified_sql_web_live_locked_offline_oracle() {
    let app = make_temp_dir("oracle_app");
    write_file(&app, "db/migrate/001_init.sql", r##"
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, role INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS rooms (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, token TEXT NOT NULL UNIQUE);
"##);
    write_file(&app, "app/views/layouts/app.html", "<!DOCTYPE html><html><body>{% if flash.on %}ALERT:{{ flash.text }}{% endif %}{{ yield }}</body></html>");
    write_file(&app, "app/views/rooms_show.html", "<h1>{{ name }}</h1><span>{{ viewer }}</span>");
    write_file(&app, "app/views/bots_index.html", "<p>Bots for {{ viewer }}</p>");
    write_file(&app, "app/views/users_list.html", "<ul>{% for u in found %}<li>{{ u.name }}</li>{% endfor %}</ul>");
    write_file(&app, "app/models/app.rbst", r##"
fragment dsl: :web do
  record :UserRow do
    field :id, :i64
    field :name, :string
    field :email, :string
    field :role, :i64
  end
  record :RoomRow do
    field :id, :i64
    field :name, :string
  end
  query :user_for_session, args: { token: :string }, returns: :UserRow?, sql: "SELECT u.id, u.name, u.email, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = :token LIMIT 1"
  query :room_by_id, args: { id: :i64 }, returns: :RoomRow?, sql: "SELECT id, name FROM rooms WHERE id = :id LIMIT 1"
  query :all_users, args: {}, returns: list(:UserRow), sql: "SELECT id, name, email, role FROM users ORDER BY id ASC"
  execute :create_user_row, args: { name: :string, email: :string }, sql: "INSERT INTO users (name, email, role) VALUES (:name, :email, 0)"
  execute :create_session_row, args: { user_id: :i64, token: :string }, sql: "INSERT INTO sessions (user_id, token) VALUES (:user_id, :token)"
  execute :delete_session_row, args: { token: :string }, sql: "DELETE FROM sessions WHERE token = :token"
end
"##);
    write_file(&app, "app/controllers/application_controller.rbst", r##"
controller do
  before_action :authenticate
  current :user, returns: :UserRow?, required: :authenticate, reader: :current_user do
    token = cookie(:session_token)
    token.nil? ? nil : user_for_session(token: token)
  end
  def authenticate
    return redirect_to("/session/new") if current_user.nil?
  end
end
"##);
    write_file(&app, "app/controllers/rooms_controller.rbst", r##"
controller do
  rescue_from(ActiveRecord::RecordNotFound) { redirect_to("/", alert: :room_not_found) }
  def show
    room = room_by_id!(id: params[:id])
    flash = take_flash
    @viewer = current_user.name
    render :rooms_show, from: room, locals: { flash: flash }
  end
  def bots
    return head(403) unless current_user.role == 1
    @viewer = current_user.name
    render :bots_index, locals: { flash: no_flash }
  end
  def users
    found = all_users
    respond_to do |format|
      format.html { render :users_list, layout: false }
      format.json { render json: found.map { |u| { id: u.id, name: h(u.name) } }, content_type: "application/json; charset=utf-8" }
    end
  end
  def signup
    begin
      create_user_row(name: params[:name], email: params[:email])
      redirect_to("/ok", notice: :notice_saved)
    rescue ActiveRecord::RecordNotUnique
      redirect_to("/duplicate")
    end
  end
  def login
    tok = random_token
    create_session_row(user_id: params[:id], token: tok)
    set_cookie :session_token, tok, http_only: true, same_site: :lax, permanent: true
    redirect_to("/")
  end
  def logout
    tok = cookie(:session_token)
    delete_session_row(token: tok) unless tok.nil?
    delete_cookie :session_token
    redirect_to("/session/new")
  end
end
"##);
    write_file(&app, "config/routes.rbst", r##"
fragment dsl: :web do
  params :IdPath do field :id, :i64, in: :path end
  params :SignupForm do
    field :name, :string, in: :form
    field :email, :string, in: :form
  end
  get "/rooms/:id", to: "rooms#show", params: :IdPath
  get "/bots", to: "rooms#bots"
  get "/users", to: "rooms#users"
  post "/signup", to: "rooms#signup", params: :SignupForm, skip: [:authenticate]
  post "/login/:id", to: "rooms#login", params: :IdPath, skip: [:authenticate]
  delete "/logout", to: "rooms#logout"
end
"##);
    write_file(&app, "config/application.rbst", r##"
application "cp6b_oracle" do
  set :rust, :none
  setting :secret_key, env: "SECRET_KEY_BASE", secret: true
  cookies secret: :secret_key, format: :rails7
  flash cookie: "_app_session", notice: { notice_saved: "Saved!" }, alert: { room_not_found: "Room not found or inaccessible" }
  set :views, "app/views"
  set :layout, :app
  database :sqlite, path: "cp6b.sqlite3", env: "DATABASE_PATH", pool: 2
  migrations "db/migrate"
end
"##);

    let spec = app.join("config/application.rbst");
    let source = std::fs::read_to_string(&spec).unwrap();
    let ir = compile(&spec.to_string_lossy(), &source).expect("compile cp6b oracle");
    let mut files = emit::files(&ir);
    let routes_rs = files.get("src/routes.rs").unwrap();
    for r in &ir.routes {
        let label = format!("{} {}", r.method.as_upper(), r.path);
        assert!(!routes_rs.contains(&format!("into_response(\"{label}\")")), "route fell back to stub: {label}");
    }
    files.get_mut("src/main.rs").unwrap().push_str(CP6B_LIVE_TEST);
    let out_dir = make_temp_dir("oracle_crate");
    for (rel, content) in &files { write_file(&out_dir, rel, content); }
    let _ = std::fs::remove_dir_all(&app);
    let target_dir = common::shared_emitted_target_dir();
    let out = common::run_cargo_offline_first(&["test", "--locked"], &out_dir.join("Cargo.toml"), Some(&target_dir), true);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if out.status.success() { let _ = std::fs::remove_dir_all(&out_dir); }
    assert!(out.status.success(), "CP6b oracle failed:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}");
}

const CP6B_LIVE_TEST: &str = r##"
#[cfg(test)]
mod cp6b_live {
    use super::*;
    use std::io::{Read, Write};
    fn raw_req(addr: std::net::SocketAddr, req: &str) -> (u16, String, String) {
        let mut s = std::net::TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut buf = Vec::new(); s.read_to_end(&mut buf).unwrap();
        let raw = String::from_utf8_lossy(&buf).into_owned();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
        let st = head.lines().next().unwrap_or("").split_whitespace().nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
        (st, head.to_string(), body.to_string())
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unified_sql_web_e2e_and_negative_paths() {
        std::env::set_var("SECRET_KEY_BASE", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        web_runtime::init_web_keys().unwrap();
        let db_path = std::env::temp_dir().join(format!("cp6b_live_{}.sqlite3", std::process::id()));
        let _ = std::fs::remove_file(&db_path);
        let p = db_path.to_string_lossy().into_owned();
        let mut db = db::open_db_at(&p, 2).unwrap();
        db::run_migrations(&mut db).await.unwrap();
        {
            let c = rusqlite::Connection::open(&p).unwrap();
            c.execute("INSERT INTO users (id, name, email, role) VALUES (1, 'Admin', 'a@t.io', 1), (2, 'Member <M>', 'm@t.io', 0)", []).unwrap();
            c.execute("INSERT INTO rooms (id, name) VALUES (1, 'General')", []).unwrap();
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = routes::router(std::sync::Arc::new(db));
        tokio::spawn(async move { let _ = axum::serve(listener, app).await; });

        // 1. Unauthenticated -> 302 /session/new
        let (st, head, _) = raw_req(addr, "GET /rooms/1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 302);
        assert!(head.to_ascii_lowercase().contains("location:") && head.contains("/session/new"), "{head}");

        // 2. Login as member (id=2) -> gets signed session_token cookie
        let (st, head, _) = raw_req(addr, "POST /login/2 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 302);
        let member_cookie = head.lines().find(|l| l.to_ascii_lowercase().starts_with("set-cookie: session_token=")).expect("session_token cookie").split(':').nth(1).unwrap().trim().split(';').next().unwrap().to_string();

        // 3. Member hits /bots -> 403 Forbidden (negative authz path)
        let (st, _, _) = raw_req(addr, &format!("GET /bots HTTP/1.1\r\nHost: localhost\r\nCookie: {member_cookie}\r\nConnection: close\r\n\r\n"));
        assert_eq!(st, 403);

        // 4. Member hits unknown room /rooms/999 -> rescue_from redirects / with _app_session=tok.room_not_found
        let (st, head, _) = raw_req(addr, &format!("GET /rooms/999 HTTP/1.1\r\nHost: localhost\r\nCookie: {member_cookie}; _app_session=abc\r\nConnection: close\r\n\r\n"));
        assert_eq!(st, 302);
        assert!(head.contains("_app_session=abc.room_not_found"), "{head}");

        // 5. Member visits /rooms/1 with alert cookie -> shows alert once + @viewer + clears cookie
        let (st, head, body) = raw_req(addr, &format!("GET /rooms/1 HTTP/1.1\r\nHost: localhost\r\nCookie: {member_cookie}; _app_session=abc.room_not_found\r\nConnection: close\r\n\r\n"));
        assert_eq!(st, 200);
        assert!(body.contains("ALERT:Room not found or inaccessible"), "{body}");
        assert!(body.contains("General"), "{body}");
        assert!(head.contains("_app_session=abc;"), "{head}");

        // 6. respond_to format.json + h() escaping
        let (st, _, body) = raw_req(addr, &format!("GET /users HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nCookie: {member_cookie}\r\nConnection: close\r\n\r\n"));
        assert_eq!(st, 200);
        assert!(body.contains("Member &lt;M&gt;"), "{body}");

        // 7. begin..rescue ActiveRecord::RecordNotUnique on duplicate signup
        let form = "name=New&email=dup@t.io";
        let (st, head, _) = raw_req(addr, &format!("POST /signup HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}", form.len()));
        assert_eq!(st, 302);
        assert!(head.to_ascii_lowercase().contains("location:") && head.contains("/ok"), "{head}");
        let (st, head, _) = raw_req(addr, &format!("POST /signup HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{form}", form.len()));
        assert_eq!(st, 302);
        assert!(head.to_ascii_lowercase().contains("location:") && head.contains("/duplicate"), "{head}");

        // 8. Admin login -> /bots returns 200
        let (st, head, _) = raw_req(addr, "POST /login/1 HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert_eq!(st, 302);
        let admin_cookie = head.lines().find(|l| l.to_ascii_lowercase().starts_with("set-cookie: session_token=")).unwrap().split(':').nth(1).unwrap().trim().split(';').next().unwrap().to_string();
        let (st, _, body) = raw_req(addr, &format!("GET /bots HTTP/1.1\r\nHost: localhost\r\nCookie: {admin_cookie}\r\nConnection: close\r\n\r\n"));
        assert_eq!(st, 200);
        assert!(body.contains("Bots for Admin"), "{body}");
        let _ = std::fs::remove_file(&db_path);
    }
}
"##;
