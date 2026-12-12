use r2r_axum::compile;
use std::path::{Path, PathBuf};

fn tmp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("r2r_axum_ctrl_ns_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(root: &Path, rel: &str, body: &str) -> PathBuf {
    let path = root.join(rel);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn controller_namespace_mismatch_is_refused() {
    let dir = tmp_dir("bad");
    write(&dir, "app/controllers/accounts/bots_controller.rbst", r#"controller "Rooms" do
  def index
    render plain: "x"
  end
end
"#);
    let app_src = "application \"ns_bad\" do\n  use_dsl \"app/controllers/accounts/bots_controller.rbst\"\nend\n";
    let app = write(&dir, "app.rbst", app_src);
    let err = compile(&app.to_string_lossy(), app_src).expect_err("path/name mismatch must fail");
    assert!(err.to_string().contains("E-AXUM-CTRL-NAMESPACE"), "unexpected error: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn controller_namespace_matching_or_inferred_is_accepted() {
    for (tag, decl) in [("explicit", "controller \"Accounts::Bots\" do"), ("inferred", "controller do")] {
        let dir = tmp_dir(tag);
        write(&dir, "app/controllers/accounts/bots_controller.rbst", &format!(
            "{decl}\n  def index\n    render plain: \"x\"\n  end\nend\n"
        ));
        let app_src = format!("application \"ns_ok_{tag}\" do\n  use_dsl \"app/controllers/accounts/bots_controller.rbst\"\nend\n");
        let app = write(&dir, "app.rbst", &app_src);
        let ir = compile(&app.to_string_lossy(), &app_src).unwrap_or_else(|e| panic!("{tag}: {e}"));
        assert!(ir.controllers.iter().any(|c| c.name == "accounts/bots"), "{tag}: controller missing");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn pack_relative_use_dsl_rebases_and_attributes_membership() {
    let dir = tmp_dir("pack");
    write(&dir, "packs/rooms/pack.rbst", r#"pack :rooms do
  use_dsl "app/controllers/rooms_controller.rbst"
  use_dsl "config/routes.rbst"
end
"#);
    write(&dir, "packs/rooms/app/controllers/rooms_controller.rbst", r#"controller do
  def index
    render plain: "rooms"
  end
end
"#);
    write(&dir, "packs/rooms/config/routes.rbst", r#"fragment dsl: :web do
  get "/rooms" do
    text("rooms")
  end
end
"#);
    let app_src = "application \"pack_rooms\" do\n  use_dsl \"packs/rooms/pack.rbst\"\nend\n";
    let app = write(&dir, "app.rbst", app_src);
    let ir = compile(&app.to_string_lossy(), app_src).unwrap_or_else(|e| panic!("{e}"));
    assert!(ir.use_dsls.iter().any(|p| p == "packs/rooms/app/controllers/rooms_controller.rbst"));
    assert!(ir.use_dsls.iter().any(|p| p == "packs/rooms/config/routes.rbst"));
    assert_eq!(ir.packs_cfg.controller_packs.get("rooms").map(String::as_str), Some("rooms"));
    assert!(ir.packs_cfg.route_packs.values().any(|p| p == "rooms"), "route must inherit pack membership");
    assert!(ir.routes.iter().any(|r| r.path == "/rooms"), "routes.rbst route missing");
    assert!(ir.routes.iter().any(|r| r.body_source.contains("text(\"rooms\")") || r.body_source.contains("rooms")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn before_action_provides_binds_filter_result() {
    let src = r#"
application "provides_app" do
  controller "Rooms" do
    before_action :set_room, only: [:show], provides: :room

    def show
      render plain: room
    end

    def index
      render plain: "idx"
    end

    def set_room
      r = params[:id]
      return render plain: "room not found", status: :not_found if r.nil?
      r
    end
  end

  get "/rooms/:id", controller: "Rooms", action: :show
  get "/rooms", controller: "Rooms", action: :index
end
"#;
    let ir = compile("provides_app.rbst", src).unwrap_or_else(|e| panic!("{e}"));
    let show = ir.routes.iter().find(|r| r.path == "/rooms/:id").expect("show route");
    assert!(show.body_source.contains("room = r"), "body: {}", show.body_source);
    assert!(show.body_source.contains("room not found"));
    let index = ir.routes.iter().find(|r| r.path == "/rooms").expect("index route");
    assert!(!index.body_source.contains("room = r"), "filter must not bind on index");
    assert!(!index.body_source.contains("room not found"));
}

#[test]
fn before_action_provides_rejects_invalid_identifier() {
    let src = r#"
application "bad_provides" do
  controller "Rooms" do
    before_action :set_room, only: [:show], provides: "Bad Name"
    def show
      render plain: "x"
    end
    def set_room
      "x"
    end
  end
  get "/rooms/:id", controller: "Rooms", action: :show
end
"#;
    let err = compile("bad_provides.rbst", src).expect_err("invalid provides must fail");
    assert!(err.to_string().contains("E-AXUM-CTRL"), "unexpected error: {err}");
}

#[test]
fn layout_locals_merge_into_render_locals_with_explicit_override() {
    let src = r#"
application "layout_locals_app" do
  controller "Rooms" do
    layout_locals do
      current_user = session[:user] || ""
      notice = flash[:notice] || ""
    end

    def index
      render "rooms/index", locals: {}
    end

    def show
      render html: "<p>x</p>", locals: { notice: "explicit" }
    end
  end

  get "/rooms", controller: "Rooms", action: :index
  get "/rooms/:id", controller: "Rooms", action: :show
end
"#;
    let ir = compile("layout_locals_app.rbst", src).unwrap_or_else(|e| panic!("{e}"));
    let index = ir.routes.iter().find(|r| r.path == "/rooms").expect("index");
    assert!(index.body_source.contains("current_user = session[:user] || \"\""));
    assert!(index.body_source.contains("notice = flash[:notice] || \"\""));
    assert!(index.body_source.contains("current_user: current_user"), "body: {}", index.body_source);
    assert!(index.body_source.contains("notice: notice"), "body: {}", index.body_source);

    let show = ir.routes.iter().find(|r| r.path == "/rooms/:id").expect("show");
    assert!(show.body_source.contains("current_user: current_user"), "body: {}", show.body_source);
    assert!(!show.body_source.contains("notice: notice"), "explicit locals must win: {}", show.body_source);
    assert!(show.body_source.contains("notice: \"explicit\""), "body: {}", show.body_source);
}

#[test]
fn bare_controller_file_is_a_first_class_fragment() {
    let dir = tmp_dir("bare");
    write(&dir, "packs/rooms/pack.rbst", r#"pack :rooms do
  use_dsl "app/controllers/rooms_controller.rbst"
end
"#);
    // No "fragment dsl: :web do ... end" wrapper: a bare top-level controller.
    write(&dir, "packs/rooms/app/controllers/rooms_controller.rbst", r#"# Rooms controller: bare top-level controller do.
controller do
  def index
    render plain: "rooms"
  end
end
"#);
    let app_src = "application \"bare_rooms\" do\n  use_dsl \"packs/rooms/pack.rbst\"\nend\n";
    let app = write(&dir, "app.rbst", app_src);
    let ir = compile(&app.to_string_lossy(), app_src).unwrap_or_else(|e| panic!("bare controller must load: {e}"));
    let names: Vec<&str> = ir.controllers.iter().map(|c| c.name.as_str()).collect();
    assert!(names.contains(&"rooms"), "bare controller missing: {names:?}");
    assert_eq!(ir.packs_cfg.controller_packs.get("rooms").map(String::as_str), Some("rooms"), "bare controller must keep pack ownership");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bare_controller_file_still_enforces_namespace() {
    let dir = tmp_dir("bare_bad");
    write(&dir, "packs/rooms/pack.rbst", "pack :rooms do\n  use_dsl \"app/controllers/rooms_controller.rbst\"\nend\n");
    write(&dir, "packs/rooms/app/controllers/rooms_controller.rbst", r#"controller "Bots" do
  def index
    render plain: "x"
  end
end
"#);
    let app_src = "application \"bare_bad_rooms\" do\n  use_dsl \"packs/rooms/pack.rbst\"\nend\n";
    let app = write(&dir, "app.rbst", app_src);
    let err = compile(&app.to_string_lossy(), app_src).expect_err("mismatched bare controller must fail");
    assert!(err.to_string().contains("E-AXUM-CTRL-NAMESPACE"), "unexpected error: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn controller_inline_route_is_refused() {
    let src = r#"
application "inline_route_app" do
  controller "Rooms" do
    post "/x", action: :y
    def y
      render plain: "y"
    end
  end
end
"#;
    let err = compile("inline_route_app.rbst", src).expect_err("inline controller route must fail");
    assert!(err.to_string().contains("E-AXUM-CTRL-ROUTE"), "unexpected error: {err}");
}

#[test]
fn fragment_wrapper_in_controller_file_is_refused() {
    let dir = tmp_dir("frag_wrap");
    write(&dir, "app/controllers/rooms_controller.rbst", r#"fragment dsl: :web do
  controller do
    def index
      render plain: "x"
    end
  end
end
"#);
    let app_src = "application \"frag_wrap_app\" do\n  use_dsl \"app/controllers/rooms_controller.rbst\"\nend\n";
    let app = write(&dir, "app.rbst", app_src);
    let err = compile(&app.to_string_lossy(), app_src).expect_err("fragment wrapper must fail");
    assert!(err.to_string().contains("E-AXUM-CTRL-FRAGMENT"), "unexpected error: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn application_controller_inherits_locals_filters_and_skip() {
    let dir = tmp_dir("app_ctrl");
    write(&dir, "app/controllers/application_controller.rbst", r#"controller do
  layout_locals do
    current_user = session[:user] || ""
  end
  before_action :require_user, provides: :actor
  def require_user
    return head(:unauthorized) if session[:user].nil?
    session[:user]
  end
end
"#);
    write(&dir, "app/controllers/rooms_controller.rbst", r#"controller do
  skip_before_action :require_user, only: [:index]
  def index
    render "rooms/index", locals: {}
  end
  def create
    render json: { ok: true }
  end
end
"#);
    write(&dir, "config/routes.rbst", r#"fragment dsl: :web do
  resources :rooms, only: [:index, :create]
end
"#);
    let app_src = "application \"app_ctrl_app\" do\n  use_dsl \"app/controllers/application_controller.rbst\"\n  use_dsl \"app/controllers/rooms_controller.rbst\"\n  use_dsl \"config/routes.rbst\"\nend\n";
    let app = write(&dir, "app.rbst", app_src);
    let ir = compile(&app.to_string_lossy(), app_src).unwrap_or_else(|e| panic!("{e}"));
    let index = ir.routes.iter().find(|r| r.path == "/rooms" && r.body_source.contains("rooms/index")).expect("index route");
    assert!(index.body_source.contains("current_user = session[:user]"), "HTML index gets layout_locals: {}", index.body_source);
    assert!(index.body_source.contains("current_user: current_user"), "HTML index merges locals: {}", index.body_source);
    assert!(!index.body_source.contains("actor = session[:user]"), "skip must drop filter: {}", index.body_source);
    let create = ir.routes.iter().find(|r| r.path == "/rooms" && r.body_source.contains("ok: true")).expect("create route");
    assert!(!create.body_source.contains("current_user = session[:user]"), "JSON-only create must NOT emit layout_locals: {}", create.body_source);
    assert!(create.body_source.contains("actor = session[:user]"), "create inherits filter: {}", create.body_source);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn top_level_route_resolves_controller_to_and_controller_action() {
    let dir = tmp_dir("route_target");
    write(&dir, "app/controllers/rooms/memberships_controller.rbst", r#"controller do
  def destroy
    render plain: "bye"
  end
end
"#);
    write(&dir, "config/routes.rbst", r#"fragment dsl: :web do
  post "/rooms/:room_id/memberships/:membership_id/delete", to: "rooms/memberships#destroy"
  delete "/rooms/:room_id/memberships/:membership_id", controller: "Rooms::Memberships", action: :destroy
end
"#);
    let app_src = "application \"route_target_app\" do\n  use_dsl \"app/controllers/rooms/memberships_controller.rbst\"\n  use_dsl \"config/routes.rbst\"\nend\n";
    let app = write(&dir, "app.rbst", app_src);
    let ir = compile(&app.to_string_lossy(), app_src).unwrap_or_else(|e| panic!("{e}"));
    let to_route = ir.routes.iter().find(|r| r.path.contains("memberships/:membership_id/delete")).expect("to route");
    assert!(to_route.body_source.contains("bye"), "to route body: {}", to_route.body_source);
    let ctrl_route = ir.routes.iter().find(|r| r.path.ends_with("memberships/:membership_id")).expect("controller route");
    assert!(ctrl_body(&ctrl_route.body_source), "controller route body: {}", ctrl_route.body_source);
    let _ = std::fs::remove_dir_all(&dir);
}

fn ctrl_body(body: &str) -> bool {
    body.contains("bye")
}

#[test]
fn layout_locals_injected_on_html_actions_and_omitted_on_json_actions() {
    let dir = tmp_dir("layout_html_only");
    write(&dir, "app/controllers/application_controller.rbst", r#"controller do
  layout_locals do
    current_user = session[:user] || ""
    notice = flash[:notice] || ""
  end
end
"#);
    write(&dir, "app/controllers/rooms_controller.rbst", r#"controller do
  def index
    render "rooms/index", locals: { title: "Rooms" }
  end
  def show
    render html: "<p>ok</p>", locals: {}
  end
  def create
    render json: { ok: true }, status: :created
  end
  def destroy
    redirect_to "/rooms", status: :see_other
  end
end
"#);
    write(&dir, "config/routes.rbst", r#"fragment dsl: :web do
  resources :rooms, only: [:index, :show, :create, :destroy]
end
"#);
    let app_src = "application \"html_only_app\" do\n  use_dsl \"app/controllers/application_controller.rbst\"\n  use_dsl \"app/controllers/rooms_controller.rbst\"\n  use_dsl \"config/routes.rbst\"\nend\n";
    let app = write(&dir, "app.rbst", app_src);
    let ir = compile(&app.to_string_lossy(), app_src).unwrap_or_else(|e| panic!("{e}"));
    let index = ir.routes.iter().find(|r| r.body_source.contains("rooms/index")).expect("index");
    assert!(index.body_source.contains("current_user = session[:user]"), "{}", index.body_source);
    assert!(index.body_source.contains("notice = flash[:notice]"), "{}", index.body_source);
    assert!(index.body_source.contains("current_user: current_user"), "{}", index.body_source);
    let show = ir.routes.iter().find(|r| r.body_source.contains("<p>ok</p>")).expect("show");
    assert!(show.body_source.contains("current_user = session[:user]"), "{}", show.body_source);
    let create = ir.routes.iter().find(|r| r.body_source.contains("ok: true")).expect("create");
    assert!(!create.body_source.contains("current_user ="), "JSON action must not emit layout_locals: {}", create.body_source);
    assert!(!create.body_source.contains("notice ="), "JSON action must not emit layout_locals: {}", create.body_source);
    let destroy = ir.routes.iter().find(|r| r.body_source.contains("redirect_to")).expect("destroy");
    assert!(!destroy.body_source.contains("current_user ="), "redirect action must not emit layout_locals: {}", destroy.body_source);
    let _ = std::fs::remove_dir_all(&dir);
}
