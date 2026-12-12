use crate::compile;
use crate::emit::files as emit_files;

#[test]
fn form_params_auto_enable_axum_form_feature_only_when_present() {
    let form_src = r#"
application "form_app" do
  params :SignupParams do
    field :email, :string, in: :form
    field :nickname, :string, in: :form, optional: true
  end

  post "/signup", params: :SignupParams do
    render plain: (params[:email] || "")
  end
end
"#;
    let ir = compile("form_app.rbst", form_src).expect("form app should compile");
    assert!(ir.needs_axum_form());
    let files = emit_files(&ir);
    let cargo = &files["Cargo.toml"];
    assert!(
        cargo.contains(r#"features = ["http1", "tokio", "query", "json", "form"]"#),
        "form feature missing from Cargo.toml:\n{cargo}"
    );

    let plain_src = r#"
application "plain_app" do
  get "/ping" do
    render plain: "pong"
  end
end
"#;
    let plain_ir = compile("plain_app.rbst", plain_src).expect("plain app should compile");
    assert!(!plain_ir.needs_axum_form());
    let plain_files = emit_files(&plain_ir);
    let plain_cargo = &plain_files["Cargo.toml"];
    assert!(plain_cargo.contains(
        r#"axum = { version = "0.8", default-features = false, features = ["http1", "tokio", "query", "json"] }"#
    ));
    assert!(!plain_cargo.contains("\"form\""));
}

#[test]
fn controller_resources_before_action_in_pack_stamp_pack_and_emit_handlers() {
    let src = r#"
application "pack_rooms_ctrl" do
  set :rust, :none

  params :RoomCreateParams do
    field :name, :string, in: :form
  end

  params :RoomUpdateParams do
    field :id, :i64, in: :path
    field :name, :string, in: :form
  end

  params :MessageParams do
    field :id, :i64, in: :path
    field :body, :string, in: :form
  end

  pack :rooms do
    owns_tables [:rooms]

    controller "Rooms" do
      before_action :guard, only: [:create, :update, :destroy]
      params :create, :RoomCreateParams
      params update: :RoomUpdateParams

      def index
        render plain: "rooms"
      end
      def show
        render plain: params[:id]
      end
      def create
        render plain: "created"
      end
      def update
        render plain: "updated"
      end
      def destroy
        head :no_content
      end
      def messages
        render plain: "messages"
      end
      def search
        render plain: "search"
      end
      private
      def guard
        return head(:unauthorized) unless session[:user]
      end
    end

    resources :rooms, only: [:index, :show, :create, :update, :destroy] do
      member do
        post :messages, params: :MessageParams
      end
      collection do
        get :search
      end
    end
  end

  mount :rooms, at: "/"
end
"#;
    let ir = compile("pack_rooms_ctrl.rbst", src).expect("pack controller app should compile");

    let find = |m: &str, p: &str| ir.routes.iter().find(|r| r.method.as_upper() == m && r.path == p);
    assert_eq!(find("POST", "/rooms").and_then(|r| r.params.as_deref()), Some("RoomCreateParams"));
    assert_eq!(find("PATCH", "/rooms/:id").and_then(|r| r.params.as_deref()), Some("RoomUpdateParams"));
    assert_eq!(find("POST", "/rooms/:id/messages").and_then(|r| r.params.as_deref()), Some("MessageParams"));
    assert!(find("GET", "/rooms/search").is_some(), "collection route missing");

    for (idx, route) in ir.routes.iter().enumerate() {
        assert_eq!(
            ir.packs_cfg.route_packs.get(&idx).map(String::as_str),
            Some("rooms"),
            "route {} {} lost pack ownership",
            route.method.as_upper(),
            route.path
        );
    }

    let files = emit_files(&ir);
    let routes_rs = &files["src/routes.rs"];
    assert!(routes_rs.contains("pub fn rooms_path() -> &'static str"));
    assert!(routes_rs.contains("pub fn room_path(id: impl std::fmt::Display) -> String"));
    assert!(routes_rs.contains("pub fn messages_room_path(id: impl std::fmt::Display) -> String"));
    assert!(!routes_rs.contains("\"POST /rooms\"\n"), "controller route fell back to stub handler");
}

#[test]
fn per_action_params_on_sql_controller_emit_form_extractor() {
    let src = r#"
application "pack_rooms_sql" do
  set :rust, :none
  database :sqlite, ":memory:"

  table :rooms do
    column :id, :i64, primary_key: true
    column :name, :string
  end

  record :RoomRow do
    field :id, :i64
    field :name, :string
  end

  params :RoomCreateParams do
    field :name, :string, in: :form
  end

  pack :rooms do
    owns_tables [:rooms]

    query :find_room, args: { name: :string }, returns: :RoomRow?, sql: "SELECT id, name FROM rooms WHERE name = :name LIMIT 1"

    controller "Rooms" do
      params :create, :RoomCreateParams

      def create
        room = db.find_room(name: params[:name])
        render json: room
      end
    end

    resources :rooms, only: [:create]
  end
end
"#;
    let ir = compile("pack_rooms_sql.rbst", src).expect("sql controller app should compile");
    let route = ir.routes.iter().find(|r| r.method.as_upper() == "POST" && r.path == "/rooms").unwrap();
    assert_eq!(route.params.as_deref(), Some("RoomCreateParams"));

    let files = emit_files(&ir);
    let routes_rs = &files["src/routes.rs"];
    assert!(
        routes_rs.contains("axum::Form(form_params): axum::Form<RoomCreateParams>"),
        "form extractor missing:\n{routes_rs}"
    );
    assert!(files["Cargo.toml"].contains("\"form\""));
}

#[test]
fn resource_and_member_routes_in_pack_keep_pack_ownership() {
    let src = r#"
application "pack_chat" do
  set :rust, :none

  params :MessageParams do
    field :id, :i64, in: :path
    field :body, :string, in: :form
  end

  pack :chat do
    controller "Session" do
      def show
        render plain: "sess"
      end
      def create
        render plain: "login"
      end
      def destroy
        head :no_content
      end
    end

    controller "Rooms" do
      def index
        render plain: "rooms"
      end
      def show
        render plain: params[:id]
      end
      def messages
        render plain: "messages"
      end
    end

    resources :rooms, only: [:index, :show] do
      member do
        post :messages, params: :MessageParams
      end
    end

    resource :session, only: [:show, :create, :destroy]
  end

  mount :chat, at: "/chat"
end
"#;
    let ir = compile("pack_chat.rbst", src).expect("singular resource pack app should compile");
    let paths: Vec<(String, String)> = ir.routes.iter().map(|r| (r.method.as_upper().to_string(), r.path.clone())).collect();
    assert!(paths.contains(&("GET".into(), "/chat/rooms".into())));
    assert!(paths.contains(&("GET".into(), "/chat/rooms/:id".into())));
    assert!(paths.contains(&("POST".into(), "/chat/rooms/:id/messages".into())));
    assert!(paths.contains(&("GET".into(), "/chat/session".into())));
    assert!(paths.contains(&("POST".into(), "/chat/session".into())));
    assert!(paths.contains(&("DELETE".into(), "/chat/session".into())));
    for (idx, route) in ir.routes.iter().enumerate() {
        assert_eq!(
            ir.packs_cfg.route_packs.get(&idx).map(String::as_str),
            Some("chat"),
            "route {} {} lost pack ownership",
            route.method.as_upper(),
            route.path
        );
    }
}

#[test]
fn controller_params_rejects_unknown_params_struct() {
    let src = r#"
application "bad_ctrl_params" do
  controller "Rooms" do
    params :create, :GhostParams
    def create
      render plain: "nope"
    end
  end
  resources :rooms, only: [:create]
end
"#;
    let err = compile("bad_ctrl_params.rbst", src).expect_err("unknown controller params must fail");
    assert!(err.to_string().contains("E-AXUM-PARAMS"), "got: {err}");
}
