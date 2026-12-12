//! Tier-0 `r2r-ir` lowering, route matching, Wave T4 auth guard, and HTML render tests.

use std::path::Path;

use r2r_axum::{lower_to_ir, match_route};
use r2r_ir::{
    validate_module, CapabilityDecl, CapabilityId, EffectMask, EvalConfig, FaultProfile, IrExpr,
    IrFn, IrLit, IrModule, IrParam, IrStmt, IrType, SimHost, SimPrincipal, SimRequest,
    CAP_HTML_ESCAPE,
};

fn run_matched(
    lowered: &r2r_axum::AxumLoweredIr,
    host: &mut SimHost,
    method: &str,
    path: &str,
    mut req: SimRequest,
) -> r2r_ir::SimResponse {
    if let Some((idx, params)) = match_route(&lowered.routes, method, path) {
        for (k, v) in params {
            req.params.insert(k, v);
        }
        r2r_ir::run_web_request(
            &lowered.module,
            host,
            &lowered.routes[idx].fn_name,
            req,
            &EvalConfig::default(),
        )
        .expect("route evaluation should succeed")
    } else if let Some(ref nf) = lowered.not_found_fn {
        r2r_ir::run_web_request(&lowered.module, host, nf, req, &EvalConfig::default())
            .expect("not_found handler evaluation should succeed")
    } else {
        r2r_ir::SimResponse::not_found("Not Found")
    }
}

#[test]
fn lower_static_param_case_redirect_not_found_and_file_text() {
    let src = r##"
application "site_demo", version: "0.1.0" do
  get "/" do
    greeting = "Welcome"
    text "#{greeting} home"
  end

  get "/dialects/:slug" do
    case params[:slug]
    when "axum"
      html "<h1>Axum</h1>"
    when "sql"
      json status: "ok", dialect: "sql"
    else
      not_found
    end
  end

  get "/old" do
    redirect_to "/dialects/axum", status: 301
  end

  get "/readme" do
    file_text "docs/readme.txt"
  end

  get "/greet/:name" do
    who = params[:name]
    text "hello #{who}!"
  end

  get "/search" do
    if query[:q] == "rust"
      text "found rust"
    elsif headers["x-mode"] != ""
      text headers["x-mode"]
    else
      text "empty"
    end
  end

  not_found do
    render plain: "custom-404", status: 404
  end
end
"##;

    let lowered = lower_to_ir(Path::new("app.rbst"), src).expect("lower_to_ir should succeed");
    validate_module(&lowered.module).expect("lowered module must validate cleanly");
    assert_eq!(lowered.routes.len(), 6);
    assert_eq!(lowered.not_found_fn.as_deref(), Some("not_found_handler"));

    let mut host = SimHost::new("web", "site_demo", 1, FaultProfile::none());
    host.register_file("docs/readme.txt", "r2r deterministic web docs");

    let home = run_matched(&lowered, &mut host, "GET", "/", SimRequest::get("/"));
    assert_eq!(home.status, 200);
    assert_eq!(home.content_type, "text/plain; charset=utf-8");
    assert_eq!(home.body, "Welcome home");

    let axum = run_matched(&lowered, &mut host, "GET", "/dialects/axum", SimRequest::get("/dialects/axum"));
    assert_eq!(axum.status, 200);
    assert_eq!(axum.content_type, "text/html; charset=utf-8");
    assert_eq!(axum.body, "<h1>Axum</h1>");

    let sql = run_matched(&lowered, &mut host, "GET", "/dialects/sql", SimRequest::get("/dialects/sql"));
    assert_eq!(sql.status, 200);
    assert_eq!(sql.content_type, "application/json");
    assert!(sql.body.contains(r#""dialect":"sql""#));

    let missing_slug = run_matched(&lowered, &mut host, "GET", "/dialects/unknown", SimRequest::get("/dialects/unknown"));
    assert_eq!(missing_slug.status, 404);
    assert_eq!(missing_slug.body, "custom-404");

    let redir = run_matched(&lowered, &mut host, "GET", "/old", SimRequest::get("/old"));
    assert_eq!(redir.status, 301);
    assert_eq!(redir.headers.get("location").map(String::as_str), Some("/dialects/axum"));

    let readme = run_matched(&lowered, &mut host, "GET", "/readme", SimRequest::get("/readme"));
    assert_eq!(readme.status, 200);
    assert_eq!(readme.body, "r2r deterministic web docs");

    let greet = run_matched(&lowered, &mut host, "GET", "/greet/Ada", SimRequest::get("/greet/Ada"));
    assert_eq!(greet.status, 200);
    assert_eq!(greet.body, "hello Ada!");

    let q_hit = run_matched(
        &lowered,
        &mut host,
        "GET",
        "/search?q=rust",
        SimRequest::get("/search").with_query("q", "rust"),
    );
    assert_eq!(q_hit.body, "found rust");

    let h_hit = run_matched(
        &lowered,
        &mut host,
        "GET",
        "/search",
        SimRequest::get("/search").with_header("X-Mode", "turbo"),
    );
    assert_eq!(h_hit.body, "turbo");

    let fallback = run_matched(&lowered, &mut host, "GET", "/nope", SimRequest::get("/nope"));
    assert_eq!(fallback.status, 404);
    assert_eq!(fallback.body, "custom-404");
}

#[test]
fn match_route_handles_static_params_wildcards_and_precedence() {
    let routes = vec![
        r2r_axum::LoweredRouteMeta {
            method: "GET".into(),
            path: "/dialects/:slug".into(),
            fn_name: "route_0".into(),
            has_auth_guard: false,
            renders_view: None,
        },
        r2r_axum::LoweredRouteMeta {
            method: "GET".into(),
            path: "/dialects/featured".into(),
            fn_name: "route_1".into(),
            has_auth_guard: false,
            renders_view: None,
        },
        r2r_axum::LoweredRouteMeta {
            method: "GET".into(),
            path: "/files/*filepath".into(),
            fn_name: "route_2".into(),
            has_auth_guard: false,
            renders_view: None,
        },
    ];

    let (idx_static, params_static) = match_route(&routes, "GET", "/dialects/featured").unwrap();
    assert_eq!(idx_static, 1);
    assert!(params_static.is_empty());

    let (idx_param, params_param) = match_route(&routes, "get", "/dialects/ir?v=1").unwrap();
    assert_eq!(idx_param, 0);
    assert_eq!(params_param.get("slug").map(String::as_str), Some("ir"));

    let (idx_wild, params_wild) = match_route(&routes, "GET", "/files/a/b/c.txt").unwrap();
    assert_eq!(idx_wild, 2);
    assert_eq!(params_wild.get("filepath").map(String::as_str), Some("a/b/c.txt"));

    assert!(match_route(&routes, "POST", "/dialects/ir").is_none());
}

#[test]
fn wave_t4_auth_guards_enforce_401_403_and_200() {
    let src = r##"
application "guarded_app", version: "0.1.0" do
  auth do
    scope :read, bit: 0
    scope :write, bit: 3
    role :viewer, scopes: [:read]
    role :editor, scopes: [:read, :write]
  end

  get "/public" do
    text "open"
  end

  get "/admin/articles",
      require_auth: true,
      require_role: :editor,
      require_scope: :write,
      pack: :editorial do
    text "secret-articles"
  end
end
"##;

    let lowered = lower_to_ir(Path::new("guarded.rbst"), src).expect("lower guarded app");
    validate_module(&lowered.module).expect("guarded module validates");
    assert!(!lowered.routes[0].has_auth_guard);
    assert!(lowered.routes[1].has_auth_guard);

    let mut host = SimHost::new("web", "guarded_app", 7, FaultProfile::none());

    let pub_resp = run_matched(&lowered, &mut host, "GET", "/public", SimRequest::get("/public"));
    assert_eq!(pub_resp.status, 200);
    assert_eq!(pub_resp.body, "open");

    // 401 when unauthenticated
    let r401 = run_matched(
        &lowered,
        &mut host,
        "GET",
        "/admin/articles",
        SimRequest::get("/admin/articles"),
    );
    assert_eq!(r401.status, 401);
    assert_eq!(r401.content_type, "application/json");
    assert!(r401.body.contains("unauthorized"));

    // 403 wrong role
    let wrong_role = SimPrincipal::new("u1", "viewer", 1u64 << 3, Some("editorial".into()));
    let r403_role = run_matched(
        &lowered,
        &mut host,
        "GET",
        "/admin/articles",
        SimRequest::get("/admin/articles").with_principal(wrong_role),
    );
    assert_eq!(r403_role.status, 403);
    assert!(r403_role.body.contains("forbidden"));

    // 403 missing scope bit (bit 0 instead of bit 3)
    let missing_scope = SimPrincipal::new("u2", "editor", 1u64 << 0, Some("editorial".into()));
    let r403_scope = run_matched(
        &lowered,
        &mut host,
        "GET",
        "/admin/articles",
        SimRequest::get("/admin/articles").with_principal(missing_scope),
    );
    assert_eq!(r403_scope.status, 403);

    // 403 wrong pack
    let wrong_pack = SimPrincipal::new("u3", "editor", 1u64 << 3, Some("billing".into()));
    let r403_pack = run_matched(
        &lowered,
        &mut host,
        "GET",
        "/admin/articles",
        SimRequest::get("/admin/articles").with_principal(wrong_pack),
    );
    assert_eq!(r403_pack.status, 403);

    // 200 valid principal
    let valid = SimPrincipal::new("u4", "editor", (1u64 << 0) | (1u64 << 3), Some("editorial".into()));
    let r200 = run_matched(
        &lowered,
        &mut host,
        "GET",
        "/admin/articles",
        SimRequest::get("/admin/articles").with_principal(valid),
    );
    assert_eq!(r200.status, 200);
    assert_eq!(r200.body, "secret-articles");
}

#[test]
fn render_view_invokes_mounted_html_module_across_arities() {
    let src = r##"
application "views_app", version: "0.1.0" do
  get "/" do
    render :home
  end

  get "/hello/:user" do
    render :greeting, user: params[:user]
  end

  get "/card" do
    render :card, title: "Hello", badge: "New"
  end
end
"##;

    let lowered = lower_to_ir(Path::new("views.rbst"), src).expect("lower views app");
    validate_module(&lowered.module).expect("views app validates");
    assert_eq!(lowered.routes[0].renders_view.as_deref(), Some("home"));
    assert_eq!(lowered.routes[1].renders_view.as_deref(), Some("greeting"));
    assert_eq!(lowered.routes[2].renders_view.as_deref(), Some("card"));

    let mut stub_html = IrModule::new("views", "html");
    stub_html.capabilities.push(CapabilityDecl {
        id: CapabilityId::new(CAP_HTML_ESCAPE),
        provider: "html".into(),
        op: "escape".into(),
        takes: vec![IrType::Str],
        gives: IrType::Str,
        effects: EffectMask::EMPTY,
        doc: None,
    });
    stub_html.functions.push(IrFn {
        name: "render_home".into(),
        public: true,
        params: vec![],
        ret: IrType::Str,
        effects: EffectMask::EMPTY,
        body: vec![IrStmt::Return(Some(IrExpr::Lit(IrLit::Str(
            "<title>Home</title><main><h1>Welcome</h1></main>".into(),
        ))))],
        doc: None,
        mut_self_state: None,
    });
    stub_html.functions.push(IrFn {
        name: "render_greeting".into(),
        public: true,
        params: vec![IrParam::new("user", IrType::Str)],
        ret: IrType::Str,
        effects: EffectMask::EMPTY,
        body: vec![IrStmt::Return(Some(IrExpr::CapCall {
            cap: CapabilityId::new(CAP_HTML_ESCAPE),
            args: vec![IrExpr::Var("user".into())],
        }))],
        doc: None,
        mut_self_state: None,
    });
    stub_html.functions.push(IrFn {
        name: "render_card".into(),
        public: true,
        params: vec![
            IrParam::new("title", IrType::Str),
            IrParam::new("badge", IrType::Str),
        ],
        ret: IrType::Str,
        effects: EffectMask::EMPTY,
        body: vec![IrStmt::Return(Some(IrExpr::IfExpr {
            cond: Box::new(IrExpr::Binary {
                op: r2r_ir::BinOp::Eq,
                lhs: Box::new(IrExpr::Var("badge".into())),
                rhs: Box::new(IrExpr::Lit(IrLit::Str("New".into()))),
            }),
            then_expr: Box::new(IrExpr::Var("title".into())),
            else_expr: Box::new(IrExpr::Lit(IrLit::Str("old".into()))),
        }))],
        doc: None,
        mut_self_state: None,
    });
    validate_module(&stub_html).expect("stub html module validates");

    let mut host = SimHost::new("web", "views_app", 9, FaultProfile::none());
    host.web.mount_html_module("views", stub_html);

    let home = run_matched(&lowered, &mut host, "GET", "/", SimRequest::get("/"));
    assert_eq!(home.status, 200);
    assert_eq!(home.content_type, "text/html; charset=utf-8");
    let doc = home.html_doc();
    assert_eq!(doc.title().as_deref(), Some("Home"));
    assert!(doc.has_tag("main"));
    assert!(doc.contains_text("Welcome"));

    let greet = run_matched(
        &lowered,
        &mut host,
        "GET",
        "/hello/<Alice>",
        SimRequest::get("/hello/<Alice>"),
    );
    assert_eq!(greet.status, 200);
    assert_eq!(greet.content_type, "text/html; charset=utf-8");
    assert_eq!(greet.body, "&lt;Alice&gt;");

    let card = run_matched(&lowered, &mut host, "GET", "/card", SimRequest::get("/card"));
    assert_eq!(card.status, 200);
    assert_eq!(card.body, "Hello");
}
