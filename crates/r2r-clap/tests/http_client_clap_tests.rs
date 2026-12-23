//! Integration & executable-oracle tests for `r2r-clap` generic HTTP/HTML/Regex primitives.

use r2r_clap::ClapDomain;
use r2r_core::reflect::Effect;
use r2r_core::{Domain, Profiler};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn assert_unique_cargo_deps(cargo_toml: &str) {
    let mut in_deps = false;
    let mut seen = BTreeSet::new();
    for line in cargo_toml.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_deps = trimmed == "[dependencies]";
            continue;
        }
        if in_deps {
            if let Some((name, _)) = trimmed.split_once('=') {
                let dep = name.trim();
                assert!(seen.insert(dep.to_string()), "duplicate dep `{dep}`:\n{cargo_toml}");
            }
        }
    }
}

fn run_cargo_offline_first(args: &[&str], manifest: &Path, target_dir: &Path) -> Output {
    let run = |offline: bool| {
        let mut c = Command::new("cargo");
        c.args(args);
        if offline { c.arg("--offline"); }
        c.arg("--manifest-path").arg(manifest).arg("--target-dir").arg(target_dir).env("RUSTFLAGS", "-Dwarnings");
        c.output().expect("cargo executes")
    };
    let out = run(true);
    if !out.status.success() { return run(false); }
    out
}

#[test]
fn emits_http_client_module_and_tracks_effects() {
    let src = r#"
cli "net_demo", version: "0.1.0" do
  set :rust, :none
  args :FetchArgs do; arg :url, :string; end
  args :HtmlArgs do; arg :html, :string; end
  command :fetch, args: :FetchArgs do; run do |url|; http_request("GET", url, "", "", 10); end; end
  command :upload, args: :FetchArgs do; run do |url|; http_multipart("POST", url, "", "b", "[]", 10); end; end
  command :dom, args: :HtmlArgs do; run do |html|; html_dom_nodes(html); end; end
  command :clean, args: :HtmlArgs do; run do |html|; regex_replace_all(html, "\\d+", "N"); end; end
end
"#;
    let ir = r2r_clap::read("net_demo.rbst", src).expect("valid CLI");
    assert!(ir.uses_http_client && ir.commands.iter().all(|c| c.uses_http_client));
    assert!(!r2r_clap::lockfile::is_pinned(&ir));
    let mut profiler = Profiler::new("net_demo.rbst", src.len());
    let (refl, files) = ClapDomain.compile_emit("net_demo.rbst", src, &mut profiler).expect("compile_emit");
    assert!(files.contains_key("src/http_client.rs") && !files.contains_key("Cargo.lock"));
    let main_rs = files.get("src/main.rs").expect("main.rs");
    for needle in ["mod http_client;", "http_client::http_request(", "http_client::http_multipart(", "http_client::html_dom_nodes(", "http_client::regex_replace_all("] {
        assert!(main_rs.contains(needle), "missing {needle}");
    }
    let cargo = files.get("Cargo.toml").expect("Cargo.toml");
    assert_unique_cargo_deps(cargo);
    assert!(!cargo.contains("rusqlite ="), "http_client must not pull rusqlite");
    for dep in ["hyper =", "tokio =", "rustls =", "webpki-roots =", "scraper =", "serde =", "serde_json =", "regex ="] {
        assert!(cargo.contains(dep), "missing `{dep}`:\n{cargo}");
    }
    for io_cmd in ["fetch", "upload"] {
        let ep = refl.entrypoints.iter().find(|e| e.name == io_cmd).unwrap();
        assert!(ep.effects.contains(&Effect::Io) && ep.effects.contains(&Effect::Fallible));
    }
    for pure_cmd in ["dom", "clean"] {
        let ep = refl.entrypoints.iter().find(|e| e.name == pure_cmd).unwrap();
        assert!(ep.effects.contains(&Effect::Fallible) && !ep.effects.contains(&Effect::Io));
    }
}

#[test]
fn law_only_usage_and_dep_dedup_with_sql_and_regex() {
    let src = r#"
cli "law_only", version: "0.1.0" do
  set :rust, :none
  database :sqlite, path: ":memory:"
  table :notes do; column :id, :i64, primary_key: true; column :body, :string; end
  args :CodeArgs do; arg :code, :string, pattern: "[0-9]+"; end
  command :ok do; run do; "ok"; end; end
  law :dom_law, forall: :CodeArgs, cases: 4 do |code|
    !html_dom_nodes("<p>#{code}</p>").empty? && regex_replace_all(code, "[0-9]+", "X") == "X"
  end
end
"#;
    let ir = r2r_clap::read("law_only.rbst", src).expect("law-only CLI");
    assert!(ir.uses_http_client && ir.laws[0].uses_http_client);
    let files = r2r_clap::emit_files(&ir);
    assert!(files.contains_key("src/http_client.rs") && files.contains_key("src/db.rs"));
    let cargo = files.get("Cargo.toml").expect("Cargo.toml");
    assert_unique_cargo_deps(cargo);
    let dev_section = cargo.split("[dev-dependencies]").nth(1).unwrap_or("");
    assert!(!dev_section.contains("regex ="), "dev-dependencies must not duplicate regex:\n{cargo}");
}

#[test]
fn plain_cli_does_not_emit_http_client() {
    let src = "cli \"plain\", version: \"0.1.0\" do\n  set :rust, :none\n  command :hi do\n    run do\n      \"hello\"\n    end\n  end\nend\n";
    let ir = r2r_clap::read("plain.rbst", src).expect("plain CLI");
    assert!(!ir.uses_http_client && r2r_clap::lockfile::is_pinned(&ir));
    let files = r2r_clap::emit_files(&ir);
    assert!(!files.contains_key("src/http_client.rs") && !files.get("src/main.rs").unwrap().contains("mod http_client;"));
}

#[test]
fn refuses_network_in_laws_and_invalid_signatures() {
    let cases = [
        ("law_req", "cli \"a\", version: \"0.1.0\" do args :A do arg :u, :string end; command :ok do run do \"ok\" end end; law :l, forall: :A do |u| !http_request(\"GET\", u, \"\", \"\", 5).empty? end end", "not allowed inside `law`"),
        ("law_mp", "cli \"a\", version: \"0.1.0\" do args :A do arg :u, :string end; command :ok do run do \"ok\" end end; law :l, forall: :A do |u| !http_multipart(\"POST\", u, \"\", \"b\", \"[]\", 5).empty? end end", "not allowed inside `law`"),
        ("arity_req", "cli \"a\", version: \"0.1.0\" do command :c do run do http_request(\"GET\", \"http://x\") end end end", "expects 5 arguments"),
        ("type_req_t", "cli \"a\", version: \"0.1.0\" do command :c do run do http_request(\"GET\", \"http://x\", \"\", \"\", \"five\") end end end", "expects `:i64`"),
        ("kw_req", "cli \"a\", version: \"0.1.0\" do command :c do run do http_request(url: \"http://x\") end end end", "keyword arguments"),
        ("arity_mp", "cli \"a\", version: \"0.1.0\" do command :c do run do http_multipart(\"POST\", \"http://x\") end end end", "expects 6 arguments"),
        ("arity_dom", "cli \"a\", version: \"0.1.0\" do command :c do run do html_dom_nodes() end end end", "expects 1 argument"),
        ("type_dom", "cli \"a\", version: \"0.1.0\" do command :c do run do html_dom_nodes(42) end end end", "expects `:string`"),
        ("arity_re", "cli \"a\", version: \"0.1.0\" do command :c do run do regex_replace_all(\"a\", \"b\") end end end", "expects 3 arguments"),
        ("res_req", "cli \"a\", version: \"0.1.0\" do helper :http_request, args: %i[string], returns: :string do |s| s end; command :c do run do \"ok\" end end end", "reserved"),
        ("res_mp", "cli \"a\", version: \"0.1.0\" do helper :http_multipart, args: %i[string], returns: :string do |s| s end; command :c do run do \"ok\" end end end", "reserved"),
        ("res_dom", "cli \"a\", version: \"0.1.0\" do helper :html_dom_nodes, args: %i[string], returns: :string do |s| s end; command :c do run do \"ok\" end end end", "reserved"),
        ("res_re", "cli \"a\", version: \"0.1.0\" do helper :regex_replace_all, args: %i[string], returns: :string do |s| s end; command :c do run do \"ok\" end end end", "reserved"),
    ];
    for (label, src, needle) in cases {
        let err = r2r_clap::read(&format!("{label}.rbst"), src).unwrap_err();
        let msg = err.diagnostics[0].message.to_lowercase();
        assert!(msg.contains(&needle.to_lowercase()), "{label}: expected {needle:?} in {:?}", err.diagnostics[0].message);
    }
}

#[test]
fn module_http_calls_and_pure_laws_compile_and_pass_cargo_test() {
    let src = r##"
cli "http_kit", version: "0.1.0" do
  set :rust, :none
  module NetClient
    extend self
    #: (String) -> String
    def get_page(url)
      http_request("GET", url, JSON.object([JSON.kv("X-Kit", JSON.str("1"))]), "", 5)
    end
    #: (String, String) -> String
    def post_part(url, field_val)
      parts = JSON.array([JSON.object([JSON.kv("name", JSON.str("note")), JSON.kv("value", JSON.str(field_val))])])
      http_multipart("POST", url, "", "kitbnd", parts, 5)
    end
  end
  args :UrlArgs do
    arg :url, :string
  end
  args :TagArgs do
    arg :word, :string, pattern: "[a-z]{1,8}"
  end
  command :get, args: :UrlArgs do
    run do |url|
      NetClient.get_page(url)
    end
  end
  command :upload, args: :UrlArgs do
    run do |url|
      NetClient.post_part(url, "hi")
    end
  end
  law :dom_and_regex_laws, forall: :TagArgs, cases: 8 do |word|
    a = html_dom_nodes("<html><body><div b=\"2\" a=\"1\">  #{word}  </div></body></html>")
    b = html_dom_nodes("<html><body><div a=\"1\" b=\"2\">#{word}</div></body></html>")
    cleaned = regex_replace_all("id=#{word}-99", "[0-9]+", "N")
    a == b && cleaned == "id=#{word}-N"
  end
end
"##;
    let ir = r2r_clap::read("http_kit.rbst", src).expect("parse http_kit CLI");
    assert!(ir.uses_http_client);
    let dir = std::env::temp_dir().join(format!("r2r_clap_http_client_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    r2r_clap::emit_crate(&ir, &dir).expect("emit_crate");
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("clap_http_client_oracle"))
        .unwrap_or_else(|| std::env::temp_dir().join("clap_http_client_oracle"));
    let test_out = run_cargo_offline_first(&["test"], &dir.join("Cargo.toml"), &target_dir);
    assert!(
        test_out.status.success(),
        "emitted CLI cargo test failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&test_out.stdout),
        String::from_utf8_lossy(&test_out.stderr)
    );
    let build_out = run_cargo_offline_first(&["build"], &dir.join("Cargo.toml"), &target_dir);
    assert!(build_out.status.success(), "cargo build failed:\n{}", String::from_utf8_lossy(&build_out.stderr));
    let bin = target_dir.join("debug/http_kit");

    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let srv = std::thread::spawn(move || {
        use std::io::{Read, Write};
        for _ in 0..2 {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.starts_with("POST") && req.contains("kitbnd") { "mp-ok" } else { "get-ok" };
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = s.write_all(resp.as_bytes());
            }
        }
    });
    let url = format!("http://127.0.0.1:{port}/ping");
    let g = Command::new(&bin).args(["get", &url]).output().unwrap();
    let u = Command::new(&bin).args(["upload", &url]).output().unwrap();
    let _ = srv.join();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(g.status.success() && String::from_utf8_lossy(&g.stdout).contains("get-ok"));
    assert!(u.status.success() && String::from_utf8_lossy(&u.stdout).contains("mp-ok"));
}

#[test]
fn large_args_struct_and_parity_style_rbst_constructs_compile_and_pass_laws() {
    let dir = std::env::temp_dir().join(format!("r2r_clap_large_args_oracle_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("dsl")).unwrap();

    let frag = r##"
fragment dsl: :cli do
  struct :Jar do
    field :items, [:string]
    #: (String) -> Integer
    def add_item(v)
      kept = self.items.reject { |x| x == v }
      kept << v
      self.items = kept
      self.items.length
    end
    #: (Array[String]) -> Integer
    def add_all(vs)
      vs.each do |v|
        self.add_item(v)
      end
      self.items.length
    end
  end

  module Helpers
    extend self
    #: (String) -> String
    def extract_tok(html)
      html[/<meta\b[^>]*\bname=["']csrf-token["'][^>]*\bcontent=["']([^"']+)["']/i, 1] || ""
    end
    #: (Array[String], Array[String]) -> Array[String]
    def diff_lines(a, b)
      out = []
      i = 0
      until i >= a.length && i >= b.length
        if i < a.length && i < b.length && (a[i] || "") == (b[i] || "")
          i += 1
          next
        end
        out << "#{i}:#{a[i] || ""}|#{b[i] || ""}"
        i += 1
      end
      out
    end
    #: (Array[String]) -> String
    def index_join(xs)
      cells = []
      xs.each_with_index do |v, idx|
        cells << "#{idx}=#{v}"
      end
      cells.join(",")
    end
    #: (String) -> String
    def merge_hdrs(raw)
      names = Hash.new(:string)
      vals = Hash.new(:string)
      order = []
      [raw].each do |layer|
        next if layer.strip.empty?
        obj = JSON.parse(layer)
        next unless obj.object?
        obj.keys.each do |k|
          lk = k.downcase
          order << lk unless names.key?(lk)
          names[lk] = k
          vals[lk] = obj.get(k).as_str
        end
      end
      pairs = order.map { |lk| JSON.array([JSON.str(names[lk] || lk), JSON.str(vals[lk] || "")]) }
      JSON.array(pairs)
    end
  end
end
"##;
    std::fs::write(dir.join("dsl/helpers.rbst"), frag).unwrap();

    let cli_src = r##"
cli "wide_kit", version: "0.1.0" do
  set :rust, :none
  use_dsl "dsl/helpers.rbst"

  args :WideArgs do
    arg :a1, :string
    option :o1, :string, default: ""
    option :o2, :string, default: ""
    option :o3, :string, default: ""
    option :o4, :string, default: ""
    option :o5, :string_list
    option :o6, :string, default: "text", enum: %w[text json]
    flag :o7
    option :o8, :i64, default: 24, min: 1
    option :o9, :i64, default: 0, min: 0
    option :o10, :i64, default: 60, min: 1
    option :o11, :string, default: "pw"
    option :o12, :string, default: "/a"
    option :o13, :string, default: "/b"
    option :o14, :string, default: "/c"
    option :o15, :string, default: ""
    option :o16, :string, default: ""
  end

  command :run, args: :WideArgs do
    run do |a1, o1, o2, o3, o4, o5, o6, o7, o8, o9, o10, o11, o12, o13, o14, o15, o16|
      p = Path.parent(a1) || "."
      Io.puts("#{p}:#{o1}:#{o2}:#{o3}:#{o4}:#{o5.length}:#{o6}:#{o7}:#{o8}:#{o9}:#{o10}:#{o11}:#{o12}:#{o13}:#{o14}:#{o15}:#{o16}")
      ""
    end
  end

  law :jar_until_regex_and_hash_work do
    jar = Jar.new
    jar.add_all(["a", "b", "a"])
    tok = Helpers.extract_tok("<meta name=\"csrf-token\" content=\"xyz\">")
    d = Helpers.diff_lines(["x", "y"], ["x", "z"])
    idx = Helpers.index_join(["p", "q"])
    hdr = Helpers.merge_hdrs(JSON.object([JSON.kv("X-A", JSON.str("1"))]))
    dom = html_dom_nodes("<p>hi</p>")
    re = regex_replace_all("a1b2", "\\d+", "N")
    jar.items.length == 2 && tok == "xyz" && d == ["1:y|z"] && idx == "0=p,1=q" && hdr.include?("X-A") && !dom.empty? && re == "aNbN"
  end
end
"##;
    let cli_path = dir.join("cli.rbst");
    std::fs::write(&cli_path, cli_src).unwrap();
    let ir = r2r_clap::read(cli_path.to_str().unwrap(), cli_src).expect("read wide_kit");
    let emit_dir = dir.join("out");
    r2r_clap::emit_crate(&ir, &emit_dir).expect("emit_crate wide_kit");
    let target_dir = std::env::var_os("CARGO_TARGET_DIR")
        .map(|d| PathBuf::from(d).join("clap_http_client_oracle"))
        .unwrap_or_else(|| std::env::temp_dir().join("clap_http_client_oracle"));
    let out = run_cargo_offline_first(&["test"], &emit_dir.join("Cargo.toml"), &target_dir);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        out.status.success(),
        "wide_kit cargo test failed:\nSTDOUT:\n{}\nSTDERR:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
