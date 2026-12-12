#![forbid(unsafe_code)]

//! Real binary end-to-end tests for the native r2r lsp server: framed JSON-RPC
//! over stdin/stdout with workspace, fragment, symbol, and URI behavior.

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn temp_project(tag: &str) -> PathBuf {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("r2r_lsp_{tag}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, text).unwrap();
}

fn uri(path: &Path) -> String {
    let text = path.to_string_lossy();
    let mut out = String::from("file://");
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"/-._~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn frame(input: &mut Vec<u8>, msg: &Value) {
    let body = serde_json::to_vec(msg).unwrap();
    input.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    input.extend_from_slice(&body);
}

fn parse_frames(bytes: &[u8]) -> (Vec<Value>, usize) {
    let mut frames = Vec::new();
    let mut pos = 0;
    while pos < bytes.len() {
        let Some(found) = bytes[pos..].windows(4).position(|w| w == b"\r\n\r\n") else { break };
        let header = String::from_utf8_lossy(&bytes[pos..pos + found]);
        let length: usize = header
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length:"))
            .map(|v| v.trim().parse().unwrap())
            .unwrap();
        let start = pos + found + 4;
        let end = start + length;
        frames.push(serde_json::from_slice(&bytes[start..end]).unwrap());
        pos = end;
    }
    (frames, pos)
}

fn session(messages: &[Value]) -> (Vec<Value>, usize, usize, bool) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_r2r"))
        .arg("lsp")
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn r2r lsp");
    let mut input = Vec::new();
    for message in messages {
        frame(&mut input, message);
    }
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().unwrap();
    let (frames, consumed) = parse_frames(&output.stdout);
    (frames, consumed, output.stdout.len(), output.status.success())
}

fn initialize(id: i64, root: Option<&Path>) -> Value {
    let mut params = json!({ "processId": std::process::id(), "capabilities": {} });
    if let Some(root) = root {
        params["rootUri"] = Value::String(uri(root));
    }
    json!({ "jsonrpc": "2.0", "id": id, "method": "initialize", "params": params })
}

fn did_open(uri: &str, text: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": { "textDocument": { "uri": uri, "languageId": "ruby", "version": 1, "text": text } }
    })
}

fn request(id: i64, method: &str, uri: &str, line: u32, character: u32) -> Value {
    json!({
        "jsonrpc": "2.0", "id": id, "method": method,
        "params": {
            "textDocument": { "uri": uri },
            "position": { "line": line, "character": character }
        }
    })
}

fn request_doc(id: i64, method: &str, uri: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": { "textDocument": { "uri": uri } } })
}

fn last_diagnostics(frames: &[Value], uri: &str) -> Option<Vec<Value>> {
    frames
        .iter()
        .filter(|m| m["method"] == "textDocument/publishDiagnostics" && m["params"]["uri"] == uri)
        .last()
        .and_then(|m| m["params"]["diagnostics"].as_array().cloned())
}

fn result(frames: &[Value], id: i64) -> Value {
    frames
        .iter()
        .find(|m| m["id"] == id)
        .map(|m| m["result"].clone())
        .unwrap_or_else(|| panic!("no response for id {id}: {frames:?}"))
}

fn collect_names(value: &Value, out: &mut Vec<String>) {
    if let Some(items) = value.as_array() {
        for item in items {
            if let Some(name) = item["name"].as_str() {
                out.push(name.to_string());
            }
            collect_names(&item["children"], out);
        }
    }
}

fn features_project(tag: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let dir = temp_project(tag);
    let app = dir.join("config/application.rbst");
    let pack = dir.join("packs/rooms/pack.rbst");
    let frame = dir.join("frame/rooms.rbst");
    write(
        &app,
        "application \"demo\" do\n  use_dsl \"packs/rooms/pack.rbst\"\n  use_dsl \"frame/rooms.rbst\"\nend\n",
    );
    write(
        &pack,
        "pack :rooms do\n  owns_tables [:rooms]\n  params :RoomShowParams do\n    field :id, :i64, in: :path\n  end\n  controller \"Rooms\" do\n    params :show, :RoomShowParams\n    def show\n      render plain: \"rooms\"\n    end\n  end\nend\n",
    );
    write(
        &frame,
        "fragment dsl: :web do\n  controller \"Search\" do\n    params :index, :RoomShowParams\n    def show\n      render plain: \"search\"\n    end\n  end\nend\n",
    );
    (dir, app, pack, frame)
}

#[test]
fn initialize_advertises_every_capability() {
    let (frames, _, _, ok) = session(&[initialize(1, None)]);
    assert!(ok, "r2r lsp exited nonzero: {frames:?}");
    let caps = &result(&frames, 1)["capabilities"];
    assert_eq!(caps["textDocumentSync"], 1);
    assert_eq!(caps["hoverProvider"], true);
    assert_eq!(caps["definitionProvider"], true);
    assert_eq!(caps["completionProvider"]["triggerCharacters"][0], ".");
    assert_eq!(caps["documentSymbolProvider"], true);
    assert_eq!(caps["workspaceSymbolProvider"], true);
}

#[test]
fn valid_fragment_publishes_no_bogus_domain_errors() {
    let (dir, app, pack, _frame) = features_project("valid");
    let pack_uri = uri(&pack);
    let messages = vec![
        initialize(1, Some(&dir)),
        did_open(&uri(&app), &fs::read_to_string(&app).unwrap()),
        did_open(&pack_uri, &fs::read_to_string(&pack).unwrap()),
    ];
    let (frames, _, _, ok) = session(&messages);
    assert!(ok);
    let diagnostics = last_diagnostics(&frames, &pack_uri).expect("pack diagnostics published");
    assert!(
        diagnostics.iter().all(|d| !d["code"].as_str().unwrap_or("").starts_with("E-DOMAIN")),
        "bogus domain errors on a valid fragment: {diagnostics:?}"
    );
    assert!(
        diagnostics.iter().all(|d| d["severity"] != 1 || !d["code"].as_str().unwrap_or("").starts_with("E-DOMAIN")),
        "valid pack produced a domain error: {diagnostics:?}"
    );
}

#[test]
fn child_error_is_attributed_to_the_child_uri() {
    let dir = temp_project("attribution");
    let app = dir.join("config/application.rbst");
    let pack = dir.join("packs/rooms/pack.rbst");
    write(&app, "application \"demo\" do\n  use_dsl \"packs/rooms/pack.rbst\"\nend\n");
    write(&pack, "pack :rooms do\n  bogus_declaration\nend\n");
    let (app_uri, pack_uri) = (uri(&app), uri(&pack));
    let messages = vec![
        initialize(1, Some(&dir)),
        did_open(&app_uri, &fs::read_to_string(&app).unwrap()),
        did_open(&pack_uri, &fs::read_to_string(&pack).unwrap()),
    ];
    let (frames, _, _, ok) = session(&messages);
    assert!(ok);
    let child = last_diagnostics(&frames, &pack_uri).expect("pack diagnostics");
    assert!(
        child.iter().any(|d| d["code"].as_str().unwrap_or("").starts_with("E-")),
        "expected a real error on pack.rbst: {child:?}"
    );
    let parent = last_diagnostics(&frames, &app_uri).expect("application diagnostics");
    assert!(
        parent.iter().all(|d| !d["code"].as_str().unwrap_or("").starts_with("E-")),
        "error must not be misattributed to application.rbst: {parent:?}"
    );
}

#[test]
fn non_dsl_files_publish_empty_diagnostics() {
    let messages = vec![
        initialize(1, None),
        did_open("file:///tmp/lsp_check/lib.rs", "fn main() { let x = ; }"),
        did_open("file:///tmp/lsp_check/notes.md", "# not a dsl file\n\nfragment dsl: :web do"),
    ];
    let (frames, _, _, ok) = session(&messages);
    assert!(ok);
    for file in ["file:///tmp/lsp_check/lib.rs", "file:///tmp/lsp_check/notes.md"] {
        let diagnostics = last_diagnostics(&frames, file).expect("empty diagnostics published");
        assert!(diagnostics.is_empty(), "non-rbst file must stay silent: {diagnostics:?}");
    }
}

#[test]
fn document_symbol_returns_real_declarations_for_file_and_directory() {
    let (dir, app, pack, _frame) = features_project("symbols");
    let pack_uri = uri(&pack);
    let messages = vec![
        initialize(1, Some(&dir)),
        did_open(&uri(&app), &fs::read_to_string(&app).unwrap()),
        did_open(&pack_uri, &fs::read_to_string(&pack).unwrap()),
        request_doc(10, "textDocument/documentSymbol", &pack_uri),
        request_doc(11, "textDocument/documentSymbol", &uri(&dir.join("packs/rooms"))),
    ];
    let (frames, _, _, ok) = session(&messages);
    assert!(ok);
    let mut names = Vec::new();
    collect_names(&result(&frames, 10), &mut names);
    for expected in ["rooms", "RoomShowParams", "id", "Rooms", "show"] {
        assert!(names.iter().any(|n| n == expected), "missing symbol {expected}: {names:?}");
    }
    let mut directory_names = Vec::new();
    collect_names(&result(&frames, 11), &mut directory_names);
    assert!(directory_names.iter().any(|n| n == "rooms"), "directory symbols: {directory_names:?}");
}

#[test]
fn hover_answers_for_declarations_and_keywords() {
    let (dir, app, pack, _frame) = features_project("hover");
    let pack_uri = uri(&pack);
    let messages = vec![
        initialize(1, Some(&dir)),
        did_open(&uri(&app), &fs::read_to_string(&app).unwrap()),
        did_open(&pack_uri, &fs::read_to_string(&pack).unwrap()),
        request(20, "textDocument/hover", &pack_uri, 0, 1),
        request(21, "textDocument/hover", &pack_uri, 2, 12),
    ];
    let (frames, _, _, ok) = session(&messages);
    assert!(ok);
    let keyword = &result(&frames, 20)["contents"]["value"];
    assert!(
        keyword.as_str().unwrap_or("").contains("pack"),
        "keyword hover: {keyword:?}"
    );
    let declaration = &result(&frames, 21)["contents"]["value"];
    let text = declaration.as_str().unwrap_or("");
    assert!(text.contains("RoomShowParams"), "declaration hover: {text}");
    assert!(text.contains("pack.rbst"), "hover should name the file: {text}");
}

#[test]
fn definition_resolves_fragment_paths_and_cross_file_symbols() {
    let (dir, app, pack, frame) = features_project("definition");
    let (app_uri, pack_uri, frame_uri) = (uri(&app), uri(&pack), uri(&frame));
    let messages = vec![
        initialize(1, Some(&dir)),
        did_open(&app_uri, &fs::read_to_string(&app).unwrap()),
        did_open(&pack_uri, &fs::read_to_string(&pack).unwrap()),
        did_open(&frame_uri, &fs::read_to_string(&frame).unwrap()),
        request(30, "textDocument/definition", &app_uri, 1, 14),
        request(31, "textDocument/definition", &frame_uri, 2, 20),
    ];
    let (frames, _, _, ok) = session(&messages);
    assert!(ok);
    assert_eq!(result(&frames, 30)["uri"], pack_uri, "use_dsl string must jump to the pack");
    let symbol_jump = &result(&frames, 31);
    assert_eq!(symbol_jump["uri"], pack_uri, "symbol must jump across files: {symbol_jump:?}");
    assert_eq!(symbol_jump["range"]["start"]["line"], 2, "params declaration line");
}

#[test]
fn completion_offers_keywords_symbols_and_fragment_paths() {
    let (dir, app, pack, _frame) = features_project("completion");
    let app_uri = uri(&app);
    let messages = vec![
        initialize(1, Some(&dir)),
        did_open(&app_uri, &fs::read_to_string(&app).unwrap()),
        did_open(&uri(&pack), &fs::read_to_string(&pack).unwrap()),
        request(40, "textDocument/completion", &app_uri, 1, 14),
    ];
    let (frames, _, _, ok) = session(&messages);
    assert!(ok);
    let items = result(&frames, 40)["items"].as_array().cloned().unwrap_or_default();
    assert!(!items.is_empty(), "completion must not be empty");
    assert!(
        items.iter().any(|i| i["label"].as_str().unwrap_or("").ends_with(".rbst")),
        "expected fragment paths in completion: {items:?}"
    );
    assert!(items.iter().any(|i| i["label"] == "use_dsl"), "expected DSL keywords");
}

#[test]
fn unicode_and_space_paths_round_trip() {
    let dir = temp_project("unicode").join("my app");
    let file = dir.join("café.rbst");
    write(&file, "mcp \"cafe\" do\n  tool :ping do\n    body do\n      \"pong\"\n    end\n  end\nend\n");
    let file_uri = uri(&file);
    assert!(file_uri.contains("%20") && file_uri.contains("%C3%A9"), "encoded uri: {file_uri}");
    let messages = vec![
        initialize(1, Some(&dir)),
        did_open(&file_uri, &fs::read_to_string(&file).unwrap()),
    ];
    let (frames, _, _, ok) = session(&messages);
    assert!(ok, "unicode path session failed");
    let diagnostics = last_diagnostics(&frames, &file_uri).expect("diagnostics for café.rbst");
    assert!(diagnostics.iter().all(|d| d["code"] != "E-DOMAIN"), "decoded path diagnosed: {diagnostics:?}");
}

#[test]
fn shutdown_and_exit_leave_no_stray_stdout_bytes() {
    let (frames, consumed, total, ok) = session(&[
        initialize(1, None),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
        json!({ "jsonrpc": "2.0", "method": "exit" }),
    ]);
    assert!(ok);
    assert_eq!(result(&frames, 2), Value::Null);
    assert_eq!(consumed, total, "stray stdout bytes after the final frame: {:?}", &frames);
}

fn session_with_args(args: &[&str], messages: &[Value]) -> (Vec<Value>, usize, usize, Option<i32>) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_r2r"))
        .args(args)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn r2r lsp");
    let mut input = Vec::new();
    for message in messages {
        frame(&mut input, message);
    }
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().unwrap();
    let (frames, consumed) = parse_frames(&output.stdout);
    (frames, consumed, output.stdout.len(), output.status.code())
}

#[test]
fn lifecycle_rejects_pre_init_and_exit_codes_follow_shutdown() {
    let (frames, _, _, code) = session_with_args(
        &["lsp", "--stdio"],
        &[
            request(1, "textDocument/hover", "file:///tmp/pre.rbst", 0, 0),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ],
    );
    assert_eq!(code, Some(1), "exit without shutdown must return 1: {frames:?}");
    let err = frames.iter().find(|m| m["id"] == 1).expect("pre-init error frame");
    assert_eq!(err["error"]["code"], -32002);

    let (frames2, consumed, total, code2) = session_with_args(
        &["lsp", "--stdio"],
        &[
            initialize(1, None),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ],
    );
    assert_eq!(code2, Some(0));
    assert_eq!(result(&frames2, 2), Value::Null);
    assert_eq!(consumed, total);
}

#[test]
fn slm_and_laws_roots_receive_real_semantic_diagnostics() {
    let dir = temp_project("slm_laws");
    let bad_slm = dir.join("bad_slm.rbst");
    let bad_laws = dir.join("bad_laws.rbst");
    let bad_slm_src = "slm \"bad_slm\", version: \"0.1.0\" do\n  bogus_slm_stmt\nend\n";
    let bad_laws_src = "laws \"bad_laws\" do\n  def f(x)\n    x\n  end\nend\n";
    write(&bad_slm, bad_slm_src);
    write(&bad_laws, bad_laws_src);
    let (slm_uri, laws_uri) = (uri(&bad_slm), uri(&bad_laws));
    let (frames, _, _, ok) = session(&[
        initialize(1, Some(&dir)),
        did_open(&slm_uri, bad_slm_src),
        did_open(&laws_uri, bad_laws_src),
    ]);
    assert!(ok);
    let slm_diags = last_diagnostics(&frames, &slm_uri).expect("slm diagnostics");
    assert!(slm_diags.iter().any(|d| d["code"].as_str().unwrap_or("").starts_with("E-")), "expected slm error: {slm_diags:?}");
    let laws_diags = last_diagnostics(&frames, &laws_uri).expect("laws diagnostics");
    assert!(laws_diags.iter().any(|d| d["code"].as_str().unwrap_or("").starts_with("E-")), "expected laws error: {laws_diags:?}");
}

#[test]
fn unsaved_gpui_fragments_glob_extensionless_and_single_quote_produce_live_diagnostics() {
    let dir = temp_project("unsaved_gpui");
    let app = dir.join("app.rbst");
    let app_src = "ui \"demo\" do\n  require_relative \"widgets/*\"\n  require_relative \"lang/state\"\n  require_relative 'parts/a'\nend\n";
    write(&app, app_src);
    let w_card = dir.join("widgets/card.rbst");
    let l_state = dir.join("lang/state.rbst");
    let p_a = dir.join("parts/a.rbst");
    // None of the three fragments exist on disk — all live only in LSP didOpen/didChange buffers!
    let w_src = "fragment dsl: :ui do\n  action :card_act do\n  end\nend\n";
    let s_src = "fragment dsl: :ui do\n  state do\n    field :count, :i64, default: 0\n  end\nend\n";
    let a_ok = "fragment dsl: :ui do\n  action :part_act do\n  end\nend\n";
    let a_bad = "fragment dsl: :ui do\n  bogus_ui_stmt\nend\n";
    let (app_uri, w_uri, s_uri, a_uri) = (uri(&app), uri(&w_card), uri(&l_state), uri(&p_a));
    let (frames_ok, _, _, ok1) = session(&[
        initialize(1, Some(&dir)),
        did_open(&w_uri, w_src),
        did_open(&s_uri, s_src),
        did_open(&a_uri, a_ok),
        did_open(&app_uri, app_src),
    ]);
    assert!(ok1);
    let app_diags = last_diagnostics(&frames_ok, &app_uri).expect("app diagnostics");
    assert!(app_diags.is_empty(), "unsaved glob/extensionless/single-quote fragments must resolve cleanly: {app_diags:?}");
    let (frames_err, _, _, ok2) = session(&[
        initialize(1, Some(&dir)),
        did_open(&w_uri, w_src),
        did_open(&s_uri, s_src),
        did_open(&a_uri, a_ok),
        did_open(&app_uri, app_src),
        json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didChange",
            "params": {
                "textDocument": { "uri": a_uri, "version": 2 },
                "contentChanges": [{ "text": a_bad }]
            }
        }),
    ]);
    assert!(ok2);
    let a_diags = last_diagnostics(&frames_err, &a_uri).expect("parts/a diagnostics after didChange");
    assert!(a_diags.iter().any(|d| d["code"].as_str().unwrap_or("").starts_with("E-")), "expected live error on unsaved fragment: {a_diags:?}");
}

#[test]
fn non_bmp_emoji_utf16_offsets_across_diagnostics_hover_and_semantic_tokens() {
    let dir = temp_project("utf16");
    let file = dir.join("emoji.rbst");
    // Line 3: `    s = "👋"; missing_ident` -> "👋" starts at UTF-16 col 8 (len 4); `missing_ident` starts at UTF-16 col 14.
    let src = "laws \"utf16_test\" do\n  # : (i64) -> i64\n  def compute(n)\n    s = \"👋\"; missing_ident\n  end\nend\n";
    write(&file, src);
    let file_uri = uri(&file);
    let (frames, _, _, ok) = session(&[
        initialize(1, Some(&dir)),
        did_open(&file_uri, src),
        request_doc(2, "textDocument/semanticTokens/full", &file_uri),
        request(3, "textDocument/hover", &file_uri, 2, 6),
    ]);
    assert!(ok);
    let diags = last_diagnostics(&frames, &file_uri).expect("diagnostics");
    let err = diags.iter().find(|d| d["code"].as_str().unwrap_or("").starts_with("E-")).expect("compile error");
    assert_eq!(err["range"]["start"]["line"], 3);
    assert_eq!(err["range"]["start"]["character"], 14, "diagnostic start must be UTF-16 col 14: {err:?}");
    let data: Vec<u32> = result(&frames, 2)["data"].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u32).collect();
    assert!(!data.is_empty() && data.len() % 5 == 0);
    let (mut abs_tokens, mut pl, mut ps) = (Vec::new(), 0u32, 0u32);
    for ch in data.chunks_exact(5) {
        let line = pl + ch[0];
        let start = if ch[0] == 0 { ps + ch[1] } else { ch[1] };
        abs_tokens.push((line, start, ch[2], ch[3]));
        pl = line; ps = start;
    }
    assert!(abs_tokens.iter().any(|&(l, s, len, ty)| l == 3 && s == 8 && len == 4 && ty == 4), "emoji string token must have UTF-16 len 4: {abs_tokens:?}");
    assert!(abs_tokens.iter().any(|&(l, s, _, _)| l == 3 && s == 14), "token after emoji must be at UTF-16 col 14: {abs_tokens:?}");
    let hover_val = result(&frames, 3);
    let hover_md = hover_val["contents"]["value"].as_str().unwrap_or("");
    assert!(hover_md.contains("compute"), "hover must hit def compute: {hover_md}");
}

#[cfg(unix)]
#[test]
fn symlinked_workspace_delivers_law_diagnostics_to_open_uri() {
    let base = temp_project("symlink_law");
    let real_dir = base.join("real");
    let link_dir = base.join("link");
    fs::create_dir_all(&real_dir).unwrap();
    std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
    let law_src = "core \"sym_law\", version: \"0.1.0\" do\n  set :profile, :no_std_core\n  set :rust, :none\n  const :LIM, :u64, 10\n  law :tiny, cases: 32 do\n    forall :x, :u64, min: 0, max: 500\n    body do |x|\n      x < LIM\n    end\n  end\nend\n";
    write(&real_dir.join("law.rbst"), law_src);
    let link_uri = uri(&link_dir.join("law.rbst"));
    let (frames, _, _, ok) = session(&[
        initialize(1, Some(&link_dir)),
        did_open(&link_uri, law_src),
    ]);
    assert!(ok);
    let diags = last_diagnostics(&frames, &link_uri).expect("symlink URI must receive law diagnostics");
    assert!(diags.iter().any(|d| d["code"] == "L-TIER0-LAW"), "expected L-TIER0-LAW under symlink URI: {diags:?}");
}

#[test]
fn gpui_client_handshake_replay_with_did_change_config_and_semantic_tokens() {
    let (dir, _app, pack, frame_file) = features_project("gpui_handshake");
    let (pack_uri, frame_uri) = (uri(&pack), uri(&frame_file));
    let (frames, _, _, code) = session_with_args(
        &["lsp", "--stdio"],
        &[
            initialize(1, None),
            json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
            json!({ "jsonrpc": "2.0", "method": "workspace/didChangeConfiguration", "params": { "settings": { "root": dir.to_string_lossy() } } }),
            did_open(&pack_uri, &fs::read_to_string(&pack).unwrap()),
            did_open(&frame_uri, &fs::read_to_string(&frame_file).unwrap()),
            request_doc(2, "textDocument/semanticTokens/full", &pack_uri),
            request(3, "textDocument/hover", &pack_uri, 2, 12),
            request(4, "textDocument/definition", &frame_uri, 2, 20),
            request(5, "textDocument/completion", &pack_uri, 2, 4),
            json!({ "jsonrpc": "2.0", "id": 6, "method": "shutdown" }),
            json!({ "jsonrpc": "2.0", "method": "exit" }),
        ],
    );
    assert_eq!(code, Some(0));
    let legend = &result(&frames, 1)["capabilities"]["semanticTokensProvider"]["legend"]["tokenTypes"];
    assert_eq!(legend.as_array().map(|a| a.len()), Some(10));
    let tok_val = result(&frames, 2);
    let tok_data = tok_val["data"].as_array().expect("semantic tokens data");
    assert!(!tok_data.is_empty() && tok_data.len() % 5 == 0);
    assert!(result(&frames, 3)["contents"]["value"].as_str().unwrap_or("").contains("RoomShowParams"));
    assert_eq!(result(&frames, 4)["uri"], pack_uri, "didChangeConfiguration root must wire cross-file definition");
    assert!(!result(&frames, 5)["items"].as_array().unwrap().is_empty());
}

#[test]
fn cross_file_reflection_isolation_does_not_leak() {
    let dir = temp_project("refl_iso");
    let file_a = dir.join("a.rbst");
    let file_b = dir.join("b.rbst");
    let src_a = "laws \"unit_a\" do\n  # : (i64) -> i64\n  def shared_fn(x)\n    x\n  end\nend\n";
    let src_b = "laws \"unit_b\" do\n  # : (i64) -> i64\n  def shared_fn(x)\n    missing_sym\n  end\nend\n";
    write(&file_a, src_a);
    write(&file_b, src_b);
    let (uri_a, uri_b) = (uri(&file_a), uri(&file_b));
    let (frames, _, _, ok) = session(&[
        initialize(1, Some(&dir)),
        did_open(&uri_a, src_a),
        request(2, "textDocument/hover", &uri_a, 2, 6),
        did_open(&uri_b, src_b),
        request(3, "textDocument/hover", &uri_b, 2, 6),
    ]);
    assert!(ok);
    let hover_a_val = result(&frames, 2);
    let hover_a = hover_a_val["contents"]["value"].as_str().unwrap_or("");
    assert!(hover_a.contains("reflected"), "valid unit A should show reflection: {hover_a}");
    let hover_b_val = result(&frames, 3);
    let hover_b = hover_b_val["contents"]["value"].as_str().unwrap_or("");
    assert!(!hover_b.contains("reflected"), "invalid unit B must NOT leak unit A reflection: {hover_b}");
}
