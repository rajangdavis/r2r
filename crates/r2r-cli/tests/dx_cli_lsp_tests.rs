//! Executable-oracle end-to-end tests for `r2r fmt`, `r2r inspect --at`,
//! `r2r expand`, and LSP `relatedInformation` / `codeAction` / `formatting`.

use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

fn fresh_dir(tag: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let dir = std::env::temp_dir().join(format!("r2r_dx_cli_lsp_{tag}_{}_{id}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_r2r(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_r2r"))
        .args(args)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .output()
        .expect("invoke r2r binary");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn path_uri(path: &Path) -> String {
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

fn parse_frames(bytes: &[u8]) -> Vec<Value> {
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
    frames
}

fn lsp_session(messages: &[Value]) -> Vec<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_r2r"))
        .arg("lsp")
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn r2r lsp");
    let mut input = Vec::new();
    for m in messages {
        frame(&mut input, m);
    }
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "lsp stderr: {}", String::from_utf8_lossy(&output.stderr));
    parse_frames(&output.stdout)
}

fn apply_lsp_edit(src: &str, edit: &Value) -> String {
    let sl = edit["range"]["start"]["line"].as_u64().unwrap() as usize;
    let sc = edit["range"]["start"]["character"].as_u64().unwrap() as usize;
    let el = edit["range"]["end"]["line"].as_u64().unwrap() as usize;
    let ec = edit["range"]["end"]["character"].as_u64().unwrap() as usize;
    let new_text = edit["newText"].as_str().unwrap();
    let line_byte_col = |line_idx: usize, char_col: usize| -> usize {
        let mut offset = 0usize;
        for (idx, line) in src.split('\n').enumerate() {
            if idx == line_idx {
                let byte_in_line = line.char_indices().nth(char_col).map(|(b, _)| b).unwrap_or(line.len());
                return offset + byte_in_line;
            }
            offset += line.len() + 1;
        }
        src.len()
    };
    let start = line_byte_col(sl, sc);
    let end = line_byte_col(el, ec);
    format!("{}{}{}", &src[..start], new_text, &src[end..])
}

#[test]
fn fmt_cli_stdout_check_inplace_idempotency_and_r2r_check_oracle() {
    let dir = fresh_dir("fmt");
    let messy_path = dir.join("messy.rbst");
    let target_skip = dir.join("target").join("ignored.rbst");
    fs::create_dir_all(target_skip.parent().unwrap()).unwrap();
    let messy = "cli \"demo\", version: \"0.1.0\" do\n    helper :double, args: %i[i64], returns: :i64 do |n|\n        n * 2\n    end\n    command :ping do\n        run do\n            \"#{double(21)}\"\n        end\n    end\nend\n";
    fs::write(&messy_path, messy).unwrap();
    fs::write(&target_skip, "cli \"skip\", version: \"0.1.0\" do\n      command :a do\n        run do\n          \"x\"\n        end\n      end\nend\n").unwrap();

    let (code, stdout, stderr) = run_r2r(&["fmt", "--stdout", messy_path.to_str().unwrap()]);
    assert_eq!(code, 0, "fmt --stdout failed: {stderr}");
    assert!(stdout.contains("  helper :double"), "expected 2-space indent: {stdout}");
    assert!(stdout.contains("    n * 2"), "expected 4-space body indent: {stdout}");

    let (dir_stdout_code, _, dir_stdout_err) = run_r2r(&["fmt", "--stdout", dir.to_str().unwrap()]);
    assert_ne!(dir_stdout_code, 0, "fmt --stdout on directory must fail");
    assert!(dir_stdout_err.contains("single .rbst file"), "err={dir_stdout_err}");

    let (chk_before, _, err_before) = run_r2r(&["fmt", "--check", dir.to_str().unwrap()]);
    assert_ne!(chk_before, 0, "fmt --check must fail before formatting");
    assert!(err_before.contains("needs formatting"), "err={err_before}");
    assert!(!err_before.contains("ignored.rbst"), "target/ must be skipped: {err_before}");

    let (fmt_code, fmt_out, fmt_err) = run_r2r(&["fmt", dir.to_str().unwrap()]);
    assert_eq!(fmt_code, 0, "fmt in-place failed: {fmt_err}");
    assert!(fmt_out.contains("formatted 1 of 1"), "out={fmt_out}");

    let formatted_disk = fs::read_to_string(&messy_path).unwrap();
    assert_eq!(formatted_disk, stdout, "in-place output must match --stdout");

    let (chk_after, chk_out, chk_err) = run_r2r(&["fmt", "--check", dir.to_str().unwrap()]);
    assert_eq!(chk_after, 0, "fmt --check must pass after formatting: {chk_err}");
    assert!(chk_out.contains("all 1 file(s) formatted"), "out={chk_out}");

    let (fmt_again, again_out, _) = run_r2r(&["fmt", dir.to_str().unwrap()]);
    assert_eq!(fmt_again, 0);
    assert!(again_out.contains("formatted 0 of 1"), "idempotent fmt must report 0 changes: {again_out}");

    let (check_code, _, check_err) = run_r2r(&["check", messy_path.to_str().unwrap()]);
    assert_eq!(check_code, 0, "formatted .rbst must pass r2r check: {check_err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inspect_at_and_expand_cli_oracles_and_negative_paths() {
    let dir = fresh_dir("inspect_expand");
    let pack_file = dir.join("packs").join("billing").join("tool.rbst");
    fs::create_dir_all(pack_file.parent().unwrap()).unwrap();
    let src = [
        "cli \"billing_cli\", version: \"0.1.0\" do",
        "  helper :calc_tax, args: %i[i64], returns: :i64 do |cents|",
        "    cents / 10",
        "  end",
        "",
        "  command :quote do",
        "    run do",
        "      \"#{calc_tax(100)}\"",
        "    end",
        "  end",
        "end",
        "",
    ].join("\n");
    fs::write(&pack_file, &src).unwrap();

    let (code, out, err) = run_r2r(&["inspect", pack_file.to_str().unwrap(), "--at", "3:6", "--format", "json"]);
    assert_eq!(code, 0, "inspect --at failed: {err}");
    let v: Value = serde_json::from_str(&out).expect("valid inspect --at JSON");
    assert_eq!(v["pack"], "billing");
    assert_eq!(v["enclosing"]["keyword"], "helper");
    assert_eq!(v["enclosing"]["name"], "calc_tax");
    assert_eq!(v["enclosing"]["start_line"], 2);
    assert_eq!(v["enclosing"]["end_line"], 4);
    assert_eq!(v["symbol"]["name"], "cents");
    assert!(v["effects"]["unit"].is_array());
    assert_eq!(v["effects"]["entry"]["name"], "calc_tax");

    let (bad_code, _, bad_err) = run_r2r(&["inspect", pack_file.to_str().unwrap(), "--at", "0:1"]);
    assert_ne!(bad_code, 0, "invalid 0:1 position must fail");
    assert!(bad_err.contains("invalid --at"), "err={bad_err}");

    let (exp_code, exp_out, exp_err) = run_r2r(&["expand", pack_file.to_str().unwrap(), "--at", "3:5", "--format", "json"]);
    assert_eq!(exp_code, 0, "expand --at failed: {exp_err}");
    let ev: Value = serde_json::from_str(&exp_out).expect("valid expand JSON");
    assert_eq!(ev["enclosing"]["name"], "calc_tax");
    assert!(ev["rbst_slice"].as_str().unwrap().contains("helper :calc_tax"));
    let snippets = ev["rust_snippets"].as_array().expect("rust_snippets array");
    assert!(!snippets.is_empty(), "expected rust snippet for helper :calc_tax");
    assert!(
        snippets.iter().any(|s| s["code"].as_str().unwrap_or("").contains("fn helper_calc_tax")),
        "expected generated Rust fn helper_calc_tax in {snippets:?}"
    );

    let (exp_all_code, exp_all_out, exp_all_err) = run_r2r(&["expand", pack_file.to_str().unwrap(), "--format", "json"]);
    assert_eq!(exp_all_code, 0, "expand full failed: {exp_all_err}");
    let eall: Value = serde_json::from_str(&exp_all_out).expect("valid expand summary JSON");
    assert!(!eall["emitted_files"].as_array().unwrap().is_empty());

    let (bad_exp, _, bad_exp_err) = run_r2r(&["expand", pack_file.to_str().unwrap(), "--at", "not-a-pos"]);
    assert_ne!(bad_exp, 0, "bad --at must fail cleanly");
    assert!(bad_exp_err.contains("invalid --at"), "err={bad_exp_err}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn lsp_e2e_related_information_code_actions_and_formatting() {
    let dir = fresh_dir("lsp_dx");
    let nil_file = dir.join("nil_demo.rbst");
    let messy_file = dir.join("messy.rbst");
    let nil_src = [
        "cli \"nil_demo\", version: \"0.1.0\" do",
        "  args :GreetArgs do",
        "    flag :loud",
        "  end",
        "",
        "  command :greet, args: :GreetArgs do",
        "    run do |loud|",
        "      x = if loud",
        "        \"hi\"",
        "      else",
        "        nil",
        "      end",
        "      x.upcase || \"\"",
        "    end",
        "  end",
        "end",
        "",
    ].join("\n");
    let messy_src = "cli \"fmt_demo\", version: \"0.1.0\" do\n    command :ping do\n        run do\n            \"pong\"\n        end\n    end\nend\n";
    fs::write(&nil_file, &nil_src).unwrap();
    fs::write(&messy_file, messy_src).unwrap();

    let nil_uri = path_uri(&nil_file);
    let messy_uri = path_uri(&messy_file);
    let frames = lsp_session(&[
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": { "rootUri": path_uri(&dir), "capabilities": {} } }),
        json!({ "jsonrpc": "2.0", "method": "initialized", "params": {} }),
        json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen", "params": { "textDocument": { "uri": nil_uri, "languageId": "rbst", "version": 1, "text": nil_src } } }),
        json!({ "jsonrpc": "2.0", "id": 2, "method": "textDocument/codeAction", "params": { "textDocument": { "uri": nil_uri }, "range": { "start": { "line": 12, "character": 6 }, "end": { "line": 12, "character": 14 } }, "context": { "diagnostics": [] } } }),
        json!({ "jsonrpc": "2.0", "method": "textDocument/didOpen", "params": { "textDocument": { "uri": messy_uri, "languageId": "rbst", "version": 1, "text": messy_src } } }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "textDocument/formatting", "params": { "textDocument": { "uri": messy_uri }, "options": { "tabSize": 2, "insertSpaces": true } } }),
        json!({ "jsonrpc": "2.0", "id": 4, "method": "shutdown" }),
        json!({ "jsonrpc": "2.0", "method": "exit" }),
    ]);

    let init = frames.iter().find(|f| f["id"] == 1).expect("initialize response");
    assert_eq!(init["result"]["capabilities"]["codeActionProvider"], true);
    assert_eq!(init["result"]["capabilities"]["documentFormattingProvider"], true);

    let pub_nil = frames
        .iter()
        .find(|f| f["method"] == "textDocument/publishDiagnostics" && f["params"]["uri"] == nil_uri)
        .expect("publishDiagnostics for nil_demo.rbst");
    let diags = pub_nil["params"]["diagnostics"].as_array().unwrap();
    assert!(!diags.is_empty(), "expected diagnostic for nullable return: {pub_nil}");
    let rel = diags[0]["relatedInformation"].as_array().expect("expected non-empty relatedInformation");
    assert!(!rel.is_empty(), "relatedInformation must point to nil origin");
    assert_eq!(rel[0]["location"]["uri"], nil_uri);
    assert_eq!(rel[0]["location"]["range"]["start"]["line"], 7, "nil origin should point to `x = if loud` line (0-based 7): {rel:?}");
    assert_eq!(diags[0]["range"]["start"]["line"], 12, "error should be on `x.upcase` line (0-based 12): {diags:?}");

    let ca = frames.iter().find(|f| f["id"] == 2).expect("codeAction response");
    let actions = ca["result"].as_array().expect("codeAction array");
    assert!(!actions.is_empty(), "expected quickfix CodeAction: {ca}");
    assert_eq!(actions[0]["kind"], "quickfix");
    let edit = &actions[0]["edit"]["changes"][&nil_uri][0];
    let replacement = edit["newText"].as_str().unwrap();
    assert!(replacement.contains("|| \"\"") || replacement.contains("&."), "unexpected quickfix replacement: {replacement}");

    let fixed_nil = apply_lsp_edit(&nil_src, edit);
    let fixed_path = dir.join("fixed_nil.rbst");
    fs::write(&fixed_path, &fixed_nil).unwrap();
    let (chk_fixed, _, chk_fixed_err) = run_r2r(&["check", fixed_path.to_str().unwrap()]);
    assert_eq!(chk_fixed, 0, "quickfix-applied .rbst must pass r2r check: {chk_fixed_err}\n---\n{fixed_nil}");

    let fmt_resp = frames.iter().find(|f| f["id"] == 3).expect("formatting response");
    let edits = fmt_resp["result"].as_array().expect("TextEdit array");
    assert_eq!(edits.len(), 1, "expected single full-document TextEdit: {fmt_resp}");
    let formatted = apply_lsp_edit(messy_src, &edits[0]);
    assert!(formatted.contains("  command :ping do\n    run do\n      \"pong\""), "formatted={formatted}");
    let fmt_out_path = dir.join("formatted_lsp.rbst");
    fs::write(&fmt_out_path, &formatted).unwrap();
    let (chk_fmt, _, chk_fmt_err) = run_r2r(&["check", fmt_out_path.to_str().unwrap()]);
    assert_eq!(chk_fmt, 0, "LSP-formatted .rbst must pass r2r check: {chk_fmt_err}");
    let _ = fs::remove_dir_all(&dir);
}
