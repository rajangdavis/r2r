use r2r_core::body::{emit_stdlib_runtime, BodyCompiler, BodyConfig, LoweredBody};
use r2r_core::domain::NoopExtension;
use r2r_core::emit_util::strip_outer_parens;
use r2r_core::types::Type;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

fn fresh_dir(label: &str) -> PathBuf {
    static N: AtomicU64 = AtomicU64::new(0);
    let id = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-par-walk-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn compile(src: &str, params: Vec<(&str, Type)>, expected: Option<Type>) -> LoweredBody {
    let ext = NoopExtension;
    let mut cfg = BodyConfig::new("par_walk_test.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
    if let Some(ty) = expected { cfg = cfg.with_expected_return(ty); }
    BodyCompiler::compile_source(cfg).unwrap_or_else(|e| panic!("compile failed for `{src}`:\n{e}"))
}

fn compile_err(src: &str, params: Vec<(&str, Type)>) -> String {
    let ext = NoopExtension;
    let cfg = BodyConfig::new("par_walk_err.rbst", src, &ext)
        .with_params(params.into_iter().map(|(k, v)| (k.to_string(), v)).collect());
    BodyCompiler::compile_source(cfg).expect_err("expected compile error").to_string()
}

fn build_and_run(label: &str, lowered: &LoweredBody, fn_sig: &str, ret_ty: &str, caller_main: &str) -> String {
    let dir = fresh_dir(label);
    let rs_path = dir.join("main.rs");
    let bin_path = dir.join("bin");
    let rt = emit_stdlib_runtime(&lowered.stdlib_runtime);
    let code = strip_outer_parens(&lowered.code);
    let fn_def = if lowered.fallible {
        format!("fn {fn_sig} -> Result<{ret_ty}, String> {{ Ok({code}) }}")
    } else {
        format!("fn {fn_sig} -> {ret_ty} {{ {code} }}")
    };
    let checked = "#![allow(unused_parens)]\n#[allow(dead_code)]\nfn checked_add_i64(a: i64, b: i64) -> Result<i64, String> { a.checked_add(b).ok_or_else(|| \"overflow\".to_string()) }\n";
    let program = format!("{checked}{rt}\n{fn_def}\nfn main() {{\n{caller_main}\n}}\n");
    fs::write(&rs_path, &program).expect("write oracle main.rs");
    let out = Command::new("rustc")
        .args(["--edition=2021", "-D", "warnings"])
        .arg(&rs_path)
        .arg("-o")
        .arg(&bin_path)
        .output()
        .expect("invoke rustc");
    assert!(out.status.success(), "rustc failed for {label}:\n{}\n--- program ---\n{program}", String::from_utf8_lossy(&out.stderr));
    let run = Command::new(&bin_path).output().expect("run oracle binary");
    assert!(run.status.success(), "oracle binary failed for {label}: {}", String::from_utf8_lossy(&run.stderr));
    let stdout = String::from_utf8_lossy(&run.stdout).into_owned();
    let _ = fs::remove_dir_all(&dir);
    stdout
}

#[test]
fn dir_and_par_walk_borrow_only_and_path_join_parity() {
    let src = r##"
Io.buffered do
  Dir.walk!(root, max_depth: max_d, hidden: hid, follow_symlinks: fol, stat: false) do |e|
    next if e.name.end_with?(".skip")
    Io.puts("D:#{e.depth}:#{e.name}:#{e.path}:#{e.is_dir?}")
  end
  Par.walk!(root, threads, max_depth: max_d, hidden: hid, follow_symlinks: fol, stat: false) do |e|
    next if e.name.end_with?(".skip")
    Io.puts("P:#{e.depth}:#{e.name}:#{e.path}:#{e.is_dir?}")
  end
end
"##;
    let body = compile(
        src,
        vec![
            ("root", Type::string()),
            ("threads", Type::i64()),
            ("max_d", Type::i64()),
            ("hid", Type::bool()),
            ("fol", Type::bool()),
        ],
        Some(Type::Unit),
    );
    assert!(body.code.contains("let e: &R2rFsEntry = __r2r_entry;"), "must borrow &R2rFsEntry:\n{}", body.code);
    assert!(!body.code.contains("__r2r_entry.clone()"), "must not clone R2rFsEntry:\n{}", body.code);

    let tree = fresh_dir("tree");
    fs::create_dir_all(tree.join("sub/deep")).unwrap();
    fs::create_dir_all(tree.join(".hiddir")).unwrap();
    fs::write(tree.join("alpha.txt"), "a").unwrap();
    fs::write(tree.join("ignore.skip"), "s").unwrap();
    fs::write(tree.join("sub/beta.txt"), "b").unwrap();
    fs::write(tree.join("sub/deep/gamma.txt"), "g").unwrap();
    fs::write(tree.join(".hidden"), "h").unwrap();
    fs::write(tree.join(".hiddir/in.txt"), "i").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(tree.join("alpha.txt"), tree.join("link_a")).unwrap();
        std::os::unix::fs::symlink(&tree, tree.join("sub/cycle")).unwrap();
    }

    let root_no_slash = tree.to_str().unwrap().trim_end_matches('/').to_string();
    let root_with_slash = format!("{root_no_slash}/");
    let main_call = format!(
        "    run({no_s:?}, 4, -1, false, false).unwrap();\n    println!(\"---SLASH---\");\n    run({with_s:?}, 4, -1, true, true).unwrap();\n    println!(\"---REL---\");\n    std::env::set_current_dir({no_s:?}).unwrap();\n    run(\".\", 2, 1, false, false).unwrap();",
        no_s = root_no_slash, with_s = root_with_slash
    );
    let out = build_and_run(
        "walk_parity",
        &body,
        "run(root: &str, threads: i64, max_d: i64, hid: bool, fol: bool)",
        "()",
        &main_call,
    );
    let sections: Vec<&str> = out.split("---SLASH---\n").collect();
    assert_eq!(sections.len(), 2);
    let rest: Vec<&str> = sections[1].split("---REL---\n").collect();
    assert_eq!(rest.len(), 2);

    for (label, sec) in [("no_slash", sections[0]), ("with_slash_fol_hid", rest[0]), ("dot_d1", rest[1])] {
        let mut d_lines: Vec<String> = sec.lines().filter(|l| l.starts_with("D:")).map(|l| l[2..].to_string()).collect();
        let mut p_lines: Vec<String> = sec.lines().filter(|l| l.starts_with("P:")).map(|l| l[2..].to_string()).collect();
        d_lines.sort();
        p_lines.sort();
        assert_eq!(d_lines, p_lines, "Dir.walk! vs Par.walk! mismatch for {label}");
        assert!(!d_lines.is_empty(), "expected entries for {label}");
        assert!(!d_lines.iter().any(|l| l.contains("ignore.skip")), "{label} must skip .skip");
        if label == "no_slash" {
            assert!(!d_lines.iter().any(|l| l.contains(".hidden") || l.contains(".hiddir")));
            assert!(d_lines.iter().any(|l| l.contains(&format!(":{root_no_slash}/sub/deep/gamma.txt:"))));
        } else if label == "with_slash_fol_hid" {
            assert!(d_lines.iter().any(|l| l.contains(".hidden")));
            assert!(d_lines.iter().any(|l| l.contains(&format!(":{root_with_slash}alpha.txt:"))));
            assert!(!d_lines.iter().any(|l| l.contains("//")), "trailing slash must not double '/': {d_lines:?}");
        } else {
            assert!(d_lines.iter().all(|l| l.starts_with("1:")), "max_depth 1 must only emit depth 1: {d_lines:?}");
            assert!(d_lines.iter().any(|l| l.contains(":./alpha.txt:")), "dot root must preserve `./`: {d_lines:?}");
        }
    }
    let _ = fs::remove_dir_all(&tree);
}

#[test]
fn par_walk_entries_noblock_and_streaming_block_with_need_path_elision() {
    let stat_only_src = r##"
total = 0
files = 0
Par.walk_entries!(root, threads, stat: true) do |e|
  next if !e.is_file?
  files += 1
  total += e.size
end
"#{files}:#{total}"
"##;
    let stat_body = compile(stat_only_src, vec![("root", Type::string()), ("threads", Type::i64())], Some(Type::string()));
    assert!(
        stat_body.code.contains(", false)?") && stat_body.code.contains("let e: &R2rFsEntry = __r2r_entry;"),
        "stat-only Par.walk_entries! block must elide path (false) and borrow `&R2rFsEntry`:\n{}",
        stat_body.code
    );

    let path_read_src = r##"
total = 0
names = []
names.push("") if false
Par.walk_entries!(root, threads, stat: true) do |e|
  next if !e.is_file?
  total += e.size
  names.push(e.name)
end
names = names.sort
"#{total}:#{names.join(",")}"
"##;
    let path_body = compile(path_read_src, vec![("root", Type::string()), ("threads", Type::i64())], Some(Type::string()));
    assert!(
        path_body.code.contains(", true)?") && path_body.code.contains("let e: &R2rFsEntry = __r2r_entry;"),
        "name-reading Par.walk_entries! block must set need_path=true and borrow `&R2rFsEntry`:\n{}",
        path_body.code
    );

    let noblock_src = r##"
entries = Par.walk_entries!(root, threads, stat: true)
total = 0
entries.each do |e|
  total += e.size if e.is_file?
end
total
"##;
    let noblock_body = compile(noblock_src, vec![("root", Type::string()), ("threads", Type::i64())], Some(Type::i64()));

    let tree = fresh_dir("entries_stream");
    for d in 0..8usize {
        let sub = tree.join(format!("d{d}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..10usize {
            fs::write(sub.join(format!("f{d}_{f}.dat")), vec![b'x'; d * 10 + f + 1]).unwrap();
        }
    }
    let root_s = tree.to_str().unwrap().to_string();
    let caller = format!("    let a1 = run({root_s:?}, 1).unwrap();\n    let a4 = run({root_s:?}, 4).unwrap();\n    println!(\"{{a1}}|{{a4}}\");");

    let out_stat = build_and_run("stream_stat", &stat_body, "run(root: &str, threads: i64)", "String", &caller);
    let parts_stat: Vec<&str> = out_stat.trim().split('|').collect();
    assert_eq!(parts_stat[0], parts_stat[1]);
    assert_eq!(parts_stat[0], "80:3240");

    let out_path = build_and_run("stream_path", &path_body, "run(root: &str, threads: i64)", "String", &caller);
    let parts_path: Vec<&str> = out_path.trim().split('|').collect();
    assert_eq!(parts_path[0], parts_path[1]);
    assert!(parts_path[0].starts_with("3240:f0_0.dat,"));

    let out_nb = build_and_run("noblock_entries", &noblock_body, "run(root: &str, threads: i64)", "i64", &caller);
    assert_eq!(out_nb.trim(), "3240|3240");
    let _ = fs::remove_dir_all(&tree);
}

#[test]
fn par_walk_entries_early_break_across_many_batches_never_deadlocks() {
    let src = r##"
seen = 0
Par.walk_entries!(root, 4, stat: false) do |e|
  seen += 1 if e.is_file?
  break if seen >= 5
end
seen
"##;
    let body = compile(src, vec![("root", Type::string())], Some(Type::i64()));
    assert!(body.code.contains(", false)?"), "early-break stat-only block elides path:\n{}", body.code);

    let tree = fresh_dir("early_break");
    for d in 0..10usize {
        let sub = tree.join(format!("dir{d}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..120usize {
            fs::write(sub.join(format!("item_{f}")), b"1").unwrap();
        }
    }
    let root_s = tree.to_str().unwrap().to_string();
    let out = build_and_run(
        "early_break_run",
        &body,
        "run(root: &str)",
        "i64",
        &format!("println!(\"{{}}\", run({root_s:?}).unwrap());"),
    );
    assert_eq!(out.trim(), "5");
    let _ = fs::remove_dir_all(&tree);
}

#[test]
fn fs_stat_fast_mtime_dir_entries_and_par_walk_mutation_refusal() {
    let src = r##"
st = Fs.stat!(file_path)
top = Dir.entries!(dir_path, stat: true)
names = top.map { |e| e.name }.join(",")
"#{st.mtime_ms > 0}:#{st.size}:#{names}"
"##;
    let body = compile(src, vec![("file_path", Type::string()), ("dir_path", Type::string())], Some(Type::string()));

    let tree = fresh_dir("stat_entries");
    let f_b = tree.join("b.txt");
    let f_a = tree.join("a.txt");
    fs::write(&f_b, "hello").unwrap();
    fs::write(&f_a, "world!").unwrap();
    let out = build_and_run(
        "stat_entries_run",
        &body,
        "run(file_path: &str, dir_path: &str)",
        "String",
        &format!("println!(\"{{}}\", run({:?}, {:?}).unwrap());", f_b.to_str().unwrap(), tree.to_str().unwrap()),
    );
    assert_eq!(out.trim(), "true:5:a.txt,b.txt");
    let _ = fs::remove_dir_all(&tree);

    let err = compile_err("total = 0\nPar.walk!(\".\", 2) { |e| total += 1 }", vec![]);
    assert!(err.contains("cannot mutate outer variable `total` inside `Par.walk!`"), "unexpected err: {err}");
}

#[test]
fn par_walk_chunked_flush_over_64kb_and_literal_max_depth() {
    let src = r##"
Par.walk!(root, 4, max_depth: 2, stat: false) do |e|
  Io.puts(e.path) if e.is_file?
end
"##;
    let body = compile(src, vec![("root", Type::string())], Some(Type::Unit));
    let tree = fresh_dir("chunk_flush");
    for d in 0..8usize {
        let sub = tree.join(format!("sub_dir_long_prefix_name_{d}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..350usize {
            fs::write(sub.join(format!("very_long_filename_padding_for_64kb_flush_test_{d}_{f}.txt")), b"").unwrap();
        }
    }
    let root_s = tree.to_str().unwrap().to_string();
    let out = build_and_run(
        "chunk_flush_run",
        &body,
        "run(root: &str)",
        "()",
        &format!("run({root_s:?}).unwrap();"),
    );
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 8 * 350, "expected all 2800 files across >250KB output");
    assert!(lines.iter().all(|l| l.ends_with(".txt")), "every line must be atomic/complete");
    let _ = fs::remove_dir_all(&tree);
}

#[test]
fn review_regressions_numbered_param_need_path_and_early_break_stress() {
    let b_num = compile(
        "out = 0\nPar.walk_entries!(root, 2, stat: false) do |e|\n  [1, 2].each { |x| out += x + e.path.length }\nend\nout",
        vec![("root", Type::string())],
        Some(Type::i64()),
    );
    assert!(b_num.code.contains(", true)?"), "numbered-param block reading e.path must set need_path = true: {}", b_num.code);

    let b_break = compile(
        "seen = 0\nPar.walk_entries!(root, 4, stat: false) do |e|\n  seen += 1 if e.is_file?\n  break if seen >= 2\nend\nseen",
        vec![("root", Type::string())],
        Some(Type::i64()),
    );
    let dir = fresh_dir("early_break_stress");
    for d in 0..16 {
        let sub = dir.join(format!("d{d:02}"));
        fs::create_dir_all(&sub).unwrap();
        for f in 0..8 { fs::write(sub.join(format!("f{f}.txt")), "x").unwrap(); }
    }
    let main_src = format!("for _ in 0..25 {{ assert!(early_break({:?}).unwrap() >= 2); }} println!(\"stress_ok\");", dir.to_str().unwrap());
    assert_eq!(build_and_run("early_break_stress", &b_break, "early_break(root: &str)", "i64", &main_src).trim(), "stress_ok");
    let _ = fs::remove_dir_all(&dir);
}
