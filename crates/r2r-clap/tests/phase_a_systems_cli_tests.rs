use r2r_clap::{emit_crate, read, ClapDomain};
use r2r_core::{CompilePolicy, DomainRegistry, InvariantSuite};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn clap_registry() -> DomainRegistry {
    let mut reg = DomainRegistry::new();
    reg.register(Box::new(ClapDomain)).expect("register clap");
    reg
}

fn shared_paths(crate_name: &str) -> (PathBuf, PathBuf) {
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("r2r-clap-smoke"));
    (base.join(format!("r2r-clap-{crate_name}-crate")), base.join("emitted-smoke"))
}

fn fresh_temp_dir(label: &str) -> PathBuf {
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("r2r-phase-a-{label}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp tree dir");
    dir
}

fn run_cargo_locked_offline_first(subcmd: &str, crate_dir: &Path, target_dir: &Path) -> Output {
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg(subcmd).arg("--locked");
        if offline {
            cmd.arg("--offline");
        }
        cmd.arg("--target-dir")
            .arg(target_dir)
            .current_dir(crate_dir)
            .env("RUSTFLAGS", "-Dwarnings")
            .output()
            .expect("spawn cargo")
    };
    let out = run(true);
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        if [
            "--offline",
            "no matching package named",
            "attempting to make an HTTP request",
            "failed to select a version",
            "cannot access the network",
        ]
        .iter()
        .any(|p| stderr.contains(p))
        {
            return run(false);
        }
    }
    out
}

fn build_and_verify_crate(label: &str, bin_name: &str, src: &str) -> (PathBuf, PathBuf) {
    let reg = clap_registry();
    let unit = reg
        .check_unit(&format!("{label}.rbst"), src, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .unwrap_or_else(|e| panic!("{label} failed check_unit: {e}"));
    assert!(unit.reflection.pure_dsl, "{label} must remain pure_dsl");
    let ir = read(&format!("{label}.rbst"), src).unwrap_or_else(|e| panic!("read {label}: {e}"));
    let (crate_dir, shared_target) = shared_paths(label);
    let pinned = emit_crate(&ir, &crate_dir).expect("emit_crate");
    assert!(pinned, "{label} must emit a pinned vetted Cargo.lock");
    let main_code = std::fs::read_to_string(crate_dir.join("src/main.rs")).expect("read main.rs");
    assert!(!main_code.contains("unsafe"), "{label} emitted unsafe code");
    let build_out = run_cargo_locked_offline_first("build", &crate_dir, &shared_target);
    assert!(
        build_out.status.success(),
        "{label} cargo build --locked --offline failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&build_out.stdout),
        String::from_utf8_lossy(&build_out.stderr)
    );
    (crate_dir, shared_target.join("debug").join(bin_name))
}

#[test]
fn phase_a_mini_r2r_fd_locked_offline_parity_and_flags() {
    let src = r##"
cli "r2rfd", version: "0.1.0", about: "Mini fd systems CLI oracle" do
  set :rust, :none
  set :profile, :compact
  set :parser, :direct

  args :FdArgs do
    flag :hidden, short: "H", help: "Include hidden entries"
    flag :verbose, short: "v", count: true, help: "Verbosity"
    flag :ignore_case, short: "i", help: "Case-insensitive pattern"
    flag :follow, short: "L", help: "Follow symlinks"
    option :max_depth, :i32, short: "d", default: -1, help: "Max depth"
    option :jobs, :i32, short: "j", default: 1, help: "Worker threads (0 = auto)"
    arg :pattern, :string, help: "Regex pattern"
    arg :paths, :string_list, optional: true, help: "Search roots"
  end

  helper :format_hit, args: [:fs_entry, :i64], returns: :string do |entry, verbose|
    if verbose >= 2
      "#{entry.depth}:#{entry.path}"
    else
      entry.path
    end
  end

  run args: :FdArgs, effects: [:io, :fallible] do |hidden, verbose, ignore_case, follow, max_depth, jobs, pattern, paths|
    re = Regexp.new!(pattern, ignore_case: ignore_case)
    roots = paths || ["."]
    Io.buffered do
      roots.each do |root|
        if jobs == 1
          Dir.walk!(root, max_depth: max_depth, hidden: hidden, follow_symlinks: follow) do |e|
            next if !re.match?(e.name)
            Io.puts(format_hit(e, verbose))
          end
        else
          Par.walk!(root, jobs, max_depth: max_depth, hidden: hidden, follow_symlinks: follow) do |e|
            next if !re.match?(e.name)
            Io.puts(format_hit(e, verbose))
          end
        end
      end
    end
  end
end
"##;

    let (crate_dir, bin) = build_and_verify_crate("phase_a_mini_fd", "r2rfd", src);
    let cargo_toml = std::fs::read_to_string(crate_dir.join("Cargo.toml")).expect("read Cargo.toml");
    assert!(cargo_toml.contains(r#"regex = "1""#), "Cargo.toml must include regex = 1:\n{cargo_toml}");
    let main_rs = std::fs::read_to_string(crate_dir.join("src/main.rs")).expect("read main.rs");
    assert!(
        main_rs.contains("fn helper_format_hit(entry: &R2rFsEntry") && !main_rs.contains("let entry = entry.clone();"),
        "FsEntry helper parameter must be borrow-only (&R2rFsEntry):\n{main_rs}"
    );

    let tree = fresh_temp_dir("fd");
    std::fs::create_dir_all(tree.join("sub/deep")).unwrap();
    std::fs::create_dir_all(tree.join(".secret_dir")).unwrap();
    std::fs::write(tree.join("Alpha.rs"), "fn a() {}\n").unwrap();
    std::fs::write(tree.join("sub/beta.RS"), "fn b() {}\n").unwrap();
    std::fs::write(tree.join("sub/deep/gamma.rs"), "fn g() {}\n").unwrap();
    std::fs::write(tree.join("sub/notes.txt"), "hi\n").unwrap();
    std::fs::write(tree.join(".hidden.rs"), "hidden\n").unwrap();
    std::fs::write(tree.join(".secret_dir/inside.rs"), "inside\n").unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(tree.join("Alpha.rs"), tree.join("link_alpha.rs")).unwrap();
        std::os::unix::fs::symlink(&tree, tree.join("sub/loop_root")).unwrap();
    }

    let root_s = tree.to_str().unwrap();
    let run_lines = |args: &[&str]| -> Vec<String> {
        let out = Command::new(&bin).args(args).output().expect("run r2rfd");
        assert!(out.status.success(), "r2rfd {:?} failed: {}", args, String::from_utf8_lossy(&out.stderr));
        let mut lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(ToString::to_string)
            .collect();
        lines.sort();
        lines
    };

    let lines_1t = run_lines(&["-i", r"\.rs$", root_s]);
    let lines_par = run_lines(&["-i", "-j", "0", r"\.rs$", root_s]);
    assert_eq!(lines_1t, lines_par, "1T and Par.walk! (-j 0) must produce identical sorted sets");
    assert!(lines_1t.iter().any(|l| l.ends_with("Alpha.rs")));
    assert!(lines_1t.iter().any(|l| l.ends_with("beta.RS")));
    assert!(lines_1t.iter().any(|l| l.ends_with("gamma.rs")));
    assert!(!lines_1t.iter().any(|l| l.contains(".hidden.rs")), "hidden files excluded by default");
    assert!(!lines_1t.iter().any(|l| l.contains("inside.rs")), "hidden dirs excluded by default");

    let hid_1t = run_lines(&["-H", "-i", r"\.rs$", root_s]);
    let hid_par = run_lines(&["-H", "-i", "-j", "0", r"\.rs$", root_s]);
    assert_eq!(hid_1t, hid_par);
    assert!(hid_1t.iter().any(|l| l.ends_with(".hidden.rs")));
    assert!(hid_1t.iter().any(|l| l.ends_with("inside.rs")));

    let d1 = run_lines(&["-vv", "-i", "--max-depth", "1", r"\.rs$", root_s]);
    assert!(d1.iter().all(|l| l.starts_with("1:")), "depth-1 entries must have prefix 1:, got: {d1:?}");
    assert!(d1.iter().any(|l| l.ends_with("Alpha.rs")));
    assert!(!d1.iter().any(|l| l.ends_with("beta.RS")), "depth 2 excluded at max-depth 1");

    #[cfg(unix)]
    {
        let fol_1t = run_lines(&["-L", "-i", r"\.rs$", root_s]);
        let fol_par = run_lines(&["-L", "-i", "-j", "0", r"\.rs$", root_s]);
        assert_eq!(fol_1t, fol_par, "follow_symlinks 1T vs Par must match and avoid cycles");
    }

    let bad_re = Command::new(&bin).args(["[unclosed", root_s]).output().expect("run bad regex");
    assert!(!bad_re.status.success(), "invalid regex must fail with non-zero exit");
    let stderr = String::from_utf8_lossy(&bad_re.stderr);
    assert!(!stderr.trim().is_empty(), "invalid regex must print clean error to stderr");

    let _ = std::fs::remove_dir_all(&tree);
}

#[test]
fn phase_a_mini_r2r_du_and_fs_metadata_ops() {
    let src = r##"
cli "r2rdu", version: "0.1.0", about: "Mini du + Fs metadata oracle" do
  set :rust, :none
  set :profile, :compact
  set :parser, :direct

  args :DuArgs do
    option :jobs, :i32, short: "j", default: 0, help: "Worker threads"
    option :copy_src, :string, optional: true, help: "Source to copy"
    option :copy_dst, :string, optional: true, help: "Destination to copy"
    option :link_path, :string, optional: true, help: "Symlink to inspect"
    arg :root, :string, help: "Root directory"
  end

  helper :stat_summary, args: [:fs_stat], returns: :string do |st|
    "file=#{st.is_file?},sym=#{st.is_symlink?},size=#{st.size},disk=#{st.disk_bytes},nlink=#{st.nlink}"
  end

  run args: :DuArgs, effects: [:io, :fallible] do |jobs, copy_src, copy_dst, link_path, root|
    entries = Par.walk_entries!(root, jobs, stat: true)
    seen = Set.new
    total_size = 0
    total_disk = 0
    dedup_skipped = 0
    entries.each do |e|
      next if !e.is_file?
      if e.nlink > 1
        key = "#{e.dev}:#{e.ino}"
        if !seen.add?(key)
          dedup_skipped += 1
          next
        end
      end
      total_size += e.size
      total_disk += e.disk_bytes
    end
    top = Dir.entries!(root, stat: true)
    top_names = top.map { |e| "#{e.name}@#{e.depth}" }.join(",")
    Io.puts("du size=#{total_size} disk=#{total_disk} skipped=#{dedup_skipped}")
    Io.puts("entries=#{top_names}")

    if copy_src.present? && copy_dst.present?
      copied = Fs.copy!(copy_src || "", copy_dst || "")
      Io.puts("copied=#{copied}")
    end
    if link_path.present?
      lp = link_path || ""
      target = Fs.read_link!(lp)
      st = Fs.stat!(lp)
      lst = Fs.lstat!(lp)
      Io.puts("read_link=#{target}")
      Io.puts("stat=#{stat_summary(st)}")
      Io.puts("lstat=#{stat_summary(lst)}")
    end
    Io.flush
  end
end
"##;

    let (crate_dir, bin) = build_and_verify_crate("phase_a_mini_du", "r2rdu", src);
    let main_rs = std::fs::read_to_string(crate_dir.join("src/main.rs")).expect("read main.rs");
    assert!(
        main_rs.contains("fn helper_stat_summary(st: &R2rFsStat)") && !main_rs.contains("let st = st.clone();"),
        "FsStat helper parameter must be borrow-only (&R2rFsStat):\n{main_rs}"
    );

    let tree = fresh_temp_dir("du");
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    let payload_a = vec![b'A'; 4096];
    let payload_b = vec![b'B'; 1234];
    let file_a = tree.join("a.bin");
    let hard_a = tree.join("sub/a_hard.bin");
    let file_b = tree.join("b.bin");
    std::fs::write(&file_a, &payload_a).unwrap();
    std::fs::hard_link(&file_a, &hard_a).unwrap();
    std::fs::write(&file_b, &payload_b).unwrap();

    let copy_dst = tree.join("copied_b.bin");
    let link_path = tree.join("sym_a.bin");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&file_a, &link_path).unwrap();

    let mut args = vec![
        "-j".to_string(),
        "0".to_string(),
        "--copy-src".to_string(),
        file_b.to_str().unwrap().to_string(),
        "--copy-dst".to_string(),
        copy_dst.to_str().unwrap().to_string(),
    ];
    #[cfg(unix)]
    {
        args.push("--link-path".to_string());
        args.push(link_path.to_str().unwrap().to_string());
    }
    args.push(tree.to_str().unwrap().to_string());

    let out = Command::new(&bin).args(&args).output().expect("run r2rdu");
    assert!(out.status.success(), "r2rdu failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);

    let du_line = stdout.lines().find(|l| l.starts_with("du ")).expect("du line");
    assert!(du_line.contains("size=5330"), "expected hardlink dedup size=5330, got: {du_line}");
    assert!(du_line.contains("skipped=1"), "expected skipped=1 hardlink, got: {du_line}");
    let disk_val: i64 = du_line
        .split_whitespace()
        .find_map(|tok| tok.strip_prefix("disk="))
        .and_then(|v| v.parse().ok())
        .expect("disk value");
    assert!(disk_val > 0, "expected disk_bytes > 0, got {disk_val}");

    let ent_line = stdout.lines().find(|l| l.starts_with("entries=")).expect("entries line");
    assert!(ent_line.contains("a.bin@1,b.bin@1"), "expected sorted depth=1 entries, got: {ent_line}");

    assert!(stdout.contains("copied=1234"), "expected copied=1234:\n{stdout}");
    assert_eq!(std::fs::read(&copy_dst).unwrap(), payload_b);

    #[cfg(unix)]
    {
        assert!(
            stdout.contains(&format!("read_link={}", file_a.to_str().unwrap())),
            "read_link mismatch:\n{stdout}"
        );
        let stat_line = stdout.lines().find(|l| l.starts_with("stat=")).expect("stat line");
        let lstat_line = stdout.lines().find(|l| l.starts_with("lstat=")).expect("lstat line");
        assert!(stat_line.contains("file=true,sym=false,size=4096"), "stat should follow symlink: {stat_line}");
        assert!(lstat_line.contains("file=false,sym=true"), "lstat should NOT follow symlink: {lstat_line}");
    }

    let _ = std::fs::remove_dir_all(&tree);
}

#[test]
fn phase_a_negative_effects_par_mutation_and_set_borrow_param_regression() {
    let reg = clap_registry();

    let bad_effects = r##"
cli "badeff", version: "0.1.0" do
  set :rust, :none
  run effects: [:pure] do
    Dir.walk!(".") do |e|
      _ = e.name
    end
    "ok"
  end
end
"##;
    let err = reg
        .check_unit("badeff.rbst", bad_effects, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect_err("Dir.walk! under effects: [:pure] must fail compile");
    let msg = format!("{err}");
    assert!(
        msg.contains("io") || msg.contains("fallible") || msg.contains("effect"),
        "expected effect violation diagnostic, got: {msg}"
    );

    let bad_par_mut = r##"
cli "badpar", version: "0.1.0" do
  set :rust, :none
  run effects: [:io, :fallible] do
    n = 0
    Par.walk!(".", 2) do |e|
      n += e.depth
    end
    n.to_s
  end
end
"##;
    let err2 = reg
        .check_unit("badpar.rbst", bad_par_mut, &CompilePolicy::default(), &InvariantSuite::default_universal())
        .expect_err("mutating outer variable in Par.walk! must fail compile");
    assert!(
        format!("{err2}").contains("cannot mutate outer variable"),
        "expected outer mutation diagnostic, got: {err2}"
    );

    let set_eq_src = r##"
cli "seteq", version: "0.1.0" do
  set :rust, :none
  set :parser, :direct

  module Check
    #: (Set[String], String) -> bool
    def same?(s, x)
      s == Set.new([x])
    end

    #: (Set[String], String) -> bool
    def diff?(s, x)
      s != Set.new([x])
    end
  end

  args :A do
    arg :x, :string
  end

  run args: :A do |x|
    s = Set.new(["alpha"])
    "same=#{Check.same?(s, x)},diff=#{Check.diff?(s, x)}"
  end
end
"##;
    let (_crate_dir, bin) = build_and_verify_crate("phase_a_set_eq_reg", "seteq", set_eq_src);
    let r1 = Command::new(&bin).arg("alpha").output().expect("run seteq alpha");
    assert!(r1.status.success(), "{}", String::from_utf8_lossy(&r1.stderr));
    assert_eq!(String::from_utf8_lossy(&r1.stdout).trim(), "same=true,diff=false");

    let r2 = Command::new(&bin).arg("beta").output().expect("run seteq beta");
    assert!(r2.status.success(), "{}", String::from_utf8_lossy(&r2.stderr));
    assert_eq!(String::from_utf8_lossy(&r2.stdout).trim(), "same=false,diff=true");
}
