# frozen_string_literal: true

require "fileutils"
require "minitest/autorun"
require "open3"
require "rbconfig"
require "stringio"
require "tmpdir"
require "yaml"

load File.expand_path("../bin/assemble_monorepo", __dir__)
load File.expand_path("../bin/check_loc", __dir__)

class TestMonorepo < Minitest::Test
  ROOT = File.expand_path("..", __dir__)

  CANONICAL_DOMAINS = %w[web ai terminal gpu audio video core compose].freeze

  WORKSPACE_CRATES = %w[
    r2r-zero
    r2r-ir
    r2r-core
    r2r-clap
    r2r-jiff
    r2r-glsl
    r2r-fframes
    r2r-gpui
    r2r-ratatui
    r2r-rmcp
    r2r-hyper
    r2r-tower
    r2r-sql
    r2r-html
    r2r-jobs
    r2r-axum
    r2r-zero-dsl
    r2r-midir
    r2r-audio
    r2r-dsp
    r2r-nsh
    r2r-compose
    r2r-cli
  ].freeze

  EXACT_LICENSE_NOTICE = <<~TEXT.strip
    GNU Affero General Public License, version 3 only (`AGPL-3.0-only`).

    Note: This license applies strictly to `r2r-core` and the official DSL crates. Generated Rust source code, compiler-injected boilerplate/shims, and compiled binaries produced by `r2r` carry no AGPL restrictions from `r2r` and may be licensed however you choose (subject to your own code and the licenses of the underlying Rust crates).
  TEXT

  def test_gitignore_excludes_target_and_build_artifacts
    gitignore_path = File.join(ROOT, ".gitignore")
    assert File.file?(gitignore_path), "expected .gitignore to exist"
    lines = File.read(gitignore_path, encoding: "UTF-8").lines.map(&:strip)
    %w[/target/ /build/ /dist/ .DS_Store *.swp .ruby-lsp/].each do |entry|
      assert_includes lines, entry, ".gitignore must exclude #{entry}"
    end
  end

  def test_bin_scripts_pass_ruby_syntax_check
    %w[bin/r2r bin/assemble_monorepo bin/check_loc].each do |rel|
      path = File.join(ROOT, rel)
      assert File.file?(path), "expected #{rel} to exist"
      out, err, status = Open3.capture3(RbConfig.ruby, "-c", path)
      assert status.success?, "ruby -c failed for #{rel}: #{out}#{err}"
    end
  end

  def test_license_is_verbatim_agpl_v3
    lic_path = File.join(ROOT, "LICENSE")
    assert File.file?(lic_path), "expected LICENSE to exist"
    head = File.read(lic_path, 512)
    assert_includes head, "GNU AFFERO GENERAL PUBLIC LICENSE"
    assert_includes head, "Version 3, 19 November 2007"
  end

  def test_readme_contains_exact_license_notice_all_domains_and_passes_scrub
    readme_path = File.join(ROOT, "README.md")
    readme = File.read(readme_path, encoding: "UTF-8")

    assert_includes readme, EXACT_LICENSE_NOTICE
    CANONICAL_DOMAINS.each do |domain|
      assert_includes readme, "`#{domain}`", "README.md should document canonical domain #{domain}"
    end
    WORKSPACE_CRATES.each do |crate|
      assert_includes readme, crate, "README.md should mention workspace crate #{crate}"
    end

    hits = R2rMonorepoAssembler.scan_file(readme_path)
    assert_empty hits, "README.md leaked forbidden public terms: #{hits.inspect}"
  end

  def test_dockerfile_pins_toolchain_and_entrypoint
    dockerfile = File.read(File.join(ROOT, "Dockerfile"), encoding: "UTF-8")
    assert_includes dockerfile, "rust:1.100.0-bookworm"
    refute_match(/^FROM\s+ruby:/i, dockerfile, "native Dockerfile must have zero Ruby base images")
    assert_includes dockerfile, "cargo-auditable"
    assert_includes dockerfile, "--release --locked -p r2r-cli --bin r2r"
    assert_includes dockerfile, "/usr/local/bin/r2r"
    assert_includes dockerfile, 'ENTRYPOINT ["r2r"]'
  end

  def test_ci_workflow_valid_yaml_and_jobs
    ci_path = File.join(ROOT, ".github/workflows/ci.yml")
    raw = File.read(ci_path, encoding: "UTF-8")
    doc = YAML.safe_load(raw, permitted_classes: [], aliases: true)
    assert_kind_of Hash, doc
    assert_equal "ci", doc["name"]
    assert(doc.key?("on") || doc.key?(true), "ci.yml must define on trigger")
    assert_equal({ "contents" => "read" }, doc["permissions"])

    jobs = doc.fetch("jobs")
    assert jobs.key?("rust-workspace"), "ci.yml must define rust-workspace job"
    assert jobs.key?("hygiene-and-packaging"), "ci.yml must define hygiene-and-packaging job"
    assert jobs.key?("supply-chain"), "ci.yml must define supply-chain job"
    refute jobs.key?("dialects"), "ci.yml must not carry legacy dialects Ruby matrix"
    refute jobs.key?("kernel-and-cli"), "ci.yml must not carry legacy kernel-and-cli Ruby job"
    refute_includes raw, "dialects/", "ci.yml must not reference legacy dialects/ paths"
    refute_includes raw, "4.0.7", "ci.yml must not pin legacy Ruby 4.0.7"
  end

  def test_assemble_monorepo_check_and_scrub_gate
    # 1. Live pure-Rust repo passes --check cleanly
    out = StringIO.new
    err = StringIO.new
    code = R2rMonorepoAssembler.parse_and_run(["--check"], default_dest: ROOT, out: out, err: err)
    assert_equal 0, code, "live repo --check failed: #{out.string}#{err.string}"
    assert_includes out.string, "check OK"

    # 2. Temp repo validates required files and catches injected forbidden terms
    Dir.mktmpdir("r2r-scrub-gate-test") do |tmp|
      build_mock_pure_rust_repo(tmp)

      ok_out = StringIO.new
      ok_err = StringIO.new
      ok_code = R2rMonorepoAssembler.parse_and_run(["--dest", tmp, "--check"], out: ok_out, err: ok_err)
      assert_equal 0, ok_code, "clean mock repo failed --check: #{ok_out.string}#{ok_err.string}"

      leaked_term = R2rMonorepoAssembler::FORBIDDEN_PUBLIC_TERMS.first
      File.write(File.join(tmp, "README.md"), "# r2r\n\nLeaked internal term: #{leaked_term}.\n")

      dirty_out = StringIO.new
      dirty_err = StringIO.new
      dirty_code = R2rMonorepoAssembler.parse_and_run(["--dest", tmp, "--check"], out: dirty_out, err: dirty_err)
      refute_equal 0, dirty_code, "expected --check to fail closed on forbidden term"
      assert_includes dirty_err.string, leaked_term

      # Missing required file also fails closed
      File.write(File.join(tmp, "README.md"), "# r2r\n\nClean public docs.\n")
      File.delete(File.join(tmp, ".gitignore"))
      miss_out = StringIO.new
      miss_err = StringIO.new
      miss_code = R2rMonorepoAssembler.parse_and_run(["--dest", tmp, "--check"], out: miss_out, err: miss_err)
      refute_equal 0, miss_code, "expected --check to fail closed when required file is missing"
      assert_includes miss_err.string, ".gitignore"
    end
  end

  def test_bin_r2r_dispatches_to_native_bin_and_errors_cleanly_when_missing
    bin = File.join(ROOT, "bin", "r2r")
    Dir.mktmpdir("r2r-native-bin-test") do |tmp|
      fake_bin = File.join(tmp, "r2r-native")
      File.write(fake_bin, "#!/bin/sh\necho \"NATIVE_OK:$*\"\n")
      File.chmod(0o755, fake_bin)

      out, err, status = Open3.capture3(
        { "R2R_NATIVE_BIN" => fake_bin },
        RbConfig.ruby, bin, "doctor"
      )
      assert status.success?, "native dispatch failed: #{out}#{err}"
      assert_equal "NATIVE_OK:doctor", out.strip

      # Isolated copy with no target/ binaries and no R2R_NATIVE_BIN exits 1 with build hint
      isolated_bin = File.join(tmp, "empty-repo", "bin", "r2r")
      FileUtils.mkdir_p(File.dirname(isolated_bin))
      FileUtils.cp(bin, isolated_bin)

      _miss_out, miss_err, miss_status = Open3.capture3(
        { "R2R_NATIVE_BIN" => nil },
        RbConfig.ruby, isolated_bin, "doctor"
      )
      refute miss_status.success?, "expected non-zero exit when native binary is missing"
      assert_includes miss_err, "cargo build --release --locked -p r2r-cli --bin r2r"
    end
  end

  def test_workspace_lockfile_covers_all_crates
    lock_path = File.join(ROOT, "Cargo.lock")
    assert File.file?(lock_path), "expected Cargo.lock to exist"
    lock = File.read(lock_path, encoding: "UTF-8")
    WORKSPACE_CRATES.each do |crate|
      assert_includes lock, %(name = "#{crate}"), "Cargo.lock must cover workspace crate #{crate}"
    end
  end

  def test_loc_check_soft_hard_and_ratchet_rules
    Dir.mktmpdir("r2r-loc-check-test") do |tmp|
      src_dir = File.join(tmp, "crates", "r2r-demo", "src")
      rb_dir = File.join(tmp, "kernel", "r2r-core", "lib", "r2r_core")
      FileUtils.mkdir_p(src_dir)
      FileUtils.mkdir_p(File.join(rb_dir, "body"))

      # (a) <= 600 passes cleanly with 0 warnings
      File.write(File.join(src_dir, "ok.rs"), "// line\n" * 600)
      File.write(File.join(rb_dir, "body.rb"), "# line\n" * 400)
      out = StringIO.new
      err = StringIO.new
      res = R2rLocCheck.new(root: tmp, ceilings: {}, out: out, err: err).run
      assert res[:ok], "expected <= 600 LOC to pass: #{err.string}"
      assert_equal 2, res[:checked]
      assert_empty res[:warnings]
      assert_empty res[:violations]

      # (b) 601..700 passes with 1 soft-split warning (and fails under strict_soft)
      File.write(File.join(src_dir, "soft.rs"), "// line\n" * 650)
      out = StringIO.new
      err = StringIO.new
      res = R2rLocCheck.new(root: tmp, ceilings: {}, out: out, err: err).run
      assert res[:ok], "expected 650 LOC to pass with warning: #{err.string}"
      assert_equal 1, res[:warnings].size
      assert_includes out.string, "WARN [soft-split 600-700]: crates/r2r-demo/src/soft.rs (650 LOC)"

      out_s = StringIO.new
      err_s = StringIO.new
      res_s = R2rLocCheck.new(root: tmp, strict_soft: true, ceilings: {}, out: out_s, err: err_s).run
      refute res_s[:ok], "expected strict_soft to fail on 650 LOC"
      assert_equal 1, res_s[:violations].size

      # (c) > 700 fails without grandfathering (Rust and Ruby body)
      File.write(File.join(src_dir, "big.rs"), "// line\n" * 701)
      File.write(File.join(rb_dir, "body", "fat.rb"), "# line\n" * 705)
      out = StringIO.new
      err = StringIO.new
      res = R2rLocCheck.new(root: tmp, ceilings: {}, out: out, err: err).run
      refute res[:ok], "expected > 700 LOC without grandfathering to fail"
      assert_equal 2, res[:violations].size
      assert_includes err.string, "crates/r2r-demo/src/big.rs (701 LOC > 700)"
      assert_includes err.string, "r2r-core/lib/r2r_core/body/fat.rb (705 LOC > 700)"

      # (d) Grandfathered file passes at ceiling, fails at ceiling + 1, notes when <= 700
      File.delete(File.join(rb_dir, "body", "fat.rb"))
      ceilings = { "crates/r2r-demo/src/big.rs" => 701 }
      out = StringIO.new
      err = StringIO.new
      res = R2rLocCheck.new(root: tmp, ceilings: ceilings, out: out, err: err).run
      assert res[:ok], "expected grandfathered file at exact ceiling to pass: #{err.string}"
      assert_empty res[:violations]

      File.write(File.join(src_dir, "big.rs"), "// line\n" * 702)
      out = StringIO.new
      err = StringIO.new
      res = R2rLocCheck.new(root: tmp, ceilings: ceilings, out: out, err: err).run
      refute res[:ok], "expected grandfathered file at ceiling + 1 to fail"
      assert_includes err.string, "FAIL [ratchet-exceeded]: crates/r2r-demo/src/big.rs (702 LOC > frozen ceiling 701)"

      File.write(File.join(src_dir, "big.rs"), "// line\n" * 500)
      out = StringIO.new
      err = StringIO.new
      res = R2rLocCheck.new(root: tmp, ceilings: ceilings, out: out, err: err).run
      assert res[:ok], "expected shrunk grandfathered file to pass: #{err.string}"
      assert_equal 1, res[:notes].size
      assert_includes out.string, "NOTE [ratchet-ready]: crates/r2r-demo/src/big.rs (500 LOC <= 700)"

      # (e) Generated files starting with "// Generated by r2r-" are exempted
      File.write(File.join(src_dir, "main.rs"), "// Generated by r2r-clap 0.1.0 from cli.rbst.\n" + ("// line\n" * 850))
      out = StringIO.new
      err = StringIO.new
      res = R2rLocCheck.new(root: tmp, ceilings: ceilings, out: out, err: err).run
      assert res[:ok], "expected generated file to be exempted: #{err.string}"
      assert_equal 1, res[:skipped_generated]
      assert_includes out.string, "1 generated skipped"
    end
  end

  def test_live_repo_passes_loc_check
    out = StringIO.new
    err = StringIO.new
    res = R2rLocCheck.new(root: ROOT, out: out, err: err).run
    assert res[:ok], "live repo failed check_loc:\n#{err.string}"
    assert_operator res[:checked], :>=, 20
  end

  def test_dockerfiles_native_and_fips_posture
    df = File.read(File.join(ROOT, "Dockerfile"), encoding: "UTF-8")
    assert_equal "# syntax=docker/dockerfile:1", df.lines.first&.strip
    assert_includes df, "FROM rust:1.100.0-bookworm AS native-build"
    assert_includes df, "FROM rust:1.100.0-bookworm AS runtime"
    refute_match(/^FROM\s+ruby:/i, df)
    assert_includes df, "cargo auditable build --release --locked -p r2r-cli --bin r2r"
    assert_includes df, 'RUSTFLAGS="-Dwarnings"'
    assert_includes df, "COPY --from=native-build /target/release/r2r /usr/local/bin/r2r"
    assert_includes df, 'ENTRYPOINT ["r2r"]'

    fips_path = File.join(ROOT, "Dockerfile.fips")
    assert File.file?(fips_path), "r2r/Dockerfile.fips must exist"
    fips = File.read(fips_path, encoding: "UTF-8")
    assert_equal "# syntax=docker/dockerfile:1", fips.lines.first&.strip
    assert_includes fips, "cargo auditable build --release --locked -p r2r-cli --bin r2r"
    assert_includes fips, "doctor --fips --pqc"
    assert_includes fips, "FROM gcr.io/distroless/cc-debian12:nonroot"
    assert_includes fips, "R2R_FIPS=strict"
    assert_includes fips, "OPENSSL_FORCE_FIPS_MODE=1"
    assert_includes fips, 'ENTRYPOINT ["/usr/local/bin/r2r"]'
  end

  private

  def build_mock_pure_rust_repo(dest)
    R2rMonorepoAssembler::REQUIRED_FILES.each do |rel|
      full = File.join(dest, rel)
      FileUtils.mkdir_p(File.dirname(full))
      File.write(full, "# mock #{rel}\n")
    end
  end
end
