# frozen_string_literal: true

require "fileutils"
require "minitest/autorun"
require "open3"
require "rbconfig"
require "tmpdir"
require "yaml"

load File.expand_path("../bin/assemble_monorepo", __dir__) unless defined?(R2rMonorepoAssembler)
load File.expand_path("../packaging/render_packages.rb", __dir__) unless defined?(R2rPackageRenderer)

class TestPackaging < Minitest::Test
  ROOT = File.expand_path("..", __dir__)
  RENDERER = File.join(ROOT, "packaging", "render_packages.rb")
  RELEASE_YML = File.join(ROOT, ".github", "workflows", "release.yml")

  NEW_PACKAGING_FILES = %w[
    packaging/aur/r2r-bin/PKGBUILD.tmpl
    packaging/aur/r2r/PKGBUILD.tmpl
    packaging/homebrew/r2r.rb.tmpl
    packaging/render_packages.rb
    .github/workflows/release.yml
    test/test_packaging.rb
  ].freeze

  TARGET_TRIPLES = %w[
    x86_64-unknown-linux-gnu
    aarch64-unknown-linux-gnu
    aarch64-apple-darwin
    x86_64-apple-darwin
  ].freeze

  SHA_LINUX_X86_64  = "1" * 64
  SHA_LINUX_AARCH64 = "2" * 64
  SHA_DARWIN_ARM64  = "3" * 64
  SHA_DARWIN_X86_64 = "4" * 64
  SHA_SOURCE        = "a" * 64

  def test_render_packages_passes_ruby_syntax_check
    assert File.file?(RENDERER), "expected packaging/render_packages.rb to exist"
    out, err, status = Open3.capture3(RbConfig.ruby, "-c", RENDERER)
    assert status.success?, "ruby -c failed for render_packages.rb: #{out}#{err}"
  end

  def test_release_workflow_valid_yaml_and_contract
    assert File.file?(RELEASE_YML), "expected .github/workflows/release.yml to exist"
    raw = File.read(RELEASE_YML, encoding: "UTF-8")
    doc = YAML.safe_load(raw, permitted_classes: [], aliases: true)
    assert_kind_of Hash, doc
    assert_equal "release", doc["name"]

    on_cfg = doc["on"] || doc[true]
    assert_kind_of Hash, on_cfg, "release.yml must define on trigger"
    tags = on_cfg.dig("push", "tags")
    assert_includes tags, "v*"
    assert on_cfg.key?("workflow_dispatch"), "release.yml must support workflow_dispatch dry-run"

    perms = doc.fetch("permissions")
    assert_equal({ "contents" => "read" }, perms, "top-level permissions must be least-privilege contents: read")

    jobs = doc.fetch("jobs")
    assert jobs.key?("build"), "release.yml must define build job"
    assert jobs.key?("release"), "release.yml must define release job"
    assert jobs.key?("publish-packages"), "release.yml must define publish-packages job"

    refute jobs["build"].key?("permissions"), "build job must inherit top-level read-only permissions"
    release_perms = jobs.dig("release", "permissions")
    assert_equal "write", release_perms["contents"]
    assert_equal "write", release_perms["id-token"]
    assert_equal "write", release_perms["attestations"]
    assert_equal({}, jobs.dig("publish-packages", "permissions"), "publish-packages must declare empty GITHUB_TOKEN permissions")
    assert_includes jobs.dig("publish-packages", "if"), "!contains(github.ref, '-')"
    refute_includes raw, '"${{ inputs.version }}"', "inputs.version must be bound via env:, never interpolated directly in run:"
    assert_includes raw, "INPUT_VERSION: ${{ inputs.version }}"

    matrix_includes = jobs.dig("build", "strategy", "matrix", "include")
    matrix_targets = matrix_includes.map { |entry| entry.fetch("target") }
    assert_equal TARGET_TRIPLES.sort, matrix_targets.sort

    assert_includes raw, "--locked"
    assert_includes raw, "SHA256SUMS"
    assert_includes raw, "actions/attest-build-provenance@v2"
    assert_includes raw, "github:rajangdavis/r2r"
    refute_includes raw, "ubi:", "release.yml must never recommend deprecated ubi: backend"
    assert_includes raw, "assemble_monorepo", "release.yml must guard tarballs against assemble_monorepo"
    assert_includes raw, "exec_count", "release.yml must verify single-executable archive layout"
  end

  def test_render_packages_succeeds_and_matches_contracts
    Dir.mktmpdir("r2r-pkg-test") do |tmp|
      ver = "0.1.0"
      sums_file = File.join(tmp, "SHA256SUMS")
      write_valid_checksums(sums_file, ver)
      out_dir = File.join(tmp, "dist-packages")

      # --check validates without creating out_dir
      check_out, check_err, check_status = Open3.capture3(
        RbConfig.ruby, RENDERER,
        "--version", "v#{ver}",
        "--checksums", sums_file,
        "--source-sha256", SHA_SOURCE.upcase,
        "--out", out_dir,
        "--check"
      )
      assert check_status.success?, "--check failed: #{check_out}#{check_err}"
      refute File.exist?(out_dir), "--check must not create output directory"

      # Full render with explicit --source-sha256
      out, err, status = Open3.capture3(
        RbConfig.ruby, RENDERER,
        "--version", ver,
        "--checksums", sums_file,
        "--source-sha256", SHA_SOURCE.upcase,
        "--out", out_dir
      )
      assert status.success?, "render_packages failed: #{out}#{err}"

      expected_files = %w[
        aur/r2r-bin/PKGBUILD
        aur/r2r-bin/.SRCINFO
        aur/r2r/PKGBUILD
        aur/r2r/.SRCINFO
        homebrew/Formula/r2r.rb
      ]

      expected_files.each do |rel|
        path = File.join(out_dir, rel)
        assert File.file?(path), "missing rendered file #{rel}"
        content = File.read(path, encoding: "UTF-8")
        refute_match(/\{\{[^}]+\}\}/, content, "leftover placeholder in #{rel}")
        refute_includes content, "SKIP", "SKIP checksum must never appear in #{rel}"
      end

      # Homebrew Formula syntax & contract
      formula_path = File.join(out_dir, "homebrew/Formula/r2r.rb")
      syn_out, syn_err, syn_status = Open3.capture3(RbConfig.ruby, "-c", formula_path)
      assert syn_status.success?, "rendered Formula/r2r.rb failed ruby -c: #{syn_out}#{syn_err}"
      formula = File.read(formula_path, encoding: "UTF-8")
      assert_includes formula, 'class R2r < Formula'
      assert_includes formula, 'license "AGPL-3.0-only"'
      assert_includes formula, "version \"#{ver}\""
      assert_includes formula, "r2r-v#{ver}-aarch64-apple-darwin.tar.gz"
      assert_includes formula, "r2r-v#{ver}-x86_64-apple-darwin.tar.gz"
      assert_includes formula, "r2r-v#{ver}-aarch64-unknown-linux-gnu.tar.gz"
      assert_includes formula, "r2r-v#{ver}-x86_64-unknown-linux-gnu.tar.gz"
      assert_includes formula, SHA_DARWIN_ARM64
      assert_includes formula, SHA_DARWIN_X86_64
      assert_includes formula, SHA_LINUX_AARCH64
      assert_includes formula, SHA_LINUX_X86_64

      # AUR r2r-bin PKGBUILD + .SRCINFO
      bin_pkg = File.read(File.join(out_dir, "aur/r2r-bin/PKGBUILD"), encoding: "UTF-8")
      bin_srcinfo = File.read(File.join(out_dir, "aur/r2r-bin/.SRCINFO"), encoding: "UTF-8")
      assert_includes bin_pkg, "pkgname=r2r-bin"
      assert_includes bin_pkg, "_pkgver=#{ver}"
      assert_includes bin_pkg, "pkgver=#{ver}"
      assert_includes bin_pkg, "license=('AGPL-3.0-only')"
      assert_includes bin_pkg, "provides=('r2r')"
      assert_includes bin_pkg, "conflicts=('r2r')"
      assert_includes bin_pkg, "optdepends=("
      assert_includes bin_pkg, "rust: compile emitted crates with cargo"
      assert_includes bin_pkg, "r2r-v${_pkgver}-x86_64-unknown-linux-gnu.tar.gz"
      assert_includes bin_pkg, "r2r-v${_pkgver}-aarch64-unknown-linux-gnu.tar.gz"
      assert_includes bin_pkg, "sha256sums_x86_64=('#{SHA_LINUX_X86_64}')"
      assert_includes bin_pkg, "sha256sums_aarch64=('#{SHA_LINUX_AARCH64}')"
      assert_includes bin_srcinfo, "pkgbase = r2r-bin"
      assert_includes bin_srcinfo, "\tpkgver = #{ver}"
      assert_includes bin_srcinfo, "\tlicense = AGPL-3.0-only"
      assert_includes bin_srcinfo, "\tprovides = r2r"
      assert_includes bin_srcinfo, "\tconflicts = r2r"
      assert_includes bin_srcinfo, "\tsource_x86_64 = "
      assert_includes bin_srcinfo, "\tsha256sums_x86_64 = #{SHA_LINUX_X86_64}"
      assert_includes bin_srcinfo, "\tsource_aarch64 = "
      assert_includes bin_srcinfo, "\tsha256sums_aarch64 = #{SHA_LINUX_AARCH64}"
      assert_includes bin_srcinfo, "pkgname = r2r-bin"

      # AUR r2r (source) PKGBUILD + .SRCINFO
      src_pkg = File.read(File.join(out_dir, "aur/r2r/PKGBUILD"), encoding: "UTF-8")
      src_srcinfo = File.read(File.join(out_dir, "aur/r2r/.SRCINFO"), encoding: "UTF-8")
      assert_includes src_pkg, "pkgname=r2r"
      assert_includes src_pkg, "_pkgver=#{ver}"
      assert_includes src_pkg, "pkgver=#{ver}"
      refute_includes src_pkg, "provides=('r2r')", "r2r must not redundantly provide itself"
      assert_includes src_pkg, "makedepends=('cargo')"
      assert_includes src_pkg, "options=('!lto')"
      assert_includes src_pkg, "--locked"
      assert_includes src_pkg, "--frozen"
      assert_includes src_pkg, "sha256sums=('#{SHA_SOURCE}')"
      assert_includes src_srcinfo, "pkgbase = r2r"
      assert_includes src_srcinfo, "\tpkgver = #{ver}"
      assert_includes src_srcinfo, "\tmakedepends = cargo"
      assert_includes src_srcinfo, "\toptions = !lto"
      assert_includes src_srcinfo, "\tsource = "
      assert_includes src_srcinfo, "\tsha256sums = #{SHA_SOURCE}"
      refute_includes src_srcinfo, "provides = r2r", "r2r .SRCINFO must not redundantly provide itself"
      assert_includes src_srcinfo, "pkgname = r2r"

      # Also verify source checksum resolution from SHA256SUMS when --source-sha256 is omitted
      sums_with_src = File.join(tmp, "SHA256SUMS.with_source")
      write_valid_checksums(sums_with_src, ver, include_source: true)
      out_dir2 = File.join(tmp, "dist-packages-from-sums")
      out2, err2, status2 = Open3.capture3(
        RbConfig.ruby, RENDERER,
        "--version", ver,
        "--checksums", sums_with_src,
        "--out", out_dir2
      )
      assert status2.success?, "render_packages with source entry in SHA256SUMS failed: #{out2}#{err2}"
      assert_includes File.read(File.join(out_dir2, "aur/r2r/PKGBUILD")), SHA_SOURCE
    end
  end

  def test_render_packages_fails_closed_on_missing_malformed_or_skip_checksums
    Dir.mktmpdir("r2r-pkg-fail-test") do |tmp|
      ver = "0.1.0"

      # 1. Missing target tarball checksum
      missing_sums = File.join(tmp, "SHA256SUMS.missing")
      File.write(missing_sums, <<~SUMS)
        #{SHA_LINUX_X86_64}  r2r-v#{ver}-x86_64-unknown-linux-gnu.tar.gz
        #{SHA_LINUX_AARCH64}  r2r-v#{ver}-aarch64-unknown-linux-gnu.tar.gz
        #{SHA_DARWIN_ARM64}  r2r-v#{ver}-aarch64-apple-darwin.tar.gz
      SUMS
      out_missing = File.join(tmp, "out-missing")
      _o, err, status = Open3.capture3(
        RbConfig.ruby, RENDERER,
        "--version", ver,
        "--checksums", missing_sums,
        "--source-sha256", SHA_SOURCE,
        "--out", out_missing
      )
      refute status.success?, "expected non-zero exit on missing tarball checksum"
      assert_includes err, "x86_64-apple-darwin"
      refute File.exist?(out_missing), "must leave no partial output on failure"

      # 2. Malformed checksum (not 64 hex chars)
      bad_sums = File.join(tmp, "SHA256SUMS.bad")
      File.write(bad_sums, <<~SUMS)
        deadbeef  r2r-v#{ver}-x86_64-unknown-linux-gnu.tar.gz
        #{SHA_LINUX_AARCH64}  r2r-v#{ver}-aarch64-unknown-linux-gnu.tar.gz
        #{SHA_DARWIN_ARM64}  r2r-v#{ver}-aarch64-apple-darwin.tar.gz
        #{SHA_DARWIN_X86_64}  r2r-v#{ver}-x86_64-apple-darwin.tar.gz
      SUMS
      out_bad = File.join(tmp, "out-bad")
      _o, err, status = Open3.capture3(
        RbConfig.ruby, RENDERER,
        "--version", ver,
        "--checksums", bad_sums,
        "--source-sha256", SHA_SOURCE,
        "--out", out_bad
      )
      refute status.success?, "expected non-zero exit on malformed checksum"
      assert_includes err, "invalid SHA-256"
      refute File.exist?(out_bad), "must leave no partial output on malformed checksum"

      # 3. SKIP checksum in SHA256SUMS
      skip_sums = File.join(tmp, "SHA256SUMS.skip")
      File.write(skip_sums, <<~SUMS)
        SKIP  r2r-v#{ver}-x86_64-unknown-linux-gnu.tar.gz
        #{SHA_LINUX_AARCH64}  r2r-v#{ver}-aarch64-unknown-linux-gnu.tar.gz
        #{SHA_DARWIN_ARM64}  r2r-v#{ver}-aarch64-apple-darwin.tar.gz
        #{SHA_DARWIN_X86_64}  r2r-v#{ver}-x86_64-apple-darwin.tar.gz
      SUMS
      out_skip = File.join(tmp, "out-skip")
      _o, err, status = Open3.capture3(
        RbConfig.ruby, RENDERER,
        "--version", ver,
        "--checksums", skip_sums,
        "--source-sha256", SHA_SOURCE,
        "--out", out_skip
      )
      refute status.success?, "expected non-zero exit on SKIP checksum"
      assert_includes err, "SKIP"
      refute File.exist?(out_skip), "must leave no partial output on SKIP checksum"

      # 4. SKIP in --source-sha256
      valid_sums = File.join(tmp, "SHA256SUMS.valid")
      write_valid_checksums(valid_sums, ver)
      out_skip_src = File.join(tmp, "out-skip-src")
      _o, err, status = Open3.capture3(
        RbConfig.ruby, RENDERER,
        "--version", ver,
        "--checksums", valid_sums,
        "--source-sha256", "SKIP",
        "--out", out_skip_src
      )
      refute status.success?, "expected non-zero exit on --source-sha256 SKIP"
      assert_includes err, "SKIP"
      refute File.exist?(out_skip_src), "must leave no partial output on --source-sha256 SKIP"
    end
  end

  def test_prerelease_semver_sanitizes_aur_pkgver_without_hyphens
    Dir.mktmpdir("r2r-pkg-pre-test") do |tmp|
      ver = "0.1.0-rc.1"
      sums_file = File.join(tmp, "SHA256SUMS")
      write_valid_checksums(sums_file, ver)
      out_dir = File.join(tmp, "dist-pre")

      out, err, status = Open3.capture3(
        RbConfig.ruby, RENDERER,
        "--version", "v#{ver}",
        "--checksums", sums_file,
        "--source-sha256", SHA_SOURCE,
        "--out", out_dir
      )
      assert status.success?, "prerelease render failed: #{out}#{err}"

      bin_pkg = File.read(File.join(out_dir, "aur/r2r-bin/PKGBUILD"), encoding: "UTF-8")
      bin_srcinfo = File.read(File.join(out_dir, "aur/r2r-bin/.SRCINFO"), encoding: "UTF-8")
      src_pkg = File.read(File.join(out_dir, "aur/r2r/PKGBUILD"), encoding: "UTF-8")
      src_srcinfo = File.read(File.join(out_dir, "aur/r2r/.SRCINFO"), encoding: "UTF-8")

      assert_includes bin_pkg, "_pkgver=0.1.0-rc.1"
      assert_includes bin_pkg, "pkgver=0.1.0.rc.1"
      assert_includes bin_srcinfo, "\tpkgver = 0.1.0.rc.1"
      assert_includes bin_srcinfo, "r2r-v0.1.0-rc.1-x86_64-unknown-linux-gnu.tar.gz"
      assert_includes src_pkg, "_pkgver=0.1.0-rc.1"
      assert_includes src_pkg, "pkgver=0.1.0.rc.1"
      assert_includes src_srcinfo, "\tpkgver = 0.1.0.rc.1"
      assert_includes src_srcinfo, "tags/v0.1.0-rc.1.tar.gz"
    end
  end

  def test_all_packaging_files_pass_public_scrub_scan
    NEW_PACKAGING_FILES.each do |rel|
      path = File.join(ROOT, rel)
      assert File.file?(path), "expected #{rel} to exist"
      hits = R2rMonorepoAssembler.scan_file(path)
      assert_empty hits, "#{rel} leaked forbidden public terms: #{hits.inspect}"
    end
  end

  private

  def write_valid_checksums(path, ver, include_source: false)
    lines = [
      "#{SHA_DARWIN_ARM64}  r2r-v#{ver}-aarch64-apple-darwin.tar.gz",
      "#{SHA_LINUX_AARCH64}  r2r-v#{ver}-aarch64-unknown-linux-gnu.tar.gz",
      "#{SHA_DARWIN_X86_64}  r2r-v#{ver}-x86_64-apple-darwin.tar.gz",
      "#{SHA_LINUX_X86_64}  r2r-v#{ver}-x86_64-unknown-linux-gnu.tar.gz"
    ]
    lines << "#{SHA_SOURCE}  r2r-v#{ver}-source.tar.gz" if include_source
    File.write(path, "#{lines.join("\n")}\n")
  end
end
