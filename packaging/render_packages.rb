#!/usr/bin/env ruby
# frozen_string_literal: true

require "fileutils"
require "optparse"

# Deterministic package renderer for r2r release artifacts.
# Expands AUR PKGBUILD templates, generates matching .SRCINFO manifests, and
# renders the Homebrew Formula from a verified SHA256SUMS file.
class R2rPackageRenderer
  class Error < StandardError; end

  REPO_URL = "https://github.com/rajangdavis/r2r"
  SEMVER_RE = /\A\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?\z/
  SHA256_RE = /\A[0-9a-f]{64}\z/i
  PLACEHOLDER_RE = /\{\{[^}]+\}\}/

  BINARY_TARGETS = {
    linux_x86_64:  "x86_64-unknown-linux-gnu",
    linux_aarch64: "aarch64-unknown-linux-gnu",
    darwin_arm64:  "aarch64-apple-darwin",
    darwin_x86_64: "x86_64-apple-darwin"
  }.freeze

  TEMPLATE_OUTPUTS = {
    "aur/r2r-bin/PKGBUILD.tmpl" => "aur/r2r-bin/PKGBUILD",
    "aur/r2r/PKGBUILD.tmpl"     => "aur/r2r/PKGBUILD",
    "homebrew/r2r.rb.tmpl"      => "homebrew/Formula/r2r.rb"
  }.freeze

  attr_reader :version, :checksums_path, :source_sha256, :out_dir, :check, :templates_dir, :out, :err

  def initialize(
    version:,
    checksums_path:,
    out_dir: nil,
    source_sha256: nil,
    check: false,
    templates_dir: __dir__,
    out: $stdout,
    err: $stderr
  )
    @raw_version    = version
    @checksums_path = checksums_path
    @source_sha256  = source_sha256
    @out_dir        = out_dir
    @check          = check
    @templates_dir  = File.expand_path(templates_dir)
    @out            = out
    @err            = err
  end

  def run
    rendered = render_all

    if check
      out.puts "render_packages: check OK for v#{@version} (#{rendered.size} files validated)"
      return 0
    end

    raise Error, "missing required --out directory" if out_dir.nil? || out_dir.empty?

    target_root = File.expand_path(out_dir)
    rendered.each do |rel_path, content|
      dest = File.join(target_root, rel_path)
      FileUtils.mkdir_p(File.dirname(dest))
      File.write(dest, content)
    end

    out.puts "render_packages: rendered #{rendered.size} files for v#{@version} into #{target_root}"
    0
  rescue Error => e
    err.puts "render_packages: #{e.message}"
    1
  end

  def render_all
    @version = normalize_version(@raw_version)
    checksums = load_checksums(checksums_path)
    vars = build_variables(@version, checksums)

    outputs = {}
    TEMPLATE_OUTPUTS.each do |tmpl_rel, out_rel|
      tmpl_path = File.join(templates_dir, tmpl_rel)
      raise Error, "missing template: #{tmpl_path}" unless File.file?(tmpl_path)

      content = expand_template(File.read(tmpl_path, encoding: "UTF-8"), vars, tmpl_rel)
      outputs[out_rel] = content
    end

    outputs["aur/r2r-bin/.SRCINFO"] = build_srcinfo_bin(vars)
    outputs["aur/r2r/.SRCINFO"]     = build_srcinfo_src(vars)

    outputs.each do |rel_path, content|
      unexpanded = content.scan(PLACEHOLDER_RE).uniq
      unless unexpanded.empty?
        raise Error, "unexpanded placeholder(s) in #{rel_path}: #{unexpanded.join(', ')}"
      end
    end

    outputs
  end

  def self.parse_and_run(argv, templates_dir: __dir__, out: $stdout, err: $stderr)
    opts = {
      version: nil,
      checksums_path: nil,
      source_sha256: nil,
      out_dir: nil,
      check: false
    }

    parser = OptionParser.new do |o|
      o.banner = "usage: render_packages.rb --version VER --checksums FILE --out DIR [--source-sha256 HEX] [--check]"
      o.on("--version VER", "Release SemVer (e.g. 0.1.0 or v0.1.0)") { |v| opts[:version] = v }
      o.on("--checksums FILE", "Path to SHA256SUMS file") { |v| opts[:checksums_path] = v }
      o.on("--source-sha256 HEX", "64-hex SHA-256 of GitHub tag source tarball") { |v| opts[:source_sha256] = v }
      o.on("--out DIR", "Output directory for rendered packages") { |v| opts[:out_dir] = v }
      o.on("--check", "Dry-run validation without writing files") { opts[:check] = true }
    end

    begin
      extra = parser.parse!(argv.dup)
      unless extra.empty?
        err.puts "render_packages: unexpected positional arguments: #{extra.join(' ')}\n#{parser}"
        return 2
      end
    rescue OptionParser::ParseError => e
      err.puts "render_packages: #{e.message}\n#{parser}"
      return 2
    end

    if opts[:version].nil? || opts[:checksums_path].nil? || (!opts[:check] && opts[:out_dir].nil?)
      err.puts "render_packages: --version, --checksums, and --out (unless --check) are required\n#{parser}"
      return 2
    end

    new(**opts, templates_dir: templates_dir, out: out, err: err).run
  end

  private

  def normalize_version(raw)
    raise Error, "missing --version" if raw.nil? || raw.strip.empty?

    ver = raw.strip.sub(/\Av/, "")
    unless SEMVER_RE.match?(ver)
      raise Error, "invalid SemVer version #{raw.inspect} (expected X.Y.Z or X.Y.Z-prerelease)"
    end

    ver
  end

  def validate_sha256!(value, label)
    raise Error, "missing SHA-256 checksum for #{label}" if value.nil? || value.strip.empty?

    trimmed = value.strip
    if trimmed.casecmp?("SKIP")
      raise Error, "refusing SKIP checksum for #{label}"
    end

    unless SHA256_RE.match?(trimmed)
      raise Error, "invalid SHA-256 checksum for #{label}: #{trimmed.inspect} (expected 64 hex characters)"
    end

    trimmed.downcase
  end

  def load_checksums(path)
    raise Error, "missing --checksums path" if path.nil? || path.strip.empty?
    raise Error, "checksums file not found: #{path}" unless File.file?(path)

    map = {}
    File.read(path, encoding: "UTF-8").each_line.with_index(1) do |line, lineno|
      stripped = line.strip
      next if stripped.empty? || stripped.start_with?("#")

      digest, raw_name = stripped.split(/\s+/, 2)
      if raw_name.nil? || raw_name.empty?
        raise Error, "#{path}:#{lineno}: malformed checksum line (expected '<sha256>  <filename>')"
      end

      filename = File.basename(raw_name.sub(/\A\*/, ""))
      map[filename] = validate_sha256!(digest, filename)
    end
    map
  end

  def build_variables(ver, checksums)
    linux_x86_64  = fetch_asset_sha256(checksums, ver, BINARY_TARGETS[:linux_x86_64])
    linux_aarch64 = fetch_asset_sha256(checksums, ver, BINARY_TARGETS[:linux_aarch64])
    darwin_arm64  = fetch_asset_sha256(checksums, ver, BINARY_TARGETS[:darwin_arm64])
    darwin_x86_64 = fetch_asset_sha256(checksums, ver, BINARY_TARGETS[:darwin_x86_64])
    source_sha    = resolve_source_sha256(checksums, ver)

    {
      "VERSION"              => ver,
      "PKGVER"               => ver.tr("-", "."),
      "SHA256_LINUX_X86_64"  => linux_x86_64,
      "SHA256_LINUX_AARCH64" => linux_aarch64,
      "SHA256_LINUX_ARM64"   => linux_aarch64,
      "SHA256_DARWIN_ARM64"  => darwin_arm64,
      "SHA256_DARWIN_X86_64" => darwin_x86_64,
      "SHA256_SOURCE"        => source_sha
    }
  end

  def fetch_asset_sha256(checksums, ver, triple)
    asset = "r2r-v#{ver}-#{triple}.tar.gz"
    validate_sha256!(checksums[asset], asset)
  end

  def resolve_source_sha256(checksums, ver)
    unless source_sha256.nil?
      return validate_sha256!(source_sha256, "--source-sha256")
    end

    candidates = ["r2r-v#{ver}-source.tar.gz", "r2r-#{ver}.tar.gz"]
    found = candidates.find { |name| checksums.key?(name) }
    unless found
      raise Error, "missing source tarball checksum (pass --source-sha256 or include #{candidates.join(' / ')} in SHA256SUMS)"
    end

    validate_sha256!(checksums[found], found)
  end

  def expand_template(content, vars, label)
    expanded = content.gsub(PLACEHOLDER_RE) do |token|
      key = token[2..-3]
      unless vars.key?(key)
        raise Error, "unknown placeholder #{token} in #{label}"
      end

      vars.fetch(key)
    end

    leftover = expanded.scan(PLACEHOLDER_RE).uniq
    unless leftover.empty?
      raise Error, "unexpanded placeholder(s) in #{label}: #{leftover.join(', ')}"
    end

    expanded
  end

  def build_srcinfo_bin(vars)
    ver = vars.fetch("VERSION")
    pkgver = vars.fetch("PKGVER")
    <<~SRCINFO
      pkgbase = r2r-bin
      \tpkgdesc = Ruby* (.rbst) to standalone --locked Rust compiler toolchain (prebuilt binary)
      \tpkgver = #{pkgver}
      \tpkgrel = 1
      \turl = #{REPO_URL}
      \tarch = x86_64
      \tarch = aarch64
      \tlicense = AGPL-3.0-only
      \tdepends = glibc
      \tdepends = gcc-libs
      \toptdepends = rust: compile emitted crates with cargo (r2r build)
      \toptdepends = cargo-auditable: auditable release builds
      \tprovides = r2r
      \tconflicts = r2r
      \tsource_x86_64 = r2r-bin-#{ver}-x86_64.tar.gz::#{REPO_URL}/releases/download/v#{ver}/r2r-v#{ver}-x86_64-unknown-linux-gnu.tar.gz
      \tsha256sums_x86_64 = #{vars.fetch("SHA256_LINUX_X86_64")}
      \tsource_aarch64 = r2r-bin-#{ver}-aarch64.tar.gz::#{REPO_URL}/releases/download/v#{ver}/r2r-v#{ver}-aarch64-unknown-linux-gnu.tar.gz
      \tsha256sums_aarch64 = #{vars.fetch("SHA256_LINUX_AARCH64")}

      pkgname = r2r-bin
    SRCINFO
  end

  def build_srcinfo_src(vars)
    ver = vars.fetch("VERSION")
    pkgver = vars.fetch("PKGVER")
    <<~SRCINFO
      pkgbase = r2r
      \tpkgdesc = Ruby* (.rbst) to standalone --locked Rust compiler toolchain
      \tpkgver = #{pkgver}
      \tpkgrel = 1
      \turl = #{REPO_URL}
      \tarch = x86_64
      \tarch = aarch64
      \tlicense = AGPL-3.0-only
      \tmakedepends = cargo
      \tdepends = glibc
      \tdepends = gcc-libs
      \toptdepends = rust: compile emitted crates with cargo (r2r build)
      \toptdepends = cargo-auditable: auditable release builds
      \tconflicts = r2r-bin
      \toptions = !lto
      \tsource = r2r-#{ver}.tar.gz::#{REPO_URL}/archive/refs/tags/v#{ver}.tar.gz
      \tsha256sums = #{vars.fetch("SHA256_SOURCE")}

      pkgname = r2r
    SRCINFO
  end
end

exit R2rPackageRenderer.parse_and_run(ARGV) if $PROGRAM_NAME == __FILE__
