//! Executable-oracle tests for the `bar_chart` and `sparkline` widgets: the
//! positive test emits a real Ratatui crate and runs `cargo test` on it so the
//! generated `render(80, 24)` laws execute against the real widgets; the
//! negative tests pin the compiler diagnostics.

use r2r_ratatui::{compile, emit_files};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = format!("r2r_ratatui_charts_{tag}_{}_{}", std::process::id(), n);
    let dir = std::env::temp_dir().join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_crate(base: &Path, files: &BTreeMap<String, String>) {
    for (rel, body) in files {
        let path = base.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&path, body).expect("write emitted file");
    }
}

/// Run the emitted crate's own test suite (the `render(w, h)` law oracle).
fn run_emitted_cargo_test(base: &Path) -> String {
    let target = std::env::temp_dir().join("r2r_ratatui_charts_target");
    let run = |offline: bool| {
        let mut cmd = Command::new("cargo");
        cmd.arg("test").arg("--quiet");
        if offline {
            cmd.arg("--offline");
        }
        if base.join("Cargo.lock").exists() {
            cmd.arg("--locked");
        }
        cmd.arg("--manifest-path")
            .arg(base.join("Cargo.toml"))
            .env("CARGO_TARGET_DIR", &target)
            .env("RATATUI_DSL_SEED", "7");
        cmd.output().expect("cargo test should run")
    };
    let mut out = run(true);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).into_owned();
        let offline_blocked = err.contains("--offline")
            || err.contains("no matching package named")
            || err.contains("failed to download")
            || err.contains("network failure")
            || err.contains("failed to get");
        assert!(offline_blocked, "emitted crate offline build failed: {err}");
        out = run(false);
    }
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "emitted crate tests failed:\n{stderr}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

const CHARTS_APP: &str = r##"tui "charts_demo", backend: :buffer do
  model :Cache, key: :id do
    field :id, :i64
    field :project, :string
    field :total_mb, :i64
    field :size_label, :string
  end

  model :Run, key: :id do
    field :id, :i64
    field :name, :string
    field :elapsed_s, :i64
  end

  theme do
    color :accent, 0x89b4fa
    color :ok, 0xa6e3a1
    color :subtle, 0x6c7086
  end

  state do
    list :caches, of: :Cache
    list :runs, of: :Run
  end

  on_start do
    @caches << Cache.new(id: 1, project: "web", total_mb: 4500, size_label: "4.4 GB")
    @caches << Cache.new(id: 2, project: "api", total_mb: 2100, size_label: "2.1 GB")
    @runs << Run.new(id: 7, name: "build", elapsed_s: 20)
    @runs << Run.new(id: 8, name: "test", elapsed_s: 20)
  end

  action :quit do
    quit!
  end

  key "q", :quit

  view :Main do
    vstack do
      sparkline items: @runs,
                title: "Run Duration (s)",
                borders: :all, border_type: :rounded, border_color: :accent,
                fg: :accent, max_value: 20, len: 5 do |r|
        r.elapsed_s
      end
      bar_chart items: @caches,
                title: "Runner Cache",
                borders: :all, border_type: :rounded, border_color: :accent,
                direction: :vertical, bar_width: 10, bar_gap: 2,
                bar_color: :accent, value_color: :ok, label_color: :subtle,
                max_value: 6000, fill: 1 do |c|
        [c.project, c.total_mb, c.size_label]
      end
      bar_chart items: @caches.select { |c| c.total_mb > 0 },
                title: "Sizes",
                direction: :horizontal, bar_width: 2, bar_gap: 1,
                borders: :top, len: 8 do |c|
        [c.project, c.total_mb]
      end
      bar_chart items: @caches.select { |c| c.total_mb > 99999 },
                title: "Empty Bars", borders: :all, len: 3 do |c|
        [c.project, c.total_mb]
      end
      sparkline items: @runs.select { |r| r.elapsed_s > 99999 },
                title: "Empty Spark", borders: :all, len: 2 do |r|
        r.elapsed_s
      end
      text "[q] quit", fg: :subtle, len: 1
    end
  end

  root :Main

  law :sparkline_draws_block_glyphs do
    render(80, 24)
    screen.row(2).include?("█") && screen.contains?("Run Duration (s)")
  end

  law :bar_chart_draws_labels_values_and_text do
    render(80, 24)
    screen.contains?("Runner Cache") && screen.contains?("4.4 GB") &&
      screen.contains?("2.1 GB") && screen.contains?("web")
  end

  law :empty_charts_render_without_panicking do
    render(80, 24)
    screen.contains?("Empty Bars") && screen.contains?("Empty Spark") && screen.contains?("Sizes")
  end
end
"##;

#[test]
fn emitted_bar_chart_and_sparkline_pass_render_laws() {
    let ir = compile("charts_demo.rbst", CHARTS_APP).expect("charts app compiles");
    let files = emit_files(&ir);
    let lib = files.get("src/lib.rs").expect("src/lib.rs").clone();
    assert!(lib.contains("use ratatui_widgets::barchart::{Bar, BarChart, BarGroup};"));
    assert!(lib.contains("use ratatui_widgets::sparkline::Sparkline;"));
    assert!(lib.contains("BarChart::default().data(BarGroup::default().bars(&"));
    assert!(lib.contains("((c.total_mb).max(0) as u64)"));
    assert!(lib.contains(".text_value(c.size_label.clone())"));
    assert!(lib.contains(".direction(Direction::Vertical)"));
    assert!(lib.contains(".bar_width((10i64).clamp(0, u16::MAX as i64) as u16)"));
    assert!(lib.contains(".max((6000i64).max(1) as u64)"));
    assert!(lib.contains("Sparkline::default().data(&"));
    assert!(lib.contains(".max((20i64).max(1) as u64)"));
    assert!(lib.contains("Widget::render(__bar_chart_"));

    let dir = fresh_dir("render");
    write_crate(&dir, &files);
    let out = run_emitted_cargo_test(&dir);
    let _ = fs::remove_dir_all(&dir);
    assert!(out.contains("3 passed") || out.contains("running 3 tests"), "{out}");
}

fn base_view(widget: &str) -> String {
    format!(
        r#"
tui "chart_errs" do
  model :Item, key: :id do
    field :id, :i64
    field :label, :string
    field :n, :i64
  end

  state do
    list :items, of: :Item
  end

  view :Main do
    vstack do
      {widget}
    end
  end
end
"#
    )
}

fn expect_err(src: &str, code: &str, needle: &str) {
    let err = compile("chart_errs.rbst", src).expect_err("expected a compile error");
    let diag = &err.diagnostics[0];
    assert_eq!(diag.code.as_deref(), Some(code), "diagnostic code\n{diag:?}");
    assert!(diag.message.contains(needle), "{needle:?} in {:?}", diag.message);
}

#[test]
fn bar_chart_requires_items_and_block() {
    expect_err(
        &base_view("bar_chart title: \"x\" do |i|\n          [i.label, i.n]\n        end"),
        "E-TUI-VIEW",
        "requires `items:`",
    );
    expect_err(
        &base_view("bar_chart items: @items"),
        "E-TUI-VIEW",
        "requires `items:`",
    );
}

#[test]
fn bar_chart_block_must_return_two_or_three_elements() {
    expect_err(
        &base_view("bar_chart items: @items do |i|\n          [i.label]\n        end"),
        "E-TUI-VIEW",
        "2 or 3 elements",
    );
    expect_err(
        &base_view("bar_chart items: @items do |i|\n          [i.label, i.n, i.label, i.n]\n        end"),
        "E-TUI-VIEW",
        "2 or 3 elements",
    );
    expect_err(
        &base_view("bar_chart items: @items do |i|\n          i.label\n        end"),
        "E-TUI-VIEW",
        "bar_chart block must return",
    );
    expect_err(
        &base_view("bar_chart items: @items do |i|\n          [i.label, i.n, i.n]\n        end"),
        "E-TUI-TYPE",
        "expected string",
    );
}

#[test]
fn bar_chart_rejects_unknown_direction() {
    expect_err(
        &base_view("bar_chart items: @items, direction: :diagonal do |i|\n          [i.label, i.n]\n        end"),
        "E-TUI-VIEW",
        "unknown `direction: :diagonal`",
    );
}

#[test]
fn sparkline_requires_items_and_i64_values() {
    expect_err(
        &base_view("sparkline title: \"x\" do |i|\n          i.n\n        end"),
        "E-TUI-VIEW",
        "requires `items:`",
    );
    expect_err(
        &base_view("sparkline items: @items do |i|\n          i.label\n        end"),
        "E-TUI-TYPE",
        "expected i64",
    );
    expect_err(
        &base_view("sparkline items: @items, max_value: true do |i|\n          i.n\n        end"),
        "E-TUI-TYPE",
        "expected i64",
    );
}

const CANVAS_APP: &str = r##"tui "canvas_demo", backend: :buffer do
  model :Run, key: :id do
    field :id, :i64
    field :duration_s, :i64
  end

  theme do
    color :accent, 0x89b4fa
  end

  state do
    list :runs, of: :Run
  end

  on_start do
    @runs << Run.new(id: 0, duration_s: 2)
    @runs << Run.new(id: 25, duration_s: 9)
    @runs << Run.new(id: 50, duration_s: 4)
    @runs << Run.new(id: 75, duration_s: 11)
    @runs << Run.new(id: 100, duration_s: 1)
  end

  view :Main do
    vstack do
      canvas items: @runs, mode: :line, marker: :braille, color: :accent,
             x_bounds: [0, 100], y_bounds: [0, 12],
             title: "Duration (s)", borders: :all, border_type: :rounded,
             len: 8 do |r|
        [r.id, r.duration_s]
      end
      canvas items: @runs, mode: :points, marker: :half_block,
             title: "Scatter", borders: :all, fg: :accent, len: 6 do |r|
        [r.id, r.duration_s]
      end
      canvas items: @runs.select { |r| r.id == 50 }, mode: :line,
             title: "Single Point", borders: :top, len: 4 do |r|
        [r.id, r.duration_s]
      end
      canvas items: @runs.select { |r| r.id > 99999 },
             title: "Empty", borders: :all, len: 3 do |r|
        [r.id, r.duration_s]
      end
      canvas items: @runs, title: "Auto Flat", borders: :all, len: 3 do |r|
        [50, 50]
      end
    end
  end

  root :Main

  law :canvas_renders_every_border_and_title do
    render(80, 30)
    screen.contains?("Duration (s)") && screen.contains?("Scatter") &&
      screen.contains?("Single Point") && screen.contains?("Empty") &&
      screen.contains?("Auto Flat")
  end

  law :canvas_half_block_marker_paints_blocks do
    render(80, 30)
    screen.contains?("█") || screen.contains?("▀") || screen.contains?("▄")
  end
end
"##;

#[test]
fn emitted_canvas_braille_lines_and_points_pass_render_laws() {
    let ir = compile("canvas_demo.rbst", CANVAS_APP).expect("canvas app compiles");
    let files = emit_files(&ir);
    let lib = files.get("src/lib.rs").expect("src/lib.rs").clone();
    assert!(lib.contains("use ratatui_widgets::canvas::{Canvas, Line as CanvasLine, Points as CanvasPoints};"));
    assert!(lib.contains("use ratatui_core::symbols::Marker;"));
    assert!(lib.contains(".marker(Marker::Braille)"), "{lib}");
    assert!(lib.contains(".marker(Marker::HalfBlock)"));
    assert!(lib.contains(".x_bounds([__cx_lo, __cx_hi]).y_bounds([__cy_lo, __cy_hi])"));
    assert!(lib.contains("ctx.draw(&CanvasLine { x1: w[0].0, y1: w[0].1, x2: w[1].0, y2: w[1].1, color: rgb(self.accent) })"));
    assert!(lib.contains("ctx.draw(&CanvasPoints { coords: &"));
    assert!(!lib.contains(".background_color("));
    assert!(lib.contains(".filter(|(x, y)| x.is_finite() && y.is_finite())"));
    assert!(lib.contains("if __canvas_pts_"));

    let dir = fresh_dir("canvas");
    write_crate(&dir, &files);
    let out = run_emitted_cargo_test(&dir);
    let _ = fs::remove_dir_all(&dir);
    assert!(out.contains("2 passed") || out.contains("running 2 tests"), "{out}");
}

fn stack_view(body: &str) -> String {
    format!(
        r#"tui "responsive_errs" do
  state do
    field :w, :i64, default: 0
  end

  view :Main do
    {body}
  end
end
"#
    )
}

#[test]
fn canvas_negative_diagnostics() {
    expect_err(&base_view("canvas title: \"x\" do |i|\n          [i.id, i.n]\n        end"), "E-TUI-VIEW", "requires `items:`");
    expect_err(&base_view("canvas items: @items"), "E-TUI-VIEW", "requires `items:`");
    expect_err(&base_view("canvas items: @items do |i|\n          [i.id]\n        end"), "E-TUI-VIEW", "2 elements");
    expect_err(&base_view("canvas items: @items do |i|\n          i.id\n        end"), "E-TUI-VIEW", "must return `[x, y]`");
    expect_err(&base_view("canvas items: @items, mode: :bars do |i|\n          [i.id, i.n]\n        end"), "E-TUI-VIEW", "unknown `mode: :bars`");
    expect_err(&base_view("canvas items: @items, marker: :diamond do |i|\n          [i.id, i.n]\n        end"), "E-TUI-VIEW", "unknown `marker: :diamond`");
    expect_err(&base_view("canvas items: @items, x_bounds: 10 do |i|\n          [i.id, i.n]\n        end"), "E-TUI-VIEW", "two-element array");
    expect_err(&base_view("canvas items: @items, y_bounds: [0, 1, 2] do |i|\n          [i.id, i.n]\n        end"), "E-TUI-VIEW", "two-element array");
    expect_err(&base_view("canvas items: @items do |i|\n          [i.label, i.n]\n        end"), "E-TUI-TYPE", "i64 or f64");
    expect_err(&base_view("canvas items: @items, bold: true do |i|\n          [i.id, i.n]\n        end"), "E-TUI-VIEW", "takes no `bold:`");
    expect_err(&base_view("canvas items: @items, color: :nope do |i|\n          [i.id, i.n]\n        end"), "E-TUI-THEME", "unknown color");
}

#[test]
fn responsive_negative_diagnostics() {
    expect_err(&stack_view("vstack collapse_below: 60 do\n        text \"a\"\n      end"), "E-TUI-VIEW", "takes no `collapse_below:`");
    expect_err(&stack_view("hstack expand_above: 60 do\n        text \"a\"\n      end"), "E-TUI-VIEW", "takes no `expand_above:`");
    expect_err(&stack_view("hstack collapse_below: 0 do\n        text \"a\"\n      end"), "E-TUI-VIEW", "positive integer literal");
    expect_err(&stack_view("hstack collapse_below: \"wide\" do\n        text \"a\"\n      end"), "E-TUI-VIEW", "positive integer literal");
    expect_err(&stack_view("vstack do\n        text \"a\", min_width: 0\n      end"), "E-TUI-VIEW", "positive integer literal");
    expect_err(&stack_view("vstack do\n        text \"a\", min_width: @w\n      end"), "E-TUI-VIEW", "positive integer literal");
    expect_err(&stack_view("text \"a\", min_height: 1.5"), "E-TUI-VIEW", "positive integer literal");
    expect_err(&stack_view("hstack collapse_below: 70000 do\n        text \"a\"\n      end"), "E-TUI-VIEW", "positive integer literal");
}

const RESPONSIVE_APP: &str = r##"tui "responsive_demo", backend: :buffer do
  view :Main do
    vstack do
      vstack expand_above: 100, len: 2 do
        text "TOP SLOT", pct: 50
        text "BOTTOM SLOT", pct: 50
      end
      hstack collapse_below: 60, len: 2 do
        text "LEFT PANEL", pct: 50
        text "RIGHT PANEL", pct: 50
      end
      text "DETAIL", min_width: 60, len: 1
      text "BODY", fill: 1
      text "FOOTER", min_height: 20, fill: 1
    end
  end

  root :Main

  law :expand_above_flips_vstack_to_horizontal do
    render(80, 12)
    narrow = screen.row(0).include?("TOP SLOT") && !screen.row(0).include?("BOTTOM SLOT")
    render(120, 12)
    narrow && screen.row(0).include?("TOP SLOT") && screen.row(0).include?("BOTTOM SLOT")
  end

  law :collapse_below_flips_hstack_to_vertical do
    render(80, 12)
    wide = screen.row(2).include?("LEFT PANEL") && screen.row(2).include?("RIGHT PANEL")
    render(40, 12)
    wide && screen.row(2).include?("LEFT PANEL") && !screen.row(2).include?("RIGHT PANEL") &&
      screen.row(3).include?("RIGHT PANEL")
  end

  law :min_width_hides_child_and_reclaims_space do
    render(80, 12)
    wide = screen.contains?("DETAIL")
    render(40, 12)
    wide && !screen.contains?("DETAIL") && screen.contains?("BODY")
  end

  law :min_height_hides_short_child do
    render(80, 12)
    !screen.contains?("FOOTER") && screen.contains?("BODY")
  end
end
"##;

#[test]
fn emitted_responsive_collapse_below_and_min_size_pass_render_laws() {
    let ir = compile("responsive_demo.rbst", RESPONSIVE_APP).expect("responsive app compiles");
    let files = emit_files(&ir);
    let lib = files.get("src/lib.rs").expect("src/lib.rs").clone();
    assert!(lib.contains("Direction::Vertical } else { Direction::Horizontal }).constraints(__constraints_"), "{lib}");
    assert!(lib.contains("{ Direction::Horizontal } else { Direction::Vertical }"));
    assert!(lib.contains(".push(Constraint::Length(0));"));
    assert!(lib.contains("if area.width >= 60 {"));
    assert!(lib.contains("if area.height >= 20 {"));

    let dir = fresh_dir("responsive");
    write_crate(&dir, &files);
    let out = run_emitted_cargo_test(&dir);
    let _ = fs::remove_dir_all(&dir);
    assert!(out.contains("4 passed") || out.contains("running 4 tests"), "{out}");
}

#[test]
fn top_level_stack_min_width_and_canvas_nan_filter_compile_cleanly() {
    let src = r#"
tui "edge_resp"
  model :Pt, key: :id do
    field :id, :i64
    field :x, :f64
    field :y, :f64
  end
  state do
    list :pts, of: :Pt
  end
  on_start do
    @pts << Pt.new(id: 1, x: 0.0 / 0.0, y: 1.0 / 0.0)
  end
  view :Main do
    vstack min_width: 60 do
      canvas items: @pts, title: "NaN Safe", borders: :all, fill: 1 do |p|
        [p.x, p.y]
      end
    end
  end
  root :Main
  law :top_level_stack_hides_and_nan_canvas_survives do
    render(40, 10)
    narrow = !screen.contains?("NaN Safe")
    render(80, 10)
    narrow && screen.contains?("NaN Safe")
  end
end
"#;
    // Ruby syntax requires `do` on tui root
    let src = src.replacen("tui \"edge_resp\"", "tui \"edge_resp\" do", 1);
    let ir = compile("edge_resp.rbst", &src).expect("edge_resp compiles");
    let files = emit_files(&ir);
    let lib = files.get("src/lib.rs").expect("src/lib.rs");
    assert!(lib.contains("if area.width >= 60 {"));
    assert!(lib.contains(".filter(|(x, y)| x.is_finite() && y.is_finite())"));
    let dir = fresh_dir("edge_resp");
    write_crate(&dir, &files);
    let out = run_emitted_cargo_test(&dir);
    let _ = fs::remove_dir_all(&dir);
    assert!(out.contains("1 passed") || out.contains("running 1 test"), "{out}");
}
