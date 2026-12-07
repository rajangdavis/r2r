use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn r2r_bin() -> &'static str {
    env!("CARGO_BIN_EXE_r2r")
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let base = std::env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base
        .join("r2r-cli-fframes-tests")
        .join(format!("{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

fn run_r2r(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(r2r_bin())
        .args(args)
        .env("R2R_NO_RUBY_FALLBACK", "1")
        .output()
        .unwrap_or_else(|e| panic!("failed to run r2r {:?}: {e}", args));
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn fframes_new_check_inspect_build_and_manifest() {
    let dir = temp_dir("fframes-e2e");
    let dir_s = dir.to_str().unwrap();

    // 1. Scaffold starter video spec natively (and verify fframes_dsl / fframes / r2r-fframes aliases)
    for (alias, unit) in [
        ("fframes_dsl", "alias_canonical"),
        ("fframes", "alias_short"),
        ("r2r-fframes", "alias_legacy"),
    ] {
        let (code, _out, err) = run_r2r(&["new", alias, unit, "-o", dir_s]);
        assert_eq!(code, 0, "new {alias} failed: stderr={err}");
        let p = dir.join(format!("{unit}.rbst"));
        assert!(p.is_file(), "expected {}", p.display());
        let (chk_code, chk_out, chk_err) = run_r2r(&["check", p.to_str().unwrap(), "--pure"]);
        assert_eq!(chk_code, 0, "check {alias} failed: stderr={chk_err}");
        assert!(chk_out.contains("r2r-fframes"), "chk_out={chk_out}");
    }
    let (code, out, err) = run_r2r(&["new", "video", "demo_vid", "-o", dir_s]);
    assert_eq!(code, 0, "new video failed: stderr={err}");
    let vid_path = dir.join("demo_vid.rbst");
    assert!(vid_path.is_file(), "expected {}", vid_path.display());
    assert!(out.contains("demo_vid.rbst"), "out={out}");
    let vid_contents = fs::read_to_string(&vid_path).expect("read scaffolded demo_vid.rbst");
    assert!(
        vid_contents.contains(r#"font_family: "sans-serif""#),
        "expected starter video template to use sans-serif font:\n{vid_contents}"
    );
    assert!(
        !vid_contents.contains(r#"font_family: "Inter""#),
        "starter video template must not hardcode missing Inter font:\n{vid_contents}"
    );
    let vid_s = vid_path.to_str().unwrap();

    // 2. Pure native check
    let (code, out, err) = run_r2r(&["check", vid_s, "--pure"]);
    assert_eq!(code, 0, "check video --pure failed: stderr={err}");
    assert!(out.contains("r2r-fframes"), "out={out}");
    assert!(out.contains("fp=r2r1:"), "out={out}");

    // 3. Native inspect --format json
    let (code, out, err) = run_r2r(&["inspect", vid_s, "--format", "json"]);
    assert_eq!(code, 0, "inspect video failed: stderr={err}");
    let refl: serde_json::Value = serde_json::from_str(&out).expect("valid inspect json");
    assert_eq!(refl["compiler"], "r2r-fframes");
    assert_eq!(refl["domain"], "video");
    assert_eq!(refl["root_keyword"], "video");
    assert_eq!(refl["unit_name"], "demo_vid");
    let effects = refl["entrypoints"][0]["effects"]
        .as_array()
        .expect("entrypoints[0].effects array");
    assert!(
        effects.iter().any(|e| e.as_str() == Some("pure")),
        "expected pure effect in {effects:?}"
    );

    // 4. Build --emit-only and verify emitted files + manifest digests
    let out_dir = dir.join("emitted");
    let out_s = out_dir.to_str().unwrap();
    let (code, out, err) = run_r2r(&["build", vid_s, "--emit-only", "-o", out_s]);
    assert_eq!(code, 0, "build video failed: stderr={err}");
    assert!(out.contains("emitted"), "out={out}");
    for expected in [
        "Cargo.toml",
        "src/video.rs",
        "src/main.rs",
        "tests/frame_laws.rs",
        "r2r-manifest.json",
    ] {
        assert!(
            out_dir.join(expected).is_file(),
            "missing emitted file {expected}"
        );
    }

    let cargo_toml = fs::read_to_string(out_dir.join("Cargo.toml")).unwrap();
    assert!(
        cargo_toml.contains("build-portable"),
        "expected build-portable in Cargo.toml:\n{cargo_toml}"
    );

    let manifest_raw = fs::read_to_string(out_dir.join("r2r-manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_raw).expect("valid manifest");
    assert_eq!(manifest["compiler"], "r2r-fframes");
    assert!(manifest_raw.contains("sha256"), "manifest missing sha256");
    assert!(manifest_raw.contains("sha384"), "manifest missing sha384");

    let (code, _out, err) = run_r2r(&["verify", out_s]);
    assert_eq!(code, 0, "verify emitted video failed: stderr={err}");
}

#[test]
fn fframes_cross_domain_glsl_inline_and_rbst_file_to_sksl() {
    let dir = temp_dir("fframes-glsl-sksl");
    let disk_shader = dir.join("pulse.rbst");
    let disk_shader_src = [
        "shader \"pulse\" do",
        "  varying :v_uv, :vec2",
        "  uniform :u_time, :float, default: 0.0",
        "  uniform :u_res, :vec2, default: [1920.0, 1080.0]",
        "  uniform :u_gain, :float, default: 0.8, range: 0.0..2.0",
        "  fragment do",
        "    uv = v_uv",
        "    v = 0.5 + 0.5 * sin(uv.y * 6.28318 + u_time) * u_gain",
        "    vec4(v, 0.25, 0.85, 1.0)",
        "  end",
        "end",
    ]
    .join("\n");
    fs::write(&disk_shader, &disk_shader_src).expect("write pulse.rbst");

    let vid_path = dir.join("shader_reel.rbst");
    let vid_src = [
        "video \"shader_reel\", version: \"0.1.0\" do",
        "  set :rust, :none",
        "  fps 30",
        "  size :landscape",
        "  duration seconds: 4.0",
        "",
        "  shader_layer :aurora, source: <<~RBST do",
        "    shader \"aurora\" do",
        "      varying :v_uv, :vec2",
        "      uniform :u_time, :float, default: 0.0",
        "      uniform :u_res, :vec2, default: [1920.0, 1080.0]",
        "      uniform :u_speed, :float, default: 1.0, range: 0.0..4.0",
        "      fragment do",
        "        uv = v_uv",
        "        w = 0.5 + 0.5 * sin(uv.x * 6.28318 + u_time * u_speed)",
        "        vec4(w, 0.4, 0.9, 1.0)",
        "      end",
        "    end",
        "  RBST",
        "    uniform :u_speed, 1.5",
        "  end",
        "",
        "  shader_layer :pulse, rbst: \"pulse.rbst\" do",
        "    uniform :u_gain, 1.2",
        "  end",
        "",
        "  scene :main, duration: 4.0 do",
        "    shader :aurora, x: 0, y: 0, width: 1920, height: 1080",
        "    shader :pulse, x: 160, y: 90, width: 1600, height: 900",
        "  end",
        "end",
    ]
    .join("\n");
    fs::write(&vid_path, &vid_src).expect("write shader_reel.rbst");
    let vid_s = vid_path.to_str().unwrap();

    let out_dir = dir.join("out");
    let out_s = out_dir.to_str().unwrap();
    let (code, _out, err) = run_r2r(&["build", vid_s, "--emit-only", "-o", out_s]);
    assert_eq!(code, 0, "cross-domain build failed: stderr={err}");

    for shader_name in ["aurora", "pulse"] {
        let sksl_path = out_dir.join(format!("shaders/{shader_name}.sksl"));
        assert!(sksl_path.is_file(), "missing {}", sksl_path.display());
        let sksl = fs::read_to_string(&sksl_path).unwrap();
        assert!(
            sksl.contains("half4 main(float2 coord)"),
            "{shader_name}.sksl missing SkSL entrypoint:\n{sksl}"
        );
    }

    let video_rs = fs::read_to_string(out_dir.join("src/video.rs")).unwrap();
    assert!(video_rs.contains("Shader::sksl"), "missing Shader::sksl in video.rs");
    assert!(
        video_rs.contains("ShaderUniforms::new()"),
        "missing ShaderUniforms::new() in video.rs"
    );
}

#[test]
fn fframes_fips_pqc_grammar_and_domain_catalog() {
    let dir = temp_dir("fframes-catalog");
    let vid_path = dir.join("pure_vid.rbst");
    let src = [
        "video \"pure_vid\", version: \"0.1.0\" do",
        "  set :rust, :none",
        "  set :fips, :strict",
        "  set :pqc, :strict",
        "  fps 30",
        "  size :landscape",
        "  duration seconds: 3.0",
        "  scene :intro, duration: 3.0 do",
        "    rect x: 0, y: 0, width: 1920, height: 1080, fill: \"#000000\"",
        "  end",
        "end",
    ]
    .join("\n");
    fs::write(&vid_path, &src).expect("write pure_vid.rbst");
    let vid_s = vid_path.to_str().unwrap();

    // 1. --fips --pqc passes on pure video spec
    let (code, out, err) = run_r2r(&["check", vid_s, "--fips", "--pqc", "--pure"]);
    assert_eq!(code, 0, "check --fips --pqc failed: stderr={err}");
    assert!(out.contains("r2r-fframes"), "out={out}");

    // 2. GBNF grammar generation for video root and file reflection
    let (code, gbnf_root, err) = run_r2r(&["grammar", "--gbnf", "--root", "video"]);
    assert_eq!(code, 0, "grammar --root video failed: stderr={err}");
    assert!(gbnf_root.contains("root ::="), "gbnf_root={gbnf_root}");
    assert!(gbnf_root.contains("video"), "gbnf_root={gbnf_root}");

    let (code, gbnf_file, err) = run_r2r(&["grammar", "--gbnf", vid_s]);
    assert_eq!(code, 0, "grammar <video.rbst> failed: stderr={err}");
    assert!(gbnf_file.contains("root ::="), "gbnf_file={gbnf_file}");

    // 3. doctor --format json lists fframes_dsl as native
    let (code, doc_out, err) = run_r2r(&["doctor", "--format", "json"]);
    assert_eq!(code, 0, "doctor --format json failed: stderr={err}");
    let doc: serde_json::Value = serde_json::from_str(&doc_out).expect("valid doctor json");
    let ff_entry = doc["domains"]
        .as_array()
        .expect("domains array")
        .iter()
        .find(|d| d["gem"] == "fframes_dsl")
        .expect("fframes_dsl entry in doctor json");
    assert_eq!(ff_entry["engine"], "native");
    assert_eq!(ff_entry["domain"], "video");

    // 4. domains directory scan recognizes video spec under native fframes_dsl
    let (code, scan_out, err) = run_r2r(&["domains", dir.to_str().unwrap()]);
    assert_eq!(code, 0, "domains scan failed: stderr={err}");
    assert!(scan_out.contains("fframes_dsl"), "scan_out={scan_out}");
    assert!(scan_out.contains("engine=native"), "scan_out={scan_out}");
}

#[test]
fn fframes_refuses_zero_geometry_and_out_of_range_uniform() {
    let dir = temp_dir("fframes-refusals");

    let zero_rect = dir.join("zero_rect.rbst");
    let zero_src = [
        "video \"bad_geo\" do",
        "  duration seconds: 2.0",
        "  rect x: 0, y: 0, width: 0, height: 100",
        "end",
    ]
    .join("\n");
    fs::write(&zero_rect, &zero_src).expect("write zero_rect.rbst");
    let (code, _out, err) = run_r2r(&["check", zero_rect.to_str().unwrap()]);
    assert_ne!(code, 0, "expected non-zero exit for zero-width rect");
    assert!(
        err.contains("E-FFRAMES-ZERO-GEOMETRY"),
        "expected E-FFRAMES-ZERO-GEOMETRY in stderr={err}"
    );

    let bad_uniform = dir.join("bad_uniform.rbst");
    let bad_uniform_src = [
        "video \"bad_uniform\" do",
        "  duration seconds: 2.0",
        "  shader_layer :a, source: <<~RBST do",
        "    shader \"a\" do",
        "      varying :v_uv, :vec2",
        "      uniform :u_speed, :float, default: 1.0, range: 0.0..5.0",
        "      fragment do",
        "        vec4(v_uv.x * u_speed, 0.0, 0.0, 1.0)",
        "      end",
        "    end",
        "  RBST",
        "    uniform :u_speed, 9.5",
        "  end",
        "end",
    ]
    .join("\n");
    fs::write(&bad_uniform, &bad_uniform_src).expect("write bad_uniform.rbst");
    let (code, _out, err) = run_r2r(&["check", bad_uniform.to_str().unwrap()]);
    assert_ne!(code, 0, "expected non-zero exit for out-of-range uniform");
    assert!(
        err.contains("E-FFRAMES-SHADER-UNIFORM-RANGE"),
        "expected E-FFRAMES-SHADER-UNIFORM-RANGE in stderr={err}"
    );
}
